"""
A lexical semantic model for JavaScript: a tree of scopes with resolved bindings and def/use sets,
computed once over an AST and then queried by deobfuscation transforms instead of each transform
re-deriving scope, binding, and liveness facts on its own.

This is the foundation layer of the analysis substrate. Its public surface is intentionally
representation-agnostic: callers receive `Scope` and `Binding` objects and ask questions about AST
nodes by identity, never about how the facts were computed. Later layers (control-flow graphs, effect
summaries) attach behind the same surface without changing it.

The model is *flow-insensitive*. It answers lexical questions — which declaration a name resolves to,
what a scope binds, where a binding is read or written, whether it is captured by a closure — but not
control-flow questions such as which definition reaches a use. A read that only ever consumes a value
that is never observed (a dead store) is still counted as a read; distinguishing those needs a
control-flow graph and is left to a later layer.

Where JavaScript scoping is genuinely ambiguous the model is deliberately conservative, resolving a
name to a *wider* binding rather than risk treating a live reference as free: a function declaration
nested in a block is hoisted to the enclosing function scope (legacy/Annex-B semantics), and a name
used inside a `with` body or any dynamically-scoped region resolves to `None` (unknown) rather than to
a guessed binding. `has_reflection_surface` likewise errs toward reporting reflection.

A name the program assigns without ever declaring it (an implicit global) is given a synthetic binding
at script scope so that its whole-program liveness can be reasoned about; a name that is only ever
*read* without being assigned stays free (`None`), since it denotes an external or built-in global the
model cannot describe. Writes inside a `with` body do not create such a binding, because the name may
denote a property of the `with` object rather than a global.
"""
from __future__ import annotations

import bisect
import enum
import functools
import itertools
import math
import operator

from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from types import MappingProxyType
from typing import (
    TYPE_CHECKING,
    AbstractSet,
    Callable,
    Collection,
    Container,
    Generic,
    Hashable,
    Iterable,
    Iterator,
    Mapping,
    NamedTuple,
    Sequence,
    TypeVar,
    cast,
)

from refinery.lib.scripts import (
    Node,
    Statement,
    is_attached,
    owning_field,
    tree_version,
    written_since,
)
from refinery.lib.scripts.analysis.units import UnitTree, UnitUpdate, covering_unit
from refinery.lib.scripts.js.analysis.changes import ModelChange, ProgramFact, Published
from refinery.lib.scripts.js.analysis.environment import (
    COMMONJS_WRAPPER_PARAMETERS,
    GLOBAL_OBJECT_ALIASES,
    STRING_EVAL_NAMES,
    FileKind,
    HostEnvironment,
    node_require_runs_no_code,
)
from refinery.lib.scripts.js.analysis.evaluation import evaluated_later
from refinery.lib.scripts.js.analysis.reads import (
    NotedAnswers,
    ReadKind,
    ReadNotes,
    apart,
    notes_the_code_around,
    read_path,
    read_the_code_in,
    read_the_code_of,
)
from refinery.lib.scripts.js.analysis.texts import (
    FUNCTION_KINDS,
    CodeReading,
    HeldBySource,
    built_function_source,
    read_code,
)
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS, stands_at_the_top
from refinery.lib.scripts.js.builtins import OBJECT_PROTOTYPE_MEMBERS, PURE_INTRINSIC_ROOTS
from refinery.lib.scripts.js.keys import (
    NO_IS_STRICTER,
    NO_KEY,
    NO_KNOWN_KEYS,
    UNHELD,
    ArgumentTexts,
    KeyAssumptions,
    KnownKeys,
    TextMatters,
    accessor_install_method,
    accessor_installs,
    call_argument,
    call_code_texts,
    call_reading_an_installer,
    code_key,
    code_texts,
    concatenation_spells,
    evaluates_to_a_primitive,
    expression_key,
    installers_read,
    installs_read_off,
    key_is,
    key_may_be,
    key_named,
    key_spells,
    key_text,
    spelled_code_texts,
    spelled_upward,
    string_spells,
)
from refinery.lib.scripts.js.lexer import is_identifier_name
from refinery.lib.scripts.js.model import (
    ACCESSOR_INSTALL_METHODS,
    FUNCTION_NODES,
    LOGICAL_ASSIGNMENT_OPERATORS,
    JsArrayExpression,
    JsArrayPattern,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsAssignmentPattern,
    JsBinaryExpression,
    JsBlockStatement,
    JsBooleanLiteral,
    JsBreakStatement,
    JsCallExpression,
    JsCatchClause,
    JsClassBody,
    JsClassDeclaration,
    JsClassExpression,
    JsConditionalExpression,
    JsContinueStatement,
    JsDoWhileStatement,
    JsErrorNode,
    JsExportAllDeclaration,
    JsExportDefaultDeclaration,
    JsExportNamedDeclaration,
    JsExpressionStatement,
    JsForInStatement,
    JsForOfStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsFunctionNode,
    JsIdentifier,
    JsIfStatement,
    JsImportDeclaration,
    JsImportDefaultSpecifier,
    JsImportExpression,
    JsImportNamespaceSpecifier,
    JsImportSpecifier,
    JsLabeledStatement,
    JsLogicalExpression,
    JsMemberExpression,
    JsMetaProperty,
    JsMethodDefinition,
    JsMethodKind,
    JsNewExpression,
    JsNullLiteral,
    JsNumericLiteral,
    JsObjectExpression,
    JsObjectPattern,
    JsParenthesizedExpression,
    JsProperty,
    JsPropertyDefinition,
    JsPropertyKind,
    JsRegExpLiteral,
    JsRestElement,
    JsReturnStatement,
    JsScript,
    JsSequenceExpression,
    JsSpreadElement,
    JsStaticBlock,
    JsStringLiteral,
    JsSwitchCase,
    JsSwitchStatement,
    JsTaggedTemplateExpression,
    JsTemplateLiteral,
    JsThisExpression,
    JsUnaryExpression,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsVarKind,
    JsWhileStatement,
    JsWithStatement,
    file_ended_inside,
    names_a_property,
    stands_in_a_with_body,
    strip_parens,
    value_is_discarded,
)
from refinery.lib.scripts.js.numbers import canonical_array_index
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.strict import (
    directive_prologue,
    has_simple_parameters,
    joins_directive_prologue,
    strict_mode_at,
)
from refinery.lib.scripts.js.token import RESERVED_WORD_NAMES
from refinery.lib.scripts.js.utf16 import from_code_units

if TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.intrinsics import WrittenPart
    from refinery.lib.scripts.js.analysis.pieces import (
        Growth,
        Piece,
        Region,
        ScopeChanges,
        ScriptState,
        Uses,
    )

# A class static block hoists its own `var`/function declarations, so it bounds the hoist walk like a
# function body. It is deliberately absent from FUNCTION_NODES so the effect model stays transparent to
# it: its statements run once, at class-definition time, as part of the enclosing function.
HOIST_BOUNDARY = FUNCTION_NODES + (JsStaticBlock,)

REFLECTIVE_INTRINSICS = frozenset({'eval', 'Function'})

_PROTOTYPE_YIELDING_KEYS = frozenset({'__proto__', 'constructor'})
"""
The two member keys whose value shares the prototype surface of the object they are read off —
the species keys the effect layer refuses for the same reason — so a write through what they
return lands on the surface an inherited method is dispatched over.
"""

_PROTOTYPE_KEEPING_KEYS = _PROTOTYPE_YIELDING_KEYS | frozenset({'prototype'})
"""
The member keys that keep yielding a prototype surface when read off one, so a chain climbing
through them still holds the surface: another species key, and `prototype`, which is the chain.
"""

_PROTOTYPE_REFLECTING_CALLEES = frozenset({'getPrototypeOf', 'setPrototypeOf'})
"""
The member names that reach or replace an object's prototype as calls, so their mere presence —
aliased and invoked later, perhaps — lets text touch the surface with no chain this model can
climb.
"""

_DISPLACING_CHAIN_KEYS = _PROTOTYPE_YIELDING_KEYS | frozenset({
    '__defineGetter__',
    '__defineSetter__',
})
"""
The member keys a read may not pass while its base stays trusted for intrinsic dispatch: a
prototype-yielding key hands out the surface a write would displace the dispatch through, and the
`__defineGetter__`/`__defineSetter__` pair installs on its receiver when invoked anywhere along
the chain.
"""

_EXPORTS = frozenset({'exports'})
_LENGTH = frozenset({'length'})
_CALLEE_OR_LENGTH = frozenset({'callee', 'length'})
_APPLY = frozenset({'apply'})
_BIND = frozenset({'bind'})
_CALL = frozenset({'call'})
_CALL_OR_APPLY = _CALL | _APPLY
_CONSTRUCTOR = frozenset({'constructor'})
_FUNCTION = frozenset({'Function'})
_NAME = frozenset({'name'})
_REQUIRE = frozenset({'require'})
_NEW_TARGET_KEYS_READ_IN_PLACE = frozenset({'prototype', 'name'})
_TRUSTED_SURFACE_KEYS = frozenset({'Function', 'constructor'})

_FUNCTION_KEY = frozenset({'Function'})

_PATTERN_CONTAINERS = (
    JsArrayExpression,
    JsArrayPattern,
    JsObjectExpression,
    JsObjectPattern,
    JsRestElement,
    JsSpreadElement,
)


class ScopeKind(enum.Enum):
    SCRIPT   = 'script'    # noqa
    FUNCTION = 'function'  # noqa
    NAME     = 'name'      # noqa  the own name of a named function expression
    PARAMS   = 'params'    # noqa  a parameter list holding an expression
    BLOCK    = 'block'     # noqa
    CATCH    = 'catch'     # noqa
    CLASS    = 'class'     # noqa
    WITH     = 'with'      # noqa
    STATIC_BLOCK = 'static-block'  # noqa
    FIELD    = 'field'     # noqa


class BindingKind(enum.Enum):
    VAR             = 'var'              # noqa
    LET             = 'let'              # noqa
    CONST           = 'const'            # noqa
    PARAM           = 'param'            # noqa
    FUNCTION        = 'function'         # noqa
    CLASS           = 'class'            # noqa
    CATCH           = 'catch'            # noqa
    IMPORT          = 'import'           # noqa
    ARGUMENTS       = 'arguments'        # noqa
    FUNC_NAME       = 'func_name'        # noqa  the own name of a named function expression
    IMPLICIT_GLOBAL = 'implicit_global'  # noqa  a name assigned but never declared


class Role(enum.Enum):
    READ      = 'read'        # noqa
    WRITE     = 'write'       # noqa
    READWRITE = 'readwrite'   # noqa


class ContainerRole(enum.Enum):
    """
    How a reference touches the container value (object or array) its binding holds — a finer
    distinction than `Role`, which describes how a reference touches the *binding* itself. `obj.k = v`
    reads the binding `obj` (so `reference_role` reports `READ`) yet writes the container it holds, so
    here it is a `MEMBER_WRITE`.
    """
    MEMBER_READ  = 'member_read'   # noqa  read through the container: `obj.k`, `obj[i]`
    MEMBER_WRITE = 'member_write'  # noqa  write through it: `obj.k = v`, `obj[i]++`, `delete obj[i]`
    MEMBER_CALL  = 'member_call'   # noqa  method invoked on it: `obj.m(...)`, which may mutate it
    REBIND       = 'rebind'        # noqa  plain reassignment of the name: `obj = ...`
    VERDICT_READ = 'verdict_read'  # noqa  consumed whole for a verdict: `!obj`, `if (obj)`, `obj === x`
    ESCAPE       = 'escape'        # noqa  any other use, through which the container could be aliased


#: What a binding's reference lists hold. A reference is ordinarily the identifier naming the
#: binding; where an object aliases it there is no such identifier, and the node the program reached
#: the object through stands in — a member access for `globalThis.g` and for `arguments[0]`, and the
#: node holding the global object where the object itself is handed to a call or read for the names
#: it carries (`for-in`, `in`, a listing of its keys). The copy Annex B
#: makes of a function declared in a block reads the block's binding where the declaration runs and
#: hands the value to another name, and the declaration stands in for that read (`AnnexBCopy`).
ReferenceNode = JsIdentifier | JsMemberExpression | JsThisExpression | JsFunctionDeclaration


@dataclass(eq=False)
class Binding:
    """
    A single declared name within one scope. `declarations` holds the binding-site identifier nodes
    that introduce the name; `reads` and `writes` hold the referencing identifiers that read and write
    it (a compound assignment or update appears in both). `captured` is set when the name is referenced
    from a function nested below the one that owns it. A read or write performed through an object that
    aliases the binding has no referencing identifier for the name it targets, so the
    `JsMemberExpression` stands in for that reference; every other `reads`/`writes` entry is an
    identifier. Two objects alias this way — a global-object alias (`globalThis.g`) reaching a global,
    and a mapped `arguments` reaching a parameter — and they are told apart by what the access is on,
    never by the entry being a member access at all. `dynamic_refs` holds referencing identifiers a dynamic
    scope resolves at runtime — a name inside a `with` body that could denote this binding — which
    `reads`/`writes` omit because such a name resolves to no binding statically; its target is
    uncertain, so it is kept apart from the definite references. It also holds the references to a
    binding that may be absent which the reading without that binding resolves to this one
    (`Binding.may_be_absent`): such a reference does resolve statically, to the other binding.
    """
    name: str
    kind: BindingKind
    scope: Scope
    declarations: tuple[JsIdentifier, ...] = ()
    reads: tuple[ReferenceNode, ...] = ()
    writes: tuple[ReferenceNode, ...] = ()
    dynamic_refs: tuple[JsIdentifier, ...] = ()
    indefinite_writes: tuple[ReferenceNode, ...] = ()
    captured: bool = False
    #: Whether the call writes this binding before any statement of its scope runs. A `var` of a
    #: parameter's name is the one shape that does: the body's name starts out holding the argument,
    #: and only a declarator that runs later says anything about what it holds after that. There is
    #: no node for that write - the call makes it, not anything in the text - so it can be neither a
    #: `writes` nor an `indefinite_writes` entry, both of which every consumer orders by position.
    written_at_entry: bool = False
    #: Whether the program hands a call the object that carries this binding, so a body no reading of
    #: the text follows can name it. The references such a call may make are recorded like any other,
    #: and this says the one thing they cannot: that a walk which finds a name only where the text
    #: spells it is looking at less than the whole program. Only a global is ever carried this way.
    reachable_through_a_handed_object: bool = False
    #: Whether a reference recorded against the binding reaches it through an object that aliases
    #: it — the global object, a mapped `arguments`, or the copy Annex B makes of a block binding —
    #: rather than through an identifier spelling its name (`ReferenceNode`), so a pass counting the
    #: names a text spells misses that reference.
    referenced_through_an_alias: bool = False
    #: Whether the binding is exported, so an importer observes its value across the module boundary
    #: after the module runs. Like `written_at_entry` and `reachable_through_a_handed_object`, it
    #: names an observer no reading of the text
    #: reaches: its declaration must be kept and never relocated out of module scope, and a write to
    #: it is never a dead store, because the final value is read from outside. `export var a`,
    #: `export function`/`class`, and the local half of a sourceless `export { a }` all set it; a
    #: `from`-clause list and a re-export name a binding of another module and set nothing here.
    exported: bool = False
    #: The copies Annex B makes of this block binding of a function declared in a block, one for
    #: each declaration of it B.3.3.1 does not stop, each into the same `var` outside the block.
    copies_made: tuple[AnnexBCopy, ...] = ()
    #: The copies Annex B makes into this `var` from the block bindings of functions declared in
    #: blocks of its function, script or static block.
    copies_received: tuple[AnnexBCopy, ...] = ()
    #: Whether the host supplies this binding: a parameter or the `arguments` of the function a
    #: CommonJS host wraps around the text of the file, which holds what the host passed from the
    #: moment the file starts to run. A `var` or function declaration of the file joins it, as one
    #: in the body of a function joins a parameter.
    supplied_by_host: bool = False
    #: Whether the binding exists in one way the file may run and not in another, so that a
    #: reference to it may find no binding at all: a binding the host supplies where the file may
    #: also be an ES module, which binds none of them, unless a declaration of the file joins it,
    #: and a `var` only conditional copies declare (`AnnexBCopy.conditional`).
    may_be_absent: bool = False
    #: The declarations of this `var` whose store lands in another binding of the name: where the
    #: declarator stands, the name reaches a catch parameter or a `with` object instead
    #: (`SemanticModel.declarator_store_binding`).
    stored_elsewhere: frozenset[JsIdentifier] = frozenset()

    def captured_from(self, scope: Scope | None) -> bool:
        """
        Whether a reference standing in *scope* reaches the binding from another closure home than
        the one the binding stands in, or from no scope at all.
        """
        return scope is None or scope.closure_home is not self.scope.closure_home

    def declared_within(self, node: Node) -> bool:
        """
        Whether the scope declaring this binding is introduced by *node* or by a node inside it, so
        that the binding belongs to *node*: a copy of *node* carries it along, and a name *node*
        reads that resolves elsewhere comes from outside. The answer climbs from that scope, through
        the code around *node* where the binding is declared outside it; a reader that may read
        only *node* asks `declared_among`.
        """
        owner = self.scope.node
        return owner is node or owner.is_descendant_of(node)

    def declared_among(self, nodes: AbstractSet[int]) -> bool:
        """
        Whether the scope declaring this binding is introduced by one of *nodes*, the identities of
        the nodes a walk of some code passed: `declared_within` that code where the walk passed all
        of it, answered without reading anything around it.
        """
        return id(self.scope.node) in nodes

    @property
    @read_path(ReadKind.RESOLUTION, subject='self')
    def is_read(self) -> bool:
        """
        Whether the binding's value is ever read.
        """
        return bool(self.reads)

    @property
    @read_path(ReadKind.RESOLUTION, subject='self')
    def is_implicit_global(self) -> bool:
        """
        Whether no declaration of the file binds the name, and a store to it made the binding.
        """
        return self.kind is BindingKind.IMPLICIT_GLOBAL

    @property
    @read_path(ReadKind.RESOLUTION, subject='self')
    def declared_kind(self) -> BindingKind:
        """
        The kind of the binding (`kind`), asked as what the binding is.
        """
        return self.kind

    @property
    @read_path(ReadKind.RESOLUTION, subject='self')
    def seen_without_a_spelling(self) -> bool:
        """
        Whether code the identifier references do not show sees the binding, by what the model
        recorded of the binding itself: an importer (`exported`), a body handed the object
        carrying it (`reachable_through_a_handed_object`), or a reference through an object
        aliasing it (`referenced_through_an_alias`), which a `for-in` over the global object, an
        `in` test of it and a listing of its keys record as reads. Reflection, a question of the
        whole program, is asked beside this (`SemanticModel.seen_without_its_name`).
        """
        return (
            self.exported
            or self.reachable_through_a_handed_object
            or self.referenced_through_an_alias
        )

    @property
    def is_hoisted(self) -> bool:
        """
        Whether the binding is hoisted to the top of its variable scope — a `var` or a function
        declaration — and so is visible (as `undefined`, or the function) throughout that scope before
        its textual position, rather than sitting in a temporal dead zone.
        """
        return self.kind in (BindingKind.VAR, BindingKind.FUNCTION)

    @property
    def is_lexical(self) -> bool:
        """
        Whether the binding is block-scoped in a declarative environment — a `let`, `const`, or
        `class`. Defined positively: a parameter, catch binding, import, or implicit global is neither
        hoisted nor lexical in this sense.
        """
        return self.kind in (BindingKind.LET, BindingKind.CONST, BindingKind.CLASS)

    @property
    @read_path(ReadKind.RESOLUTION, subject='self')
    def is_dead(self) -> bool:
        """
        Whether no use observes the binding's value: it is read through no resolved reference, named
        inside no dynamic scope, and not exported. Definitions of a dead binding can be removed if they
        carry no other side effect (which the caller decides). A name a `with` body could read is not
        dead even though `reads` is empty — the dynamic reference may observe it at runtime — nor is an
        exported one, whose value an importer reads across the module boundary, so removers need not
        rely on a separate reflection gate to keep such a binding.
        """
        return not self.is_read and not self.dynamic_refs and not self.exported

    @property
    @read_path(ReadKind.VALUES, subject='self')
    def has_indefinite_write(self) -> bool:
        """
        Whether some access writes the binding at a point where what it stores, or whether it stores
        at all, is decided only at run time, so that its value stops holding there and no definition
        says what replaced it. Every write through a mapped `arguments` object is one. `arguments[k]
        = v` for a `k` no reading of the text computes writes exactly one parameter of the function
        and which one is not decidable, so it is a kill of each with a value for none; `arguments[0]
        = v` names its parameter but still lands only where the call supplied that argument
        (§10.2.11 maps an element onto a parameter only for a position `index < len`), so it is a
        kill of that one with a value for none. The object handed to a call or bound to a second
        name is another, and the entry is then the identifier the object escaped through rather than
        an access on it.

        It is kept apart from `writes` for the same reason `dynamic_refs` is kept apart: a `writes`
        entry is a definition, and a consumer reading one expects to find the value it stored. Recording
        this as a definition of every parameter would let a fold answer with a value only one of them
        can hold; recording it nowhere lets a fold carry a value across it that the write destroyed.

        The write a call makes on entry is one of these too, and it is the one with no node at all,
        so it is carried by `written_at_entry` and read here beside the rest.
        """
        return bool(self.indefinite_writes) or self.written_at_entry

    @property
    def has_global_member_write(self) -> bool:
        """
        Whether the binding is written through a member access on what may be the global object
        (`globalThis.x = ...`, or `g.x = ...` where `g` holds it), recorded as a
        `JsMemberExpression` write site rather than a referencing identifier (see the class
        docstring). Only a global ever carries such a write, so the answer is always false for a
        lexical binding (`_is_global_alias_access`).
        """
        return any(_is_global_alias_access(write) for write in self.writes)

    @property
    def has_member_reference(self) -> bool:
        """
        Whether the binding is read or written through a member access on what may be the global
        object (`globalThis.x`), recorded as a `JsMemberExpression` reference rather than a
        referencing identifier (see the class docstring). Such a binding is reachable through the
        global object, so a caller must not treat it as an ordinary local — it cannot be relocated
        into a function. An access through a mapped `arguments` object is not one of these: it
        reaches a parameter, which no other function can name (`_is_global_alias_access`).
        """
        return any(_is_global_alias_access(ref) for ref in (*self.reads, *self.writes))

    @property
    @read_path(ReadKind.VALUES, subject='self')
    def store_sites(self) -> list[ReferenceNode]:
        """
        Every node whose execution stores into the binding, whatever it stores: each recorded write,
        and each declaration that stores where it runs (`_where_it_stores`). A `let`, `const` or
        `class` declaration is one even without a value, since it ends the binding's temporal dead
        zone. A `var` has none, so a bare `var x;` stores nothing; its declarator stores where it
        carries a value, a destructuring pattern included, or stands in the head of a `for-in` or
        `for-of` loop, which stores on every iteration. A function declaration Annex B copies into
        the `var` stores where it runs, and is listed itself rather than its name, which lies inside
        the function it names. A store made before any statement of the binding's scope runs has no
        node and is not listed: a parameter's, or the function a declaration hoists. Ordering the
        sites against a point is the caller's.
        """
        sites: list[ReferenceNode] = list(self.writes)
        for declaration in self.declarations:
            if _where_it_stores(self, declaration) is not _DeclarationStore.WHERE_IT_RUNS:
                continue
            if isinstance(function := declaration.parent, JsFunctionDeclaration):
                sites.append(function)
            else:
                sites.append(declaration)
        return sites


@dataclass(eq=False)
class AnnexBCopy:
    """
    The copy Annex B makes of a function declared in a block outside strict code (§B.3.3): where
    *declaration* runs, the `var` of the enclosing function, script or static block (*var*)
    receives what the block's own binding (*block*) holds at that point. The block binding holds the
    function from the moment the block is entered, the `var` only from the point the copy runs.

    The copy reads the block binding, and the declaration stands among the reads of *block* for that
    read wherever something observes *var* (`observed`), so that a consumer asking whether, where or
    how the value of the block binding is used sees a use it cannot follow. *var* keeps the
    declaration among its own declarations, since that declaration is what gives it the name.

    A copy is *conditional* where the file may be a CommonJS file, whose code is sloppy where it
    says nothing, or an ES module, which is strict code throughout and makes no copy.
    """
    declaration: JsFunctionDeclaration
    block: Binding
    var: Binding
    conditional: bool = False

    @property
    def observed(self) -> bool:
        """
        Whether anything may read what the copy stores: *var* is read, named inside a `with` body,
        exported, or carried by an object the program hands a call. Reflection is not asked here:
        `SemanticModel.reflection_can_reach` answers for *block* whatever reaches *var*.
        """
        return _referenced(self.var) or _reached(self.var)


@dataclass(frozen=True)
class FunctionNames:
    """
    The names a function is called and observed through. *own* is the name its declaration gives
    it, or the one name a declarator or a lone assignment stores it into. A function declared in a
    block has a second name where the copy Annex B makes of it is observed (*copy*): the `var` the
    copy writes, which holds the function from the point the declaration runs.
    """
    own: Binding
    copy: AnnexBCopy | None = None

    @property
    def bindings(self) -> tuple[Binding, ...]:
        """
        Every name of the function, its own first.
        """
        if self.copy is None:
            return (self.own,)
        return (self.own, self.copy.var)

    def reads_of(self, binding: Binding) -> tuple[ReferenceNode, ...]:
        """
        The reads through which *binding*, one of these names, reaches the function. The read the
        copy makes of the block binding is not one of them: what the copy reads is what the reads of
        the `var` see.
        """
        if self.copy is not None and binding is self.copy.block:
            return tuple(read for read in binding.reads if read is not self.copy.declaration)
        return binding.reads

    def references_of(self, binding: Binding) -> tuple[ReferenceNode, ...]:
        """
        The references through which *binding*, one of these names, reaches the function: its reads
        as `reads_of` gives them, and its writes.
        """
        return self.reads_of(binding) + binding.writes

    @property
    def reads(self) -> list[ReferenceNode]:
        """
        The reads through which any of the names reaches the function.
        """
        return [read for binding in self.bindings for read in self.reads_of(binding)]


@dataclass(eq=False)
class Scope:
    """
    A lexical scope. `node` is the AST node that introduces it (the script, a function, a block, a
    catch clause, a class, or a `with`). `is_dynamic` marks a scope whose bindings cannot be
    resolved statically: a `with` body, whose object supplies them at run time, and a parameter or
    catch scope declared by a pattern the parser could not read, which spells names this model
    cannot see (`pattern_binds_unread_names`). A name that would resolve across either boundary
    resolves to nothing instead, since the binding it denotes may be one that is not there.

    A direct `eval` is not marked here even though it too can inject a name. It would have to mark the
    whole enclosing function, which would make every name in a function containing one unresolvable,
    where what an `eval` actually does is narrower and is answered by the two queries written for it:
    `local_reachable_by_direct_eval` for a binding that already exists, and
    `free_name_reachable_by_direct_eval` for one the `eval` may have declared.
    """
    kind: ScopeKind
    node: Node
    parent: Scope | None = None
    children: tuple[Scope, ...] = ()
    bindings: Mapping[str, Binding] = field(default_factory=lambda: MappingProxyType({}))
    is_dynamic: bool = False
    #: For one of the two scopes a function introduces around its body - the one holding its own
    #: name and the one holding its parameters - the scope holding that body. It is what says the
    #: three are one call rather than three, which `closure_home` reads and nothing else does.
    function_body: Scope | None = None

    @property
    def is_var_scope(self) -> bool:
        """
        Whether this scope is the target of `var`/function-declaration hoisting: a function body, a
        class static block, or the script itself.
        """
        return (
            self.kind is ScopeKind.FUNCTION
            or self.kind is ScopeKind.SCRIPT
            or self.kind is ScopeKind.STATIC_BLOCK
            or self.kind is ScopeKind.PARAMS
        )

    @property
    def var_scope(self) -> Scope | None:
        """
        The function or script scope that governs `var`/function-declaration hoisting for this scope:
        this scope itself when it is already a var-scope, otherwise the nearest enclosing one (the
        boundary a closure crosses).
        """
        scope: Scope | None = self
        while scope is not None and not scope.is_var_scope:
            scope = scope.parent
        return scope

    @property
    def closure_home(self) -> Scope | None:
        """
        The scope that decides whether a reference made from this one crosses a closure boundary: a
        name read from a scope with a different one is read by a function other than the one that
        declares it, and is a capture.

        This is the variable scope for every scope but the two a function introduces around its
        body. A parameter default and the body it belongs to are run by one call and share every
        binding either of them makes, and so does the name a function expression answers to inside
        itself, so no closure boundary runs between the three: all of them answer the body's scope.
        The initializer of a field is run by each construction and not by the code around its class,
        so the scope it is evaluated in (`ScopeKind.FIELD`) is a closure home of its own, although
        nothing can be declared in it.
        """
        if self.function_body is not None:
            return self.function_body
        home: Scope | None = self
        while home is not None and not home.is_var_scope and home.kind is not ScopeKind.FIELD:
            home = home.parent
        if home is not None and home.function_body is not None:
            return home.function_body
        return home

    def contains(self, other: Scope, *, strict: bool = False) -> bool:
        """
        Whether this scope lexically contains *other*: *other* itself or any scope nested below it.
        With *strict*, the reflexive case is excluded, so only a scope nested strictly below this one
        qualifies — the shape of the shadowing test in `SemanticModel.is_shadowed`.
        """
        cursor: Scope | None = other.parent if strict else other
        while cursor is not None:
            if cursor is self:
                return True
            cursor = cursor.parent
        return False

    def introduced_within(self, function: Node) -> bool:
        """
        Whether *function* introduces this scope or one around it: the scope is one of the code of
        *function*. Asked of the scopes alone, every scope of a function being introduced by the
        function itself, so that where it is not, no code around *function* is read.
        """
        cursor: Scope | None = self
        while cursor is not None:
            if cursor.node is function:
                return True
            cursor = cursor.parent
        return False


def crosses_dynamic_scope(scope: Scope | None) -> bool:
    """
    Whether resolving a name from *scope* outward passes through a dynamically-scoped region.
    """
    while scope is not None:
        if scope.is_dynamic:
            return True
        scope = scope.parent
    return False


def is_use_position(node: JsIdentifier) -> bool:
    """
    Whether an identifier occupies a position where it reads or writes a value, as opposed to naming
    a property, a key, a label, or something across a module boundary. `names_a_property` answers
    for every position that names what a value carries, the far side of a module boundary among
    them; what is added here is the two positions that name something else the program cannot
    refer to: a label, and the binding an import creates. The local half of an export list without
    a `from` clause reads the binding it names, which is why an engine refuses to link
    `export { a };` where nothing declares `a`; where nothing renames, one node fills both halves
    of the specifier, and that node is the local half and reads. Binding sites are not excluded
    here; `SemanticModel.is_reference` is the binding-aware predicate that also excludes them.
    """
    p = node.parent
    if p is None:
        return False
    if names_a_property(node):
        return False
    if isinstance(p, (JsBreakStatement, JsContinueStatement, JsLabeledStatement)) and p.label is node:
        return False
    if isinstance(p, (
        JsImportSpecifier,
        JsImportDefaultSpecifier,
        JsImportNamespaceSpecifier,
    )):
        return False
    return True


_FUNCTIONS_NAMING_THEMSELVES = (JsFunctionDeclaration, JsFunctionExpression)


def name_uses_in_scope(names: set[str], scope: Scope) -> Iterator[JsIdentifier]:
    """
    Every use-position identifier within *scope* (descending into nested functions) whose name is one
    of *names* — the shared walk behind the capture check and the reflection dominance gate, which both
    enumerate the live occurrences of a set of names across a region. The name a function gives
    itself stands outside the scope of its parameters and of its body, which the function roots: a
    declaration binds it in the scope around the function, an expression in a scope of its own
    (`ScopeKind.NAME`).
    """
    root = scope.node
    own = None
    if scope.kind is not ScopeKind.NAME and isinstance(root, _FUNCTIONS_NAMING_THEMSELVES):
        own = root.id
    for node in root.walk():
        if node is own or not isinstance(node, JsIdentifier):
            continue
        if node.name in names and is_use_position(node):
            yield node


def is_unread_source(node: Node) -> bool:
    """
    Whether *node* is source this model never read: a span the parser could not read at all, or a
    construct the file ended inside, whose closing delimiter and everything that would have
    followed it the file never held. Nothing says what such a span references, so every binding in
    scope where one stands may be read or written by it, and none of them is provably unused.
    """
    return isinstance(node, JsErrorNode) or file_ended_inside(node)


def pattern_targets(target: Node | None) -> Iterator[Node]:
    """
    Yield every node standing in a binding position of a declaration target, descending through
    destructuring patterns (`[a, {b: c}]`, `{x, ...rest}`), default patterns, and rest elements.
    What stands there is an identifier wherever the target binds a name, a member expression where
    it binds none (`[a.b] = ...`), and a span the parser could not read wherever the source spelled
    a binding position with text no grammar reads.
    """
    if target is None:
        return
    if isinstance(target, JsArrayPattern):
        for element in target.elements:
            yield from pattern_targets(element)
    elif isinstance(target, JsObjectPattern):
        for prop in target.properties:
            if isinstance(prop, JsRestElement):
                yield from pattern_targets(prop.argument)
            elif isinstance(prop, JsProperty):
                yield from pattern_targets(prop.value)
            else:
                yield prop
    elif isinstance(target, JsAssignmentPattern):
        yield from pattern_targets(target.left)
    elif isinstance(target, JsRestElement):
        yield from pattern_targets(target.argument)
    else:
        yield target


def pattern_identifiers(target: Node | None) -> Iterator[JsIdentifier]:
    """
    Yield every binding-site identifier introduced by a declaration target. A member-expression
    target (`[a.b] = ...`) introduces no binding and yields nothing, and neither does a binding
    position the parser could not read, which `pattern_binds_unread_names` is what reports.
    """
    for node in pattern_targets(target):
        if isinstance(node, JsIdentifier):
            yield node


def pattern_binds_unread_names(target: Node | None) -> bool:
    """
    Whether a declaration target holds source this model never read in a binding position, so the
    names it binds are not the names `pattern_identifiers` yields: the unread span may spell one
    this model cannot see. A scope such a target declares into holds a binding no lookup can find,
    which is what `Scope.is_dynamic` says of a scope whose declarations are not statically known.
    """
    return any(is_unread_source(node) for node in pattern_targets(target))


def reference_role(node: Node) -> Role:
    """
    Classify how a reference touches its binding: a plain read, a write-only target (the left of a
    simple `=`, including inside a destructuring pattern or a destructuring default, or a
    `for-in`/`for-of` head), or a read-and-write (compound assignment, `++`/`--`, or a `delete`, each
    of which keeps the name live as a read rather than overwriting it outright). The shared
    `_governing_target` climb looks through destructuring containers, default patterns, and
    parentheses, so a target nested in a pattern or a grouping (`[x = 9] = xs`, `(x)++`, `(o) = v`) is
    still recognized as a write. The reference is usually an identifier, but the same rules classify
    the node an object aliasing the binding was reached through — a member access on a global-object
    alias (`globalThis.g`, `globalThis.g = ...`), and the global object itself where a call is handed
    it — so the def-use pass records each as the read or write it is.
    """
    governor, target = _governing_target(node)
    if isinstance(governor, JsAssignmentExpression) and strip_parens(governor.left) is target:
        return Role.WRITE if governor.operator == '=' else Role.READWRITE
    if isinstance(governor, JsUpdateExpression) and strip_parens(governor.argument) is target:
        return Role.READWRITE
    if (
        isinstance(governor, JsUnaryExpression)
        and governor.operator == 'delete'
        and strip_parens(governor.operand) is target
    ):
        return Role.READWRITE
    if isinstance(governor, (JsForInStatement, JsForOfStatement)) and strip_parens(governor.left) is target:
        return Role.WRITE
    return Role.READ


def enclosing_operator(node: Node) -> Node | None:
    """
    The nearest ancestor of *node* that is not merely a parenthesization of it — the construct whose
    operator actually governs *node*.
    """
    parent = node.parent
    while isinstance(parent, JsParenthesizedExpression):
        parent = parent.parent
    return parent


def is_plain_store_target(node: Node) -> bool:
    """
    Whether *node* is the target of a plain assignment `node = v`, whose value is the value stored.
    """
    parent = enclosing_operator(node)
    return (
        isinstance(parent, JsAssignmentExpression)
        and parent.operator == '='
        and strip_parens(parent.left) is node
    )


def _tests_or_replaces_the_exports(reference: Node) -> bool:
    """
    Whether the reference *reference* to the name `module` reads nothing of the object: it is the
    operand of `typeof`, a side of a comparison with `null`, or the object of the store
    `module.exports = v`.
    """
    parent = enclosing_operator(reference)
    if isinstance(parent, JsUnaryExpression):
        return parent.operator == 'typeof'
    if isinstance(parent, JsBinaryExpression):
        if parent.operator not in ('==', '!=', '===', '!=='):
            return False
        return any(isinstance(strip_parens(side), JsNullLiteral) for side in (parent.left, parent.right))
    return (
        isinstance(parent, JsMemberExpression)
        and strip_parens(parent.object) is reference
        and is_plain_store_target(parent)
        and key_is(parent, _EXPORTS, NO_IS_STRICTER)
    )


def _governing_target(node: Node) -> tuple[Node | None, Node]:
    """
    Climb outward from *node* through the destructuring containers and parentheses that keep it in
    an assignment or binding target position — array and object patterns (and the literal-shaped
    forms a destructuring assignment or `for-in`/`for-of` target is parsed as), their rest and
    spread elements, the value side of a pattern property, and the target side of a default pattern
    (`[a = d] = ...`, climbing the `a` side only, never into the default `d`) — then return the
    first ancestor that does not continue the target, together with the operand it sees: the
    outermost container the climb carried *node* up to. An object shorthand-default
    (`({a = d} = ...)`) is one such default: the parser reuses its key node as that default's
    target, so the climb follows the shared key as the write it also is instead of stopping at it as
    a bare property key. That ancestor is the construct whose operator governs the target; when
    *node* really sits in a target it is an assignment, update, `delete`, `for-in`/`for-of` head, or
    declarator, but it is some other node (a call, an operand) when *node* is not a target, and
    `None` past the top of the tree — so a caller decides a write by asking whether the returned
    operand is the governor's write side, never from the governor's type alone. Centralizing the
    climb keeps the pattern-and-parenthesis handling identical for every def-use, write-target, and
    liveness query, so a case one copy forgot — such as the array-default `JsAssignmentPattern`
    target or a `for-of` rest element — cannot be missed by one and not another.
    """
    cursor: Node = node
    parent = enclosing_operator(cursor)
    while parent is not None:
        if isinstance(parent, JsProperty):
            value = strip_parens(parent.value)
            if value is not cursor and not (
                parent.shorthand
                and isinstance(value, JsAssignmentPattern)
                and strip_parens(value.left) is cursor
            ):
                break
        elif isinstance(parent, JsAssignmentPattern):
            if strip_parens(parent.left) is not cursor:
                break
        elif not isinstance(parent, _PATTERN_CONTAINERS):
            break
        cursor = parent
        parent = enclosing_operator(cursor)
    return parent, cursor


_UNRESOLVABLE_TOLERANT_OPERATORS = frozenset({'typeof', 'delete'})
"""
The two unary operators the language lets stand in front of a name that resolves to nothing:
`typeof` answers `'undefined'` (§13.5.3) and `delete` answers `true` (§13.5.1.2), where every other
read of an unresolvable reference throws a `ReferenceError`. This is about the operand and nothing
further: `typeof name === 'undefined'` is spared, but a read the guard stands in front of is a
separate position and is still answered as a throw, since nothing here orders the guard before it.
So the feature-detection idiom parses its own guard for free and its guarded body does not.
"""


def _is_unary_operand(governor: Node | None, node: Node, operators: frozenset[str]) -> bool:
    """
    Whether *governor* is a unary expression whose operator is one of *operators* and whose
    operand, looked through parentheses, is *node*. The single test behind every question of the
    form `does this operator stand in front of this reference`, so a parenthesization or
    operand-shape case fixed once is fixed for all of them; a caller that has not already resolved
    the governing construct obtains it from `enclosing_operator`.
    """
    return (
        isinstance(governor, JsUnaryExpression)
        and governor.operator in operators
        and strip_parens(governor.operand) is node
    )


def tolerates_unresolvable(node: Node) -> bool:
    """
    Whether the operator governing *node* reads it without demanding that the name resolve, so a
    free name standing there names nothing and still yields a value rather than throwing.
    """
    return _is_unary_operand(enclosing_operator(node), node, _UNRESOLVABLE_TOLERANT_OPERATORS)


def container_reference_role(node: ReferenceNode) -> ContainerRole:
    """
    Classify how the reference *node* touches the container value (object or array) its binding holds.
    A member access based on *node* is a `MEMBER_READ` unless the outermost member of the chain it
    begins is being written — the left of an assignment, the operand of `++`/`--` or `delete`, or a
    target of a `for-in`/`for-of` head or a destructuring pattern — which makes it a `MEMBER_WRITE` (a
    write through `a.b.c = v` mutates the object `a` holds), or is invoked as a method (`a.m(...)`, also
    as a template tag `` a.m`...` ``), which makes it a `MEMBER_CALL` since the call may mutate the
    receiver. A plain `node = ...` reassignment is a `REBIND`; a position that consumes the value whole
    for a verdict (`_read_forwards_no_alias`: the operand of `!`, `typeof` or `void`, either side of a
    strict equality, the test of an `if`, a loop, or a conditional) is a `VERDICT_READ`, which mutates
    nothing and forwards no alias — an empty array is truthy and a strict equality converts nothing;
    anything else — passed as an argument, aliased to another binding, returned, used as an operand or
    a computed key, a loose-equality operand whose `ToPrimitive` runs a method the prototype chain
    chooses — is an `ESCAPE`, through which an alias could mutate the container. Parentheses are
    looked through throughout, so a grouped write or call (`(a.b) = v`, `(a.sort)()`) is classified by
    the operator that applies, not as a bare read. This is the per-reference primitive the EffectModel
    composes over a binding's whole reference set (with alias-following and callee summaries) to
    decide container immutability.
    """
    parent = enclosing_operator(node)
    if isinstance(parent, JsMemberExpression) and strip_parens(parent.object) is node:
        member: Node = parent
        while (outer := enclosing_member_access(member)) is not None:
            member = outer
        if _is_invocation_of(enclosing_operator(member), member):
            return ContainerRole.MEMBER_CALL
        return ContainerRole.MEMBER_WRITE if is_member_write_target(member) else ContainerRole.MEMBER_READ
    if isinstance(parent, JsAssignmentExpression) and strip_parens(parent.left) is node and parent.operator == '=':
        return ContainerRole.REBIND
    if isinstance(parent, JsVariableDeclarator) and parent.id is node:
        return ContainerRole.REBIND
    if _read_forwards_no_alias(node):
        return ContainerRole.VERDICT_READ
    return ContainerRole.ESCAPE


def _is_invocation_of(node: Node | None, callee: Node) -> bool:
    """
    Whether *node* invokes *callee* — a call `callee(...)` or a tagged template `` callee`...` `` —
    looking through parentheses around the callee.
    """
    if isinstance(node, JsCallExpression):
        return strip_parens(node.callee) is callee
    if isinstance(node, JsTaggedTemplateExpression):
        return strip_parens(node.tag) is callee
    return False


def is_invocation_target(node: Node) -> bool:
    """
    Whether *node* is the callee a call invokes or the tag a tagged template applies — `node(...)` or
    `` node`...` `` — looking through parentheses around both *node* and the operator that governs it.
    The shared primitive for "is this reference actually being called", replacing the hand-rolled
    `parent.callee is node` checks that a parenthesized or tagged callee slips past.

    A `new` is not one of them, because what makes these two positions special is the receiver a call
    reads off a member and the scope a direct `eval` runs in, and a construction has neither. A caller
    that asks instead whether the value it is about to write down will be invoked at all wants
    `is_constructed_or_invoked`.
    """
    return _is_invocation_of(enclosing_operator(node), node)


def is_constructed_or_invoked(node: Node) -> bool:
    """
    Whether the value *node* produces is immediately applied — called, tagged, or constructed with
    `new` — looking through parentheses around *node* and around the operator that governs it.

    This is the question a fold asks before writing a constant in place of an expression. A constant
    is not callable and not a constructor, so the application throws either way; but a `TypeError`
    names the thing that could not be applied, and `new (3)()` reports the `3` a file never wrote
    where `new ('abc'.length)()` reported the access it did. Nothing is gained by folding a value
    into the one position where it can only fail, so the access is left as the file spelled it.
    """
    if is_invocation_target(node):
        return True
    operator = enclosing_operator(node)
    return isinstance(operator, JsNewExpression) and strip_parens(operator.callee) is node


def is_member_write_target(member: Node) -> bool:
    """
    Whether the outermost *member* of a container's access chain is being written rather than read,
    in any role but a plain read (`reference_role`): the left of an assignment, the operand of
    `++`/`--` or `delete`, or a target of a `for-in`/`for-of` head or a destructuring pattern
    (including a destructuring default, `[a.b = d] = ...`), looked for through destructuring
    containers and parentheses (`(a.b) = v`).
    """
    return reference_role(member) is not Role.READ


def is_binding_site(node: JsIdentifier) -> bool:
    """
    Return whether this identifier is in a binding position (variable declarator id or function
    declaration name) rather than a reference/read position.
    """
    p = node.parent
    if isinstance(p, JsVariableDeclarator) and p.id is node:
        return True
    if isinstance(p, JsFunctionDeclaration) and p.id is node:
        return True
    return False


def names_read_in(root: Node) -> set[str]:
    """
    The name of every identifier under *root* that stands neither where a binding is declared
    (`is_binding_site`) nor as the target of a plain assignment (`is_simple_assignment_target`).
    """
    return {
        node.name
        for node in root.walk()
        if isinstance(node, JsIdentifier)
        and not is_binding_site(node)
        and not is_simple_assignment_target(node)
    }


def is_simple_assignment_target(node: Node) -> bool:
    """
    Whether *node* is the write-only target of a simple (`=`) assignment — the left of `=`, looking
    through destructuring patterns, destructuring defaults, and parentheses — but not a compound
    assignment (`+=`, `++`), a `delete`, or a `for-in`/`for-of` head, each of which keeps the name
    live as a read instead of overwriting it outright. Built on the shared `_governing_target` climb,
    so the pattern, default, and parenthesis handling matches every other write-target query rather
    than a hand-rolled copy that a later case could drift away from.
    """
    governor, target = _governing_target(node)
    return (
        isinstance(governor, JsAssignmentExpression)
        and governor.operator == '='
        and strip_parens(governor.left) is target
    )


_IDENTITY_OPERATORS = frozenset({'typeof', 'void', '!'})
"""
The unary operators that take their operand to a type name or a truth value without entering the
object protocol. `+`, `-` and `~` are not in it: `ToNumber` calls `valueOf`, which a poisoned
`Object.prototype` answers with code that receives the operand as `this`.
"""

_VERDICT_BINARY_OPERATORS = frozenset({'===', '!=='})


def _read_forwards_no_alias(node: Node) -> bool:
    """
    Whether the position *node* stands in consumes the value it denotes entirely, so no alias of
    the object can flow onward from it: the operand of a `!`, `typeof` or `void`, either side of a
    strict equality, or the test of an `if`, a loop, or a conditional. Each yields a verdict — a
    boolean, a type name, or `undefined` — never the object itself, and invokes nothing on it,
    since a strict equality compares without conversion. A caller refusing on escapes may clear
    one of these; everything else — a loose equality included, whose `ToPrimitive` conversion runs
    a method the object's prototype chain chooses — forwards or consults the object and stays an
    escape.
    """
    governor = enclosing_operator(node)
    if isinstance(governor, JsUnaryExpression):
        return (
            governor.operator in _IDENTITY_OPERATORS
            and strip_parens(governor.operand) is node
        )
    if isinstance(governor, JsBinaryExpression):
        return governor.operator in _VERDICT_BINARY_OPERATORS
    if isinstance(governor, _TESTED_FORMS):
        return strip_parens(governor.test) is node
    return False


def _member_reaches_dispatch_surface(member: JsMemberExpression, assumptions: KeyAssumptions) -> bool:
    """
    Whether *member* lets text touch a prototype surface that intrinsic dispatch walks: a
    `getPrototypeOf`/`setPrototypeOf` member on sight, or a key that may yield the prototype, a key
    not known among them, whose value is written through or flows onward. The per-access half of
    `_dispatch_surface_reachable`, which says why each form counts.
    """
    if key_is(member, _PROTOTYPE_REFLECTING_CALLEES, assumptions):
        return True
    if not key_may_be(member, _PROTOTYPE_YIELDING_KEYS):
        return False
    return _prototype_surface_escapes(member)


def _function_reaches_its_prototype(read: Node) -> bool:
    """
    Whether the read *read* of the `Function` intrinsic lets text write through the prototype
    every function finds `call` and `apply` on: it is neither invoked nor consumed for a verdict
    (`_read_forwards_no_alias`), and it flows onward, reads a key only the run knows, or reads a
    key that keeps yielding that prototype and writes through what it yields or hands it on
    (`_prototype_surface_escapes`). Any other key it reads names a property of `Function` itself.
    """
    if call_of(read) is not None or _read_forwards_no_alias(read):
        return False
    access = enclosing_member_access(read)
    if access is None:
        return True
    if not key_may_be(access, _PROTOTYPE_KEEPING_KEYS):
        return False
    return key_text(access) is None or _prototype_surface_escapes(access)


def _prototype_surface_escapes(access: JsMemberExpression) -> bool:
    """
    Whether the prototype-surface value the member *access* yields can be written through or flow
    onward. The chain above it is climbed while its keys keep yielding the surface
    (`_prototype_surface_climbed`); a write reached on that climb lands on the surface and counts,
    and so does a chain result that flows onward (`_prototype_surface_flows_onward`). A read of
    any other key ends the climb holding an ordinary property, which does not count.
    """
    end, outer = _prototype_surface_climbed(access)
    if outer is None:
        return _flows_onward(end)
    return is_member_write_target(outer)


def _prototype_surface_flows_onward(access: JsMemberExpression) -> bool:
    """
    Whether the prototype-surface value the member *access* yields, or one the chain above it
    yields while its keys keep yielding the surface (`_prototype_surface_climbed`), flows onward
    as a value: it is neither invoked, nor written into, nor consumed as a bare verdict, since an
    escape may be the surface itself under a new name. A write through it, as in
    `[].constructor.prototype.x = 1`, lands on the surface and hands it to no code; the write scan
    answers for what it stores (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites`).
    """
    end, outer = _prototype_surface_climbed(access)
    return outer is None and _flows_onward(end)


def _prototype_surface_climbed(access: JsMemberExpression) -> tuple[JsMemberExpression, JsMemberExpression | None]:
    """
    The chain above the member *access* climbed while its keys keep yielding a prototype surface
    (`_PROTOTYPE_KEEPING_KEYS`, and a key not statically known stays conservative): the last
    access of the climb, and the access of another key that ends it, or `None` where none does.
    """
    cursor: JsMemberExpression = access
    while True:
        outer = enclosing_member_access(cursor)
        if outer is None or not key_may_be(outer, _PROTOTYPE_KEEPING_KEYS):
            return cursor, outer
        cursor = outer


def _flows_onward(access: JsMemberExpression) -> bool:
    """
    Whether what the member *access* yields flows onward as a value: it is neither invoked, nor
    the target of a write into its own key, which merely swaps one object's chain, nor consumed
    as a bare verdict (`_read_forwards_no_alias`).
    """
    if _is_invocation_of(enclosing_operator(access), access):
        return False
    if is_member_write_target(access):
        return False
    return not _read_forwards_no_alias(access)


def walk_skipping_functions(stmts: list) -> Iterator[Node]:
    """
    Yield the statements in *stmts* and all their descendants, but do not descend into nested function
    bodies or class static blocks — each hoists its own declarations (the boundary nodes themselves are
    yielded so their declared names can be read).
    """
    stack: list[Node] = list(reversed(stmts))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, HOIST_BOUNDARY):
            continue
        stack.extend(reversed(node.children()))


def statement_list_of(node: Node) -> list[Statement] | None:
    """
    The list of statements *node* holds, or `None` where it holds none. A script and a block hold
    theirs directly, a function holds its body's, and a `switch` case holds the statements written
    under it - the four places a declaration may stand in a list at all.

    A `switch` holds every case's statements as one list, freshly built, because that is what its
    one scope binds: a `let` written under one case is visible under all of them, so a reader asking
    what a switch declares has to be given the cases together and not one at a time.
    """
    if isinstance(node, JsScript):
        return node.body
    if isinstance(node, JsSwitchStatement):
        return [
            statement
            for case in node.cases
            if isinstance(case, JsSwitchCase)
            for statement in case.body
        ]
    if isinstance(node, JsBlockStatement):
        return node.body
    if isinstance(node, JsStaticBlock):
        return node.body
    if isinstance(node, JsSwitchCase):
        return node.body
    if isinstance(node, FUNCTION_NODES):
        body = node.body
        return body.body if isinstance(body, JsBlockStatement) else None
    return None


def is_a_var_home(node: Node) -> bool:
    """
    Whether *node* is where a `var` and a function declaration written in it are bound: a function,
    a class static block, or the script. The same set `HOIST_BOUNDARY` bounds a hoist walk by, asked
    of one node rather than used to stop one.
    """
    return isinstance(node, (JsScript, HOIST_BOUNDARY))


def declaration_under_export(statement: Statement | None) -> Statement | None:
    """
    The declaration *statement* is an `export` of, or *statement* itself where it is not one. An
    export names what the declaration written under it declares and declares nothing of its own, so
    a reader asking what a statement list binds reads through it.
    """
    while isinstance(statement, (JsExportNamedDeclaration, JsExportDefaultDeclaration)):
        inner = statement.declaration
        if not isinstance(inner, Statement):
            break
        statement = inner
    return statement


def _writes_the_statement_of(parent: Node, child: Node) -> bool:
    """
    Whether *parent* is a wrapper *child* is the statement of rather than a list holding it: the
    label a statement may be written under, or the `export` a declaration may be written under.
    """
    if isinstance(parent, JsLabeledStatement):
        return parent.body is child
    if isinstance(parent, (JsExportNamedDeclaration, JsExportDefaultDeclaration)):
        return parent.declaration is child
    return False


def statement_list_holding(node: Node) -> Node | None:
    """
    The nearest node holding *node* in a statement list, looking through the labels and the `export`
    a statement may be written under, and through the `switch` case a statement stands in. A
    labelled declaration stands in the list its label stands in - Annex B reads a label as
    transparent at every level, and so does the placement of a `var` - an exported one stands where
    the export stands, and every case of a `switch` stands in the one list its scope binds.
    """
    cursor: Node = node
    parent: Node | None = cursor.parent
    while parent is not None and _writes_the_statement_of(parent, cursor):
        cursor, parent = parent, parent.parent
    if isinstance(parent, JsSwitchCase):
        cursor, parent = parent, parent.parent
    if parent is None:
        return None
    return parent if statement_list_of(parent) is not None else None


def lexically_declared_names(statements: list[Statement]) -> frozenset[str]:
    """
    The names *statements* declares with a `let`, a `const` or a class directly, read through the
    labels and the `export` a declaration may be written under.
    """
    names: set[str] = set()
    for statement in statements:
        statement = declaration_under_export(statement)
        while isinstance(statement, JsLabeledStatement):
            statement = declaration_under_export(statement.body)
        if isinstance(statement, JsVariableDeclaration) and statement.kind in (
            JsVarKind.LET, JsVarKind.CONST,
        ):
            for declarator in statement.declarations:
                if isinstance(declarator, JsVariableDeclarator):
                    names.update(ident.name for ident in pattern_identifiers(declarator.id))
        elif isinstance(statement, JsClassDeclaration) and statement.id is not None:
            names.add(statement.id.name)
    return frozenset(names)


class LexicalNameCache:
    """
    The lexically declared names of each statement list a walk passes, held for as long as the tree
    is not being rewritten.

    `annex_b_var_home` climbs from a declaration to the body that gives it a `var`, asking every
    list on the way whether it declares the name lexically. A body holding many function
    declarations is asked the same question about the same list once per declaration, and the scope
    builder asks it twice over, so the answer is quadratic in the size of the body without this.
    A cache is only ever right where nothing moves, which is why it is passed in rather than kept:
    the caller is the one that knows its rewrites have not started.
    """

    def __init__(self):
        self._names: dict[int, Container[str]] = {}

    def note(self, holder: Node, names: Container[str]) -> None:
        """
        Take *names* as the names the statement list *holder* holds declares lexically, which a
        caller keeping them across edits knows already.
        """
        self._names[id(holder)] = names

    def declares(self, holder: Node, name: str) -> bool:
        """
        Whether the statement list *holder* holds declares *name* lexically, false where it holds
        none. A generator or an async function declared in a block or a `switch` is lexical there
        (`_lexical_function_names`).
        """
        names = self._names.get(id(holder))
        if names is None:
            statements = statement_list_of(holder)
            names = frozenset() if statements is None else lexically_declared_names(statements)
            if statements is not None and not hoists_its_functions(holder):
                names |= _lexical_function_names(statements)
            self._names[id(holder)] = names
        return name in names


def hoists_its_functions(holder: Node) -> bool:
    """
    Whether the statement list *holder* holds is the top level of a script, a static block or the
    body of a function, where every function declaration it holds is var-scoped, rather than a
    block or a `switch`.
    """
    if is_a_var_home(holder):
        return True
    parent = holder.parent
    return isinstance(parent, FUNCTION_NODES) and parent.body is holder


def _lexical_function_names(statements: list[Statement]) -> frozenset[str]:
    """
    The names *statements* declare with a generator or an async function, which a block or a
    `switch` binds lexically in every mode: Annex B gives a `var` to a plain function only.
    """
    return frozenset(
        statement.id.name
        for statement in statements
        if isinstance(statement, JsFunctionDeclaration)
        and statement.id is not None
        and (statement.generator or statement.is_async)
    )


def _head_declares_lexically(node: Node, name: str) -> bool:
    """
    Whether *node* is a `for`, a `for-in` or a `for-of` loop whose head declares *name* with a `let`
    or a `const`, which a `var` of the name in the body of the loop would conflict with.
    """
    if isinstance(node, JsForStatement):
        head = node.init
    elif isinstance(node, (JsForInStatement, JsForOfStatement)):
        head = node.left
    else:
        return False
    return isinstance(head, JsVariableDeclaration) and name in lexically_declared_names([head])


def _annex_b_copy_home(
    declaration: JsFunctionDeclaration,
    file_kind: FileKind,
    cache: LexicalNameCache | None = None,
) -> Node | None:
    """
    The function, script or static block the copy Annex B makes of the function *declaration*
    writes into, as `annex_b_var_home` climbs to it, where the name `arguments` does not stop the
    climb: the copy of a function of that name runs, and only the `var` it would write is never
    made, the function having one already.
    """
    cache = cache if cache is not None else LexicalNameCache()
    home = statement_list_holding(declaration)
    if home is not None and is_a_var_home(home):
        return home
    if (
        declaration.generator
        or declaration.is_async
        or file_kind is FileKind.es_module
        or (declaration.parent is not None and strict_at(declaration.parent))
    ):
        return None
    name = declaration.id.name if declaration.id is not None else None
    if name is None:
        return None
    cursor: Node | None = declaration.parent
    while cursor is not None:
        if cache.declares(cursor, name) or _head_declares_lexically(cursor, name):
            return None
        if (
            isinstance(cursor, JsCatchClause)
            and cursor.param is not None
            and not isinstance(cursor.param, JsIdentifier)
            and any(ident.name == name for ident in pattern_identifiers(cursor.param))
        ):
            return None
        if is_a_var_home(cursor):
            if (
                isinstance(cursor, JsScript)
                and file_kind.may_be_commonjs
                and name in COMMONJS_WRAPPER_PARAMETERS
            ):
                return None
            if any(
                ident.name == name
                for param in getattr(cursor, 'params', ())
                for ident in pattern_identifiers(param)
            ):
                return None
            return cursor
        cursor = cursor.parent
    return None


def annex_b_var_home(
    declaration: JsFunctionDeclaration,
    file_kind: FileKind,
    cache: LexicalNameCache | None = None,
) -> Node | None:
    """
    The function, script or static block whose `var` names the function *declaration* declares, or
    `None` where nothing outside the block holding it ever does.

    A declaration written directly in such a body names something there and is answered with that
    body. A declaration written inside a block is a lexical binding of that block, and only Annex
    B.3.3 puts the name outside it: the enclosing body gets a `var` of the name, which the copy the
    declaration makes writes to when it runs. That happens in sloppy code only, for a plain function
    only and never for a generator or an async function, and §B.3.3.1 names three things that stop
    it:

    - a `let`, `const` or `class` of the same name between the block and the body, the body's own
      list and the heads of the loops between them included, or a generator or an async function
      of the same name in a block between them, which the `var` would conflict with;
    - a parameter of the function, which already binds the name;
    - the name `arguments`, whose binding the function already has, which is a condition about a
      function and not about a script or a static block, neither of which has one.

    A catch parameter is not one of them, and the mismatch is deliberate: a simple catch parameter
    does not stop the copy, so the enclosing name still ends up holding the function, while a
    destructuring one does, being a lexical declaration the `var` would conflict with. Both were
    read from an engine rather than from the text of the specification.

    What the file is (*file_kind*) decides two more. An ES module is strict code throughout and
    makes no copy. The top of a file that may be CommonJS is the body of the function the host
    wraps around it, whose parameters
    (`refinery.lib.scripts.js.analysis.environment.COMMONJS_WRAPPER_PARAMETERS`) and `arguments`
    stop a copy there as a function's own do.

    *cache* holds the lexical names of the lists the climb passes, for a caller asking this of many
    declarations over a tree it is not rewriting.
    """
    target = annex_b_target(declaration, file_kind, cache)
    if target is None or target.own_arguments:
        return None
    return target.home


class AnnexBTarget(NamedTuple):
    """
    Where the copy Annex B makes of a function declared in a block lands: the function, script or
    static block *home* around the block, in a `var` of the name (`annex_b_var_home`), or where
    *own_arguments*, in the `arguments` that *home* already has: §B.3.3.1 makes no `var` for a
    function named `arguments` where the function around it has its object, but the copy still runs
    when the declaration does, and the name holds the function from then on.
    """
    home: Node
    own_arguments: bool


def annex_b_target(
    declaration: JsFunctionDeclaration,
    file_kind: FileKind,
    cache: LexicalNameCache | None = None,
) -> AnnexBTarget | None:
    """
    Where the copy Annex B makes of the function *declaration* lands (`AnnexBTarget`), or `None`
    where it makes none; *file_kind* and *cache* as for `annex_b_var_home`.
    """
    home = _annex_b_copy_home(declaration, file_kind, cache)
    if home is None:
        return None
    return AnnexBTarget(home, _writes_own_arguments(declaration, home, file_kind))


def _writes_own_arguments(
    declaration: JsFunctionDeclaration,
    home: Node,
    file_kind: FileKind,
) -> bool:
    """
    Whether the copy of *declaration* into *home* writes the `arguments` *home* already has: the
    name is `arguments`, the declaration stands in a block rather than in the list of *home*
    itself, which makes no copy (`hoists_its_functions`), and *home* is a function other than an
    arrow, or the top of a file that may be CommonJS, which is the body of the function the host
    wraps around it.
    """
    if declaration.id is None or declaration.id.name != 'arguments':
        return False
    if (held := statement_list_holding(declaration)) is not None and hoists_its_functions(held):
        return False
    if isinstance(home, JsScript):
        return file_kind.may_be_commonjs
    return isinstance(home, FUNCTION_NODES) and not isinstance(home, JsArrowFunctionExpression)


def annex_b_function_home(
    declaration: JsFunctionDeclaration,
    cache: LexicalNameCache | None = None,
) -> Node | None:
    """
    The function or static block whose `var` names the function *declaration* declares where the
    file is not an ES module, or `None` where that is the top of the file or nothing
    (`annex_b_var_home`). Below the top of the file, the kind of the file decides a home only by
    being an ES module, which makes no copy at all; a caller that may stand in one asks the
    semantic model (`SemanticModel.file_kind`).
    """
    home = annex_b_var_home(declaration, FileKind.script, cache)
    return None if isinstance(home, JsScript) else home


def _itself_or_its_annex_b_copy(binding: Binding, holds: Callable[[Binding], bool]) -> bool:
    """
    Whether *holds* is true of *binding* or of a `var` Annex B copies it into: what a lookup of the
    name outside the block finds of a function declared in it.
    """
    return holds(binding) or any(holds(copy.var) for copy in binding.copies_made)


def annex_b_suppressor_names(
    declaration: Statement,
    file_kind: FileKind,
    cache: LexicalNameCache | None = None,
) -> frozenset[str]:
    """
    The names *declaration* binds lexically whose binding keeps a block-scoped function declaration
    of the same name from being copied to an enclosing `var` scope by §B.3.3.1.

    A `let`, `const` or class between such a function and the body that would give it a `var` is one
    of the three things `annex_b_var_home` reads as stopping the copy, so the name it binds decides
    that the function means nothing outside its block. That is a use no reader of the name can see:
    the binding may have no reference anywhere and still be load-bearing, and removing it lets the
    function reach the scope around it. A pass that removes a lexically declared name it finds no
    reference to reads this to leave such a binding standing.

    The answer is the subset of the names, so a `let f, g` where only `f` suppresses a copy keeps
    `f` and gives up `g`. It is a lower bound in the safe direction: a name is reported wherever a
    same-named block function has no `var` home, which counts a home stopped by a nearer binding or
    by the mode as well, so the name is kept where removing it could not in fact free the function.
    """
    names = lexically_declared_names([declaration])
    if not names:
        return frozenset()
    home = statement_list_holding(declaration)
    if home is None:
        return frozenset()
    stmts = statement_list_of(home)
    if stmts is None:
        return frozenset()
    cache = cache if cache is not None else LexicalNameCache()
    suppressed: set[str] = set()
    for node in walk_skipping_functions(stmts):
        if (
            isinstance(node, JsFunctionDeclaration)
            and node.id is not None
            and node.id.name in names
            and node.id.name not in suppressed
            and annex_b_var_home(node, file_kind, cache) is None
        ):
            suppressed.add(node.id.name)
    return frozenset(suppressed)


@read_path(ReadKind.RESOLUTION, subject='binding')
def _copy_made_by(binding: Binding, declaration: Node | None) -> AnnexBCopy | None:
    """
    The copy Annex B makes of the block binding *binding* where *declaration* runs, if any.
    """
    return next((copy for copy in binding.copies_made if copy.declaration is declaration), None)


@read_path(ReadKind.RESOLUTION, subject='binding')
def _scope_node_of(binding: Binding) -> Node:
    """
    The node introducing the scope *binding* is declared in.
    """
    return binding.scope.node


@read_path(ReadKind.REFERENCES, subject='binding')
def _referenced(binding: Binding) -> bool:
    """
    Whether *binding* is read, or named inside a `with` body.
    """
    return bool(binding.reads or binding.dynamic_refs)


@read_path(ReadKind.RESOLUTION, subject='binding')
def _reached(binding: Binding) -> bool:
    """
    Whether *binding* is exported, or carried by an object the program hands a call.
    """
    return binding.exported or binding.reachable_through_a_handed_object


def declaration_named_by(name: Node) -> JsFunctionDeclaration | JsClassDeclaration | None:
    """
    The function or class declaration whose name the identifier *name* is, or `None`. Which field
    of the node above holds the identifier is asked of the tree
    (`refinery.lib.scripts.owning_field`), which reads nothing of a function whose parameter the
    identifier is.
    """
    parent = name.parent
    if not isinstance(parent, (JsFunctionDeclaration, JsClassDeclaration)):
        return None
    held = owning_field(name)
    return parent if held is not None and held[1] == 'id' else None


def _copy_received_by(binding: Binding, declaration: Node | None) -> AnnexBCopy | None:
    """
    The copy Annex B makes into the `var` *binding* where *declaration* runs, if any.
    """
    return next((copy for copy in binding.copies_received if copy.declaration is declaration), None)


class _DeclarationStore(enum.Enum):
    """
    Where a declaration stores into the binding it declares.
    """
    #: Where the declaration runs.
    WHERE_IT_RUNS = enum.auto()
    #: Nowhere: a `var` declarator with no value outside the head of a loop, and one whose store
    #: lands in another binding of the name.
    NOWHERE = enum.auto()
    #: Before any statement of the binding's scope runs: a parameter, a catch parameter, an import,
    #: the own name of a function expression, and a function declaration no copy is made of.
    ON_ENTRY = enum.auto()


def _where_it_stores(binding: Binding, declaration: JsIdentifier) -> _DeclarationStore:
    """
    Where *declaration*, one of *binding*'s declarations, stores into it.
    """
    if binding.is_lexical:
        return _DeclarationStore.WHERE_IT_RUNS
    parent = declaration.parent
    if declaration in binding.stored_elsewhere:
        return _DeclarationStore.NOWHERE
    if isinstance(parent, JsFunctionDeclaration) and parent.id is declaration:
        if _copy_received_by(binding, parent) is None:
            return _DeclarationStore.ON_ENTRY
        return _DeclarationStore.WHERE_IT_RUNS
    governor, operand = _governing_target(declaration)
    if isinstance(governor, JsVariableDeclarator) and governor.id is operand:
        if governor.init is not None or loop_head_assigns(governor):
            return _DeclarationStore.WHERE_IT_RUNS
        return _DeclarationStore.NOWHERE
    return _DeclarationStore.ON_ENTRY


def stored_value(write: Node) -> Node | None:
    """
    The value the store *write* makes, or `None` where it spells none: the right side of the plain
    `=` assignment it is the target of, through any parentheses around it, as `(w) = v` stores `v`
    (`is_plain_store_target`), or the value of the declarator it is the whole target of. The head
    of a `for-in` or `for-of` loop stores what the loop iterates over, whatever its declarator
    spells, so it is no such value.
    """
    if not isinstance(write, JsIdentifier):
        return None
    parent = enclosing_operator(write)
    if isinstance(parent, JsAssignmentExpression):
        if is_plain_store_target(write) and parent.right is not None:
            return strip_parens(parent.right)
        return None
    if (
        isinstance(parent, JsVariableDeclarator)
        and parent.id is write
        and parent.init is not None
        and not loop_head_assigns(parent)
    ):
        return parent.init
    return None


def compound_store(write: Node) -> JsUpdateExpression | JsAssignmentExpression | None:
    """
    The update or the compound assignment the name *write* is the whole target of, as in `k++`,
    `--k`, `k += 2` and `k ||= v`; `None` for any other store. Such a store reads the name and
    stores what the expression evaluates to, which for a postfix update is the number after the
    one it evaluates to.
    """
    if not isinstance(write, JsIdentifier):
        return None
    parent = enclosing_operator(write)
    if isinstance(parent, JsUpdateExpression) and strip_parens(parent.argument) is write:
        return parent
    if (
        isinstance(parent, JsAssignmentExpression)
        and parent.operator != '='
        and strip_parens(parent.left) is write
    ):
        return parent
    return None


_GOVERNING_A_STORE = (JsVariableDeclarator, JsAssignmentExpression, JsUpdateExpression)


def store_watched(site: Node, unit: Node) -> tuple[Node, bool] | None:
    """
    Where the model watches for an edit that may make the declaration or write *site* in the code
    of *unit* store another value than before (`_may_store_another_value`): at or below the
    declarator, assignment or update nearest above the site in the unit, which governs the store
    (true), or else at or below the node holding the site in the unit and in the fields of the unit
    itself (false). `None` for the name of a function or class declaration, which stores what it
    declares, and for a site that does not stand in the unit, which may store anything.
    """
    parent = site.parent
    if isinstance(parent, (JsFunctionDeclaration, JsClassDeclaration)) and parent.id is site:
        return None
    holder = site
    while parent is not unit:
        if parent is None:
            return None
        if isinstance(parent, _GOVERNING_A_STORE):
            return parent, True
        holder = parent
        parent = parent.parent
    return holder, False


def _may_store_another_value(
    site: Node,
    unit: Node,
    known: AbstractSet[Node] | None,
    resolved_again: AbstractSet[Node],
    since: int,
) -> bool:
    """
    Whether what the declaration or write *site* in the code of *unit* stores may be another than
    before the edits after the epoch *since*. *known* holds the nodes the unit had before where an
    update built it again, and is `None` where it kept the unit and only recorded its references
    again; *resolved_again* holds the nodes above a reference that reaches another binding than
    before (`_UpdateState.resolved_again`).

    The name of a function or class declaration stores the function or class, the same one where
    the declaration was a node of the unit before. Otherwise the node the model watches for the
    site (`store_watched`) decides: the declarator, assignment or update nearest above the site in
    the unit stores the same where it was a node of the unit before, no edit lies at or below it
    and no reference below it reaches another binding. A site with none of these above it, a
    parameter or the target of a loop, stores the same where the node holding it in the unit meets
    these conditions and no field of the node of the unit was written.
    """
    def changed(node: Node) -> bool:
        return (
            known is not None and node not in known
            or node in resolved_again
            or tree_version(node) > since
        )

    parent = site.parent
    if isinstance(parent, (JsFunctionDeclaration, JsClassDeclaration)) and parent.id is site:
        return known is not None and parent not in known
    watched = store_watched(site, unit)
    if watched is None:
        return True
    node, governs = watched
    return changed(node) or not governs and written_since(unit, since)


def loop_head_assigns(declarator: JsVariableDeclarator) -> bool:
    """
    Whether *declarator* is the target a `for-in`/`for-of` head writes on each iteration — a value
    channel that spells no stored value, so a binding it declares has no complete value set.
    """
    declaration = declarator.parent
    if not isinstance(declaration, JsVariableDeclaration):
        return False
    head = declaration.parent
    return isinstance(head, (JsForInStatement, JsForOfStatement)) and head.left is declaration


def enclosing_function(node: Node) -> JsFunctionNode | None:
    """
    The nearest function node — declaration, expression, or arrow — that lexically encloses *node*, or
    `None` when *node* sits at the top level below no function.
    """
    cursor = node.parent
    while cursor is not None:
        if isinstance(cursor, FUNCTION_NODES):
            return cursor
        cursor = cursor.parent
    return None


_MODULE_DECLARATIONS = (JsImportDeclaration, JsExportAllDeclaration, JsExportNamedDeclaration)


def lets_another_module_run(node: Node) -> bool:
    """
    Whether *node* lets code of another module run after this module is linked and before its body
    has finished: an `import` or an `export … from` declaration, whose module the linker evaluates
    first and which, in an import cycle, can call back into this module's hoisted exports. An
    `await` at the top level is not one: every importer waits for the awaiting module to finish,
    and a module importing none can be in no cycle.
    """
    if isinstance(node, (JsImportDeclaration, JsExportAllDeclaration)):
        return True
    if isinstance(node, JsExportNamedDeclaration):
        return node.source is not None
    return False


def walk_receiver_scope(root: Node) -> Iterator[Node]:
    """
    Yield every node in the subtree at *root* that shares *root*'s `this`/`super` receiver, without
    descending into a nested regular or generator function, which rebinds `this`. Arrow functions are
    descended, since they inherit the receiver lexically. A class rebinds `this` for its method bodies
    and field initializers, but its `extends` clause and any computed member keys are evaluated in the
    enclosing receiver context, so only those parts of a class are descended. *root* itself is always
    yielded and descended, so a method reached directly through *root* is included.

    The receiver scope is also the *argument* scope: an arrow has no `arguments` object of its own and
    reads the enclosing one, a nested function has its own. So `references_own_arguments` asks the same
    boundary, and both live here rather than beside either caller.
    """
    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (JsFunctionExpression, JsFunctionDeclaration)) and node is not root:
            continue
        if isinstance(node, (JsClassDeclaration, JsClassExpression)):
            if node.super_class is not None:
                stack.append(node.super_class)
            if node.body is not None:
                for member in node.body.body:
                    if isinstance(member, (JsStaticBlock, JsErrorNode)):
                        continue
                    if member.computed and member.key is not None:
                        stack.append(member.key)
            continue
        stack.extend(node.children())


def _shares_the_receiver_of(parent: Node, child: Node) -> bool:
    """
    Whether *child*, a child of *parent*, is evaluated with the receiver *parent* is - the one step
    `walk_receiver_scope` takes, read from the child upwards rather than from the root down.

    The two have to agree, because they are one boundary asked from two directions: the walk gives
    every node under a receiver, and this gives the receiver of one node without a root to start
    from. A node has no receiver of its own unless something above it made one, so answering from
    below is what lets the question be asked of a node whose tree is being rewritten around it.
    """
    if isinstance(parent, (JsFunctionExpression, JsFunctionDeclaration, JsStaticBlock)):
        return False
    if isinstance(parent, (JsMethodDefinition, JsPropertyDefinition)):
        return parent.computed and child is parent.key
    if isinstance(parent, (JsClassDeclaration, JsClassExpression)):
        return child is parent.super_class or child is parent.body
    return True


@read_path(ReadKind.STANDING)
def is_the_this_of_a_script(node: Node) -> bool:
    """
    Whether *node* is a `this` denoting what the top level of a classic script does, which is the
    global object: the position it stands in is reached from the top of the file without crossing
    anything that makes a receiver of its own.

    Written as a climb rather than as a walk from the root so that it answers for a node whose tree
    is being rewritten: a climb that runs out of parents has reached a root and answers `True`, so a
    node lifted out of the tree reads as the top level, which is the direction that keeps a
    declaration rather than removing one.

    An arrow crosses nothing - it has no `this` of its own - so a `this` inside any number of them
    is still the top level's, and so is one in the `extends` clause or a computed key of a class,
    which are evaluated where the class is written. A method, an accessor, a field initializer and a
    static block each hold one of their own. A decorator is not answered for, because no engine this
    is checked against parses one.

    The climb reads the code of every unit it passes, which it notes (`receiver_owner`).
    """
    return isinstance(node, JsThisExpression) and receiver_owner(node) is None


def receiver_owner(node: Node) -> Node | None:
    """
    The nearest node above *node* that gives the code at *node* a receiver of its own: a regular
    function, a method, an accessor, a field initializer or a static block, by the boundary
    `walk_receiver_scope` draws. `None` when the climb reaches the top of its tree first, which is
    where a `this` at *node* denotes what the top level does. Where the computation in progress
    notes the code around a node (`refinery.lib.scripts.js.analysis.reads.notes_the_code_around`),
    the climb notes the code of every unit it passes and of the unit holding the node it stops at:
    the code of an arrow is the code of no unit but its own.
    """
    noting = notes_the_code_around()
    child = node
    cursor = node.parent
    while cursor is not None:
        if noting and MODEL_UNITS.is_unit(child):
            read_the_code_of(child)
        if not _shares_the_receiver_of(cursor, child):
            if noting:
                read_the_code_of(covering_unit(MODEL_UNITS, child))
            return cursor
        child, cursor = cursor, cursor.parent
    return None


@read_path(ReadKind.CALLEE)
def references_own_arguments(fn: Node) -> bool:
    """
    Whether *fn* reads its own `arguments` object, rather than one belonging to a function around it or
    inside it. `walk_receiver_scope` draws that boundary: an arrow inherits the enclosing `arguments`
    and is descended, a nested regular or generator function has its own and is not.
    """
    return any(
        isinstance(node, JsIdentifier) and node.name == 'arguments' and is_use_position(node)
        for node in walk_receiver_scope(fn)
    )


def arguments_name_their_function(function: Node) -> bool:
    """
    Whether the body of *function* may reach the function through its own `arguments`, whose
    `callee` is the function in sloppy mode: any use of it other than an index, its `length`, a
    spread, or the second argument of `apply`. A strict body never does: its `arguments` has a
    `callee` that throws when read.
    """
    if isinstance(function, JsArrowFunctionExpression) or strict_at(function):
        return False
    for node in walk_receiver_scope(function):
        if not isinstance(node, JsIdentifier) or node.name != 'arguments' or not is_use_position(node):
            continue
        parent = enclosing_operator(node)
        if isinstance(parent, JsSpreadElement):
            continue
        if (
            isinstance(parent, JsMemberExpression)
            and strip_parens(parent.object) is node
            and not is_member_write_target(parent)
        ):
            if parent.computed and _names_an_index(parent):
                continue
            if key_is(parent, _LENGTH, NO_IS_STRICTER):
                continue
        if (
            isinstance(parent, JsCallExpression)
            and len(parent.arguments) == 2
            and strip_parens(parent.arguments[1]) is node
        ):
            callee = strip_parens(parent.callee)
            if isinstance(callee, JsMemberExpression) and key_is(callee, _APPLY, NO_IS_STRICTER):
                continue
        return True
    return False


def references_new_target(root: Node) -> bool:
    """
    Whether *root* reads the `new.target` meta-property, which the parser models as a member access
    whose object is the reserved word `new`, as its own: a nested regular function has a
    `new.target` of its own, an arrow reads the enclosing one (`walk_receiver_scope`). A
    `Function`-constructed function is invoked as a call, so its `new.target` is always
    `undefined`; splicing the body into a real function would rebind `new.target` to the caller's,
    so a body that reads it cannot be inlined.
    """
    for node in walk_receiver_scope(root):
        if (
            isinstance(node, JsMemberExpression)
            and isinstance(node.object, JsIdentifier)
            and node.object.name == 'new'
        ):
            return True
    return False


def _constructs_unseen(node: Node, assumptions: KeyAssumptions) -> bool:
    """
    Whether *node* constructs a function without naming it, in the sense of
    `SemanticModel.constructions_may_be_hidden`: a `new` of a `constructor` property, which an
    instance reaches the function that built it through, or a read of `new.target` that does more
    than test it or read its `prototype` or its `name`, since it names the function being
    constructed, a subclass of the one reading it among them.
    """
    if not isinstance(node, JsMemberExpression):
        return False
    if isinstance(node.object, JsIdentifier) and node.object.name == 'new':
        if read_is_only_tested(node):
            return False
        parent = enclosing_member_access(node)
        return not (
            parent is not None
            and not is_member_write_target(parent)
            and key_is(parent, _NEW_TARGET_KEYS_READ_IN_PLACE, NO_IS_STRICTER)
        )
    parent = enclosing_operator(node)
    if not isinstance(parent, JsNewExpression) or strip_parens(parent.callee) is not node:
        return False
    return code_key(node, _CONSTRUCTOR, assumptions) is not None


def _writes_a_trusted_root(node: Node) -> bool:
    """
    Whether *node* writes a built-in whose methods a fold runs by its name
    (`SemanticModel.writes_a_trusted_root`): it is the name in another role than a read, or it
    assigns to or updates a property read directly off the name.
    """
    if isinstance(node, JsIdentifier):
        return node.name in PURE_INTRINSIC_ROOTS and reference_role(node) is not Role.READ
    if isinstance(node, JsAssignmentExpression):
        target = node.left
    elif isinstance(node, JsUpdateExpression):
        target = node.argument
    else:
        return False
    return (
        isinstance(target, JsMemberExpression)
        and isinstance(target.object, JsIdentifier)
        and target.object.name in PURE_INTRINSIC_ROOTS
    )


def _destructures_an_installer(node: Node, assumptions: KeyAssumptions) -> bool:
    """
    Whether *node* is a property of an object pattern that binds an accessor installer
    (`refinery.lib.scripts.js.model.ACCESSOR_INSTALL_METHODS`) out of the object it reads, as
    `const { defineProperty } = Object` does: the name it binds is the installer, and a call of
    that name installs on whatever it is handed.
    """
    return (
        isinstance(node, JsProperty)
        and isinstance(node.parent, JsObjectPattern)
        and key_is(node, ACCESSOR_INSTALL_METHODS, assumptions)
    )


_PROTO_KEY = frozenset({'__proto__'})


_TESTED_FORMS = (
    JsIfStatement,
    JsWhileStatement,
    JsDoWhileStatement,
    JsForStatement,
    JsConditionalExpression,
)


def read_is_only_tested(node: Node, loosely: bool = True) -> bool:
    """
    Whether the value read at *node* is only tested: its type asked, negated, compared for equality,
    or used as the condition of a branch or a loop or as the left of `&&`, which is how a program
    detects a feature without taking it. A `&&` or `||` whose own value is tested in turn passes the
    test on to its operands. Without *loosely*, a loose comparison (`==`, `!=`) is no test: it may
    convert an object, which runs a method the object carries or inherits with the object as its
    receiver.
    """
    parent = enclosing_operator(node)
    if isinstance(parent, JsUnaryExpression):
        return parent.operator in ('typeof', '!', 'void')
    if isinstance(parent, JsBinaryExpression):
        return parent.operator in (('===', '!==', '==', '!=') if loosely else ('===', '!=='))
    if isinstance(parent, JsLogicalExpression):
        if parent.operator == '&&' and strip_parens(parent.left) is node:
            return True
        return read_is_only_tested(parent, loosely)
    if isinstance(parent, _TESTED_FORMS):
        return strip_parens(parent.test) is node
    return False


def _constructor_read_is_harmless(node: Node) -> bool:
    """
    Whether a read of a `constructor` property at *node* only constructs with it, compares it, reads
    its name, or tests it.
    """
    parent = enclosing_operator(node)
    if isinstance(parent, JsNewExpression) and strip_parens(parent.callee) is node:
        return True
    if isinstance(parent, JsMemberExpression) and strip_parens(parent.object) is node:
        return not is_member_write_target(parent) and key_is(parent, _NAME, NO_IS_STRICTER)
    if isinstance(parent, JsBinaryExpression) and parent.operator == 'instanceof':
        return True
    return read_is_only_tested(node)


def _lets_a_constructor_escape(node: Node) -> bool:
    """
    Whether *node* lets a constructor escape in the sense of
    `SemanticModel.constructors_may_escape`, a concatenation aside: a string spelling `constructor`,
    a read of a `constructor` property that does more than `_constructor_read_is_harmless` allows,
    or a destructuring property that may take one.
    """
    if isinstance(node, (JsStringLiteral, JsTemplateLiteral)):
        return string_spells(node, 'constructor')
    if isinstance(node, JsMemberExpression):
        return (
            key_spells(node, 'constructor')
            and not is_member_write_target(node)
            and not _constructor_read_is_harmless(node)
        )
    if isinstance(node, JsProperty) and isinstance(node.parent, JsObjectPattern):
        return key_may_be(node, _CONSTRUCTOR)
    return False


def _key_a_store_spells(store: JsAssignmentExpression) -> str | None:
    """
    The key the member access *store* assigns to spells (`key_text`), or `None` where its target is
    no member access or its key is not spelled.
    """
    target = strip_parens(store.left)
    if not isinstance(target, JsMemberExpression):
        return None
    return key_text(target)


def _declared_parameter(declaration: Node) -> tuple[JsFunctionNode, int, Node | None] | None:
    """
    The function whose parameter list declares the name *declaration* as a plain name, with or
    without a default, together with the position of that parameter and its default, or `None`.
    """
    parameter, parent, default = declaration, declaration.parent, None
    if isinstance(parent, JsAssignmentPattern) and parent.left is declaration:
        parameter, parent, default = parent, parent.parent, parent.right
    if not isinstance(parent, FUNCTION_NODES):
        return None
    for position, candidate in enumerate(parent.params):
        if candidate is parameter:
            return parent, position, default
    return None


_OPERATOR_PARTS = (
    JsIdentifier,
    JsNumericLiteral,
    JsStringLiteral,
    JsBooleanLiteral,
    JsNullLiteral,
    JsUnaryExpression,
    JsBinaryExpression,
    JsLogicalExpression,
    JsConditionalExpression,
    JsSequenceExpression,
    JsParenthesizedExpression,
)


def _made_of_operators(expression: Node) -> bool:
    """
    Whether *expression* is made of names, literals and operators alone, but `delete`: evaluating
    it calls no function but those a conversion of what a name holds finds.
    """
    return all(
        isinstance(node, _OPERATOR_PARTS) and not (isinstance(node, JsUnaryExpression) and node.operator == 'delete')
        for node in expression.walk()
    )


def constructed_class(function: Node) -> JsClassDeclaration | JsClassExpression | None:
    """
    The class whose constructor the function *function* is, or `None`.
    """
    method = function.parent
    if (
        not isinstance(method, JsMethodDefinition)
        or method.kind is not JsMethodKind.CONSTRUCTOR
        or method.value is not function
    ):
        return None
    body = method.parent
    cls = body.parent if isinstance(body, JsClassBody) else None
    return cls if isinstance(cls, (JsClassDeclaration, JsClassExpression)) else None


def call_of(node: Node) -> JsCallExpression | JsNewExpression | None:
    """
    The call or `new` that *node*, through any parentheses, is the callee of, or `None`.
    """
    call = enclosing_operator(node)
    if isinstance(call, (JsCallExpression, JsNewExpression)) and strip_parens(call.callee) is node:
        return call
    return None


def opaque_global_write(member: JsMemberExpression, may_be_global: Callable[[Node | None], bool]) -> bool:
    """
    Whether *member* stores a property under a key only the runtime resolves on a value that
    *may_be_global* says may be the global object: a store under a computed key other than a
    string literal (`window[expr] = x`), or a call of *member* that installs on such a value under
    a key it does not bound (`refinery.lib.scripts.js.keys.accessor_installs`), as
    `globalThis.__defineGetter__(k, f)` does for a `k` the text does not spell and
    `Object.defineProperties(globalThis, d)` does for any, read through the forms that hand the
    installer on as well (`refinery.lib.scripts.js.keys.call_reading_an_installer`), and an
    install on an object the call names nowhere, which may be the global object.
    """
    if is_member_write_target(member):
        return key_text(member) is None and may_be_global(member.object)
    call = call_reading_an_installer(member)
    if call is None:
        return False
    return any(
        install.key is None and (install.target is None or may_be_global(install.target))
        for install in accessor_installs(call)
    )


_Key = TypeVar('_Key', bound=Hashable)
_Item = TypeVar('_Item', bound=Hashable)
_Read = TypeVar('_Read')
_Referencing = TypeVar('_Referencing', bound=Node)


class _Unresolved(enum.Enum):
    """
    How a lookup of a name among the declared bindings ended where it found none
    (`SemanticModel._declared_lookup`): at the scope of the script (*FREE*), where an implicit
    global of the name may stand, or at a scope whose bindings are not statically known
    (*DYNAMIC*).
    """
    FREE = 'free'
    DYNAMIC = 'dynamic'


class _UseList(enum.Enum):
    """
    The list of a binding a use of it lands in (`_UnitUses`).
    """
    READS = 'reads'
    WRITES = 'writes'
    DYNAMIC_REFS = 'dynamic_refs'
    INDEFINITE_WRITES = 'indefinite_writes'


_UnitUses = Mapping[Binding, tuple[bool | int | _UseList | ReferenceNode, ...]]


def _uses_of(listed: tuple[bool | int | _UseList | ReferenceNode, ...]) -> Iterator[tuple[int, _UseList, ReferenceNode]]:
    """
    The uses one unit records against one binding in one group of references (`_ReferenceGroup`,
    `_UnitUses`), each as the index of the item of the piece it was found at, among the items of
    the list the group reads (`_Placement`), the list it lands in and its node: *listed* holds
    whether a reference of the unit reaches the binding from another closure home than the
    binding's, which captures it, and then the three of every use one after the other.
    """
    return cast(Iterator[tuple[int, _UseList, ReferenceNode]], zip(listed[1::3], listed[2::3], listed[3::3]))


_NOTHING: frozenset = frozenset()


def _frozen(items: Collection) -> frozenset:
    """
    *items* as a frozenset, the one empty frozenset where there are none, which the parts of the
    units of a model hold many of.
    """
    return frozenset(items) if items else _NOTHING


class _Units(Generic[_Key]):
    """
    For every key, the units filed under it, kept as the unit itself where there is one, as a tuple
    where there are a few and as a set where there are more: most keys of the indices of a model
    name one unit.
    """

    _FEW = 8

    def __init__(self):
        self._of: dict[_Key, Node | tuple[Node, ...] | set[Node]] = {}

    def add(self, key: _Key, unit: Node) -> None:
        """
        File *unit* under *key*.
        """
        held = self._of.get(key)
        if held is None:
            self._of[key] = unit
        elif isinstance(held, set):
            held.add(unit)
        elif isinstance(held, tuple):
            if unit not in held:
                self._of[key] = (*held, unit) if len(held) < self._FEW else {*held, unit}
        elif held is not unit:
            self._of[key] = (held, unit)

    def discard(self, key: _Key, unit: Node) -> None:
        """
        Take *unit* out of those filed under *key*.
        """
        held = self._of.get(key)
        if held is unit:
            del self._of[key]
        elif isinstance(held, tuple):
            if unit in held:
                rest = tuple(other for other in held if other is not unit)
                self._of[key] = rest[0] if len(rest) == 1 else rest
        elif isinstance(held, set):
            held.discard(unit)
            if len(held) <= self._FEW:
                self._of[key] = tuple(held)

    def get(self, key: _Key) -> Collection[Node]:
        """
        The units filed under *key*.
        """
        held = self._of.get(key)
        if held is None:
            return ()
        return held if isinstance(held, (set, tuple)) else (held,)

    def __contains__(self, key: object) -> bool:
        return key in self._of

    def __iter__(self) -> Iterator[_Key]:
        return iter(self._of)

    def __len__(self) -> int:
        return len(self._of)


_BY_PLACE = operator.itemgetter(0)


class _Placement:
    """
    Where the units of a model stand in its program, as tuples of indices that order as the code
    does, counted among the items one list of every piece holds (*part*), which has a `Region` where
    the code of a nested unit lies: a statement at the top is placed by its index among the
    statements of the script, and a unit nested in another by the place of that one followed by the
    index of its region in the list of that one. An item of the list of a unit is placed by the
    place of the unit followed by its index there, which orders it where it stands in the code.
    """

    def __init__(self, model: SemanticModel, part: Callable[[Piece], Sequence[Node | Region | AnnexBCopy]]):
        self._model = model
        self._part = part
        self._order: dict[Node, tuple[int, ...]] = {}
        self._regions: dict[Node, dict[int, int]] = {}
        self._items: dict[Node, dict[int, int]] = {}

    def __call__(self, unit: Node) -> tuple[int, ...]:
        known = self._order.get(unit)
        if known is not None:
            return known
        if stands_at_the_top(unit):
            known = (self._model._top_index[id(unit)],)
        else:
            from refinery.lib.scripts.js.analysis.pieces import Region
            holder = covering_unit(MODEL_UNITS, unit)
            places = self._regions.get(holder)
            if places is None:
                places = self._regions[holder] = {
                    id(item.unit): index
                    for index, item in enumerate(self._part(self._model._pieces[holder]))
                    if isinstance(item, Region)
                }
            known = (*self(holder), places[id(unit)])
        self._order[unit] = known
        return known

    def of_item(self, node: Node) -> tuple[int, ...]:
        """
        The place of *node*, an item of the list of the unit covering it, or of its own list where
        it is a statement at the top, which the code of its unit holds as its first node
        (`refinery.lib.scripts.js.analysis.pieces.Piece.walk`). The index of every item of a list
        is found once, at the first place asked of an item of that list.
        """
        unit = node if stands_at_the_top(node) else covering_unit(MODEL_UNITS, node)
        indices = self._items.get(unit)
        if indices is None:
            part = self._part(self._model._pieces[unit])
            indices = self._items[unit] = dict(zip(map(id, part), range(len(part))))
        return (*self(unit), indices[id(node)])


class _ArgumentsPlacement(_Placement):
    """
    The places of the references made through the `arguments` objects
    (`SemanticModel._arguments_uses_in`), counted among the identifiers of every piece: an element
    access is recorded at the name `arguments` it is made through, and stands where that name does.
    """

    def of_item(self, node: Node) -> tuple[int, ...]:
        if isinstance(node, JsMemberExpression):
            node = cast(Node, strip_parens(node.object))
        return super().of_item(node)


def _as_uses(placed: Iterable[tuple[_UseList, ReferenceNode]]) -> Uses:
    """
    The uses *placed* holds, in its order, sorted into the lists they land in (`Uses`).
    """
    from refinery.lib.scripts.js.analysis.pieces import Uses
    lists: dict[_UseList, list[ReferenceNode]] = {kind: [] for kind in _UseList}
    for kind, node in placed:
        lists[kind].append(node)
    return Uses(
        tuple(lists[_UseList.READS]),
        tuple(lists[_UseList.WRITES]),
        tuple(node for node in lists[_UseList.DYNAMIC_REFS] if isinstance(node, JsIdentifier)),
        tuple(lists[_UseList.INDEFINITE_WRITES]),
    )


def _placed_into(
    kept: Sequence[_Item],
    leaving: AbstractSet[_Item],
    placed: Iterable[tuple[tuple[int, ...], _Item]],
    place_of: Callable[[_Item], tuple[int, ...]],
) -> tuple[_Item, ...]:
    """
    The items *kept* holds, in the order of their places, but those *leaving*, with the items of
    *placed*, each with its place and in their order, put where their places fall among the
    others, whose places *place_of* finds.
    """
    items = list(itertools.filterfalse(leaving.__contains__, kept))
    at = 0
    for place, item in placed:
        at = bisect.bisect_left(items, place, at, key=place_of)
        items.insert(at, item)
        at += 1
    return tuple(items)


def _placed_among(
    kept: Uses,
    leaving: AbstractSet[ReferenceNode],
    placed: Sequence[tuple[tuple[int, ...], _UseList, ReferenceNode]],
    placement: _Placement,
) -> Uses:
    """
    The uses *kept* holds but those *leaving*, with the uses of *placed*, each with its place, put
    where their places fall among the others, whose places *placement* finds (`_Placement.of_item`,
    `_placed_into`).
    """
    from refinery.lib.scripts.js.analysis.pieces import Uses
    return Uses(**{
        kind.value: _placed_into(
            getattr(kept, kind.value),
            leaving,
            [
                (place, node) for place, listed, node in placed
                if listed is kind and (kind is not _UseList.DYNAMIC_REFS or isinstance(node, JsIdentifier))
            ],
            placement.of_item,
        )
        for kind in _UseList
    })


class _ReferenceGroup:
    """
    One group of the references a model records against bindings (`SemanticModel._build_def_use`),
    kept per unit across updates: what each unit records (`_UnitUses`), the units recording against
    each binding, how many of them capture it, and, for every binding two or more units record
    against, its references merged from those of its units in the order the units stand in
    (`merged`); the references of a binding one unit records against are that unit's
    (`uses_of`). An update records again the units whose record is due, over what they recorded,
    and, for each binding a record of which changed or whose units stand in another order, notes
    those units with what each recorded of it before the update (*moving*): the merge moves their
    references and keeps the others where they stand.
    """

    def __init__(self):
        self.of: dict[Node, _UnitUses] = {}
        self.users: _Units[Binding] = _Units()
        self.captures: dict[Binding, int] = {}
        self.merged: dict[Binding, Uses] = {}
        self.moving: dict[Binding, dict[Node, tuple | None]] = {}

    def forget(self, unit: Node) -> None:
        """
        Forget what *unit* recorded.
        """
        self.record(unit, {})

    def record(self, unit: Node, uses: _UnitUses) -> None:
        """
        Record *uses* as what *unit* records, in place of what it recorded before, and note the
        unit as moving for every binding whose record by the unit changed.
        """
        moving = self.moving
        before = self.of.pop(unit, None) or {}
        for binding, listed in before.items():
            self.users.discard(binding, unit)
            if listed[0]:
                if count := self.captures[binding] - 1:
                    self.captures[binding] = count
                else:
                    del self.captures[binding]
            if uses.get(binding) != listed:
                moving.setdefault(binding, {}).setdefault(unit, listed)
        if not uses:
            return
        self.of[unit] = uses
        for binding, listed in uses.items():
            self.users.add(binding, unit)
            if listed[0]:
                self.captures[binding] = self.captures.get(binding, 0) + 1
            if binding not in before:
                moving.setdefault(binding, {}).setdefault(unit, None)

    def touch(self, unit: Node) -> None:
        """
        Note *unit* as moving for the bindings it and another unit record against: the unit stands
        elsewhere among the others than it did.
        """
        uses = self.of.get(unit)
        if uses is None:
            return
        for binding, listed in uses.items():
            if len(self.users.get(binding)) > 1:
                self.moving.setdefault(binding, {}).setdefault(unit, listed)

    def uses_of(self, binding: Binding) -> Uses | None:
        """
        The references of *binding* in the group, `None` where it has none.
        """
        users = self.users.get(binding)
        if not users:
            return None
        if len(users) > 1:
            return self.merged[binding]
        unit, = users
        return _as_uses((kind, node) for _, kind, node in _uses_of(self.of[unit][binding]))

    def has(self, binding: Binding) -> bool:
        """
        Whether the group holds references of *binding*.
        """
        return binding in self.users

    def captured(self, binding: Binding) -> bool:
        """
        Whether a reference of *binding* in the group captures it.
        """
        return binding in self.captures

    def merge(self, placement: _Placement, hold: Callable[[Binding], None]) -> Mapping[Binding, Collection[Node]]:
        """
        Merge again the references of every binding with moving units (*moving*) two or more units
        record against, placed by *placement*, hand each such binding to *hold*, and answer them,
        each with its moving units. Where the binding had merged references, the references the
        moving units recorded before leave them and those they record now are put in their places,
        the others kept where they stand; otherwise the references of all its units are merged.
        """
        merged = self.merged
        for binding, units in self.moving.items():
            hold(binding)
            users = self.users.get(binding)
            if len(users) < 2:
                merged.pop(binding, None)
                continue
            if (kept := merged.get(binding)) is None:
                moved = users
            else:
                moved = units
            placed = [
                ((*placement(unit), index), kind, node)
                for unit in moved
                if (listed := self.of.get(unit, {}).get(binding)) is not None
                for index, kind, node in _uses_of(listed)
            ]
            placed.sort(key=_BY_PLACE)
            if kept is None:
                merged[binding] = _as_uses((kind, node) for _, kind, node in placed)
                continue
            leaving = {node for listed in units.values() if listed is not None for _, _, node in _uses_of(listed)}
            merged[binding] = _placed_among(kept, leaving, placed, placement)
        moving = self.moving
        self.moving = {}
        return moving


class _HandedReferences:
    """
    The references a model records against the bindings of the script through the global object
    (`SemanticModel._record_global_object_alias_references`), judged again as a whole at every
    update and held once for all the bindings they reach rather than once for each: the hand-overs
    a call could read a property through, of which every binding of the script (*script*, the
    scope) gets a read and a write that names no value (*observed*); the uses that see every name
    the object carries, of which every binding it carries (*carried*) gets a read (*seeing*); and
    the tests of one name, of which the binding of that name gets a read (*spelled*). Every binding
    of the script is reached through the object a call is handed where one hand-over is observed.
    The references of a binding are composed from these where it is published (`uses_of`), in the
    order the hand-overs were judged in.
    """

    def __init__(self):
        self.script: Scope | None = None
        self.observed: tuple[ReferenceNode, ...] = ()
        self.seeing: tuple[ReferenceNode, ...] = ()
        self.carried: frozenset[Binding] = frozenset()
        self.spelled: dict[Binding, tuple[ReferenceNode, ...]] = {}
        self._observed_captures = False
        self._seeing_captures = False
        self._spelled_captures: frozenset[Binding] = frozenset()

    def judged(
        self,
        script: Scope,
        observed: tuple[ReferenceNode, ...],
        seeing: tuple[ReferenceNode, ...],
        carried: frozenset[Binding],
        spelled: dict[Binding, tuple[ReferenceNode, ...]],
        scope_of: Callable[[Node], Scope | None],
    ) -> set[Binding]:
        """
        Make what an update judged the references of the group: the observed hand-overs, the uses
        seeing every name the object carries with the bindings it carries, and the tests of one
        name by the binding they test, where *script* is the scope of the script and *scope_of*
        finds the scope a reference stands in. Answers the bindings whose references, captures or
        reach that changed: every binding of the script where the observed hand-overs or whether
        one captures changed; every binding carried before or now where the uses seeing every name
        or whether one captures changed, and otherwise those carried before or now only; and every
        binding whose tests changed or whether one captures.
        """
        home = script.closure_home

        def captures(nodes: Iterable[ReferenceNode]) -> bool:
            return any((scope := scope_of(node)) is None or scope.closure_home is not home for node in nodes)

        observed_captures = captures(observed)
        seeing_captures = captures(seeing)
        spelled_captures = frozenset(binding for binding, nodes in spelled.items() if captures(nodes))
        changed: set[Binding] = set()
        if observed != self.observed or observed_captures != self._observed_captures:
            changed.update(script.bindings.values())
        if seeing != self.seeing or seeing_captures != self._seeing_captures:
            changed.update(self.carried, carried)
        else:
            changed.update(self.carried ^ carried)
        changed.update(
            binding for binding in self.spelled.keys() | spelled.keys()
            if self.spelled.get(binding) != spelled.get(binding)
        )
        changed.update(self._spelled_captures ^ spelled_captures)
        self.script = script
        self.observed = observed
        self.seeing = seeing
        self.carried = carried
        self.spelled = spelled
        self._observed_captures = observed_captures
        self._seeing_captures = seeing_captures
        self._spelled_captures = spelled_captures
        return changed

    def uses_of(self, binding: Binding) -> Uses | None:
        """
        The references of *binding* in the group, `None` where it has none: the observed
        hand-overs, the uses seeing every name where the object carries it, and the tests of its
        name, as reads, and the observed hand-overs as writes that name no value.
        """
        from refinery.lib.scripts.js.analysis.pieces import Uses
        if binding.scope is not self.script:
            return None
        reads = self.observed
        if self.seeing and binding in self.carried:
            reads = (*reads, *self.seeing)
        if (tests := self.spelled.get(binding)) is not None:
            reads = (*reads, *tests)
        if not reads:
            return None
        return Uses(reads, (), (), self.observed)

    def has(self, binding: Binding) -> bool:
        """
        Whether the group holds references of *binding*.
        """
        return binding.scope is self.script and (
            bool(self.observed)
            or bool(self.seeing) and binding in self.carried
            or binding in self.spelled
        )

    def captured(self, binding: Binding) -> bool:
        """
        Whether a reference of *binding* in the group captures it.
        """
        return binding.scope is self.script and (
            bool(self.observed) and self._observed_captures
            or bool(self.seeing) and self._seeing_captures and binding in self.carried
            or binding in self._spelled_captures
        )

    def reaches(self, binding: Binding) -> bool:
        """
        Whether a call may reach *binding* through the object it is handed: an observed hand-over
        reaches every binding of the script.
        """
        return bool(self.observed) and binding.scope is self.script

    def holding(self) -> Iterable[Binding]:
        """
        The bindings the group holds references of.
        """
        script = self.script
        if script is None:
            return ()
        if self.observed:
            return script.bindings.values()
        return (*(self.carried if self.seeing else ()), *self.spelled)


class _CopyReads:
    """
    The reads the copies Annex B makes take of block bindings, which an update records again as a
    whole rather than per unit (`SemanticModel._record_copy_reads`): for every block binding, its
    reads, and the bindings a read captures.
    """

    def __init__(self):
        self.merged: dict[Binding, Uses] = {}
        self.captures: set[Binding] = set()

    def uses_of(self, binding: Binding) -> Uses | None:
        """
        The references of *binding* in the group, `None` where it has none.
        """
        return self.merged.get(binding)

    def has(self, binding: Binding) -> bool:
        """
        Whether the group holds references of *binding*.
        """
        return binding in self.merged

    def captured(self, binding: Binding) -> bool:
        """
        Whether a reference of *binding* in the group captures it.
        """
        return binding in self.captures

    def holding(self) -> Iterable[Binding]:
        """
        The bindings the group holds references of.
        """
        return self.merged.keys()

    def give(self, binding: Binding, reads: tuple[ReferenceNode, ...], captured: bool) -> bool:
        """
        Make *reads* the references of *binding* in the group, which *captured* says capture it, in
        place of those it had, and answer whether that changed them.
        """
        from refinery.lib.scripts.js.analysis.pieces import Uses
        before = self.merged.get(binding)
        was = binding in self.captures
        uses = Uses(reads) if reads else None
        if uses is None:
            self.merged.pop(binding, None)
        else:
            self.merged[binding] = uses
        if captured:
            self.captures.add(binding)
        else:
            self.captures.discard(binding)
        return uses != before or captured != was


class _Index(Generic[_Key]):
    """
    For every key, the units whose part names it, kept across updates.
    """

    def __init__(self):
        self.of: dict[Node, frozenset[_Key]] = {}
        self.units: _Units[_Key] = _Units()

    def forget(self, unit: Node) -> None:
        """
        Forget the keys *unit* named.
        """
        keys = self.of.pop(unit, None)
        if keys is None:
            return
        for key in keys:
            self.units.discard(key, unit)

    def record(self, unit: Node, keys: Iterable[_Key]) -> None:
        """
        Record *keys* as the keys *unit* names, in place of those it named before.
        """
        self.forget(unit)
        named = frozenset(keys)
        if not named:
            return
        self.of[unit] = named
        for key in named:
            self.units.add(key, unit)

    def naming(self, keys: Iterable[_Key]) -> set[Node]:
        """
        The units naming any of *keys*.
        """
        units: set[Node] = set()
        for key in keys:
            units.update(self.units.get(key))
        return units


class _Written:
    """
    The names the units of a model write in one way that makes them globals
    (`SemanticModel._create_implicit_globals`), kept per unit across updates: for every name, the
    units writing it, each with the index of its first such write among the items of one list of
    its piece (`_Placement`), and the first of them all (*first*).
    """

    def __init__(self):
        self.of: dict[Node, Mapping[str, int]] = {}
        self.writers: dict[str, dict[Node, int]] = {}
        self.first: dict[str, tuple[Node, int]] = {}
        self._before: dict[str, bool] = {}

    def forget(self, unit: Node) -> None:
        """
        Forget the names *unit* wrote.
        """
        written = self.of.pop(unit, None)
        if written is None:
            return
        for name in written:
            self._note(name)
            writers = self.writers[name]
            del writers[unit]
            if not writers:
                del self.writers[name]

    def record(self, unit: Node, written: Mapping[str, int]) -> None:
        """
        Record *written* as the names *unit* writes, in place of those it wrote before.
        """
        self.forget(unit)
        if not written:
            return
        self.of[unit] = written
        for name, index in written.items():
            self._note(name)
            self.writers.setdefault(name, {})[unit] = index

    def _note(self, name: str) -> None:
        if name not in self._before:
            self._before[name] = name in self.writers

    def settle(self, placement: _Placement, moved: Iterable[Node]) -> tuple[set[str], set[str]]:
        """
        The names some unit writes now that none wrote before the update, or the other way round,
        and the other names whose first write (*first*) is another than before or stands elsewhere
        than before: the first of the units standing first by *placement*, found again for every
        name the update changed the writes of and every name a unit of *moved*, which stand
        elsewhere among the others than they did, writes. The update ends with this question.
        """
        writers = self.writers
        touched = set(self._before)
        placed = set(moved)
        for unit in placed:
            touched.update(self.of.get(unit, ()))
        flipped = {name for name, before in self._before.items() if before != (name in writers)}
        moved_first: set[str] = set()
        for name in touched:
            units = writers.get(name)
            if units is None:
                self.first.pop(name, None)
                continue
            first = min(units.items(), key=lambda item: (*placement(item[0]), item[1]))
            if self.first.get(name) != first or first[0] in placed:
                self.first[name] = first
                if name not in flipped:
                    moved_first.add(name)
        self._before = {}
        return flipped, moved_first


class _Holding(enum.Enum):
    """
    That a name or a `this` holds the global object whatever the names holding it are
    (`SemanticModel._holding_need`).
    """
    ALWAYS = 'always'


class _Level(enum.IntEnum):
    """
    How a holder of the global object (`_HolderKey`) may hold it: *WIDE* under the reading that
    takes every receiver a call may supply and every value a call may give for the object
    (`SemanticModel.may_be_the_global_object`), which only the readers recording a write or a
    reference ask, *HELD* under the reading of the readers that hand the object on or reflect
    through it as well (`SemanticModel.names_the_global_object`), which takes a name given a
    spelling of the object and no `this` of a function and no value a call gives: a self-defending
    wrapper is handed the `this` of the function around it, and a finder's answer is read under
    keys the string decoder computes, so that reading either for the object refuses every fold
    in the samples that do so. What holds the object under the held reading holds it under the
    wide one.
    """
    WIDE = 1
    HELD = 2


@dataclass(frozen=True)
class _Called:
    """
    The value a call of the name *binding* gives where the call supplies no receiver, as `G()` does:
    what the functions the name may hold return.
    """
    binding: Binding


@dataclass(frozen=True)
class _Returned:
    """
    The value a call of the function *function* gives: what its `return` statements hand back.
    """
    function: Node


_HolderKey = Binding | _Called | _Returned
"""
What may hold the global object for the holder layer of the model
(`SemanticModel._holders_of_the_global_object`): a name, the value a call of a name gives, and the
value a call of a function written in place gives.
"""


class GlobalObjectHolders(NamedTuple):
    """
    What may hold the global object (`_HolderKey`) under the held reading (*held*), the names, and
    under the wide one (*wide*, which holds every key *held* does) (`_Level`).
    """
    held: frozenset[Binding]
    wide: frozenset[_HolderKey]


_NO_HOLDERS = GlobalObjectHolders(frozenset(), frozenset())


class _HolderJudgment(NamedTuple):
    """
    What a holder of the global object (`_HolderKey`) is judged to be: the *level* it holds the
    object at by itself, `None` where it does only through another, the holders it passes on
    (*sources*), and the units and bindings whose change may change the judgment where they are not
    the key's own (*units*, *bindings*).
    """
    level: _Level | None
    sources: tuple[_HolderKey, ...]
    units: frozenset[Node] = frozenset()
    bindings: frozenset[Binding] = frozenset()


class _HolderWatch:
    """
    For every holder of the global object judged from code beyond its own (`_HolderJudgment`), the
    units and the bindings its judgment read, kept across updates, so that it is judged again where
    one of them changed.
    """

    def __init__(self):
        self.of: dict[_HolderKey, tuple[frozenset[Node], frozenset[Binding]]] = {}
        self.by_unit: dict[Node, set[_HolderKey]] = {}
        self.by_binding: dict[Binding, set[_HolderKey]] = {}

    def forget(self, key: _HolderKey) -> None:
        """
        Forget what the judgment of *key* read.
        """
        if (watched := self.of.pop(key, None)) is None:
            return
        units, bindings = watched
        for unit in units:
            if (keys := self.by_unit.get(unit)) is not None:
                keys.discard(key)
                if not keys:
                    del self.by_unit[unit]
        for binding in bindings:
            if (keys := self.by_binding.get(binding)) is not None:
                keys.discard(key)
                if not keys:
                    del self.by_binding[binding]

    def record(self, key: _HolderKey, units: frozenset[Node], bindings: frozenset[Binding]) -> None:
        """
        Record that the judgment of *key* read *units* and *bindings*, in place of what it read
        before.
        """
        self.forget(key)
        if not units and not bindings:
            return
        self.of[key] = units, bindings
        for unit in units:
            self.by_unit.setdefault(unit, set()).add(key)
        for binding in bindings:
            self.by_binding.setdefault(binding, set()).add(key)

    def due(self, units: Iterable[Node], bindings: Iterable[Binding]) -> set[_HolderKey]:
        """
        The keys whose judgment read one of *units* or *bindings*.
        """
        keys: set[_HolderKey] = set()
        for unit in units:
            keys.update(self.by_unit.get(unit, ()))
        for binding in bindings:
            keys.update(self.by_binding.get(binding, ()))
        return keys


def _names_only(key: _HolderKey) -> bool:
    """
    Whether *key* is a name, the one holder the held reading admits (`_Level`).
    """
    return isinstance(key, Binding)


def _reclose(
    closure: set[_HolderKey],
    changed: Iterable[_HolderKey],
    dependents: Mapping[_HolderKey, set[_HolderKey]],
    results: Mapping[_HolderKey, tuple[_Level | None, tuple[_HolderKey, ...]]],
    level: _Level,
    admits: Callable[[_HolderKey], bool] = lambda key: True,
) -> None:
    """
    Bring *closure*, the holders holding the global object at *level* or above before the judgments
    *changed* changed, up to date: every holder downstream of a changed one that held the object is
    taken out (*dependents* maps a holder to the holders it passes the object on to), and the object
    is passed on again from every one of those and every changed one that holds it at *level* by
    itself or through a source still holding it, where the level *admits* the holder. A judgment
    no change reaches keeps its answer.
    """
    changed = set(changed)
    down = {key for key in changed if key in closure}
    lost = list(down)
    while lost:
        for dependent in dependents.get(lost.pop(), ()):
            if dependent not in down:
                down.add(dependent)
                lost.append(dependent)
    closure.difference_update(down)

    def holds(key: _HolderKey) -> bool:
        if not admits(key) or (result := results.get(key)) is None:
            return False
        direct, sources = result
        return (direct is not None and direct >= level) or any(source in closure for source in sources)

    queued = {key for key in down | changed if holds(key)}
    pending = list(queued)
    while pending:
        key = pending.pop()
        closure.add(key)
        for dependent in dependents.get(key, ()):
            if dependent not in queued and dependent not in closure and admits(dependent):
                queued.add(dependent)
                pending.append(dependent)


class _UnitLayers(NamedTuple):
    """
    What the code of one unit gives the facts of the whole program besides the references its
    identifiers make (`SemanticModel._layers_in`):

    - *reflective*: the direct `eval` calls and the spans the model never read, each with its index
      among the items of `Piece.reflective`;
    - *exports*: the bindings its export declarations tie to the outside;
    - *reenters*: whether it lets another module run before the module has finished;
    - *deletes*: its deletions of a member of a spelling of the global object no declaration binds,
      each with that spelling, `None` where the name stands past a `with`, and once for each such
      spelling the base may be (`object_leaves`);
    - *holders*: the bindings it stores what may be the global object into;
    - *held_names*: the keys it stores what may be the global object under through a spelling of
      the object (`refinery.lib.scripts.js.analysis.pieces.global_holder_store`), as the text spells
      them: a binding of the name may come or go and the spelling may come to denote another
      object while the unit stays as it is, so both are asked when the store is judged;
    - *held*: the holders whose holding the global object decides whether a site of it may hand the
      object on (`SemanticModel._holding_needs`), and *held_always* whether a site does whatever
      the names holding it are;
    - *asked*: the holders other than names its code asks about (`SemanticModel._holders_asked_in`):
      the value of each call it holds of a name or of a function written in place;
    - *arguments*: its references named `arguments`, each with its index among its identifiers;
    - *text_sites*: the sites running code the trusting model reads from texts the program spells,
      each with its index among the items of `Piece.walk` and the names those texts spell, `None`
      where the parser does not read them whole (`SemanticModel._trusted_code_at`).
    """
    reflective: tuple[tuple[int, Node], ...]
    exports: frozenset[Binding]
    reenters: bool
    deletes: tuple[tuple[JsMemberExpression, str | None], ...]
    holders: frozenset[Binding]
    held_names: frozenset[str]
    held: frozenset[Binding]
    held_always: bool
    asked: frozenset[_HolderKey]
    arguments: tuple[tuple[int, JsIdentifier], ...]
    text_sites: tuple[tuple[int, TextSite, frozenset[str] | None], ...]


_NO_LAYERS = _UnitLayers((), frozenset(), False, (), frozenset(), frozenset(), frozenset(), False, frozenset(), (), ())


class _Fact(enum.Enum):
    """
    A fact of the program (`ProgramFacts`) that holds wherever one unit gives it, or, for
    `NOT_A_FUNCTION`, that every unit giving it denies: a statement at the top of the file that is
    no function declaration. `WRITES_A_TRUSTED_ROOT`, `INSTALLS` and `INSTALLS_UNBOUNDED` are what
    a unit gives what the program writes of the built-ins and installs (`_writes_a_trusted_root`,
    `SemanticModel._install_at`): it writes a trusted built-in by its name, it calls an installer
    under keys it names, or it installs under keys it does not bound.
    """
    WITH_STATEMENT = 'with_statement'
    IMPORT_DECLARATION = 'import_declaration'
    IMPORTS_CODE = 'imports_code'
    DISPATCH_SURFACE = 'dispatch_surface'
    SPELLS_CALLER = 'spells_caller'
    SPELLS_ARGUMENTS = 'spells_arguments'
    CONSTRUCTOR_ESCAPES = 'constructor_escapes'
    CONSTRUCTS_UNSEEN = 'constructs_unseen'
    NOT_A_FUNCTION = 'not_a_function'
    WRITES_A_TRUSTED_ROOT = 'writes_a_trusted_root'
    INSTALLS = 'installs'
    INSTALLS_UNBOUNDED = 'installs_unbounded'


class _UnitFacts(NamedTuple):
    """
    What the code of one unit gives the facts of the program (`SemanticModel._facts_in`): the facts
    it gives (`_Fact`); its opaque reflective surfaces, the reads of a name as global code among
    them with the name each reads, its stores on the global object under a key only the runtime
    resolves and its loads of code, each with its index among the items of `Piece.walk`, a load
    with that of what it calls; the bindings whose published state decides whether a call of it
    loads code; the keys its calls of an installer install under; what the tests of what it
    installs assumed of each key among its nodes they could not read, as the key and the names it
    is none of (`refinery.lib.scripts.js.keys.KeyAssumptions.items`), which the model records where
    a reader asks what the code installs (`SemanticModel.installs_in_code`); its declarators
    whose value is a read of `require` (*holders*,
    `SemanticModel._loads_through_names_holding_require`); the keys under which it reads the
    global object (*global_keys*, `SemanticModel._global_keys_read_at`).
    """
    facts: frozenset[_Fact]
    surfaces: tuple[tuple[int, Node], ...]
    read_as_global_code: tuple[tuple[int, JsIdentifier, str], ...]
    opaque_writes: tuple[tuple[int, JsMemberExpression], ...]
    code_loads: tuple[tuple[int, JsCallExpression], ...]
    host_names: frozenset[Binding]
    install_keys: frozenset[str]
    install_assumed: tuple[tuple[Node, frozenset[str] | None], ...]
    holders: tuple[JsVariableDeclarator, ...]
    global_keys: frozenset[str]


_NO_FACTS = _UnitFacts(frozenset(), (), (), (), (), frozenset(), frozenset(), (), (), frozenset())

_HOST_PARTS = Published.DECLARED | Published.WRITES
"""
The parts of the published state of a binding that decide whether it holds what the host passed
(`SemanticModel.may_hold_what_the_host_passed`): whether the host supplies it, which is part of
what declares it, its declarations and its writes.
"""


class _FactParts:
    """
    The parts the units of a model give the facts of the program (`_UnitFacts`), kept across
    updates: the part of each unit, how many units give each fact and each key installed under,
    the units whose part reads the published state of a binding, the units whose part assumed
    something of a key, those of them recorded since the record of key assumptions that took them
    last (*taker*) took them (*untaken*), and the lists of the parts merged in the order the units
    stand in. The units whose items were recorded again or dropped, or that stand in another order,
    are noted with the part they gave the lists before (*moving*, `None` where they gave none): the
    merge takes the items of that part out of the lists and puts their items now in their places,
    and keeps the others where they stand.
    """

    def __init__(self):
        self.of: dict[Node, _UnitFacts] = {}
        self.given: dict[_Fact, int] = dict.fromkeys(_Fact, 0)
        self.keys: dict[str, int] = {}
        self.global_keys: dict[str, int] = {}
        self.assuming: set[Node] = set()
        self.untaken: set[Node] = set()
        self.taker: KeyAssumptions | None = None
        self.host_readers: _Index[Binding] = _Index()
        self.surfaces: tuple[Node, ...] = ()
        self.read_as_global_code: tuple[tuple[JsIdentifier, str], ...] = ()
        self.opaque_writes: tuple[JsMemberExpression, ...] = ()
        self.code_loads: tuple[JsCallExpression, ...] = ()
        self.holding: dict[Node, tuple[JsVariableDeclarator, ...]] = {}
        self._listing: set[Node] = set()
        self.moving: dict[Node, _UnitFacts | None] = {}

    def forget(self, unit: Node) -> None:
        """
        Forget the part of *unit*.
        """
        part = self.of.pop(unit, None)
        if part is None:
            return
        for fact in part.facts:
            self.given[fact] -= 1
        for counted, given in ((self.keys, part.install_keys), (self.global_keys, part.global_keys)):
            for key in given:
                if counted[key] > 1:
                    counted[key] -= 1
                else:
                    del counted[key]
        self.assuming.discard(unit)
        self.untaken.discard(unit)
        if unit in self._listing:
            self._listing.discard(unit)
            self.moving.setdefault(unit, part)
        self.host_readers.forget(unit)
        self.holding.pop(unit, None)

    def record(self, unit: Node, part: _UnitFacts) -> None:
        """
        Record *part* as the part of *unit*, in place of the one it gave before.
        """
        self.forget(unit)
        if part == _NO_FACTS:
            return
        self.of[unit] = part
        for fact in part.facts:
            self.given[fact] += 1
        for counted, given in ((self.keys, part.install_keys), (self.global_keys, part.global_keys)):
            for key in given:
                counted[key] = counted.get(key, 0) + 1
        if part.install_assumed:
            self.assuming.add(unit)
            self.untaken.add(unit)
        if part.surfaces or part.opaque_writes or part.code_loads:
            self._listing.add(unit)
            self.moving.setdefault(unit, None)
        self.host_readers.record(unit, part.host_names)
        if part.holders:
            self.holding[unit] = part.holders

    def touch(self, unit: Node) -> None:
        """
        Note that *unit* stands in another order among the others than it did.
        """
        if unit in self._listing:
            self.moving.setdefault(unit, self.of[unit])

    def holds(self, fact: _Fact) -> bool:
        """
        Whether some unit gives *fact*.
        """
        return self.given[fact] > 0

    def installs(self) -> GlobalInstalls:
        """
        What the units install (`SemanticModel.installs_in_code`): under every key where one of them
        installs under keys it does not bound, and otherwise under the keys they give, where any
        calls an installer.
        """
        if self.holds(_Fact.INSTALLS_UNBOUNDED):
            return ANY_INSTALL
        return GlobalInstalls(not self.holds(_Fact.INSTALLS), frozenset(self.keys))

    def take_install_assumptions(self, record: KeyAssumptions) -> None:
        """
        Have *record* hold what the tests of what each unit installs assumed of the keys they could
        not read: all of it where *record* is not the record that took it last, and otherwise what
        the units recorded since then assumed. A record forgets only the keys of the units an update
        builds again or drops, and the units built again are recorded again.
        """
        units = self.untaken if record is self.taker else self.assuming
        of = self.of
        for unit in units:
            record.take(of[unit].install_assumed)
        self.taker = record
        self.untaken = set()

    def install_assumptions_held(self, record: KeyAssumptions) -> bool:
        """
        Whether *record*, where it is the record that took the install assumptions last
        (`take_install_assumptions`), still holds those of every unit but the units recorded since.
        """
        if record is not self.taker:
            return True
        of = self.of
        return all(record.holds(of[unit].install_assumed) for unit in self.assuming - self.untaken)

    def merge(self, placement: _Placement) -> None:
        """
        Merge the lists of the parts again where a unit is moving, placed by *placement*: an item
        by the place of the node it stands at, a read of a name as global code by that name and a
        load of code by what it calls.
        """
        moving = self.moving
        if not moving:
            return
        self.moving = {}
        of = self.of

        def merged(
            kept: Sequence[_Item],
            items: Callable[[_UnitFacts], Iterable[tuple[int, _Item]]],
            place_of: Callable[[_Item], tuple[int, ...]],
        ) -> tuple[_Item, ...]:
            leaving = {item for before in moving.values() if before is not None for _, item in items(before)}
            placed = sorted(
                (((*placement(unit), index), item) for unit in moving if (part := of.get(unit)) is not None for index, item in items(part)),
                key=_BY_PLACE,
            )
            return _placed_into(kept, leaving, placed, place_of)

        self.surfaces = merged(self.surfaces, lambda part: part.surfaces, placement.of_item)
        self.read_as_global_code = merged(
            self.read_as_global_code,
            lambda part: ((index, (site, name)) for index, site, name in part.read_as_global_code),
            lambda read: placement.of_item(read[0]),
        )
        self.opaque_writes = merged(self.opaque_writes, lambda part: part.opaque_writes, placement.of_item)
        self.code_loads = merged(
            self.code_loads,
            lambda part: part.code_loads,
            lambda load: placement.of_item(cast(Node, strip_parens(load.callee))),
        )


@dataclass(eq=False)
class _KeptParts:
    """
    What the units of a semantic model give its references and the facts of the whole program,
    kept across updates (`SemanticModel._build_def_use`), with the indices that find the units whose
    part an update makes again: the references of the identifiers, of the member accesses on the
    global object and of the `arguments` objects (`_ReferenceGroup`); the globals free writes and
    writes through a spelling of the global object make, with the spellings those go through; the
    part of every unit (`_UnitLayers`) and what is filed or counted from them; what each name given
    what may be the global object holds, and the names holding it; the `arguments` object the
    code of each function and of the script reads, with the codes whose object each binding is
    (*owning*); the references judged again as a whole at every update, through the global object
    handed on (*handed*, `_HandedReferences`) and of the copies Annex B makes (*copied*,
    `_CopyReads`); the units whose pieces hold declarators storing into another binding
    (*storing*) or copies Annex B makes (*copying*), and those copies in order; and the units
    holding sites that run code read from texts the program spells (*texting*), with those sites
    as filed (*text_sites*).
    """
    identifier_refs: _ReferenceGroup = field(default_factory=_ReferenceGroup)
    member_refs: _ReferenceGroup = field(default_factory=_ReferenceGroup)
    arguments_refs: _ReferenceGroup = field(default_factory=_ReferenceGroup)
    free_writes: _Written = field(default_factory=_Written)
    created_globals: _Written = field(default_factory=_Written)
    creation_spellings: _Index[str] = field(default_factory=_Index)
    parts: dict[Node, _UnitLayers] = field(default_factory=dict)
    reflecting: set[Node] = field(default_factory=set)
    eval_filed: dict[Node, tuple[Node, ...]] = field(default_factory=dict)
    unread_filed: dict[Node, tuple[Node, ...]] = field(default_factory=dict)
    filed_sites: set[Node] = field(default_factory=set)
    unread_root: bool = False
    exported: _Index[Binding] = field(default_factory=_Index)
    reentering: set[Node] = field(default_factory=set)
    deleting: set[Node] = field(default_factory=set)
    deleted: frozenset[str] = frozenset()
    holder_targets: _Index[Binding] = field(default_factory=_Index)
    holder_names: _Index[str] = field(default_factory=_Index)
    holder_results: dict[_HolderKey, tuple[_Level | None, tuple[_HolderKey, ...]]] = field(default_factory=dict)
    holder_dependents: dict[_HolderKey, set[_HolderKey]] = field(default_factory=dict)
    holder_watch: _HolderWatch = field(default_factory=_HolderWatch)
    holder_asked: _Index[_HolderKey] = field(default_factory=_Index)
    holders: GlobalObjectHolders = _NO_HOLDERS
    member_names: _Index[str] = field(default_factory=_Index)
    hand_over_held: _Index[Binding] = field(default_factory=_Index)
    held_always: set[Node] = field(default_factory=set)
    storing: set[Node] = field(default_factory=set)
    copying: set[Node] = field(default_factory=set)
    copies: tuple[AnnexBCopy, ...] = ()
    arguments_units: set[Node] = field(default_factory=set)
    texting: set[Node] = field(default_factory=set)
    text_sites: TextSites = field(default_factory=lambda: _NO_TEXT_SITES)
    arguments_users: _Index[Node] = field(default_factory=_Index)
    receivers: dict[Node, tuple[Binding | None, tuple[Binding | None, ...] | None]] = field(default_factory=dict)
    owning: dict[Binding, set[Node]] = field(default_factory=dict)
    facts: _FactParts = field(default_factory=_FactParts)
    handed: _HandedReferences = field(default_factory=_HandedReferences)
    copied: _CopyReads = field(default_factory=_CopyReads)


@dataclass(eq=False)
class _UpdateState:
    """
    What one update of a semantic model found changed (`SemanticModel._look_up_references`), which
    the steps of `SemanticModel._build_def_use` read: the units whose pieces were built again or
    dropped (*gone*) with those pieces, the units built again or new (*built*), the units that stand
    elsewhere among the others than they did (*reordered*), the units whose record is due, the units
    whose pieces were dropped and not built again (*dropped*), the bindings the update declared
    again or whose record it changed (*touched*), the names the scope of the script came to bind or
    stopped binding (*root_names*) and the units whose member accesses on the global object name one
    of them (*named_again*), the names given what may be the global object whose holding it is
    judged again, the names that came to hold it or stopped holding it, and whether the names
    deleted off it are found again; and how many of the bindings the build holds are published, and
    up to which stage (`SemanticModel._publish`). Where the update follows edits made after the
    epoch *since*, *resolved_again* holds the nodes of the units whose record was due that stand at
    or above a reference reaching another binding than before, or reaching it another way
    (`SemanticModel._note_resolved_again`); a model built from scratch has no epoch. *refiled* holds
    the facts of the program filed in place whose sites changed
    (`SemanticModel._file_reflective_sites`). *moved* holds, for each binding, the units whose
    record of its references changed in a group kept per unit (`note_moved`), and *rejudged* the
    bindings whose references judged as a whole changed. *declared_noted* says whether the names the
    program declares were kept with the key assumptions (`SemanticModel._note_the_declared_names`).
    """
    gone: list[Node] = field(default_factory=list)
    pieces_gone: list[Piece] = field(default_factory=list)
    built: list[Node] = field(default_factory=list)
    reordered: list[Node] = field(default_factory=list)
    due: set[Node] = field(default_factory=set)
    dropped: list[Node] = field(default_factory=list)
    since: int | None = None
    touched: set[Binding] = field(default_factory=set)
    resolved_again: set[Node] = field(default_factory=set)
    refiled: set[ProgramFact] = field(default_factory=set)
    moved: dict[Binding, set[Node]] = field(default_factory=dict)
    rejudged: set[Binding] = field(default_factory=set)
    root_names: frozenset[str] = frozenset()
    named_again: set[Node] = field(default_factory=set)
    holders_due: set[_HolderKey] = field(default_factory=set)
    holders_unasked: set[_HolderKey] = field(default_factory=set)
    holders_flipped: frozenset[_HolderKey] = frozenset()
    deletes_changed: bool = False
    published: int = 0
    stage: int = -1
    declared_noted: bool = False

    def note_moved(self, moving: Mapping[Binding, Collection[Node]]) -> None:
        """
        Note, for each binding of *moving*, the units a merge of a group kept per unit
        (`_ReferenceGroup.merge`) moved the references of, where the update follows edits.
        """
        if self.since is None:
            return
        moved = self.moved
        for binding, units in moving.items():
            moved.setdefault(binding, set()).update(units)


class _UpdateSettled(NamedTuple):
    """
    What an update of a semantic model found changed besides its pieces, scopes and bindings
    (`SemanticModel._settle_update`): the units whose references it recorded again without building
    them, the facts of the program filed in place whose sites changed, for each binding the units
    whose record of its references changed in a group kept per unit, and the bindings whose
    references judged as a whole changed.
    """
    relooked: frozenset[Node]
    refiled: frozenset[ProgramFact]
    moved: Mapping[Binding, frozenset[Node]]
    rejudged: frozenset[Binding]


class _HandOver(NamedTuple):
    """
    What a site where the global object may be handed on does with it
    (`SemanticModel._hand_over_at`): a reference handing it to a call that may read a property of
    it (*observed*), the reference with the name `Object` and the key of a listing of its keys
    (*listing*), a reference whose names it enumerates or tests under a key no text spells
    (*seen*), or a script binding whose name it tests and the reference it tests it on (*spelled*).
    A site that does none of these gives none.
    """
    observed: ReferenceNode | None = None
    listing: tuple[JsIdentifier | JsThisExpression, JsIdentifier, str] | None = None
    seen: JsIdentifier | JsThisExpression | None = None
    spelled: tuple[Binding, JsIdentifier | JsThisExpression] | None = None


class ShownCall(NamedTuple):
    """
    A call of a function the text shows (`SemanticModel._calls_shown`): the call or `new` that runs
    it, and the arguments the function receives there, `None` where the text does not write them
    out, as for `f.apply(t, list)`.
    """
    node: JsCallExpression | JsNewExpression
    arguments: Sequence[Node] | None


def _invocation(read: Node) -> tuple[ShownCall, bool] | None:
    """
    The call that invokes the value read at *read*, with the arguments it hands that value, and
    whether it goes through the `call` or `apply` of the value: a call or `new` with the read as
    its callee passes its own arguments; a call of the read's `call` passes those after the
    receiver, and one of its `apply` the elements of an array written in place without holes, none
    where it has no second argument, and arguments not written out otherwise. `None` where the
    read is not invoked in one of these ways.
    """
    direct = call_of(read)
    if direct is not None:
        return ShownCall(direct, direct.arguments), False
    method = enclosing_member_access(read)
    if method is None:
        return None
    call = call_of(method)
    if not isinstance(call, JsCallExpression) or not key_is(method, _CALL_OR_APPLY, NO_IS_STRICTER):
        return None
    arguments = call.arguments
    if arguments and isinstance(strip_parens(arguments[0]), JsSpreadElement):
        return ShownCall(call, None), True
    if key_is(method, _CALL, NO_IS_STRICTER):
        return ShownCall(call, arguments[1:]), True
    if len(arguments) < 2:
        return ShownCall(call, []), True
    listed = strip_parens(arguments[1])
    if not isinstance(listed, JsArrayExpression):
        return ShownCall(call, None), True
    elements = [element for element in listed.elements if element is not None]
    if len(elements) < len(listed.elements):
        return ShownCall(call, None), True
    return ShownCall(call, elements), True


def _extended_by(read: Node) -> JsClassDeclaration | JsClassExpression | None:
    """
    The class whose `extends` clause is the read *read*, or `None`.
    """
    cls = enclosing_operator(read)
    if isinstance(cls, (JsClassDeclaration, JsClassExpression)) and strip_parens(cls.super_class) is read:
        return cls
    return None


def _super_calls(cls: JsClassDeclaration | JsClassExpression) -> list[JsCallExpression] | None:
    """
    The `super` calls in the constructor of the class *cls*, or `None` when the class has no
    constructor of its own: the one the language gives it passes every argument on.
    """
    for member in cls.body.body if cls.body is not None else ():
        if not isinstance(member, JsMethodDefinition) or member.value is None:
            continue
        if member.kind is not JsMethodKind.CONSTRUCTOR:
            continue
        calls: list[JsCallExpression] = []
        for node in walk_receiver_scope(member.value):
            if not isinstance(node, JsCallExpression):
                continue
            callee = strip_parens(node.callee)
            if isinstance(callee, JsIdentifier) and callee.name == 'super':
                calls.append(node)
        return calls
    return None


def _constructed_without_its_name(cls: JsClassDeclaration | JsClassExpression) -> bool:
    """
    Whether the class *cls* may be constructed without a read of its name: a decorator receives
    it, or a static member reads `this`, which is the class there.
    """
    if cls.decorators:
        return True
    for member in cls.body.body if cls.body is not None else ():
        if isinstance(member, (JsMethodDefinition, JsPropertyDefinition)) and member.decorators:
            return True
        if isinstance(member, JsStaticBlock):
            receiver = member
        elif isinstance(member, JsMethodDefinition) and member.is_static:
            receiver = member.value
        elif isinstance(member, JsPropertyDefinition) and member.is_static:
            receiver = member
        else:
            continue
        if receiver is None:
            continue
        for node in receiver.walk():
            if isinstance(node, JsThisExpression) and receiver_owner(node) is receiver:
                return True
    return False


class _ShownCalls(NamedTuple):
    """
    The answer of `SemanticModel._calls_shown`: the calls of a function the text shows, whether no
    call can come another way, and whether a class extends the function or the class it constructs
    under one of the names that hold it, whose static code reads its properties through `super`.
    """
    calls: list[ShownCall]
    complete: bool
    extended: bool


class _Way(NamedTuple):
    """
    A name `SemanticModel._calls_shown` follows to a function or class: its binding, the nodes
    through which it may reach what it is called through, and what it has to hold alone for those
    to be every way there, `None` where whatever else it holds changes nothing: the own name of a
    function or class expression, and the name of a table, which is reached through its reads
    alone. Of a table, *unkeyed* are the nodes that select under a key only the run knows, which
    may name what the table inherits rather than one of its own entries, and *table* is set: a node
    that reads the name alone gives the table, not what it holds.
    """
    binding: Binding
    nodes: Sequence[Node]
    alone: Node | None
    unkeyed: frozenset[Node] = frozenset()
    table: bool = False


def _passed_at(call: ShownCall, position: int) -> tuple[Node | None, bool]:
    """
    The argument *call* passes at *position*, `None` when it passes none there, and whether the
    arguments are not written out or a spread at or before the position hides which argument that
    is.
    """
    arguments = call.arguments
    if arguments is None:
        return None, True
    if any(isinstance(strip_parens(argument), JsSpreadElement) for argument in arguments[:position + 1]):
        return None, True
    if position < len(arguments):
        return strip_parens(arguments[position]), False
    return None, False


def has_mapped_arguments(fn: Node, *, strict: bool) -> bool:
    """
    Whether *fn* observes an `arguments` object whose elements alias its parameters. Aliasing holds for
    a regular or generator function, in sloppy mode, with a simple parameter list: writing a parameter
    then writes `arguments[i]`, and writing `arguments[i]` writes the parameter. Strict mode gives an
    independent copy, and so does any default, rest or destructuring parameter; an arrow has no
    `arguments` of its own at all.

    *strict* is the mode *fn*'s body runs in and is supplied by the caller rather than derived here,
    because a payload being examined out of place has no tree above it to derive it from, and because
    module code is strict for a reason no node records.

    The parameter list must also be non-empty (`aliases_arguments`): a simple list (§15.1.3,
    `refinery.lib.scripts.js.strict.has_simple_parameters`) may be empty, but with no parameters
    there is nothing for an element to alias.
    """
    if not isinstance(fn, (JsFunctionExpression, JsFunctionDeclaration)):
        return False
    return aliases_arguments(fn.params, strict=strict) and references_own_arguments(fn)


def aliases_arguments(params: Sequence[Node | None], *, strict: bool) -> bool:
    """
    Whether the parameter list *params* gives a regular function an `arguments` object whose
    elements alias the parameters: in sloppy code, a list of plain names with one name at least.
    """
    return not strict and bool(params) and all(isinstance(param, JsIdentifier) for param in params)


def observes_arguments_aliasing(fn: Node) -> bool:
    """
    Whether *fn* can tell an `arguments` object whose elements alias its parameters from one whose
    elements do not: it reads its own `arguments`, or holds a direct `eval`, which can.
    """
    if references_own_arguments(fn):
        return True
    return any(is_direct_eval_call(node) for node in walk_receiver_scope(fn))


def arguments_aliasing_changes(
    fn: Node,
    before: Sequence[Node | None],
    after: Sequence[Node | None],
    *,
    strict: bool,
) -> bool:
    """
    Whether *fn* can tell the parameter list *after* from *before* by its `arguments` object: one of
    them makes its elements alias the parameters and the other does not (`aliases_arguments`), and
    *fn* can tell (`observes_arguments_aliasing`).
    """
    if aliases_arguments(before, strict=strict) == aliases_arguments(after, strict=strict):
        return False
    return observes_arguments_aliasing(fn)


def is_global_object_base(node: Node | None) -> bool:
    """
    Whether *node*, written as the base of a member access, denotes the global object - so that a
    property named on it is a global, and a property named on it at run time could be any global.

    Only the spelling is read. Parentheses around the base are looked through, because they change
    what a base is written as and nothing about what it denotes: `(window).eval` obtains the same
    intrinsic `window.eval` does, and a reader that saw the two differently would refuse a fold for
    one of them and not the other.

    Whether the name is bound to something else is a separate question, and the two callers want
    opposite answers to it, which is why it is not asked here.
    `SemanticModel.global_alias_member_name` asks it, because a reference it records has to be a
    reference to the global it names, and a local `window` names an ordinary object.
    `_is_reflective_member` deliberately does not: a surface it reports where there is none only
    refuses a fold, and one it misses removes code that runs.
    """
    base = strip_parens(node) if node is not None else None
    if base is None:
        return False
    if isinstance(base, JsThisExpression):
        return is_the_this_of_a_script(base)
    return isinstance(base, JsIdentifier) and base.name in GLOBAL_OBJECT_ALIASES


def may_be_global_object_base(node: Node | None) -> bool:
    """
    Whether *node*, written as the base of a member access, may denote the global object once the
    program runs. `is_global_object_base` widened by the receiver a call supplies: a function called
    with no receiver is given `undefined`, and sloppy code replaces that with the global object
    before the body runs, so a `this` in such a body reads the same properties the top level does.

    Which calls reach a body is not decided here, and every `this` is admitted rather than only the
    ones a bare call can reach. The two directions cost different things: admitting a receiver that
    is some other object keeps a declaration a reader may never reach, while missing one removes a
    declaration the program still reads.

    The readers that decide a *rewrite* keep the narrow question. `_is_reflective_member` does
    because a `this` reaches every method of every object in a file, and reporting a surface for one
    freezes every removal in it; `timer_callee_name` because it names a callee it will act on.
    """
    base = strip_parens(node) if node is not None else None
    if isinstance(base, JsThisExpression):
        return True
    return is_global_object_base(base)


class _PatternExposure(NamedTuple):
    """
    What reflective intrinsics an object destructuring pattern could bind, decided from the
    pattern alone: the precise names it reads under a statically known key (`eval`/`Function`,
    whether a plain key `{eval}`, a renamed key `{eval: e}`, or a string-literal computed key
    `{['eval']: e}`), whether any key is one only the runtime resolves (`{[k]: e}`), and whether a
    rest element (`{...r}`) captures whatever else the source holds. The caller supplies the
    separate check that the source may be the global object; only then do these say a reflective
    intrinsic is exposed.
    """
    named: tuple[str, ...]
    dynamic_key: bool
    rest: bool


def _pattern_reflective_exposure(pattern: JsObjectPattern) -> _PatternExposure:
    """
    Classify an object pattern's reflective exposure. A property is read three ways: a precise
    reflective-intrinsic key contributes its name, a runtime-resolved computed key sets
    `dynamic_key`, and a rest element sets `rest`. A truncated-source error node among the
    properties is neither a property nor a rest element and is skipped, not treated as a rest that
    captures everything.
    """
    named: list[str] = []
    dynamic_key = False
    rest = False
    for prop in pattern.properties:
        if isinstance(prop, JsRestElement):
            rest = True
        elif isinstance(prop, JsProperty):
            name = key_text(prop)
            if name is None:
                dynamic_key = True
            elif key_may_be(prop, REFLECTIVE_INTRINSICS):
                named.append(name)
    return _PatternExposure(tuple(named), dynamic_key, rest)


def _last_positions(params: list[Binding | None]) -> list[Binding | None]:
    """
    *params* with every position a repeated parameter name occupies but the final one blanked out. A
    repeated name declares one binding, and only its last occurrence is the one an `arguments`
    element is mapped onto (§10.2.11), so every earlier position of a repeated name aliases nothing.
    """
    result = list(params)
    seen: set[int] = set()
    for index in reversed(range(len(result))):
        binding = result[index]
        if binding is None:
            continue
        if id(binding) in seen:
            result[index] = None
        seen.add(id(binding))
    return result


_DELETE_OPERATOR = frozenset({'delete'})

#: The binding kinds a plain store never refuses: every one of them is a mutable binding that
#: exists before any code of its scope runs.
_BINDINGS_A_STORE_CANNOT_REFUSE = frozenset({
    BindingKind.VAR,
    BindingKind.FUNCTION,
    BindingKind.PARAM,
    BindingKind.CATCH,
})


def is_delete_operand(node: Node) -> bool:
    """
    Whether *node* stands as the operand of a `delete`. `reference_role` answers `Role.READWRITE`
    for such a reference as it does for a compound assignment, because both keep the name live as a
    read; only the assignment puts a value under the name.
    """
    return _is_unary_operand(enclosing_operator(node), node, _DELETE_OPERATOR)


def _displaces_arguments(
    binding: Binding,
    fn: JsFunctionExpression | JsFunctionDeclaration | JsScript,
) -> bool:
    """
    Whether the name `arguments` inside *fn* denotes something other than the mapped object *fn* is
    given, either because no such object is ever created or because a value is put in its place.

    §10.2.11 creates no object at all where the name is a parameter of *fn*, or where the body
    declares it lexically (`let arguments;`) or as a function of its own: each of those puts the
    name in a list the creation is conditioned on, and the name then denotes whatever that
    declaration binds. An assignment over the name and a `var` that initializes it are the other
    case — the object is created and then replaced by a value whose elements alias no parameter.

    Three shapes displace nothing. A `var arguments;` with no initializer redeclares a name the
    function already has, and a `var` never overwrites a value already bound to its name, so the
    object and its aliasing are what they were; refusing it would stop recording the reads that keep
    a write to a parameter alive, and that write would then be dropped as dead. A `delete` of the
    name stores nothing — the binding is not configurable, so the operator evaluates to `false` and
    leaves the object where it was. And a function expression's own name is bound in an environment
    the object's own shadows, so `var f = function arguments(a) { return arguments[0]; }` still
    reads the mapped object; that site is skipped here because the scope model records the two names
    as one binding.

    The declarator distinction lives here because a declarator with an initializer is recorded as a
    declaration and not as a write, so asking for writes alone would let `var arguments = [7]` through.
    """
    if any(not is_delete_operand(write) for write in binding.writes):
        return True
    for site in binding.declarations:
        if not isinstance(fn, JsScript) and site is fn.id:
            continue
        declarator = site.parent
        if not isinstance(declarator, JsVariableDeclarator) or declarator.id is not site:
            return True
        if declarator.init is not None:
            return True
        declaration = declarator.parent
        if not isinstance(declaration, JsVariableDeclaration):
            return True
        if declaration.kind is not JsVarKind.VAR:
            return True
        if isinstance(declaration.parent, (JsForInStatement, JsForOfStatement)):
            return True
    return False


def own_arguments_binding(model: SemanticModel, fn: Node) -> Binding | None:
    """
    The binding the name `arguments` resolves to inside *fn*'s body when that is the arguments
    object the call to *fn* is given, or `None` where it is anything else. An arrow reads the
    object belonging to a function around it, which this call cannot supply — a lookup from its
    body would find that one. A name a parameter, a lexical declaration, an initialized `var`, a
    catch parameter or an assignment displaced denotes something whose elements alias nothing,
    which `_displaces_arguments` decides. A binding of kind `FUNC_NAME` is admitted alongside
    `ARGUMENTS` because a function expression whose own name is `arguments` binds that name in
    an environment the object's own shadows, so the body still reads the object.
    """
    if not isinstance(fn, (JsFunctionExpression, JsFunctionDeclaration)):
        return None
    scope = model.function_scope(fn)
    if scope is None:
        return None
    own = model.lookup('arguments', scope)
    if own is None or own.kind not in (BindingKind.ARGUMENTS, BindingKind.FUNC_NAME):
        return None
    if _displaces_arguments(own, fn):
        return None
    return own


def arguments_reads_only_elements(binding: Binding) -> bool:
    """
    Whether every reference to *binding* — an `arguments` object — reads it only element-wise:
    the receiver of a member access that is not a write target, with a computed key or the
    `length` key. Any other position hands the object to code the text alone does not read —
    a call argument, a second name, a spread, a coercion, a bare truth test — or writes through
    it, so a caller modelling the object from the call's argument values alone cannot answer
    for what the program does there. A reference from a nested arrow is included, because it
    reads this object and not one of the arrow's own.
    """
    for reference in [
        *binding.reads, *binding.writes, *binding.dynamic_refs, *binding.indefinite_writes,
    ]:
        member = enclosing_member_access(reference)
        if member is None:
            return False
        if is_member_write_target(member):
            return False
        if not member.computed and not key_may_be(member, _LENGTH):
            return False
    return True


def arguments_callee_is_its_function(model: SemanticModel, fn: Node, read: JsIdentifier) -> bool:
    """
    Whether `arguments.callee` read through the name *read* in the code of the regular function
    *fn* answers *fn* itself: the name reads the object a call of *fn* is given
    (`own_arguments_binding`), *fn* never runs as strict code, where the read throws, nor has a
    parameter list that is not simple, where it throws as well (`SemanticModel.may_run_as_strict`,
    `refinery.lib.scripts.js.strict.has_simple_parameters`), and nothing may replace what the object
    holds under `callee`: every reference to the object is the base of a member read under `callee`,
    `length` or an index, which is no call, so no code runs with the object as its receiver, no
    store, `delete` or install goes through it, no direct `eval` stands in the code of *fn*, and no
    declaration of the name `arguments` there, which a block function would copy over it.
    """
    if not isinstance(fn, (JsFunctionExpression, JsFunctionDeclaration)):
        return False
    own = own_arguments_binding(model, fn)
    if own is None or model.resolve(read) is not own:
        return False
    if model.may_run_as_strict(fn) or not has_simple_parameters(fn):
        return False
    for reference in [*own.reads, *own.writes, *own.dynamic_refs, *own.indefinite_writes]:
        member = enclosing_member_access(reference)
        if member is None or is_member_write_target(member) or is_invocation_target(member):
            return False
        if (key := key_text(member)) is None:
            return False
        if not key_is(member, _CALLEE_OR_LENGTH, model.assumed_keys) and canonical_array_index(key) is None:
            return False
    for node in walk_receiver_scope(fn):
        if is_direct_eval_call(node):
            return False
        if isinstance(node, JsIdentifier) and node.name == 'arguments' and not model.is_reference(node):
            return False
    return True


def call_supplies_an_arguments_object(model: SemanticModel, fn: Node) -> bool:
    """
    Whether a call to *fn* may be handed the arguments object the name `arguments` denotes in its
    body, modelled from the argument values the call passes: the binding is the object
    (`own_arguments_binding`), every reference reads it element-wise
    (`arguments_reads_only_elements`), and — where sloppy mode links the elements to the
    parameters, so a written parameter is a value read back off the object — no parameter is
    written anywhere its name resolves to it. Sloppy mode links them only for a simple parameter
    list (`refinery.lib.scripts.js.strict.has_simple_parameters`); a list with a default, a rest
    element or a pattern gets an object that holds the arguments the call passed, whatever the
    body writes. This is the admission every consumer shares: the interpreter binds the name
    exactly under it, and a fold asking which names a call supplies counts `arguments` only under
    it. A write to a parameter inside a nested function counts, because the binding it writes is
    this function's parameter and not the nested one's own.
    """
    if not isinstance(fn, FUNCTION_NODES):
        return False
    own = own_arguments_binding(model, fn)
    if own is None:
        return False
    if not arguments_reads_only_elements(own):
        return False
    if strict_at(fn) or not has_simple_parameters(fn):
        return True
    for param in fn.params:
        binding = model.binding_of(param) if isinstance(param, JsIdentifier) else None
        if binding is None or binding.writes or binding.indefinite_writes:
            return False
    return True


def forwarded_operands(node: Node) -> tuple[Node | None, ...] | None:
    """
    The operands whose value *node* may evaluate to, where *node* is a form that hands the value of
    an operand on unchanged: the expression in parentheses, either operand of `&&`, `||` and `??`,
    either branch of a conditional, the last expression of a sequence, and the right side of an
    assignment. `None` where *node* is no such form. The walks that ask which value an expression
    may have ask this: down from a value (`object_leaves`,
    `refinery.lib.scripts.js.analysis.intrinsics.denoting_leaves`) and up from an operand
    (`call_whose_argument_may_be`).
    """
    if isinstance(node, JsParenthesizedExpression):
        return (node.expression,)
    if isinstance(node, JsLogicalExpression):
        return (node.left, node.right)
    if isinstance(node, JsConditionalExpression):
        return (node.consequent, node.alternate)
    if isinstance(node, JsSequenceExpression):
        return (node.expressions[-1],) if node.expressions else ()
    if isinstance(node, JsAssignmentExpression):
        return (node.right,)
    return None


class _Below(NamedTuple):
    """
    The mark a walk through the forms that hand a value on leaves on its stack below the operands
    of *assignment*: once the walk takes it, what it found from the index *start* on is what it
    found below the assignment (`object_leaves`,
    `refinery.lib.scripts.js.analysis.intrinsics.denoting_leaves`,
    `refinery.lib.scripts.js.analysis.intrinsics.value_sources`).
    """
    assignment: JsAssignmentExpression
    start: int


def object_leaves(node: Node | None, known: dict[Node, tuple[Node, ...]] | None = None) -> list[Node]:
    """
    Every node that may give *node* its value, looking through the forms that hand the value of an
    operand on (`forwarded_operands`), in source order, but for the left operand of `&&`: that one
    is the value only where it is falsy, which the global object is not, so where the value is the
    global object, it comes from one of the others. A node of no such form is its own leaf, a member
    access included. Every reading of whether a value may be the global object asks its test of
    each leaf, so that `(c ? map : globalThis)[k]--` is a store that may replace any global.

    Where *known* is given, the leaves of every assignment the walk passes are kept in it and taken
    from it: the stores of `a = b = c = globalThis` each ask for the leaves of the value they store,
    and with *known* shared between them, each assignment is walked once.
    """
    leaves: list[Node] = []
    pending: list[Node | None | _Below] = [node]
    while pending:
        cursor = pending.pop()
        if isinstance(cursor, _Below):
            if known is not None:
                known[cursor.assignment] = tuple(leaves[cursor.start:])
            continue
        if cursor is None:
            continue
        if known is not None and isinstance(cursor, JsAssignmentExpression):
            if (found := known.get(cursor)) is not None:
                leaves.extend(found)
                continue
            pending.append(_Below(cursor, len(leaves)))
        if (operands := forwarded_operands(cursor)) is None:
            leaves.append(cursor)
            continue
        if isinstance(cursor, JsLogicalExpression) and cursor.operator == '&&':
            operands = operands[1:]
        pending.extend(reversed(operands))
    return leaves


class LeafKind(enum.Enum):
    """
    What a node that may give a value its value (`object_leaves`) is, as far as handing the global
    object on goes, as its text tells: a name (*NAME*), a `this` (*THIS*), a property read under a
    key that may spell the object off what may be the object, as `window.self` is (*READ_OFF*), or
    a call of a name or of a function written in place (`function_a_call_runs`), whose value is
    what the function it runs returns (*CALL*). Every pre-filter of the units and every reading of
    the model classify a leaf by this one rule (`object_leaf_kind`).
    """
    NAME = 'name'
    THIS = 'this'
    READ_OFF = 'read_off'
    CALL = 'call'


def object_leaf_kind(leaf: Node) -> LeafKind | None:
    """
    The kind of the leaf *leaf* (`LeafKind`), or `None` where it hands no global object on.
    """
    if isinstance(leaf, JsIdentifier):
        return LeafKind.NAME
    if isinstance(leaf, JsThisExpression):
        return LeafKind.THIS
    if isinstance(leaf, JsMemberExpression):
        if key_may_be(leaf, GLOBAL_OBJECT_ALIASES) and any(
            object_leaf_kind(inner) is not None for inner in object_leaves(leaf.object)
        ):
            return LeafKind.READ_OFF
        return None
    if isinstance(leaf, JsCallExpression) and function_a_call_runs(leaf) is not None:
        return LeafKind.CALL
    return None


def function_a_call_runs(call: JsCallExpression) -> JsIdentifier | JsFunctionNode | None:
    """
    The name or the function written in place whose function *call* runs, as its text tells: the
    callee, also as the last of a sequence, as `(0, f)()` calls it, the function whose `call` or
    `apply` the callee reads, as `f.call(o)` does, the function a callee binds
    (`function_bound_by`), and the function `Reflect.apply` is handed first; `None` for any other
    call, such as one of a method, whose function is a property of an object. A name `Reflect` is
    read as the built-in, which only admits a call more.
    """
    callee = strip_parens(call.callee)
    if _reads_reflect_apply(callee):
        callee = strip_parens(call.arguments[0]) if call.arguments else None
    elif (bound := function_bound_by(callee)) is not None:
        callee = bound
    elif isinstance(callee, JsMemberExpression) and key_is(callee, _CALL_OR_APPLY, NO_IS_STRICTER):
        callee = strip_parens(callee.object)
    elif isinstance(callee, JsSequenceExpression) and callee.expressions:
        callee = strip_parens(callee.expressions[-1])
    if isinstance(callee, (JsIdentifier, JsFunctionExpression, JsArrowFunctionExpression)):
        return callee
    return None


def function_bound_by(value: Node | None) -> JsIdentifier | JsFunctionNode | None:
    """
    The name or the function written in place whose `bind` the call *value* is, as `f.bind(o)` is,
    whose calls run that function; `None` for any other node.
    """
    if not isinstance(value, JsCallExpression):
        return None
    callee = strip_parens(value.callee)
    if not isinstance(callee, JsMemberExpression) or not key_is(callee, _BIND, NO_IS_STRICTER):
        return None
    bound = strip_parens(callee.object)
    if isinstance(bound, (JsIdentifier, JsFunctionExpression, JsArrowFunctionExpression)):
        return bound
    return None


def _reads_reflect_apply(callee: Node | None) -> bool:
    """
    Whether *callee* reads `apply` off the name `Reflect`.
    """
    return (
        isinstance(callee, JsMemberExpression)
        and isinstance(base := strip_parens(callee.object), JsIdentifier)
        and base.name == 'Reflect'
        and key_is(callee, _APPLY, NO_IS_STRICTER)
    )


def may_be_spelled_as_the_global_object(node: Node | None) -> bool:
    """
    Whether an object *node* may evaluate to (`object_leaves`) is spelled as the global object
    (`is_global_object_base`).
    """
    return any(is_global_object_base(leaf) for leaf in object_leaves(node))


def _is_global_alias_access(node: Node) -> bool:
    """
    Whether *node*, a reference a binding carries, is a member access through the global object,
    which is the one kind of access that reaches a binding no lexical name of its own is written
    for. A binding carries a member access for one other reason: an element of a mapped `arguments`
    object reaches a parameter of the one function that holds it, and that access is spelled on the
    name (`SemanticModel._record_arguments_alias_references`). Every other one is recorded because
    its base may be the global object (`SemanticModel._member_uses_in`), a name the file gives the
    object and the forms that hand a value on included, and is not judged a second time by its
    spelling alone: `g.x = 1` after `var g = globalThis` writes `x` as `globalThis.x = 1` does.
    """
    if not isinstance(node, JsMemberExpression):
        return False
    base = strip_parens(node.object)
    return not isinstance(base, JsIdentifier) or base.name != 'arguments'


def enclosing_member_access(node: Node) -> JsMemberExpression | None:
    """
    The member access *node* is the receiver of, looking through any parentheses written around it,
    or `None` where *node* is used as something other than a receiver. `(arguments)[0]` reaches its
    element exactly as `arguments[0]` does, so a receiver is recognized through a grouping the way
    every other operand in this module is — through the one climb `enclosing_operator` performs.
    """
    parent = enclosing_operator(node)
    if isinstance(parent, JsMemberExpression) and strip_parens(parent.object) is node:
        return parent
    return None


def _enclosing_call(node: Node) -> JsCallExpression | JsNewExpression | None:
    """
    The call or `new` *node* is written as an argument of, looking through parentheses, or `None`
    when it is not an argument. This is the call whose body may observe what *node* denotes:
    evaluating the call hands it to a body this walk does not read. The callee position is not an
    argument: a call on the global object reaches the object as a receiver, which is the question
    `may_be_global_object_base` answers, and a call *of* it throws.
    """
    governor = enclosing_operator(node)
    if not isinstance(governor, (JsCallExpression, JsNewExpression)):
        return None
    if any(strip_parens(argument) is node for argument in governor.arguments):
        return governor
    return None


def call_whose_argument_may_be(node: Node) -> JsCallExpression | JsNewExpression | None:
    """
    The call or `new` an argument of which may evaluate to *node*, or `None`. The walk climbs from
    *node* through the forms that hand the value of an operand on (`forwarded_operands`) and answers
    the call whose argument the climb ends in. This is `_enclosing_call` widened by those forms,
    asked where a callee the object reaches wrapped in one still receives it: `f((t(), globalThis))`
    hands `f` the object as surely as `f(globalThis)` does, which the direct reading refuses.
    """
    cursor: Node = node
    parent = cursor.parent
    while parent is not None:
        if isinstance(parent, (JsCallExpression, JsNewExpression)):
            if any(argument is cursor for argument in parent.arguments):
                return parent
            return None
        operands = forwarded_operands(parent)
        if operands is None or not any(operand is cursor for operand in operands):
            return None
        cursor = parent
        parent = cursor.parent
    return None


_PRESENCE_TESTS = frozenset({
    'hasOwnProperty',
    'propertyIsEnumerable',
})
"""
The methods that ask their receiver whether it carries a property under the key they are given.
"""


def presence_test(node: Node | Region) -> tuple[Node, Node] | None:
    """
    The object and the key *node* asks whether that object carries a property under, or `None`
    where it asks none: the `in` test `k in o`, and a call of a method that may ask its receiver
    (`_PRESENCE_TESTS`, `key_may_be`), as `o.hasOwnProperty(k)` does and `o[m](k)` may. Only the
    spelling is read: a method the program replaced may ask nothing, and taking it for a test then
    only keeps a property watched.
    """
    if isinstance(node, JsBinaryExpression):
        if node.operator != 'in' or node.left is None or node.right is None:
            return None
        return node.right, node.left
    if not isinstance(node, JsCallExpression) or not node.arguments:
        return None
    callee = strip_parens(node.callee)
    if (
        not isinstance(callee, JsMemberExpression)
        or callee.object is None
        or not key_may_be(callee, _PRESENCE_TESTS)
    ):
        return None
    return callee.object, node.arguments[0]


def _names_an_object_may_be(node: Node | None) -> Iterator[JsIdentifier | JsThisExpression]:
    """
    The identifiers and `this` expressions among the nodes *node* may evaluate to through the
    value-preserving forms a fold collapses
    (`refinery.lib.scripts.js.analysis.intrinsics.denoting_leaves`). A member access within *node*
    holds none of them: its value is a property read, which the model reads no further than
    `SemanticModel.may_name_a_global` does, so a use of what it holds is a question about another
    object. *node* itself may be the receiver of one around it, as `this` is in
    `this.hasOwnProperty(k)`, and is still the object asked about.
    """
    from refinery.lib.scripts.js.analysis.intrinsics import denoting_leaves
    whole = strip_parens(node)
    for leaf in denoting_leaves(node):
        if not isinstance(leaf, (JsIdentifier, JsThisExpression)):
            continue
        if leaf is whole or enclosing_member_access(leaf) is None:
            yield leaf


_KEY_LISTINGS = frozenset({
    'getOwnPropertyNames',
    'getOwnPropertySymbols',
    'keys',
})
"""
The functions of `Object` that answer which keys an object owns and nothing else: no body of the
program runs, no value of a property is read, and the object is not kept.
"""

_STRING_KEY_LISTINGS = _KEY_LISTINGS - frozenset({'getOwnPropertySymbols'})
"""
The listings of `_KEY_LISTINGS` whose result names the string-keyed properties of the object, which
a `var`, a function declaration and an implicit global of the top scope are. A symbol-keyed
listing names no binding of the model, so it records nothing.
"""


def _sole_returned_function(function: Node) -> JsFunctionNode | None:
    """
    The single function literal *function* returns to its caller, or `None` when it returns none or
    more than one. Only a `return` in *function*'s own receiver scope is one of its returns, so a
    `return` inside a function it defines is not counted; `walk_receiver_scope` draws that boundary.
    This is the shape a self-defending wrapper's factory takes — a zero-argument IIFE whose one
    `return` yields the `function(a, b)` that a guard site calls.
    """
    returned: list[JsFunctionNode] = []
    for node in walk_receiver_scope(function):
        if not isinstance(node, JsReturnStatement) or node.argument is None:
            continue
        value = strip_parens(node.argument)
        if isinstance(value, FUNCTION_NODES):
            returned.append(value)
    return returned[0] if len(returned) == 1 else None


_HANDED_OBJECT_OBSERVATION_DEPTH = 4
"""
How far `SemanticModel.global_object_argument_is_observed` follows a handed object through nested
calls — a callee that hands its receiver on with `apply`, whose target hands it on again — before
it gives up and takes the object for observed. The obfuscator's self-defending wrapper is one hop
deep; the bound is what keeps a chain of mutual hand-offs from recurring forever.
"""


def _observes_identity_alone(governor: Node | None, operand: Node) -> bool:
    """
    Whether the construct governing a bare reference to a mapped `arguments` object observes only
    what the object is, never what it holds or where it goes: the operand of `typeof`, `void` or
    `!`, and the test of a branch, a loop or a conditional expression, take the object to a type
    name or a truth value without reading an element, writing one, or letting the object itself
    flow anywhere. `for-in` is here and `for-of` is not, because enumeration reads the key set,
    which a write to a parameter never changes — §10.2.11 keys the mapping by the call's arity —
    while iteration reads the elements.

    A statement that is the reference and nothing else is the plainest of them: it reads the
    binding and discards what it read, which is what `void` spells with a keyword in front. A
    statement value is unobservable in a function body, and a mapped `arguments` object is only
    ever named inside one, so nothing downstream can pick the object up from there.
    """
    if isinstance(governor, JsUnaryExpression):
        return _is_unary_operand(governor, operand, _IDENTITY_OPERATORS)
    if isinstance(governor, _TESTED_FORMS):
        return strip_parens(governor.test) is operand
    if isinstance(governor, JsForInStatement):
        return strip_parens(governor.right) is operand
    if isinstance(governor, JsExpressionStatement):
        return strip_parens(governor.expression) is operand
    return False


def _reads_every_element_alone(governor: Node | None, operand: Node) -> bool:
    """
    Whether the construct governing a bare reference to a mapped `arguments` object reads the
    elements out of it and does nothing else: a spread copies the values and a synchronous `for-of`
    walks them, and both leave the object behind — the values escape, the object does not, and a
    value cannot write the parameter it was read from. Both walks go through the object's own
    `@@iterator`, which holds the values intrinsic from the moment of creation and can only be
    replaced through a member write that `_record_arguments_alias_references` already takes as an
    indefinite write of every parameter, so a program that could turn the walk into a write has
    refused every fold before this answer is consulted.

    `for await` is not one of them, and being one keyword away from a walk that is makes it worth
    saying why: asynchronous iteration asks for `@@asyncIterator` first, which §10.2.11 gives the
    object none of, so the lookup leaves the object and reaches `Object.prototype` — and whatever
    stands there is then called with the object as `this`. Node prints `10` rather than `3` for
    `f(2)` where `f` is `async function f(a) { for await (const v of arguments) {} return a + 1; }`
    and `Object.prototype[Symbol.asyncIterator]` writes `this[0]`, which is a parameter written
    through a walk this answer would have called incapable of writing one.
    """
    if isinstance(governor, JsSpreadElement):
        return strip_parens(governor.argument) is operand
    if isinstance(governor, JsForOfStatement) and not governor.is_await:
        return strip_parens(governor.right) is operand
    return False


def _aliased_parameter_positions(member: JsMemberExpression, count: int) -> range | None:
    """
    The parameter positions a member access on a mapped `arguments` object names, out of *count*
    parameters, or `None` where it names none of them because the key is not statically known. A key
    that is the canonical spelling of an index in range designates that one parameter; a key that is
    statically known and is not — `length`, `callee`, an index past the end of the list — designates
    the empty range, an element being the only thing that aliases anything.

    Naming and reaching are separate answers, which is why an unknown key is `None` rather than the
    whole range. Every position is in reach of such an access, but no position is *named* by it, and a
    caller that recorded the access's own role against each would turn one indefinite write into a
    definite write of every parameter.

    The key is read as `element_positions` reads it.
    """
    positions = element_positions(member)
    if positions is None or positions.stop <= count:
        return positions
    return range(0)


def element_positions(member: JsMemberExpression) -> range | None:
    """
    The element positions the member access *member* names, or `None` where its key is not
    statically known. A key that is the canonical spelling of an index designates that one
    element; a key that is statically known and is not, such as `length` or `callee`, designates
    the empty range.

    The key is read through `canonical_array_index` rather than through `int`, which accepts the
    non-ASCII digits a property key may spell.
    """
    key = key_text(member)
    if key is None:
        return None
    index = canonical_array_index(key)
    if index is None or index < 0:
        return range(0)
    return range(index, index + 1)


def _names_an_index(member: JsMemberExpression) -> bool:
    """
    Whether the key of *member* certainly names an array index.
    """
    positions = element_positions(member)
    return positions is not None and len(positions) > 0


def _is_a_named_global_object_base(node: Node | None) -> bool:
    """
    Whether *node* denotes the global object by one of the names written for it, which is
    `is_global_object_base` without the positional reading of `this`. Only `timer_callee_name`
    reads it, and its docstring says why. Asked of the one reading rather than spelled a second
    time, so that what counts as a named base is decided in one place.
    """
    base = strip_parens(node) if node is not None else None
    return not isinstance(base, JsThisExpression) and is_global_object_base(base)


def _constructor_builds_no_code(node: Node | None) -> bool:
    """
    Whether `constructor`, read off the value *node* denotes, is certainly no constructor that
    builds code from text: *node* evaluates to a primitive
    (`refinery.lib.scripts.js.keys.evaluates_to_a_primitive`), whose constructor is `String`,
    `Number`, `BigInt` or `Boolean` or whose read of `constructor` throws, or it is an array or a
    regular expression literal, or an object literal without a key that may be `constructor` or
    `__proto__`, whose constructor is `Object`. Any other value may be a function or inherit from
    one (`({__proto__: f}).constructor` is `Function`), and the `constructor` of a function is
    `Function` or the constructor of async or generator functions, each of which builds a function
    from the text it is handed.
    """
    if evaluates_to_a_primitive(node):
        return True
    node = strip_parens(node)
    if isinstance(node, (JsArrayExpression, JsRegExpLiteral)):
        return True
    if not isinstance(node, JsObjectExpression):
        return False
    return all(
        isinstance(member, JsProperty) and not key_may_be(member, _PROTOTYPE_YIELDING_KEYS)
        for member in node.properties
    )


METHODS_RUNNING_A_FUNCTION = frozenset({
    'apply',
    'bind',
    'call',
})
"""
The methods every function inherits that call it, or hand out a function that calls it.
"""


def _builds_code_on_the_spot(member: JsMemberExpression) -> bool:
    """
    Whether the value *member* reads may build code from text where it is read, off a value whose
    `constructor` may do so (`_constructor_builds_no_code`): a tagged template, which hands it the
    text of its strings, or a call, a `new`, or a call of its `call` or `apply` that may hand it an
    argument (`_invocation`), since a constructor of functions handed none builds an empty one; and
    a read of a method that runs it (`METHODS_RUNNING_A_FUNCTION`) in any other way, a key not
    statically known staying conservative. `f().constructor.constructor(code)`,
    `f().constructor.constructor.call(null, code)` and `[].filter.constructor(code)` build a
    function from *code* there; `this.constructor()` builds none.
    """
    if _constructor_builds_no_code(member.object):
        return False
    operator = enclosing_operator(member)
    if isinstance(operator, JsTaggedTemplateExpression) and strip_parens(operator.tag) is member:
        return True
    if (invoked := _invocation(member)) is not None:
        handed = invoked[0].arguments
        return handed is None or bool(handed)
    method = enclosing_member_access(member)
    return method is not None and key_may_be(method, METHODS_RUNNING_A_FUNCTION)


def _is_reflective_member(
    member: JsMemberExpression,
    assumptions: KeyAssumptions,
    trusted: frozenset[str],
) -> bool:
    """
    Whether a member access is a reflective surface — one through which code obtains the
    `eval`/`Function` intrinsic or reads an unknown global by a runtime-computed name. A
    statically named property is a surface exactly when the name is a reflective intrinsic:
    `window.eval`, `g['Function']`, and the same under any unrecognized base, since the base may
    alias the global object. A computed access with a non-literal key is a surface when its base
    is a global-object alias (`window[expr]`), through which any global can be *read* at runtime,
    or may be one through the forms that hand a value on (`may_be_spelled_as_the_global_object`);
    the one form that names no global is a plain write (`window[expr] = x`, the one position where
    the access is written without its prior value being read — `is_simple_assignment_target`),
    which stores a property and consults nothing, and is counted by
    `SemanticModel.has_opaque_global_write` instead. On any other base a computed access
    designates a property of one specific object and is not a surface.

    A `constructor` key is one more spelling of the read: what it hands out is a constructor — off
    a function value, the `Function` intrinsic itself — which compiles strings the way the named
    intrinsic does. It counts where its yield flows onward (`_prototype_surface_flows_onward`), and
    where it may build code from text where it is read, called with an argument directly or
    through `call` or `apply`, or read for `bind`, off a value whose constructor may build code
    (`_builds_code_on_the_spot`); one feeding a further read of an ordinary key, such as
    `.constructor.name`, or a write through its prototype, as `[].constructor.prototype.x = 1`, is
    left uncounted: neither hands the constructor to code. A key in *trusted*, which the model
    takes for no surface (`SemanticModel.trust_eval`), counts for none.
    """
    if (
        key_text(member) is None
        and member.computed
        and may_be_spelled_as_the_global_object(member.object)
        and not is_simple_assignment_target(member)
    ):
        return True
    if code_key(member, REFLECTIVE_INTRINSICS - trusted, assumptions) is not None:
        return True
    return (
        'constructor' not in trusted
        and key_may_be(member, _CONSTRUCTOR)
        and (_prototype_surface_flows_onward(member) or _builds_code_on_the_spot(member))
        and code_key(member, _CONSTRUCTOR, assumptions) is not None
    )


def is_direct_eval_call(node: Node) -> bool:
    """
    Whether *node* is a direct `eval` call — a call whose callee, once parentheses are stripped, is
    the bare identifier `eval`. Parentheses are transparent to the reference, so `(eval)(...)` is a
    direct eval exactly as `eval(...)`; a callee that instead only yields the function as a value —
    the comma sequence `(0, eval)(...)` that strips to a sequence expression, or a member
    `o.eval(...)` — is indirect, runs in the global scope, and is excluded. Direct eval is the one
    reflective surface that runs in the caller's own scope and can therefore name its locals; the
    excluded indirect forms name only globals, and `has_reflection_surface` accounts for them
    whole-program.
    """
    if not isinstance(node, JsCallExpression):
        return False
    callee = strip_parens(node.callee)
    return isinstance(callee, JsIdentifier) and callee.name == 'eval'


def timer_callee_name(callee: Node | None, assumptions: KeyAssumptions) -> str | None:
    """
    The timer/`execScript` function *callee* names, or `None` when it is not one. A bare identifier
    names the timer directly (`setTimeout(...)`); a member access on a global-object alias
    (`window.setTimeout(...)`, `globalThis['setInterval'](...)`) names the same global timer through
    the global object. Parentheses are transparent to the reference. Any other base designates a
    property of one specific object and is not the global timer. The base is not shadow-checked — a
    local `window` yielding a match only over-reports a reflection surface, the safe direction for the
    whole-program detector this feeds.

    A `this` is not read as the global object here even where it stands for one, which is the one
    place the two readings of a base part company. Over-reporting is safe for a surface and this
    detector accepts it, but a `this` reaches every method of every object in the file, so reading
    one as the global object would report a surface for `this.setTimeout(f)` on any receiver at all
    - and a surface freezes every removal in the file it is found in.

    A form handing on the value of an operand (`forwarded_operands`, `_stored_values`) names a
    timer one of its operands names, as `(0, setTimeout)` and `(s = setTimeout)` do. Any other name,
    and such a form, reads as a timer an earlier round of the deobfuscation call found it may be
    (`refinery.lib.scripts.js.keys.KnownKeys.names_at`), as the first of them by name where it may
    be more than one, and otherwise as none, which *assumptions* records and checks where it is the
    callee of a call (`refinery.lib.scripts.js.keys.KeyAssumptions.check_callee`):
    `var s = setTimeout` makes `s('code', 0)` a timer.
    """
    callee = strip_parens(callee)
    if callee is None:
        return None
    if isinstance(callee, JsMemberExpression):
        if _is_a_named_global_object_base(callee.object):
            return code_key(callee, STRING_EVAL_NAMES, assumptions)
        return None
    if isinstance(callee, JsIdentifier) and callee.name in STRING_EVAL_NAMES:
        return callee.name
    if isinstance(callee, JsAssignmentExpression):
        operands = _stored_values(callee)
    else:
        operands = forwarded_operands(callee)
    if operands is not None:
        for operand in operands:
            if (name := timer_callee_name(operand, assumptions)) is not None:
                return name
    elif not isinstance(callee, JsIdentifier):
        return None
    if known := assumptions.known.names_at(callee) & STRING_EVAL_NAMES:
        return min(known)
    if (call := call_of(callee)) is not None:
        assumptions.check_callee(callee, call, STRING_EVAL_NAMES, _timers_spelled)
    return None


def _timers_spelled(callee: Node) -> frozenset[str]:
    """
    The timer the callee *callee* names as it is written (`timer_callee_name`), if any.
    """
    name = timer_callee_name(callee, UNHELD)
    return frozenset() if name is None else frozenset((name,))


def _is_string_timer(call: JsCallExpression, assumptions: KeyAssumptions) -> bool:
    """
    Whether *call* is a timer/`execScript` invocation whose first argument is not a function literal,
    so it may evaluate a string of code. The callee may name the timer directly (`setTimeout(...)`) or
    through a global-object alias (`window.setTimeout(...)`), both of which reach the same evaluating
    global, or be a name an earlier round found holding one (see `timer_callee_name`).
    """
    if not call.arguments or isinstance(call.arguments[0], (JsFunctionExpression, JsArrowFunctionExpression)):
        return False
    return timer_callee_name(call.callee, assumptions) is not None


class TextSite(NamedTuple):
    """
    A site running code the trusting model reads from texts the program spells
    (`SemanticModel._trusted_code_at`): its *node*; whether the code runs where the site stands
    (*runs_here*), as a direct `eval` and a function built and called on the spot do, rather than
    whenever a function built there or a timer runs it; and whether it is a direct `eval`
    (*direct*), whose code runs in the scope of its function.
    """
    node: Node
    runs_here: bool
    direct: bool


@dataclass(frozen=True)
class TextSites:
    """
    The sites running code the trusting model reads from texts the program spells, in source order:
    for each name those texts spell, the sites spelling it (*named*); and the sites with a text the
    parser does not read whole (*unread*), whose code may name anything.
    """
    named: Mapping[str, tuple[TextSite, ...]]
    unread: tuple[TextSite, ...]

    @classmethod
    def of(cls, sites: Iterable[tuple[TextSite, frozenset[str] | None]]) -> TextSites:
        """
        The record of *sites*, each a site with the names its texts spell, `None` where the parser
        does not read them whole.
        """
        named: dict[str, list[TextSite]] = {}
        unread: list[TextSite] = []
        for site, names in sites:
            if names is None:
                unread.append(site)
                continue
            for name in names:
                named.setdefault(name, []).append(site)
        return cls(MappingProxyType({name: tuple(spelling) for name, spelling in named.items()}), tuple(unread))


_NO_TEXT_SITES = TextSites(MappingProxyType({}), ())

_MOST_BUILT_FUNCTIONS = 16
"""
The most combinations of the choices of its texts a construction is read under where more than one
of them has a choice; one with more is read as a text the parser does not read whole. One with a
choice in a single text, as a helper handed a body by each of its calls is, is read under each
choice, up to `_MOST_CHOICES_OF_ONE_TEXT`: their number grows with the program, and only
combinations grow faster.
"""

_MOST_CHOICES_OF_ONE_TEXT = 1 << 10
"""
The most choices a construction with a choice in a single text is read under (`_MOST_BUILT_FUNCTIONS`).
"""


def _never(index: int, texts: ArgumentTexts) -> frozenset[str]:
    return frozenset()


_STORING_WHOLE = frozenset({'='}) | LOGICAL_ASSIGNMENT_OPERATORS
"""
The operators of an assignment that stores its right side whole where it stores, as `=` does and a
logical assignment does where it assigns at all.
"""


def _stored_values(assignment: JsAssignmentExpression) -> tuple[Node | None, ...]:
    """
    The operands whose value the assignment *assignment* may evaluate to and hand on whole: its
    right side for `=`, either side for a logical assignment, and none for a compound one, whose
    value no operand spells.
    """
    if assignment.operator == '=':
        return (assignment.right,)
    if assignment.operator in LOGICAL_ASSIGNMENT_OPERATORS:
        return (assignment.left, assignment.right)
    return ()


GivenTexts = tuple[int, tuple[str, ...]]
"""
The texts given for the argument at an index of a call that runs code, read in place of what the
argument reads as (`_read_program`, `_read_built_function`).
"""


def _texts_read_differently(
    assumptions: KeyAssumptions,
    declared_now: Callable[[], frozenset[str]],
    read_again: Callable[[GivenTexts], CodeReading | None],
    index: int,
    texts: ArgumentTexts,
) -> frozenset[str]:
    """
    The texts *texts* the argument at *index* of a site may give, which the trusting model read as
    no text (`refinery.lib.scripts.js.keys.KeyAssumptions.check_text`), where the code the site
    runs, read again with them (*read_again*), is read otherwise than code it has no text of: the
    parser does not read it whole, it reaches beyond the names it spells (`_read_source`,
    `_read_built_function`), or it names a binding the program declared where an argument was read
    so (`refinery.lib.scripts.js.keys.KeyAssumptions.declared`) or declares now (*declared_now*);
    none otherwise. Code naming nothing the program declares and reaching nothing beyond its names,
    as code reading only built-ins does, was read rightly as inert. A text a name holds that the
    site does not read whole as the code it runs is data, and is left out.
    """
    held = tuple(text for text in texts.held if read_again((index, (text,))) is not None)
    if not (chosen := (*texts.spelled, *held)):
        return frozenset()
    reading = read_again((index, chosen))
    if (
        reading is None
        or reading.escapes
        or not reading.names.isdisjoint(assumptions.declared)
        or not reading.names.isdisjoint(declared_now())
    ):
        return frozenset(chosen)
    return frozenset()


def _call_through_a_comma(node: Node) -> JsCallExpression | JsNewExpression | None:
    """
    The call or `new` *node* is the callee of (`call_of`), or the one whose callee is a comma
    expression handing *node* on after literals, as `(0, Function)('return 1')` calls `Function`.
    """
    if (call := call_of(node)) is not None:
        return call
    sequence = node.parent
    if not isinstance(sequence, JsSequenceExpression) or sequence.expressions[-1] is not node:
        return None
    if not all(isinstance(e, (JsNumericLiteral, JsStringLiteral)) for e in sequence.expressions[:-1]):
        return None
    return call_of(sequence)


def _joined(readings: Iterable[CodeReading]) -> CodeReading:
    """
    What code that may be any of the programs *readings* describe spells.
    """
    names: set[str] = set()
    leaves_code = False
    escapes = False
    for reading in readings:
        names.update(reading.names)
        leaves_code = leaves_code or reading.leaves_code
        escapes = escapes or reading.escapes
    return CodeReading(frozenset(names), leaves_code, escapes)


_held_reaches: HeldBySource[bool] = HeldBySource()


def _reaches_beyond_its_names(source: str, function: bool, environment: HostEnvironment) -> bool:
    """
    Whether the code the source *source* is (`refinery.lib.scripts.js.analysis.texts.read_code`)
    may do more than read and write the names it spells, as a semantic model of its own reads it
    under the trusting model in *environment*: it may touch an intrinsic a fold trusts or holds a
    reflective surface of its own (`refinery.lib.scripts.js.analysis.summaries.intrinsics_pristine`),
    installs what a read of a global name may run
    (`refinery.lib.scripts.js.analysis.summaries.global_installs`), binds or writes a global some
    host the environment covers has (`HostEnvironment.has_a_global`), as `escape = f` replaces the
    `escape` a fold trusts, or its write scan finds a key of a watched built-in written, a watched
    built-in written under a key it cannot bound, or a write through a value no name leads to
    (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites`).
    A site running such code may replace a built-in a fold trusts, so it is opaque. A built-in the
    code hands back or hands to a function of the file is not: the trusting model accepts what the
    program does with a value code from a text gives it, and the code of the file is scanned where
    it stands.
    """
    held, found = _held_reaches.get(source, (function, environment))
    if held:
        return bool(found)
    from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
    from refinery.lib.scripts.js.analysis.intrinsics import written_parts
    from refinery.lib.scripts.js.analysis.summaries import global_installs, intrinsics_pristine
    with apart():
        model = build_semantic_model(JsParser(from_code_units(source)).parse(), environment, trust_eval=True)
        parts = written_parts(model).values()
        found = (
            not intrinsics_pristine(model)
            or not global_installs(model).pristine
            or any(environment.has_a_global(name) for name in model.root_scope.bindings)
            or any(_writes_a_watched_key(part) for part in parts)
        )
    _held_reaches.put(source, (function, environment), found)
    return found


def _writes_a_watched_key(part: WrittenPart) -> bool:
    """
    Whether the code of the unit *part* scans writes a key of a watched built-in, under a key the
    scan names or one it cannot bound (a name it records as written with unbounded keys), or writes
    through a value no name leads to. A binding is no write here, since a part holds no binding,
    and neither is a watched name handed on, whose keys the part leaves unbounded without recording
    the name written: code from a text that hands a built-in back is accepted.
    """
    for name, keys in part.keys.items():
        if keys or keys is None and name in part.names:
            return True
    return part.ownerless != NO_KEY or part.ownerless_unbounded


def _read_source(source: str, function: bool, environment: HostEnvironment) -> CodeReading | None:
    """
    What the code the source *source* is spells (`refinery.lib.scripts.js.analysis.texts.read_code`),
    marked as escaping where it reaches beyond its names (`_reaches_beyond_its_names`).
    """
    if (reading := read_code(source, function)) is None:
        return None
    if not reading.escapes and _reaches_beyond_its_names(source, function, environment):
        return reading._replace(escapes=True)
    return reading


_PAST_A_LOOKUP = frozenset({'arguments', 'caller', 'super'})
"""
The names through which code reaches what no lookup of a name it spells finds: the `arguments` of
the function it runs in, which hold its parameters; the `caller` of a function, which is the
function calling it; and `super`, which reads the prototype of the object holding a method and
stores on its receiver.
"""

_RUNNERS_HANDED_ON = STRING_EVAL_NAMES | frozenset({'require'})
"""
The host functions running code from a text that code built from a text may hand to the file.
What the file itself stores them under is followed: a name holding a timer from one round of the
deobfuscation to the next (`timer_callee_name`), a name holding `require` to its calls
(`SemanticModel._loads_code_from_outside`). What a text stores is not.
"""

_held_suspected_reaches: HeldBySource[bool] = HeldBySource()


def suspected_code_reaches_past_its_names(source: str, function: bool, environment: HostEnvironment) -> bool:
    """
    Whether the code the source *source* is may reach more than what the names it spells name, as
    the suspecting model reads it, where *function* says so the source of a function a constructor
    builds (`refinery.lib.scripts.js.analysis.texts.built_function_source`): where the parser does
    not read it whole or it may reach the global object
    (`refinery.lib.scripts.js.analysis.texts.read_code`), the value it hands back counted; where it
    spells `this` or `new.target`, which stand for what the code around it is given, a name in
    `_PAST_A_LOOKUP`, or one in `_RUNNERS_HANDED_ON`; and where a semantic model of its own built
    in *environment* under the suspecting model finds a reflective surface in it, through which it
    may build code naming others.
    """
    held, found = _held_suspected_reaches.get(source, (function, environment))
    if held:
        return bool(found)
    found = True
    if (reading := read_code(source, function, nested=True)) is not None and not reading.escapes:
        parsed = JsParser(from_code_units(source)).parse()
        if reading.names.isdisjoint(_PAST_A_LOOKUP | _RUNNERS_HANDED_ON) and not any(
            isinstance(node, (JsThisExpression, JsMetaProperty)) for node in parsed.walk()
        ):
            from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
            with apart():
                model = build_semantic_model(parsed, environment, trust_eval=False)
                found = model.has_reflection_surface() or model.spells_caller()
    _held_suspected_reaches.put(source, (function, environment), found)
    return found


def _read_built_function(
    call: JsCallExpression | JsNewExpression,
    kinds: Sequence[str],
    assumptions: KeyAssumptions,
    environment: HostEnvironment,
    matters: TextMatters,
    given: GivenTexts | None = None,
) -> CodeReading | None:
    """
    What the function a constructor of one of *kinds* builds from the texts *call* hands it spells,
    the last the body and the others the parameters, as the language builds it
    (`refinery.lib.scripts.js.analysis.texts.built_function_source`), under every choice of their
    texts (`refinery.lib.scripts.js.keys.call_code_texts`), or of the texts *given* for one of
    them, read in *environment* (`_read_source`) under the first of *kinds* the parser reads it
    under: a body that reads as more than one kind reads alike under each, but for a `yield` or an
    `await` the other kinds do not read. A text without one is read as an empty one, as code the
    trusting model takes for inert, and checked by *assumptions* for texts *matters* says code is
    read differently for. `None` where a choice builds a function the parser reads under none of
    *kinds*, where more than one text has a choice and they combine in more ways than
    `_MOST_BUILT_FUNCTIONS`, or where one has more choices than `_MOST_CHOICES_OF_ONE_TEXT`.
    """
    choices = [_texts_at(call, index, assumptions, matters, given) or ('',) for index in range(len(call.arguments))]
    varying = [len(texts) for texts in choices if len(texts) > 1]
    if len(varying) > 1 and math.prod(varying) > _MOST_BUILT_FUNCTIONS:
        return None
    if any(count > _MOST_CHOICES_OF_ONE_TEXT for count in varying):
        return None
    readings: list[CodeReading] = []
    for *parameters, body in itertools.product(*choices):
        for kind in kinds:
            if (reading := read_code(built_function_source(parameters, body, kind), True)) is not None:
                break
        else:
            return None
        source = built_function_source(parameters, body, kind)
        if not reading.escapes and _reaches_beyond_its_names(source, True, environment):
            reading = reading._replace(escapes=True)
        readings.append(reading)
    return _joined(readings)


def _texts_at(
    call: Node,
    index: int,
    assumptions: KeyAssumptions,
    matters: TextMatters,
    given: GivenTexts | None,
) -> tuple[str, ...]:
    """
    The texts the argument at *index* of *call*, a call that runs code, may be
    (`refinery.lib.scripts.js.keys.call_code_texts`), or those *given* for it.
    """
    if given is not None and given[0] == index:
        return given[1]
    return call_code_texts(call, index, assumptions, matters)


def _read_program(
    call: JsCallExpression,
    assumptions: KeyAssumptions,
    environment: HostEnvironment,
    matters: TextMatters,
    given: GivenTexts | None = None,
) -> CodeReading | None:
    """
    What the program the text *call*, a call of `eval` or of a timer, hands on first spells, under
    every choice of the text (`refinery.lib.scripts.js.keys.call_code_texts`) or of the texts
    *given* for it, read in *environment* (`_read_source`), `None` where the parser does not read
    one of them whole. An argument without a text is checked by *assumptions* for texts *matters*
    says code is read differently for.
    """
    readings: list[CodeReading] = []
    for text in _texts_at(call, 0, assumptions, matters, given):
        if (reading := _read_source(text, False, environment)) is None:
            return None
        readings.append(reading)
    return _joined(readings)


def _filed(sites: dict[Node, list[Node]]) -> Mapping[Node, tuple[Node, ...]]:
    """
    The sites the build filed under each node, as the read-only map a reader gets.
    """
    return MappingProxyType({node: tuple(filed) for node, filed in sites.items()})


def _filed_sites(
    filed: Mapping[Node, tuple[Node, ...]],
    stored: dict[Node, list[Node]],
    function: Node,
    matches: Callable[[Node], bool],
) -> Sequence[Node]:
    """
    The sites within *function* that *matches* recognizes, as the build filed them (*filed*) for a
    scope that owns variables, or found once and kept in *stored* for any other node.
    """
    sites = filed.get(function)
    if sites is not None:
        return sites
    found = stored.get(function)
    if found is None:
        found = stored[function] = [node for node in function.walk() if matches(node)]
    return found


def names_an_entrypoint(entrypoints: tuple[str, ...], name: str) -> bool:
    """
    Whether *name* matches one of the wildcard patterns *entrypoints*, by which an analyst declares
    the names of the functions a host calls by name
    (`refinery.lib.scripts.js.options.DeobfuscationOptions`).
    """
    return any(fnmatchcase(name, pattern) for pattern in entrypoints)


@dataclass(frozen=True)
class ModelOptions:
    """
    What a semantic model is built under besides its tree, as
    `refinery.lib.scripts.js.analysis.assembly.build_semantic_model` takes it; a model cache keeps
    one model per value (`refinery.lib.scripts.js.analysis.cache.ModelCache.model_options`). The
    keys earlier rounds of the deobfuscation call revealed (*known_keys*) are among them: a model
    built knowing other keys answers otherwise.
    """
    environment: HostEnvironment = HostEnvironment.universal
    trust_eval: bool = False
    file_kind: FileKind = FileKind.script
    exports_read_outside: bool = True
    entrypoints: tuple[str, ...] = ()
    known_keys: KnownKeys = NO_KNOWN_KEYS


class GlobalInstalls(NamedTuple):
    """
    What a program installs that a read or a store of a global name may run: *pristine* says that
    it installs nothing, and *keys* are the names it installs under, `None` where they cannot be
    bounded.
    """
    pristine: bool
    keys: frozenset[str] | None


ANY_INSTALL = GlobalInstalls(False, None)
"""
What a program installs where the names it installs under cannot be bounded.
"""


@dataclass(frozen=True)
class ProgramFacts:
    """
    The facts of the program that the answers about reflection, writes to the global object,
    dispatch, constructors and loads of code read (`SemanticModel._record_program_facts`), each
    combined from what the units give it, the lists in source order:

    - *reflection_surfaces*: the opaque reflective surfaces
      (`SemanticModel.opaque_reflection_sites`), with the reads of a name as global code among them
      that the published state of the name may exempt;
    - *read_as_global_code*: those reads, each with the name it reads
      (`SemanticModel._reads_a_wrapper_name_as_global_code`);
    - *with_statement*: whether a `with` statement stands anywhere;
    - *import_declaration*: whether a static import declaration stands anywhere;
    - *imports_code*: whether the host loads code the text does not hold before the body runs
      (`SemanticModel.imports_code`);
    - *opaque_global_writes*: the stores on the global object under a key only the runtime resolves;
    - *dispatch_surface*: whether text reaches the prototype surface a dispatch walks;
    - *spells_caller*: whether the program may read the `caller` of a function;
    - *spells_arguments*: whether the program may read the `arguments` of a function;
    - *constructors_escape*: whether a constructor may escape;
    - *constructs_unseen*: whether the program constructs a function without naming it;
    - *code_loads*: the calls by which `require` may load code the text does not hold;
    - *declares_only_functions*: whether the top level holds function declarations and nothing else;
    - *trusted_roots_written*: whether the code writes a trusted built-in by its name
      (`SemanticModel.writes_a_trusted_root`);
    - *installs*: what the code installs (`SemanticModel.installs_in_code`);
    - *global_keys_read*: the keys under which the code reads the global object
      (`SemanticModel.global_keys_read`).
    """
    reflection_surfaces: tuple[Node, ...]
    read_as_global_code: tuple[tuple[JsIdentifier, str], ...]
    with_statement: bool
    import_declaration: bool
    imports_code: bool
    opaque_global_writes: tuple[JsMemberExpression, ...]
    dispatch_surface: bool
    spells_caller: bool
    spells_arguments: bool
    constructors_escape: bool
    constructs_unseen: bool
    code_loads: tuple[Node, ...]
    declares_only_functions: bool
    trusted_roots_written: bool
    installs: GlobalInstalls
    global_keys_read: frozenset[str]


@dataclass(frozen=True)
class ProgramLayers:
    """
    The facts of a semantic model that read the whole program rather than one part of it, each the
    result of one step of the build. A step replaces the record with one that holds its result.
    *direct_eval_sites* and *unread_source_sites* hold, for the node of every scope that owns
    variables, the direct `eval` calls and the unread spans of source text below it.
    *trusted_text_sites* holds the sites running code the trusting model reads from texts the
    program spells (`SemanticModel.trusted_text_sites`), filed with those. *facts* is `None` until
    the build has found them. *global_object_holders* and *global_object_wide_holders* hold what
    holds the global object under the held and under the wide reading (`GlobalObjectHolders`),
    two facts, so that an answer reading one is not asked again where only the other changed.
    """
    annex_b_copies: tuple[AnnexBCopy, ...] = ()
    global_object_holders: frozenset[Binding] = frozenset()
    global_object_wide_holders: frozenset[_HolderKey] = frozenset()
    observed_hand_over: bool = False
    deleted_host_globals: frozenset[str] = frozenset()
    direct_eval_sites: Mapping[Node, tuple[Node, ...]] = field(default_factory=lambda: _filed({}))
    unread_source_sites: Mapping[Node, tuple[Node, ...]] = field(default_factory=lambda: _filed({}))
    module_may_be_reentered: bool = False
    trusted_text_sites: TextSites = field(default_factory=lambda: _NO_TEXT_SITES)
    facts: ProgramFacts | None = None


@read_path(ReadKind.STANDING, subject='node')
def strict_at(node: Node) -> bool:
    """
    Whether the code at *node* runs in strict mode
    (`refinery.lib.scripts.js.strict.strict_mode_at`), asked as what the code around *node* is: the
    model builds a unit again wherever the strictness around it changed, so the unit holding *node*
    covers the answer.
    """
    return strict_mode_at(node)


@read_path(ReadKind.VALUES, subject='binding')
def declared_once(binding: Binding) -> Node | None:
    """
    The one name declaring *binding* where a `var`, `let` or `const` declares it once, which
    declares no other binding, or `None`.
    """
    if binding.kind in (BindingKind.VAR, BindingKind.LET, BindingKind.CONST) and len(binding.declarations) == 1:
        return binding.declarations[0]
    return None


@read_path(ReadKind.STANDING, subject='node')
def outside_every_function(node: Node) -> bool:
    """
    Whether the code at *node* stands outside every function, static block and field initializer:
    the unit holding it (`refinery.lib.scripts.js.analysis.units.MODEL_UNITS`) is a statement at the
    top of the program or the program itself, which the climb to that unit finds without reading
    past it. Asked as what the code around *node* is: a function made or removed around it builds
    the unit holding *node* again.
    """
    unit = covering_unit(MODEL_UNITS, node)
    return not isinstance(unit, (*FUNCTION_NODES, JsStaticBlock, JsPropertyDefinition))


_FOLLOWED = (
    ReadKind.VALUES,
    ReadKind.RESOLUTION,
    ReadKind.REFERENCES,
)


def _written_in_a_literal(held: Node) -> bool:
    """
    Whether *held* is written as the value of a property of an object literal.
    """
    entry = enclosing_operator(held)
    return (
        isinstance(entry, JsProperty)
        and isinstance(entry.parent, JsObjectExpression)
        and strip_parens(entry.value) is held
    )


_OPAQUE_SURFACE_FACTS = frozenset({ProgramFact.REFLECTION_SURFACES, ProgramFact.READ_AS_GLOBAL_CODE})
"""
The facts of the program the opaque reflective surfaces are read off
(`SemanticModel.opaque_reflection_sites`).
"""


@dataclass(eq=False)
class StoredAnswers:
    """
    Every answer `SemanticModel` keeps for a question once it was asked, and nothing its build
    records. An answer holds for the references the model had recorded when the question was asked,
    so the model replaces the whole record where it records more: once in the build, before the
    hand-overs of the global object are judged, and when the build ends. A field left at `None`, or
    a key missing from a mapping, is a question not asked yet.
    """
    opaque_surface_sites: NotedAnswers[None, list[Node]] = field(default_factory=NotedAnswers)
    opaque_global_write_sites: list[JsMemberExpression] | None = None
    reached_unnamed: dict[Node, bool] = field(default_factory=dict)
    module_exports_unread: NotedAnswers[None, bool] = field(default_factory=NotedAnswers)
    code_load_sites: list[Node] | None = None
    dynamic_rebind_sites: dict[Binding, list[Node] | None] = field(default_factory=dict)
    code_around_references: dict[Binding, ReadNotes] = field(default_factory=dict)
    code_around_reads: dict[Binding, ReadNotes] = field(default_factory=dict)
    code_around_dynamic_references: dict[Binding, ReadNotes | None] = field(default_factory=dict)
    names_read: set[str] | None = None
    names_dynamic_scopes_create: frozenset[str] | None = None
    values_through_calls: NotedAnswers[tuple[Binding, bool], tuple[list[Node], bool]] = field(default_factory=NotedAnswers)
    shown_calls: NotedAnswers[tuple[Node, bool], _ShownCalls] = field(default_factory=NotedAnswers)
    table_ways: dict[JsObjectExpression, _Way | None] = field(default_factory=dict)
    direct_eval_sites: dict[Node, list[Node]] = field(default_factory=dict)
    unread_source_sites: dict[Node, list[Node]] = field(default_factory=dict)
    timers_held: dict[Binding, frozenset[str]] = field(default_factory=dict)


class SemanticModel:
    """
    The resolved scope/binding/def-use model for one script. Build it with
    `refinery.lib.scripts.js.analysis.assembly.build_semantic_model` and query it through
    `resolve`, `scope_of`, `binding_of`, `references`, `is_shadowed`, `would_capture`, and
    `has_reflection_surface`. A model made here holds nothing yet; the assembler
    (`refinery.lib.scripts.js.analysis.assembly.ModelAssembler`) fills it. What the class annotates
    is the whole state of a model, which is what
    `refinery.lib.scripts.js.analysis.assembly.dump_semantic_model` writes. A model kept across
    edits holds the report of the update that made it what it is (`change`), and keeps the keys its
    answers assumed (`assumed_keys`) across the updates that leave the units holding them alone.
    """

    root: JsScript
    options: ModelOptions
    assumed_keys: KeyAssumptions
    change: ModelChange
    root_scope: Scope
    _pieces: dict[Node, Piece]
    _units: UnitTree
    _top_index: dict[int, int]
    _script: ScriptState
    _layers: ProgramLayers
    _answers: StoredAnswers
    _node_scope: dict[Node, Scope]
    _binding_of: dict[Node, Binding]
    _misdirected: dict[JsIdentifier, Binding | None]
    _found: dict[JsIdentifier, Binding | _Unresolved]
    _leaving: _Units[tuple[Scope | None, str]]
    _filed: dict[Node, tuple[Scope | str | None, ...]]
    _kept: _KeptParts
    _update: _UpdateState
    _growth: Growth
    _recording_def_use: bool
    _built: bool

    def __init__(self, root: JsScript, options: ModelOptions):
        self.root = root
        self.options = options
        self.assumed_keys = KeyAssumptions(options.known_keys)
        self.change = ModelChange()
        self._pieces = {}
        self._top_index = {}
        self._layers = ProgramLayers()
        self._answers = StoredAnswers()
        self._node_scope = {}
        self._binding_of = {}
        self._misdirected = {}
        self._found = {}
        self._leaving = _Units()
        self._filed = {}
        self._kept = _KeptParts()
        self._update = _UpdateState()
        self._recording_def_use = False
        self._built = False

    @property
    def environment(self) -> HostEnvironment:
        """
        The host the model resolves bare global reads against (`ModelOptions`).
        """
        return self.options.environment

    @property
    def pieces(self) -> Mapping[Node, Piece]:
        """
        The piece of every unit of the program
        (`refinery.lib.scripts.js.analysis.units.MODEL_UNITS`): what the model read off the code of
        each, which covers every node of the program but the script itself once, and opens every
        scope but the scope of the script once.
        """
        return MappingProxyType(self._pieces)

    @property
    def trust_eval(self) -> bool:
        """
        Whether the model assumes that code supplied as data is inert (`ModelOptions`).
        """
        return self.options.trust_eval

    @property
    def file_kind(self) -> FileKind:
        """
        What the file the model reads is (`ModelOptions`).
        """
        return self.options.file_kind

    @property
    def exports_read_outside(self) -> bool:
        """
        Whether code that loads the file may read what it exports (`ModelOptions`).
        """
        return self.options.exports_read_outside

    def scope_of(self, node: Node) -> Scope | None:
        """
        The innermost scope that lexically contains *node*, or `None` if the node was not part of the
        script the model was built from.
        """
        return self._node_scope.get(node)

    def knows(self, node: Node) -> bool:
        """
        Whether the model was built over *node*. The model holds every node it maps, so a node made
        after the build is never taken for one it mapped.
        """
        return node in self._node_scope

    def function_scope(self, func: Node) -> Scope | None:
        """
        The scope a function (or the script) introduces for its body: the script's `root_scope`, the
        body block's scope for a function node, the scope of its run for a field whose initializer
        runs at each construction, and `None` when *func* has none of these.
        """
        if isinstance(func, JsScript):
            return self.root_scope
        body = getattr(func, 'body', None)
        if body is not None:
            return self.scope_of(body)
        for part in func.children():
            if evaluated_later(func, part):
                return self.scope_of(part)
        return None

    @read_path(ReadKind.CALLEE, subject='function')
    def arguments_declared_by(self, function: Node) -> Binding | None:
        """
        The binding of the `arguments` object the scope of the parameters of *function* holds, where
        the model made one, which the code of *function* decides.
        """
        scope = self.parameter_scope(function)
        return None if scope is None else scope.bindings.get('arguments')

    def parameter_scope(self, func: Node) -> Scope | None:
        """
        The scope holding *func*'s parameters and the `arguments` object a call gives it, which is
        its body's scope but for a function whose parameter list holds an expression: that one binds
        them in a scope of its own standing between the body and what encloses the function.

        A consumer reading a parameter binding out of a scope's own `bindings` asks for this one.
        `function_scope` answers the body's, which for such a function holds neither.
        """
        scope = self.function_scope(func)
        if scope is None:
            return None
        parent = scope.parent
        if parent is not None and parent.kind is ScopeKind.PARAMS and parent.node is scope.node:
            return parent
        return scope

    def binding_of(self, decl_id: JsIdentifier) -> Binding | None:
        """
        The binding introduced by a binding-site identifier (a declarator id, parameter, function or
        class name, catch parameter, or import local), or `None` if the identifier is not a binding
        site. The name of a function declared in a block introduces the block's binding, which this
        answers; where Annex B copies it, the `var` the copy writes lists the name among its own
        declarations as well (`AnnexBCopy`).
        """
        return self._binding_of.get(decl_id)

    def declarator_store_binding(self, decl_id: JsIdentifier) -> Binding | None:
        """
        The binding the store of the `var` declarator binding *decl_id* lands in. A declarator
        stores through its name as resolved where it stands (§14.3.2.1), which is the `var` it
        declares unless a catch parameter of the name stands between (B.3.5), and that parameter is
        the answer then; where a `with` object may take the store no binding is, and the answer is
        `None`. For any other identifier, the binding it declares, as `binding_of` answers.
        """
        if decl_id in self._misdirected:
            return self._misdirected[decl_id]
        return self._binding_of.get(decl_id)

    def stores_elsewhere(self, decl_id: JsIdentifier) -> bool:
        """
        Whether the store of the `var` declarator binding *decl_id* lands outside the `var` it
        declares (`declarator_store_binding`).
        """
        return decl_id in self._misdirected

    def declared_value(self, binding: Binding | None) -> Node | None:
        """
        The value of the one declaration *binding* has, where that declaration is a `var`
        declarator with a value whose store lands in the binding. A `var` whose one declaration
        stores elsewhere holds nothing of what it spells, and neither does one in the head of a
        `for-in` or `for-of` loop, which stores what the loop iterates over.
        """
        if binding is None or len(binding.declarations) != 1:
            return None
        declaration = binding.declarations[0]
        parent = declaration.parent
        if (
            not isinstance(parent, JsVariableDeclarator)
            or parent.id is not declaration
            or declaration in binding.stored_elsewhere
            or loop_head_assigns(parent)
        ):
            return None
        return parent.init

    def lookup(
        self,
        name: str,
        scope: Scope | None,
        *,
        cross_dynamic: bool = False,
        exclude: Collection[Binding] = (),
    ) -> Binding | None:
        """
        Resolve *name* from *scope* outward through enclosing scopes, stopping at a dynamically-scoped
        region where the name could be injected at runtime. Returns `None` for a free name. With
        *cross_dynamic*, the walk does not stop at a dynamic boundary but continues outward to the binding
        the name would denote if the `with` object lacked the property — the lexical binding a dynamic
        scope could still reach at runtime — which is how a `with`-body reference is attributed to the
        binding it may touch. The default keeps the definite-resolution semantics every other caller
        relies on.

        A binding in *exclude* is passed over as though its scope did not bind the name: the
        simulated post-rewrite resolution an atomic fold admits against, where one edit splices a
        body and deletes the bindings the splice consumes together. What the name denotes without
        them is what the tree after that edit reads.
        """
        while scope is not None:
            binding = scope.bindings.get(name)
            if binding is not None and binding not in exclude:
                return binding
            if scope.is_dynamic and not cross_dynamic:
                return None
            scope = scope.parent
        return None

    @read_path(ReadKind.STANDING)
    def looked_up_from(self, name: str, scope: Scope | None) -> Binding | None:
        """
        The binding *name* resolves to from *scope* outward (`lookup`), asked as a question about
        the code around a node: where the computation in progress notes the code around a node,
        the code of the unit holding each scope the search passes is noted as looked at
        (`refinery.lib.scripts.js.analysis.reads.read_the_code_of`), since an edit there may declare
        the name or stop declaring it.
        """
        if notes_the_code_around():
            cursor = scope
            while cursor is not None:
                read_the_code_of(self.unit_of(cursor.node))
                if name in cursor.bindings or cursor.is_dynamic:
                    break
                cursor = cursor.parent
        return self.lookup(name, scope)

    def is_reference(self, node: JsIdentifier) -> bool:
        """
        Whether *node* is a referencing occurrence of a name: it occupies a use position and is not a
        binding site, so it reads or writes an existing binding rather than declaring one or naming a
        property, key, label, or import/export specifier. The binding-aware companion to the syntactic
        `is_use_position`; `resolve` resolves exactly the identifiers for which this holds.
        """
        return is_use_position(node) and node not in self._binding_of

    @read_path(ReadKind.RESOLUTION)
    def resolve(self, ref: JsIdentifier) -> Binding | None:
        """
        The binding a referencing identifier reads or writes, found by walking outward from its scope.
        Returns `None` when the name is free (an external global the program never assigns), when the
        identifier is not a reference (a property name, key, or label), or when resolution crosses a
        dynamically-scoped region where the name could be injected at runtime.
        """
        if not self.is_reference(ref):
            return None
        return self.lookup(ref.name, self._node_scope.get(ref))

    @read_path(ReadKind.REFERENCES, subject='binding')
    def references(
        self, binding: Binding, *, exclude: Node | None = None,
    ) -> list[ReferenceNode]:
        """
        Every reference (read or write) bound to *binding*, optionally omitting those that lie within
        the subtree of *exclude* (`_outside`). Each is a referencing identifier except where an
        object aliasing the binding stands in for one (see `Binding`).
        """
        nodes = [*binding.reads, *binding.writes]
        if exclude is None:
            return nodes
        return self._outside(nodes, exclude)

    @read_path(ReadKind.REFERENCES, subject='binding')
    def reads_of(self, binding: Binding) -> tuple[ReferenceNode, ...]:
        """
        Every read of *binding* (`Binding.reads`).
        """
        return tuple(binding.reads)

    @read_path(ReadKind.REFERENCES, subject='binding')
    def writes_of(self, binding: Binding) -> tuple[ReferenceNode, ...]:
        """
        Every write of *binding* that names the value it stores (`Binding.writes`).
        """
        return tuple(binding.writes)

    @read_path(ReadKind.VALUES, subject='binding')
    def indefinite_writes_of(self, binding: Binding) -> tuple[ReferenceNode, ...]:
        """
        Every access that writes *binding* where what it stores is decided only at run time
        (`Binding.indefinite_writes`).
        """
        return tuple(binding.indefinite_writes)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def declarations_of(self, binding: Binding) -> tuple[JsIdentifier, ...]:
        """
        Every identifier that declares *binding* (`Binding.declarations`).
        """
        return tuple(binding.declarations)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def declarators_of(self, binding: Binding) -> list[JsVariableDeclarator] | None:
        """
        The variable declarators whose names declare *binding*, or `None` where one of its
        declarations is no such declarator: the code around each declaration is read.
        """
        declarators: list[JsVariableDeclarator] = []
        for site in binding.declarations:
            self.read_around(site)
            if not isinstance(declarator := site.parent, JsVariableDeclarator):
                return None
            declarators.append(declarator)
        return declarators

    def _per_unit_groups(self) -> tuple[_ReferenceGroup, ...]:
        """
        The groups of references kept per unit: those of the identifiers, of the member accesses
        through the global object and of the `arguments` objects.
        """
        kept = self._kept
        return kept.identifier_refs, kept.member_refs, kept.arguments_refs

    def _references_in(self, unit: Node, binding: Binding) -> Iterator[tuple[_UseList, ReferenceNode]]:
        """
        The references of *binding* the code of *unit* records in the groups kept per unit
        (`_per_unit_groups`), each with the list it lands in.
        """
        for group in self._per_unit_groups():
            if (listed := group.of.get(unit, {}).get(binding)) is not None:
                for _, kind, node in _uses_of(listed):
                    yield kind, node

    @read_path(ReadKind.REFERENCES, subject='binding')
    def units_of_the_references_of(self, binding: Binding) -> dict[int, Node]:
        """
        For every reference of *binding* the code of a unit records, that unit, by the identity of
        the reference. A reference judged as a whole, through the global object handed on or a copy
        Annex B makes, has none here.
        """
        found: dict[int, Node] = {}
        for unit in self.units_referencing(binding):
            for _, node in self._references_in(unit, binding):
                found[id(node)] = unit
        return found

    def units_referencing(self, binding: Binding) -> set[Node]:
        """
        The units whose code records references of *binding* in a group kept per unit.
        """
        units: set[Node] = set()
        for group in self._per_unit_groups():
            units.update(group.users.get(binding))
        return units

    def reads_in(self, unit: Node, binding: Binding) -> Iterator[ReferenceNode]:
        """
        The reads of *binding* the code of *unit* records in a group kept per unit.
        """
        for kind, node in self._references_in(unit, binding):
            if kind is _UseList.READS:
                yield node

    def units_recording_anew(self, report: ModelChange) -> dict[Binding, set[Node]]:
        """
        For every binding, the units whose record of its references the update reported by *report*
        changed: those whose record of them moved in a group kept per unit
        (`ModelChange.moved_units`) and those the update built again or made that reference it. A
        reference judged as a whole is in none of them (`ModelChange.rejudged_bindings`).
        """
        units: dict[Binding, set[Node]] = {binding: set(moved) for binding, moved in report.moved_units.items()}
        for unit in (*report.rebuilt_units, *report.new_units):
            if unit in self.pieces:
                for binding in self._bindings_referenced_in(unit):
                    units.setdefault(binding, set()).add(unit)
        return units

    def bindings_referenced_in(self, unit: Node) -> set[Binding]:
        """
        The bindings the code of *unit* references, as the model records them per unit: the code of
        *unit* is read (`refinery.lib.scripts.js.analysis.reads.read_the_code_of`).
        """
        read_the_code_of(unit)
        return self._bindings_referenced_in(unit)

    def _bindings_referenced_in(self, unit: Node) -> set[Binding]:
        """
        The bindings the code of *unit* records references of in a group kept per unit.
        """
        bindings: set[Binding] = set()
        for group in self._per_unit_groups():
            bindings.update(group.of.get(unit, ()))
        return bindings

    def _judged_references(self, binding: Binding) -> Iterator[tuple[_UseList, ReferenceNode]]:
        """
        The references of *binding* judged as a whole: through the global object handed on and of
        the copies Annex B makes, each with the list it lands in.
        """
        kept = self._kept
        for group in (kept.handed, kept.copied):
            if (uses := group.uses_of(binding)) is not None:
                for kind in _UseList:
                    for node in getattr(uses, kind.value):
                        yield kind, node

    def dynamic_reference_may_store(self, ref: JsIdentifier) -> bool:
        """
        Whether the reference *ref* a `with` body resolves at runtime may store into the binding it
        is recorded against: its role is not a plain read, or it is the name of a `var` declarator
        whose store lands where the name resolves (`declarator_store_binding`).
        """
        return ref in self._misdirected or reference_role(ref) is not Role.READ

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def a_dynamic_reference_may_store(self, binding: Binding) -> bool:
        """
        Whether a reference to *binding* a `with` body resolves at runtime may store into it
        (`dynamic_reference_may_store`), which reads the code around each such reference
        (`read_around_the_dynamic_references_of`).
        """
        self.read_around_the_dynamic_references_of(binding)
        return any(self.dynamic_reference_may_store(ref) for ref in binding.dynamic_refs)

    @read_path(ReadKind.WHOLE)
    def names_read_in_the_program(self) -> set[str]:
        """
        The names read anywhere in the program (`names_read_in`), a walk of the whole program,
        found the first time they are asked over the tree as it then stands and kept while the
        model is. A caller that only takes reads away from the tree meanwhile, such as a sweep
        holding this model, is handed names of reads that may be gone, never fewer than are left.
        """
        if (names := self._answers.names_read) is None:
            names = self._answers.names_read = names_read_in(self.root)
        return names

    def names_a_dynamic_scope_may_create(self) -> frozenset[str]:
        """
        The names under which a store in a dynamically scoped region, a `with` body or a pattern
        this model never read, may create a property of the global object: a store into a bare name
        that no binding resolves even past the region (`crosses_dynamic_scope`), which lands on the
        global object where the region holds no binding of the name. The model gives such a name no
        binding (`_create_implicit_globals`), so no reference of it records the store. Empty where
        the program holds neither a `with` statement (`holds_a_with_statement`) nor a span of source
        this model never read (`_unread_source_sites`), which is all a question then reads, and
        otherwise found by a walk of the whole program (`_names_dynamic_scopes_create`).
        """
        if not self.holds_a_with_statement() and not self._unread_source_sites(self.root):
            return frozenset()
        return self._names_dynamic_scopes_create()

    @read_path(ReadKind.WHOLE)
    def _names_dynamic_scopes_create(self) -> frozenset[str]:
        """
        The names `names_a_dynamic_scope_may_create` gives for a program holding a dynamically
        scoped region, found the first time they are asked and kept while the model is.
        """
        if (names := self._answers.names_dynamic_scopes_create) is None:
            names = self._answers.names_dynamic_scopes_create = frozenset(
                node.name for node in self.root.walk()
                if isinstance(node, JsIdentifier)
                and self.is_reference(node)
                and reference_role(node) is not Role.READ
                and crosses_dynamic_scope(scope := self._node_scope.get(node))
                and self.lookup(node.name, scope, cross_dynamic=True) is None
            )
        return names

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def receives_a_copy(self, binding: Binding) -> bool:
        """
        Whether Annex B copies a block binding of a function declared in a block into *binding*
        (`Binding.copies_received`).
        """
        return bool(binding.copies_received)

    @read_path(ReadKind.VALUES, subject='binding')
    def written_through_the_global_object(
        self,
        binding: Binding,
        read_around: Callable[[Node], None] | None = None,
    ) -> bool:
        """
        Whether *binding* is written through a member access on what may be the global object
        (`Binding.has_global_member_write`), which reads the code around each write spelled as a
        member access: what *read_around* notes of it, by default the code of the unit holding it
        (`read_around`).
        """
        note = self.read_around if read_around is None else read_around
        for write in binding.writes:
            if isinstance(write, JsMemberExpression):
                note(write)
        return binding.has_global_member_write

    def read_around(self, node: Node) -> None:
        """
        Note, in the computation in progress where it notes the code around a node, that the code of
        the unit holding *node* was looked at
        (`refinery.lib.scripts.js.analysis.reads.read_the_code_of`). The unit is found only there.
        """
        if notes_the_code_around():
            read_the_code_of(self.unit_of(node))

    @read_path(ReadKind.STANDING, subject='statement')
    def joins_the_directive_prologue(self, statement: Statement) -> bool:
        """
        Whether *statement* would enter the Directive Prologue of the body holding it were it
        spelled as a string literal (`refinery.lib.scripts.js.strict.joins_directive_prologue`),
        read off the statements before it as they stand. At the top of the program each of them is a
        unit of its own, and the model builds a statement there again where it comes to be or stops
        being the one statement the prologue does not take in
        (`refinery.lib.scripts.js.analysis.pieces.PieceWalk.keeps_at_the_top`), as it does where the
        strictness around it changes.
        """
        return joins_directive_prologue(statement)

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.WITH_STATEMENT,))
    def holds_a_with_statement(self) -> bool:
        """
        Whether a `with` statement stands anywhere in the program. A fact of the program
        (`ProgramFacts`).
        """
        return self._facts().with_statement

    @read_path(ReadKind.STANDING)
    def stands_in_a_with_body(self, node: Node) -> bool:
        """
        Whether *node* lies in the body of a `with` statement at any depth, function boundaries
        included (`refinery.lib.scripts.js.model.stands_in_a_with_body`): never where the program
        holds none (`holds_a_with_statement`), and otherwise read off where *node* stands, which in
        the computation in progress where it notes the code around a node notes the code of the
        unit holding *node* and of every unit around it as looked at
        (`refinery.lib.scripts.js.analysis.reads.read_the_code_of`).
        """
        if not self.holds_a_with_statement():
            return False
        if notes_the_code_around():
            cursor: Node | None = node
            while cursor is not None:
                unit = self.unit_of(cursor)
                read_the_code_of(unit)
                cursor = None if unit is None else unit.parent
        return stands_in_a_with_body(node)

    def read_around_the_references_of(self, binding: Binding) -> None:
        """
        Note, in the computation in progress where it notes the code around a node, that the code of
        every unit holding a reference of *binding* was looked at: what a question reads of the code
        around the references of a name. The units are those the model records the references in
        (`units_of_the_references_of`), and the unit holding each reference judged as a whole; they
        are found once per name and handed on in one step
        (`refinery.lib.scripts.js.analysis.reads.read_the_code_in`).
        """
        if not notes_the_code_around():
            return
        stored = self._answers.code_around_references
        notes = stored.get(binding)
        if notes is None:
            notes = ReadNotes()
            recorded = self.units_of_the_references_of(binding)
            for unit in recorded.values():
                notes.looked_at(unit)
            for reference in (*binding.reads, *binding.writes):
                if id(reference) not in recorded and (unit := self.unit_of(reference)) is not None:
                    notes.looked_at(unit)
            if self._built:
                stored[binding] = notes
        read_the_code_in(notes)

    def read_around_the_reads_of(self, binding: Binding) -> None:
        """
        Note, in the computation in progress where it notes the code around a node, that the code of
        every unit holding a read of *binding* was looked at: what a question that follows only the
        reads of a name reads of the code around them, leaving out the code around its writes
        (`read_around_the_references_of`). The units are found once per name and handed on in one
        step (`refinery.lib.scripts.js.analysis.reads.read_the_code_in`).
        """
        if not notes_the_code_around():
            return
        stored = self._answers.code_around_reads
        notes = stored.get(binding)
        if notes is None:
            notes = ReadNotes()
            recorded = self.units_of_the_references_of(binding)
            for read in binding.reads:
                if (unit := recorded.get(id(read))) is None:
                    unit = self.unit_of(read)
                if unit is not None:
                    notes.looked_at(unit)
            if self._built:
                stored[binding] = notes
        read_the_code_in(notes)

    @read_path(ReadKind.REFERENCES, subject='binding')
    def reading_around_the_reads_of(self, binding: Binding, read: Callable[[ReferenceNode], object]) -> None:
        """
        Hand *read* every read of *binding* in turn (`Binding.reads`), for a question that reads the
        code around each, such as the run evaluating it and whether a member access reads through
        it: the code of every unit holding a read of *binding* is read
        (`read_around_the_reads_of`).
        """
        self.read_around_the_reads_of(binding)
        for node in binding.reads:
            read(node)

    @read_path(ReadKind.CALLEE, subject='unit')
    def reading_the_code_below(self, unit: Node, read: Callable[[], _Read]) -> _Read:
        """
        Run *read*, which reads the code of *unit* and of every unit below it, as a question judging
        a function by its code reads it (`refinery.lib.scripts.js.analysis.reads.ReadKind.CALLEE`),
        and give what it gives.
        """
        return read()

    @read_path(ReadKind.CALLEE, subject='unit')
    def noting_the_code_below(self, unit: Node) -> None:
        """
        Note, for the computation in progress, that what it reads outside this call takes in the
        code of *unit* and of every unit below it, as `reading_the_code_below` notes it of what it
        runs.
        """

    @read_path(ReadKind.WHOLE)
    def noting_the_whole_program(self) -> None:
        """
        Note, for the computation in progress, that what it reads outside this call may take in any
        code of the program and anything of its bindings, as `reading_the_whole_program` notes it of
        what it runs.
        """

    @read_path(ReadKind.WHOLE)
    def reading_the_whole_program(self, read: Callable[[], _Read]) -> _Read:
        """
        Run *read*, which may read any code of the program and anything of its bindings, as a read
        of the whole program (`refinery.lib.scripts.js.analysis.reads.ReadKind.WHOLE`), and give
        what it gives: a computation that reads it is computed again at every later version.
        """
        return read()

    @read_path(ReadKind.STANDING, subject='unit')
    def reading_the_code_of(self, unit: Node, read: Callable[[], _Read]) -> _Read:
        """
        Run *read*, which reads the code of *unit* and nothing below the roots of the units nested
        in it, as a question about the code around a node reads it
        (`refinery.lib.scripts.js.analysis.reads.ReadKind.STANDING`), and give what it gives.
        """
        return read()

    @read_path(ReadKind.VALUES, subject='binding')
    def reading_the_values_of(self, binding: Binding, read: Callable[[], _Read]) -> _Read:
        """
        Run *read*, which reads what *binding* is and holds, the code of the values its stores put
        in it included, as a question of the values of a binding reads them
        (`refinery.lib.scripts.js.analysis.reads.ReadKind.VALUES`), and give what it gives. A read
        of the code around a write it makes notes that code itself (`read_around`).
        """
        return read()

    @read_path(ReadKind.STANDING, subject='node')
    def reading_the_code_around(self, node: Node, read: Callable[[], _Read]) -> _Read:
        """
        Run *read*, which reads the code around *node*, as a question about the code around a node
        reads it (`refinery.lib.scripts.js.analysis.reads.ReadKind.STANDING`): the unit holding
        *node* covers it. Give what it gives.
        """
        return read()

    @read_path(ReadKind.ADMITTED, subject='function')
    def reading_whether_admitted(self, function: Node, read: Callable[[], _Read]) -> _Read:
        """
        Run *read*, which gives whether a call of *function* may be run where it is in place as the
        answers kept for every function of the tree give it, as a read of that answer
        (`refinery.lib.scripts.js.analysis.reads.ReadKind.ADMITTED`), and give what it gives.
        """
        return read()

    @read_path(ReadKind.REFERENCES, subject='binding')
    def reading_the_references_of(self, binding: Binding, read: Callable[[], _Read]) -> _Read:
        """
        Run *read*, which reads the references of *binding* and the code around each of them, as a
        question of the references of a binding reads them
        (`refinery.lib.scripts.js.analysis.reads.ReadKind.REFERENCES`), the code of the units
        holding them noted (`read_around_the_references_of`), and give what it gives.
        """
        self.read_around_the_references_of(binding)
        return read()

    def read_around_the_dynamic_references_of(self, binding: Binding) -> None:
        """
        Note, in the computation in progress where it notes the code around a node, that the code of
        every unit holding a reference of *binding* a `with` body resolves at runtime was looked at:
        what a question reads of the code around those references. The units are found once per name
        and handed on in one step (`refinery.lib.scripts.js.analysis.reads.read_the_code_in`).
        """
        if not notes_the_code_around():
            return
        stored = self._answers.code_around_dynamic_references
        if binding in stored:
            notes = stored[binding]
        else:
            notes = None
            for reference in binding.dynamic_refs:
                if (unit := self.unit_of(reference)) is not None:
                    notes = notes or ReadNotes()
                    notes.looked_at(unit)
            if self._built:
                stored[binding] = notes
        read_the_code_in(notes)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def annex_b_copies_of(self, binding: Binding) -> tuple[AnnexBCopy, ...]:
        """
        The copies Annex B makes of *binding*, the binding of a function declared in a block, each
        into a `var` of the body around the block (`AnnexBCopy`).
        """
        return binding.copies_made

    def reached_without_a_reference(self, binding: Binding) -> bool:
        """
        Whether something reads the value of *binding* where no reference of it stands: it is
        exported, or carried by an object the program hands a call.
        """
        return _reached(binding)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def dynamic_references(
        self, binding: Binding, *, exclude: Node | None = None,
    ) -> list[JsIdentifier]:
        """
        Every reference to *binding* that a dynamic scope resolves at runtime — an identifier inside a
        `with` body that could denote *binding* (it may instead denote a property of the `with` object,
        which is why the static `references` set omits it) — optionally omitting those within the subtree
        of *exclude*. Each is classified on demand by `reference_role` or `container_reference_role`, the
        same oracles the definite references use, so a consumer applies one role logic to both; only the
        ordering and alias-following a resolved reference permits do not carry to an uncertain one.
        """
        nodes = binding.dynamic_refs
        if exclude is None:
            return list(nodes)
        return self._outside(nodes, exclude)

    def read_has_dynamic_effect(self, node: Node) -> bool:
        """
        Whether reading *node* as a value resolves through a dynamic scope — a bare identifier inside a
        `with` body — so that evaluating it is not a pure, droppable, or reorderable operand. Reading the
        bare name consults the `with` object first: a matching property fires the object's getter (or a
        proxy trap), an observable side effect; a missing one falls through to the lexical binding, or,
        failing that, throws a `ReferenceError`. Neither the getter nor the throw can be proved absent for
        an unknown object, so any reference that crosses a dynamic scope is effectful regardless of a
        lexical fallback. False for a statically resolved reference and any non-reference node.
        """
        if not isinstance(node, JsIdentifier) or not self.is_reference(node):
            return False
        return crosses_dynamic_scope(self._node_scope.get(node))

    def read_may_throw(self, node: JsIdentifier) -> bool:
        """
        Whether evaluating *node* as a read may throw a `ReferenceError` because the name it spells
        is not certain to denote a binding. The companion to `read_has_dynamic_effect`, which asks
        what else a read may do; this asks whether it may not happen at all. A caller that treats an
        unresolved read as free is asserting the host defines the name, which for a name the program
        neither declares nor assigns is an assertion about someone else's global object.

        A name resolves for certain when a declaration binds it, or when the pinned host environment
        guarantees it on the global object (`HostEnvironment.provides`). The default `universal`
        environment provides exactly `GUARANTEED_GLOBALS`, the existence allowlist the language
        mandates everywhere, so `globalThis` resolves while the other `GLOBAL_OBJECT_ALIASES`
        spellings (`window`, `self`, `top`, `frames`, `global`) are a *host* assumption rather than
        a language one, and are not admitted: no host defines all of them, so a bare `window` throws
        under Node exactly as a bare `global` throws in a browser. An analyst who knows the host
        pins it with the `djs` unit's `-e` switch, and the names that host guarantees become certain
        here, recovering the reading the sound default refuses — except a host-conditional global
        the program `delete`s off a same-realm alias, which `_scan_deleted_host_globals` withholds
        program-wide so the bare read keeps its throw. Unpinned, the read is answered may-throw so
        no pass drops the `ReferenceError` the absent host raises, and `_base_is_safe` agrees,
        refusing to clear a property access on such an alias. Everything else may not be there:

        - a free name, which reaches the host and may simply not exist
        - a name whose only binding is an `IMPLICIT_GLOBAL`, which the assignment that creates it
          brings into existence, so a read that runs first — or whose creating assignment sits in a
          function nobody calls — throws exactly as a free name does
        - a name resolved through a `with` body whose object may not carry it and which has no
          lexical binding to fall through to, which the `cross_dynamic` lookup is what distinguishes
        - a binding one way the file may run has and another does not (`Binding.may_be_absent`)

        A reference that is written and not read answers `False`, as do the two operator positions
        `tolerates_unresolvable` names. The write case is a scope boundary, not a claim that
        writing is safe: sloppy code assigning to a name nothing binds creates a property of the
        global object, while strict code throws the same `ReferenceError` a read does, which is a
        separate defect with its own pin
        (`test_unfixed_defects.A_STRICT_REGION_ASSIGNING_TO_NO_BINDING`).
        """
        if not self.is_reference(node) or reference_role(node) is Role.WRITE:
            return False
        if self._certainly_resolves(node.name):
            return False
        if tolerates_unresolvable(node):
            return False
        scope = self._node_scope.get(node)
        binding = self.lookup(node.name, scope, cross_dynamic=True)
        return (
            binding is None
            or binding.kind is BindingKind.IMPLICIT_GLOBAL
            or binding.may_be_absent
        )

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.DELETED_HOST_GLOBALS,))
    def _certainly_resolves(self, name: str) -> bool:
        """
        Whether a bare read of *name* is guaranteed to find a global the host defines, so it cannot
        raise a `ReferenceError`. The pinned `environment` answers which names the host provides; a
        host-conditional global the program deletes off a same-realm global alias is withheld, since
        after that delete the bare read throws. A language-mandated name is never withheld, so the
        default `universal` environment answers exactly as its `GUARANTEED_GLOBALS` membership did.
        """
        if not self.environment.provides(name):
            return False
        return not (
            name in self._layers.deleted_host_globals
            and self.environment.withholds_on_delete(name)
        )

    def lexical_binding_read(self, node: JsIdentifier) -> Binding | None:
        """
        The `let`/`const`/`class` binding *node* reads, or `None` when *node* is not a read of
        one. A read of such a binding resolves for certain, yet may still raise a
        `ReferenceError` when it runs before the declaration that ends the binding's temporal
        dead zone; a caller that needs the binding — to defer it to a call site
        (`EffectSummary.dead_zone_reads`) — takes it from here rather than resolving a second
        time. Whether the read is in fact in the dead zone is an ordering question this layer
        does not answer — a caller's establishment proof (`ModelCache.read_established`) decides
        it against the dominance model. Whether the binding is lexical is read as what it is
        (`_is_lexical`), which a declaration of another kind under its name changes.
        """
        if not self.is_reference(node) or reference_role(node) is Role.WRITE:
            return None
        binding = self.resolve(node)
        return binding if binding is not None and self._is_lexical(binding) else None

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _is_lexical(self, binding: Binding) -> bool:
        """
        Whether *binding* is a `let`, `const` or `class` binding (`Binding.is_lexical`).
        """
        return binding.is_lexical

    def read_may_raise_reference_error(self, node: JsIdentifier) -> bool:
        """
        Whether evaluating *node* as a read may raise a `ReferenceError`: it may denote no binding at
        all (`read_may_throw`) or it reads a `let`/`const`/`class` binding that may still be in its
        temporal dead zone (`lexical_binding_read`); together these are the complete set of reads a
        discarding context must not drop without a proof the read is past its establishing point.
        The one flag a discarding context tests before dropping a read; a context holding an
        ordering proof clears the dead-zone case through it (`EffectModel.read_throws`), a context
        holding none fails closed and keeps the read (`EffectModel._read_effectful_or_throwing`).
        """
        return self.read_may_throw(node) or self.lexical_binding_read(node) is not None

    def statement_cannot_throw(
        self,
        statement: Node | None,
        store_cannot_throw: Callable[[JsAssignmentExpression], bool] | None = None,
    ) -> bool:
        """
        Whether evaluating *statement* throws on no run at all, so that a run leaving it for a
        handler never leaves it half done. Only a declaration of plain names, a function declaration
        and an expression statement qualify, the first and the last when `evaluation_cannot_throw`
        holds for everything they evaluate. Binding a destructuring pattern can throw after its
        initializer ran, and a `var` declared inside a `with` body stores through the object, whose
        setter may throw, so a declaration with either does not qualify. Reaching a function
        declaration does nothing, since its function is in place before the statements of its scope
        run, except where Annex B copies it out of its block: that copy stores the function into the
        name of the enclosing scope, which is ruled as every other store into a declared name is. A
        declaration standing as the target of a `for-in` or `for-of` head is asked as the store of
        the value the head hands it on every iteration. *store_cannot_throw* is handed on to
        `evaluation_cannot_throw`.
        """
        if isinstance(statement, JsVariableDeclarator):
            return self._declarator_cannot_throw(statement, store_cannot_throw)
        if isinstance(statement, JsVariableDeclaration):
            return all(
                isinstance(declarator, JsVariableDeclarator)
                and self._declarator_cannot_throw(declarator, store_cannot_throw)
                for declarator in statement.declarations
            )
        if isinstance(statement, JsFunctionDeclaration):
            binding = None if statement.id is None else self.binding_of(statement.id)
            if binding is None:
                return False
            copy = _copy_made_by(binding, statement)
            if copy is None:
                return True
            return self._stores_into_without_throwing(copy.var, statement)
        if isinstance(statement, JsExpressionStatement):
            return self.evaluation_cannot_throw(statement.expression, store_cannot_throw)
        return False

    def _declarator_cannot_throw(
        self,
        declarator: JsVariableDeclarator,
        store_cannot_throw: Callable[[JsAssignmentExpression], bool] | None,
    ) -> bool:
        """
        Whether evaluating *declarator* throws on no run at all, as `statement_cannot_throw` asks
        it for every declarator of a declaration, and for one the control-flow graph gives a node of
        its own.
        """
        target = declarator.id
        if not isinstance(target, JsIdentifier):
            return False
        binding = self.binding_of(target)
        if binding is None or crosses_dynamic_scope(self._node_scope.get(target)):
            return False
        init = declarator.init
        each_iteration = loop_head_assigns(declarator)
        if init is not None and each_iteration:
            return False
        if (
            (init is not None or each_iteration)
            and not self._declarator_stores_without_throwing(binding, declarator)
        ):
            return False
        return init is None or self.evaluation_cannot_throw(init, store_cannot_throw)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _declarator_stores_without_throwing(self, binding: Binding, declarator: JsVariableDeclarator) -> bool:
        """
        Whether the store *declarator* makes into *binding* throws on no run: that of a lexical
        binding is what creates it, and any other is a store into a declared name
        (`_stores_into_without_throwing`).
        """
        return binding.is_lexical or self._stores_into_without_throwing(binding, declarator)

    def evaluation_cannot_throw(
        self,
        node: Node | None,
        store_cannot_throw: Callable[[JsAssignmentExpression], bool] | None = None,
    ) -> bool:
        """
        Whether evaluating the expression *node* throws on no run at all. Deliberately minimal: a
        primitive literal, a function value, a read that neither `read_may_raise_reference_error`
        nor `read_has_dynamic_effect` flags, and a plain `=` store of such a value to a name, joined
        by parentheses and the comma operator.

        A store to a name cannot throw when the name resolves, through no `with` body, to a `var`,
        a function, a parameter or a catch binding, unless it is a strict store to a script-level
        `var` or function. Such a binding is a property of the global object, whose attributes are
        the host's: the language makes `undefined`, `NaN` and `Infinity` read-only, and a browser
        gives `window`, `document`, `top`, `navigator` and many more a getter without a setter,
        which a strict store refuses and a sloppy one ignores. A `let` may still be in its temporal
        dead zone, a `const` refuses every store, and a function expression's own name and a name
        nothing declares refuse a strict one. *store_cannot_throw* vouches for any other store its
        caller holds a proof for.
        """
        if node is None:
            return False
        if isinstance(node, (
            JsStringLiteral,
            JsNumericLiteral,
            JsBooleanLiteral,
            JsNullLiteral,
        )):
            return True
        if isinstance(node, FUNCTION_NODES):
            return True
        if isinstance(node, JsParenthesizedExpression):
            return self.evaluation_cannot_throw(node.expression, store_cannot_throw)
        if isinstance(node, JsSequenceExpression):
            return all(
                self.evaluation_cannot_throw(part, store_cannot_throw) for part in node.expressions
            )
        if isinstance(node, JsIdentifier):
            return (
                self.is_reference(node)
                and not self.read_has_dynamic_effect(node)
                and not self.read_may_raise_reference_error(node)
            )
        if isinstance(node, JsAssignmentExpression):
            if node.operator != '=':
                return False
            target = strip_parens(node.left)
            if not isinstance(target, JsIdentifier):
                return False
            binding = self.resolve(target)
            vouched = binding is not None and self._stores_into_without_throwing(binding, node)
            if not vouched and (store_cannot_throw is None or not store_cannot_throw(node)):
                return False
            return self.evaluation_cannot_throw(node.right, store_cannot_throw)
        return False

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _stores_into_without_throwing(self, binding: Binding, store: Node) -> bool:
        """
        Whether the store into *binding* at *store* throws on no run: a store into a binding of a
        kind that takes any value is refused only where the binding may be absent, or is a name of
        the top of the script stored into by strict code.
        """
        if binding.kind not in _BINDINGS_A_STORE_CANNOT_REFUSE or binding.may_be_absent:
            return False
        return binding.scope is not self.root_scope or not strict_at(store)

    def _naming_binding(self, function: Node) -> Binding | None:
        """
        The binding that gives *function* a name through which it can be invoked: the declared name of a
        named function declaration, or the single `var`/`let`/`const` declarator a function or arrow
        expression is the initializer of. `None` for an anonymous function whose invocation point cannot
        be pinned to a name — an IIFE, a callback, a function stored through any other expression.
        """
        if isinstance(function, JsFunctionDeclaration) and function.id is not None:
            return self.binding_of(function.id)
        parent = function.parent
        if (
            isinstance(parent, JsVariableDeclarator)
            and parent.init is function
            and isinstance(parent.id, JsIdentifier)
        ):
            return self.declarator_store_binding(parent.id)
        return None

    def function_names(self, function: Node) -> FunctionNames | None:
        """
        The names *function* is called and observed through, or `None` for a function no name
        holds: an IIFE, a callback, a function stored through anything but a name, which a consumer
        reads as running where it stands or wherever what holds it hands it on. The own name is the
        declared name of a function declaration, the one declarator a function or arrow expression
        initializes, or the name a lone assignment installs it in (`f = function(){}`), so that a
        function held in a hoisted `var` assigned once is ordered by its calls rather than by its
        creation. A function declared in a block has the `var` Annex B copies it into as a second
        name wherever something observes that copy (`AnnexBCopy.observed`).

        A caller confirms that each name is singly declared, `binding_pinned_to` *function*, and
        free of dynamic references before trusting its reads to enumerate every invocation.
        """
        own = self._invocation_binding(function)
        if own is None:
            return None
        return self._names_given(own, function)

    @read_path(ReadKind.RESOLUTION, subject='own')
    def _names_given(self, own: Binding, function: Node) -> FunctionNames:
        """
        The names of `function_names` where *own* is the own name of *function*: what *own* is
        decides whether Annex B copies it into a second name.
        """
        copy = None
        if isinstance(function, JsFunctionDeclaration):
            copy = _copy_made_by(own, function)
        if copy is not None and not copy.observed:
            copy = None
        return FunctionNames(own, copy)

    def _invocation_binding(self, function: Node) -> Binding | None:
        """
        The own name of `function_names`: the name a function declaration declares, or the one the
        code around a function expression gives it.
        """
        if isinstance(function, JsFunctionDeclaration):
            return self._name_declared(function)
        return self._name_given_around(function)

    @read_path(ReadKind.STANDING, subject='function')
    def _name_declared(self, function: JsFunctionDeclaration) -> Binding | None:
        """
        The name the function declaration *function* declares, which its own code spells.
        """
        return None if function.id is None else self.binding_of(function.id)

    @read_path(ReadKind.STANDING, subject='function.parent')
    def _name_given_around(self, function: Node) -> Binding | None:
        """
        The name the code around the function expression *function* gives it: the one declarator
        it initializes, or a lone assignment storing it into a name.
        """
        binding = self._naming_binding(function)
        if binding is not None:
            return binding
        parent = function.parent
        if (
            isinstance(parent, JsAssignmentExpression)
            and parent.operator == '='
            and parent.right is function
        ):
            target = strip_parens(parent.left)
            if isinstance(target, JsIdentifier):
                return self.resolve(target)
        return None

    def name_holding(self, read: Node) -> Binding | None:
        """
        The one name the value read at *read* is stored into, when *read* is the whole value a
        declarator or an assignment whose own value is discarded stores into a name. An assignment
        whose value is used hands it on as well, so its target is not the one name holding the
        value: `f(x = ref)` and `var y = (x = ref)`.
        """
        store = enclosing_operator(read)
        if isinstance(store, JsVariableDeclarator):
            if strip_parens(store.init) is not read or not isinstance(store.id, JsIdentifier):
                return None
            return self.declarator_store_binding(store.id)
        if not isinstance(store, JsAssignmentExpression):
            return None
        if store.operator != '=' or strip_parens(store.right) is not read:
            return None
        if not value_is_discarded(store):
            return None
        target = strip_parens(store.left)
        if not isinstance(target, JsIdentifier):
            return None
        return self.resolve(target)

    def binding_pinned_to(self, binding: Binding, function: Node) -> bool:
        """
        Whether *binding* holds *function* as its one assigned value, so every read of it outside the
        value's temporal dead zone denotes *function* and its reads enumerate *function*'s invocations.
        True when the binding's only write is the assignment that establishes *function* — a bare
        `name = function(){}` records that target as its sole write — and false once any other write could
        give the name a different value. A named function declaration or a declarator initializer installs
        the value with no recorded write, so any write at all is a reassignment that unpins it. The
        single-declaration and dynamic-reference checks a caller also needs are left to the caller; this
        answers only the reassignment question — the whole of it, so a write that leaves no `writes`
        entry because nothing says what it stored (`has_indefinite_write`) unpins the name as much
        as one that does. A copy Annex B makes into the name is a write too, and it unpins the name
        unless it stores the function its declaration declares (`copy_stores_the_function`).
        """
        parent = function.parent
        establishing = None
        if (
            isinstance(parent, JsAssignmentExpression)
            and parent.operator == '='
            and parent.right is function
        ):
            establishing = strip_parens(parent.left)
        if binding.has_indefinite_write:
            return False
        if not all(self.copy_stores_the_function(copy) for copy in binding.copies_received):
            return False
        return all(write is establishing for write in binding.writes)

    @read_path(ReadKind.VALUES, subject='copy.var')
    def copy_stores_the_function(self, copy: AnnexBCopy) -> bool:
        """
        Whether *copy* stores the function its declaration declares, and nothing else can come of
        the function through the block binding: the block binding holds the function wherever the
        copy runs (`_holds_its_declared_function`), and every other read of it calls or constructs
        it (`_only_invoked`), so the one function object the two names share is not handed on,
        stored or given properties through the name the `var` cannot see. The answer is read as a
        fact of what the `var` of the copy holds: the records of the bindings answer it again for
        every copy at every update and report the `var` where it changed
        (`refinery.lib.scripts.js.analysis.records.update_records`), so it is found apart from the
        computation that asks (`refinery.lib.scripts.js.analysis.reads.apart`).
        """
        block = copy.block
        with apart():
            return self._holds_its_declared_function(block) and self._only_invoked(block)

    def _holds_its_declared_function(self, block: Binding) -> bool:
        """
        Whether *block* has one declaration, no write of any kind and nothing that could rebind it
        at run time, so that it holds the function its declaration declares wherever it is read.
        """
        return not (
            len(block.declarations) != 1
            or block.writes
            or block.has_indefinite_write
            or block.dynamic_refs
            or self.binding_maybe_reassigned_dynamically(block)
        )

    def _only_invoked(self, block: Binding) -> bool:
        """
        Whether every read of *block* but its declaration calls or constructs it.
        """
        return all(
            isinstance(read, JsFunctionDeclaration) or is_constructed_or_invoked(read)
            for read in block.reads
        )

    @read_path(ReadKind.VALUES, subject='binding')
    def binding_values(
        self,
        binding: Binding | None,
        *,
        ignore_dynamic_rebinds: bool = False,
        compound_stores: bool = False,
    ) -> tuple[list[Node], bool]:
        """
        Every value expression the text stores under *binding* through a channel that spells its stored
        value, in no promised order, and whether that list is complete — whether no other channel can
        give the name a value.
        The readable channels are a declarator's initializer, the function or class of a declaration,
        and the right side of a plain `=` written through the referencing identifier. Every other way a
        value can arrive makes the answer incomplete without contributing a value: **every** parameter
        is incomplete, because the call site is a value channel this model cannot see, and so are a
        catch or import binding and a function expression's own name; a compound assignment, an update,
        a `for-in`/`for-of` head, and a destructuring target store a value they do not spell; a write
        recorded with no value and a dynamic rebinding (`binding_maybe_reassigned_dynamically`) say a
        value arrived without saying which. A write through a member access on a global-object alias
        is left unread and breaks completeness too: which member accesses are such writes depends on
        the names holding the global object, and those are found from these values
        (`_holders_of_the_global_object`), so a value read out of such a write would feed the
        very set that decides whether it is one. A binding with no declaration — an implicit global,
        and the binding `_global_an_alias_write_creates` mints — contributes nothing and
        is never complete, even where the file assigns it by name. Neither is a property of the
        global object that keeps a value of its own (`kept_by_the_host`): a read of it does not give
        back what the file stored. With *ignore_dynamic_rebinds* the dynamic-rebind conjunct is left
        out of the completeness verdict: the values answer what the text spells, and whether a
        rebind crosses a given read is the caller's ordering question over
        `binding_dynamic_rebind_sites`. With *compound_stores*, an update or a compound assignment
        of the name (`compound_store`), such as the `k++` of a loop, is a readable channel too,
        whose value is the update or the assignment itself: a value the name holds is then one such
        an expression may evaluate to only as far as what kind of value it is, which is all a caller
        asking for them may read off it.

        The values hold wherever the name is not in their temporal dead zone; a bare declarator
        contributes no value even though the name reads `undefined` there, and a consumer that needs a
        value established before a use orders it separately (`binding_establishment_sites`). A
        recognizer whose safe direction is admitting decides on ANY value and ignores completeness; a
        consumer whose rewrite needs the binding to hold nothing else requires completeness first, and
        must also require a value, since a complete empty list answers every universal question
        vacuously. `refinery.lib.scripts.js.analysis.intrinsics.binding_value_leaves` is the
        may-side sibling that over-approximates where this list refuses, and `Binding.store_sites`
        the one that lists where a value is stored rather than which.
        """
        channels, complete = self._binding_value_channels(
            binding,
            ignore_dynamic_rebinds=ignore_dynamic_rebinds,
            compound_stores=compound_stores,
        )
        return [value for _, value in channels], complete

    def values_at_call(
        self,
        binding: Binding | None,
        arguments: dict[Binding | None, Node | None],
        *,
        compound_stores: bool = False,
    ) -> tuple[list[Node], bool]:
        """
        `binding_values` read at one call site: *arguments* maps each parameter binding of the
        called function to the argument that call supplies for it (`_argument_parameter_map`), and
        for a binding it covers, the mapped argument is the entry channel `binding_values` cannot
        see — so the answer can be complete where the plain query never is. A parameter the
        call supplies no argument for maps to `None` and stays incomplete, unless the parameter list
        gives it a default; the default is then one of its values, as it is beside an argument that
        may be `undefined`. Every other rule is
        `binding_values`' own: a write the text spells no value for, and any dynamic rebinding —
        a direct `eval` in the function, and a write through its own `arguments` object — still
        poison the answer. For a binding *arguments* does not cover, the answer is exactly
        `binding_values`. With *compound_stores*, the channels are read as `binding_values` reads
        them with it.
        """
        channels, complete = self._binding_value_channels(binding, arguments, compound_stores=compound_stores)
        return [value for _, value in channels], complete

    @read_path(ReadKind.VALUES, subject='binding')
    def entry_overwrite(self, binding: Binding) -> JsAssignmentExpression | None:
        """
        The store that overwrites the parameter *binding* before any code but the value it stores
        may read what a call passes, or `None`: the first statement of the body of its function,
        after the directive prologue, is the plain store `p = E`; the parameters of the function are
        plain names (`refinery.lib.scripts.js.strict.has_simple_parameters`), so that no default
        runs first or keeps a scope of its own; nothing else declares the name; and *E* is made of
        names, literals and operators alone (`_made_of_operators`), each name a parameter of the
        function or one outside it, so that nothing runs before the store that could reach a
        function of the body, which alone could read the parameter: a function the body declares is
        made on entry, and converting it may call it. And the program may read the `arguments` of no
        function (`spells_arguments`), through which JScript writes a parameter of the call running.
        A read of the parameter anywhere but in *E* sees the value of the store or of a later write
        (`values_past_entry`).
        """
        if len(binding.declarations) != 1 or self.spells_arguments():
            return None
        declared = _declared_parameter(binding.declarations[0])
        if declared is None or not has_simple_parameters(function := declared[0]):
            return None
        body = function.body
        if not isinstance(body, JsBlockStatement):
            return None
        statements = body.body[len(directive_prologue(body)):]
        if not statements or not isinstance(first := statements[0], JsExpressionStatement):
            return None
        store = strip_parens(first.expression)
        if (
            not isinstance(store, JsAssignmentExpression)
            or store.operator != '='
            or not isinstance(target := strip_parens(store.left), JsIdentifier)
            or self.resolve(target) is not binding
            or store.right is None
            or not _made_of_operators(store.right)
        ):
            return None
        own = {self.parameter_scope(function), self.function_scope(function)}
        for node in store.right.walk():
            if (
                isinstance(node, JsIdentifier)
                and (named := self.resolve(node)) is not None
                and named.scope in own
                and named.kind is not BindingKind.PARAM
            ):
                return None
        return store

    @read_path(ReadKind.VALUES, subject='binding')
    def values_past_entry(self, binding: Binding, *, compound_stores: bool = False) -> tuple[list[Node], bool]:
        """
        `binding_values` of a parameter its first statement overwrites (`entry_overwrite`), read
        wherever no code but that store's value reads it: what a call passes is no value there, so
        the declaration of the parameter is no channel, and every other rule is `binding_values`'
        own.
        """
        channels, complete = self._binding_value_channels(binding, compound_stores=compound_stores, past_entry=True)
        return [value for _, value in channels], complete

    def values_through_calls(
        self,
        binding: Binding | None,
        *,
        compound_stores: bool = False,
    ) -> tuple[list[Node], bool]:
        """
        `binding_values`, with a parameter read through the calls of its function the text shows:
        its values are its own writes, its default, and the argument each such call passes at its
        position (`values_at_call`). A call shown is one `_calls_shown` lists: an invocation of a
        name holding the function, its own name included, of a table entry it may select, or of
        the function where it is written; for a class constructor, a `new` of its class the same
        way, and a `super` call in the constructor of a class extending it. A value one of these
        calls passes is listed whatever other calls exist and whatever the other parameters are;
        only a spread at or before the position, or arguments the call does not write out, hide
        which argument the call passes there.

        The list is complete only when no call can come another way (`_calls_shown`) and every
        shown call passes an argument at the position, or the parameter has a default. Every
        consumer reads a parameter through here, so none can forget a way a call comes. A name more
        than one parameter declares (`declared_by_more_than_one_parameter`) holds what the last of
        them is passed, so it is read as `binding_values` reads it. With *compound_stores*, the
        values are read as `binding_values` reads them with it. Memoized per binding and reading,
        with the notes of what finding the values read
        (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`).
        """
        if binding is None or not binding.declarations:
            return self.binding_values(binding, compound_stores=compound_stores)
        declared = _declared_parameter(binding.declarations[0])
        if declared is None or self.declared_by_more_than_one_parameter(binding):
            return self.binding_values(binding, compound_stores=compound_stores)
        return self._answers.values_through_calls.answer(
            (binding, compound_stores),
            lambda _: self._find_values_through_calls(binding, declared, compound_stores),
        )

    @read_path(ReadKind.VALUES, subject='binding')
    def declared_by_more_than_one_parameter(self, binding: Binding) -> bool:
        """
        Whether more than one parameter of a list declares *binding*, as `function f(k, k)` may
        outside strict code: the name holds what the last of them is passed.
        """
        return sum(_declared_parameter(declaration) is not None for declaration in binding.declarations) > 1

    @read_path(ReadKind.VALUES, subject='binding')
    def passed_through_its_arguments(self, binding: Binding) -> bool:
        """
        Whether what a call passes the parameter *binding* may be reached through the `arguments`
        object of its function, which its own code reads (`references_own_arguments`): a reference
        of the object reads or changes what the call passed with no reference of the parameter,
        whatever the mode and the parameter list, where an element and the parameter hold the same
        object.
        """
        if not binding.declarations or (declared := _declared_parameter(binding.declarations[0])) is None:
            return False
        return references_own_arguments(declared[0])

    def _find_values_through_calls(
        self,
        binding: Binding,
        declared: tuple[JsFunctionNode, int, Node | None],
        compound_stores: bool,
    ) -> tuple[list[Node], bool]:
        """
        The answer of `values_through_calls` for the parameter *binding*, whose function, position
        and default *declared* gives, found anew.
        """
        function, position, default = declared
        values, _ = self.binding_values(binding, compound_stores=compound_stores)
        listed = {id(value) for value in values}

        def list_value(value: Node) -> None:
            if id(value) not in listed:
                listed.add(id(value))
                values.append(value)

        calls, complete, _ = self._calls_shown(function)
        for call in calls:
            argument, hidden = _passed_at(call, position)
            if hidden:
                complete = False
                continue
            received, received_all = self.values_at_call(binding, {binding: argument}, compound_stores=compound_stores)
            complete = complete and received_all
            for value in received:
                list_value(value)
        if default is not None:
            list_value(default)
        return values, complete

    def arguments_through_calls(self, function: JsFunctionNode, position: int | None) -> tuple[list[Node], bool]:
        """
        What an element of the `arguments` of *function* holds: the arguments the calls of the
        function the text shows (`values_through_calls`) pass at *position*, or at any position
        when it is `None`. The list is complete only when no call can come another way
        (`_calls_shown`) and every shown call passes an argument there that no spread hides.
        """
        calls, complete, _ = self._calls_shown(function)
        passed: list[Node] = []
        for call in calls:
            if position is None:
                if call.arguments is None:
                    complete = False
                    continue
                for argument in call.arguments:
                    argument = strip_parens(argument)
                    if isinstance(argument, JsSpreadElement):
                        complete = False
                    elif argument is not None:
                        passed.append(argument)
                continue
            argument, _ = _passed_at(call, position)
            if argument is None:
                complete = False
            else:
                passed.append(argument)
        return passed, complete

    def texts_an_argument_may_give(self, argument: Node) -> ArgumentTexts:
        """
        The texts the program spells that the argument *argument* of a call that runs code may
        give, as the trusting model reads them once the model stands for the tree: those it spells
        itself, through the forms that hand a value on (`forwarded_operands`, `_stored_values`),
        and where such a value is a name, those every value the name may hold gives
        (`_values_a_name_may_hold`). The trusting model takes code it has no text of for inert, so
        a text spelled anywhere a value of the argument may come from is code the call may run.
        """
        spelled: dict[str, None] = {}
        held: dict[str, None] = {}
        for value, through_a_name in self._values_through_names(argument):
            (held if through_a_name else spelled).update(dict.fromkeys(code_texts(value, UNHELD)))
        return ArgumentTexts(tuple(spelled), tuple(held))

    def timers_a_callee_may_be(self, callee: Node) -> frozenset[str]:
        """
        The functions running a string of code the callee *callee* may be by what the program
        spells (`timer_callee_name`): those it names itself, through the forms that hand a value on,
        and those a name it may be holds (`_values_through_names`), as `s` is `setTimeout` after
        `var s = setTimeout`. The answer for a name is found once for the version of the model, as
        every call through the name asks it.
        """
        binding = self.resolve(name) if isinstance(name := strip_parens(callee), JsIdentifier) else None
        if binding is not None and (held := self._answers.timers_held.get(binding)) is not None:
            return held
        found: set[str] = set()
        for value, _ in self._values_through_names(callee):
            if (timer := timer_callee_name(value, UNHELD)) is not None:
                found.add(timer)
        timers = frozenset(found)
        if binding is not None:
            self._answers.timers_held[binding] = timers
        return timers

    def _values_through_names(self, value: Node | None) -> Iterator[tuple[Node, bool]]:
        """
        Every expression the value *value* may evaluate to and that hands no value of another on
        whole, with whether it is reached through a name: through the forms that hand a value on
        (`forwarded_operands`, `_stored_values`), and from a name, which is one of them, through
        every value the name may hold (`_values_a_name_may_hold`).
        """
        seen: set[Binding] = set()
        work: list[tuple[Node | None, bool]] = [(value, False)]
        while work:
            node, through_a_name = work.pop()
            if node is None:
                continue
            if isinstance(node, JsAssignmentExpression):
                work.extend((stored, through_a_name) for stored in _stored_values(node))
                continue
            if (operands := forwarded_operands(node)) is not None:
                work.extend((operand, through_a_name) for operand in operands)
                continue
            yield node, through_a_name
            if not isinstance(node, JsIdentifier) or (binding := self.resolve(node)) is None or binding in seen:
                continue
            seen.add(binding)
            work.extend((held, True) for held in self._values_a_name_may_hold(binding))

    def _values_a_name_may_hold(self, binding: Binding) -> Iterator[Node | None]:
        """
        Every value expression the program may store under *binding* whole: the initializer of a
        declarator storing into it (`stores_elsewhere`), the default of a parameter and what each
        invocation of its function passes there (`_arguments_passed_at`), the right side of each
        assignment written through a reference that stores it whole (`_STORING_WHOLE`), a write
        through an alias of the global object among them, and of each store into the global object
        under a key only the runtime knows where the binding is a property of that object
        (`opaque_global_write_replacement_sites`). The walk reads the records of references the
        model keeps across its updates, so that asking it at the end of a round costs no answer an
        update dropped for code no edit touched.
        """
        for declaration in binding.declarations:
            declarator = declaration.parent
            if isinstance(declarator, JsVariableDeclarator) and declarator.id is declaration:
                if not self.stores_elsewhere(declaration):
                    yield declarator.init
            elif (declared := _declared_parameter(declaration)) is not None:
                function, position, default = declared
                yield default
                yield from self._arguments_passed_at(function, position)
        targets: list[Node] = [*binding.writes, *binding.indefinite_writes]
        if self._facts().opaque_global_writes:
            targets.extend(self.opaque_global_write_replacement_sites(binding) or ())
        for target in targets:
            assignment = enclosing_operator(target)
            if (
                isinstance(assignment, JsAssignmentExpression)
                and assignment.operator in _STORING_WHOLE
                and strip_parens(assignment.left) is target
            ):
                yield assignment.right

    def _arguments_passed_at(self, function: JsFunctionNode, position: int) -> Iterator[Node]:
        """
        What each invocation of *function*, or of the class it constructs, passes at *position*
        (`_invocation`, `_passed_at`) where it is invoked as it is written or through a name or an
        entry of an object holding it (`_names_holding`, `_entries_selecting`), and in turn through
        the names and entries holding what such a read gives; a class extending it passes what the
        `super` calls of its constructor pass, and one without a constructor of its own what it is
        invoked with (`_super_calls`). A listing of what the calls `arguments_through_calls` shows
        pass that reads the records of references the model keeps across its updates; a call it does
        not find passes nothing here, as a value the trusting model has no text of runs nothing.
        """
        seen: set[Binding] = set()
        work: list[Node] = [constructed_class(function) or function]
        while work:
            value = work.pop()
            if (invocation := _invocation(value)) is not None:
                argument, _ = _passed_at(invocation[0], position)
                if argument is not None:
                    yield argument
            elif (extending := _extended_by(value)) is not None:
                if (calls := _super_calls(extending)) is None:
                    work.append(extending)
                for call in calls or ():
                    argument, _ = _passed_at(ShownCall(call, call.arguments), position)
                    if argument is not None:
                        yield argument
                continue
            for binding in self._names_holding(value):
                if binding not in seen:
                    seen.add(binding)
                    work.extend(binding.reads)
            work.extend(self._entries_selecting(value, seen))

    def _names_holding(self, value: Node) -> Iterator[Binding]:
        """
        The bindings the value *value* is held under: the one a function or class declaration
        binds for what it declares, the own name of a function or class expression, and the one a
        declarator storing into the `var` it declares or a plain `=` to a name stores it in, through
        any parentheses written around it.
        """
        if isinstance(value, (JsFunctionDeclaration, JsClassDeclaration)):
            if value.id is not None and (binding := self.binding_of(value.id)) is not None:
                yield binding
            return
        if isinstance(value, (JsFunctionExpression, JsClassExpression)) and value.id is not None:
            if (binding := self.binding_of(value.id)) is not None:
                yield binding
        parent = enclosing_operator(value)
        if isinstance(parent, JsVariableDeclarator) and strip_parens(parent.init) is value:
            if isinstance(parent.id, JsIdentifier) and not self.stores_elsewhere(parent.id):
                if (binding := self.binding_of(parent.id)) is not None:
                    yield binding
        elif (
            isinstance(parent, JsAssignmentExpression)
            and parent.operator == '='
            and strip_parens(parent.right) is value
            and isinstance(parent.left, JsIdentifier)
        ):
            if (binding := self.resolve(parent.left)) is not None:
                yield binding

    def _entries_selecting(self, value: Node, seen: set[Binding]) -> Iterator[Node]:
        """
        Every member access that reads the value *value* off an object literal holding it under a
        key the text spells, through a name holding the literal (`_names_holding`), as `o.run` reads
        the function of `var o = { run: function (s) { ... } }`. The names are added to *seen*.
        """
        entry = enclosing_operator(value)
        if not isinstance(entry, JsProperty) or strip_parens(entry.value) is not value:
            return
        if (key := key_text(entry)) is None or not isinstance(table := entry.parent, JsObjectExpression):
            return
        for binding in self._names_holding(table):
            if binding in seen:
                continue
            seen.add(binding)
            for read in binding.reads:
                if (access := enclosing_member_access(read)) is not None and key_text(access) == key:
                    yield access

    @read_path(ReadKind.CALLS)
    def parameter_never_passed(self, binding: Binding, *, own_keys: bool = False) -> bool:
        """
        Whether the function of the parameter *binding* is called, and no call can pass an argument
        to the parameter, which then holds `undefined` or its default whenever the function starts:
        it is a name of a parameter list, plain or with a default, every way to its function is a
        call the text shows (`_calls_shown`, with *own_keys*), there is one at least, and none of
        those passes an argument at its position or hides which argument it passes there.
        """
        if len(binding.declarations) != 1:
            return False
        declared = _declared_parameter(binding.declarations[0])
        if declared is None:
            return False
        function, position, _ = declared
        calls, complete, _ = self._calls_shown(function, own_keys=own_keys)
        if not complete or not calls:
            return False
        for call in calls:
            argument, hidden = _passed_at(call, position)
            if argument is not None or hidden:
                return False
        return True

    def _names_calling(self, held: Node) -> list[_Way | None]:
        """
        The names the function or class *held* is called or constructed through: its declared
        names (`function_names`), the one name a declarator or an assignment statement stores it
        into (`name_holding`), or the name of a table holding it (`_table_holding`), and the own
        name of a function or class expression. `None` stands for a holder that is no name. One
        invoked where it is written (`_invocation_of`) is held by none.
        """
        names: list[_Way | None] = []
        if isinstance(held, JsFunctionDeclaration):
            declared = self.function_names(held)
            if declared is None:
                names.append(None)
            else:
                names.extend(_Way(name, declared.reads_of(name), held) for name in declared.bindings)
        elif isinstance(held, JsClassDeclaration):
            own = self.binding_of(held.id) if isinstance(held.id, JsIdentifier) else None
            names.append(None if own is None else _Way(own, own.reads, held))
        elif self._invocation_of(held) is None:
            holder = self.name_holding(held)
            if holder is None:
                names.append(self._table_holding(held))
            else:
                names.append(_Way(holder, holder.reads, held))
        if isinstance(held, (JsFunctionExpression, JsClassExpression)) and isinstance(held.id, JsIdentifier):
            own = self.binding_of(held.id)
            names.append(None if own is None else _Way(own, own.reads, None))
        return names

    def _table_holding(self, held: Node) -> _Way | None:
        """
        The way to a function written as the value of a property of an object literal
        (`_table_way`), or `None` where *held* is written anywhere else. Memoized per literal.
        """
        entry = enclosing_operator(held)
        if not isinstance(entry, JsProperty) or strip_parens(entry.value) is not held:
            return None
        table = entry.parent
        if not isinstance(table, JsObjectExpression):
            return None
        ways = self._answers.table_ways
        if table not in ways:
            ways[table] = None
            ways[table] = self._table_way(table)
        return ways[table]

    def _table_way(self, table: JsObjectExpression) -> _Way | None:
        """
        The way to a function written as the value of a property of the object literal *table*:
        the one name the literal is stored into (`name_holding`), with a node for each read of it,
        the member access it is the object of where it is one, which may select the function, and
        the read itself otherwise. `None` where the table can reach code that is not shown:
        an invocation through the table hands it over as `this`, so every property has to be a
        plain one (`key: value`, no accessor, method or spread, which may read it through `super`)
        whose value is a function reading no `this` of its own (`_function_observes_its_this`);
        and a key the text spells, or a string a call shown passes for it
        (`_keys_a_call_spells`), may not select what the table inherits, where `valueOf` hands it
        back: where the literal spells every key, it has to be one of them, and where some key of
        the literal is one only the run knows, it may not be a member every object inherits
        (`refinery.lib.scripts.js.builtins.OBJECT_PROTOTYPE_MEMBERS`). A key only the run knows may
        name such a member too; the way lists the accesses under one as unkeyed, which
        `_calls_shown` takes for an entry's call only where its caller assumes such a key is one of
        the literal's own.
        """
        holder = self.name_holding(table)
        if holder is None:
            return None
        keys: set[str] = set()
        every_key_spelled = True
        for prop in table.properties:
            if (
                not isinstance(prop, JsProperty)
                or prop.kind is not JsPropertyKind.INIT
                or prop.method
                or not isinstance(value := strip_parens(prop.value), (JsFunctionExpression, JsArrowFunctionExpression))
                or self._function_observes_its_this(value, set(), 0)
            ):
                return None
            if (key := key_text(prop)) is not None:
                keys.add(key)
            else:
                every_key_spelled = False
        nodes: list[Node] = []
        unkeyed: set[Node] = set()
        for read in holder.reads:
            access = enclosing_member_access(read)
            if access is None:
                nodes.append(read)
                continue
            key = key_text(access)
            spelled, known = ({key}, True) if key is not None else self._keys_a_call_spells(access)
            foreign = spelled - keys
            if foreign and (every_key_spelled or foreign & OBJECT_PROTOTYPE_MEMBERS):
                return None
            if not known:
                unkeyed.add(access)
            nodes.append(access)
        return _Way(holder, nodes, None, frozenset(unkeyed), True)

    def _keys_a_call_spells(self, access: JsMemberExpression) -> tuple[set[str], bool]:
        """
        The strings the computed key of *access* may be by what the text spells, and whether those
        are all it may be: where the key is a name, each string among the values it may hold
        (`values_through_calls`), what a call shown passes for a parameter among them, all of them
        where the list is complete and every value is a string the text spells. Any other value,
        and any other key, is one only the run knows.
        """
        key = strip_parens(access.property)
        if not access.computed or not isinstance(key, JsIdentifier):
            return set(), False
        values, complete = self.values_through_calls(self.resolve(key))
        spelled = [expression_key(value) for value in values]
        known = complete and bool(spelled) and None not in spelled
        return {string for string in spelled if string is not None}, known

    def shown_calls(
        self,
        function: JsFunctionNode,
    ) -> list[JsCallExpression | JsNewExpression] | None:
        """
        Every call and construction that runs *function*, which are the expressions its return
        value becomes (`_calls_shown`), or `None` where one may come another way.
        """
        shown = self._calls_shown(function)
        return [call.node for call in shown.calls] if shown.complete else None

    @read_path(ReadKind.CALLS)
    def reached_only_by_shown_calls(self, function: JsFunctionNode, *, own_keys: bool = False) -> bool:
        """
        Whether every way to *function* is a call the text shows or a test of its names
        (`SemanticModel._calls_shown`, with *own_keys*), and no class extends it under a name
        holding it, so that nothing reads a property of it: the static code of a class extending it
        reads its properties through `super`.
        """
        shown = self._calls_shown(function, own_keys=own_keys)
        return shown.complete and not shown.extended

    def _calls_shown(
        self,
        function: JsFunctionNode,
        *,
        own_keys: bool = False,
    ) -> _ShownCalls:
        """
        The calls of *function* the text shows, in the sense of `values_through_calls`, and whether
        no call can come another way: every node through which a name it is called through may
        reach it (`_names_calling`) is invoked (`_invocation_of`), only tested
        (`read_is_only_tested`), the whole value stored into one name (`name_holding`), which is
        then a name it is called through where the node gives the function rather than the table
        holding it, or the `extends` clause of a class whose own constructor makes the `super` calls
        shown, or which has none, so that its own calls are shown in turn; the names of such a class
        are read the same way, since its prototype is the one it extends; each name holds what it
        has to hold alone (`_Way`), and nothing reaches it where no read of it stands
        (`reached_without_a_read`): it is neither exported nor written at entry nor reached through
        a handed object, by reflection, or by code outside the file; no class among them can be
        constructed without its name (`_constructed_without_its_name`); nothing reaches the function
        without its name (`reached_without_its_name`); no class among them extends a constructor the
        program does not declare (`_extends_beyond_the_program`), whose methods construct it; and
        where a shown call constructs it, no construction is hidden (`constructions_may_be_hidden`),
        through an escaping `constructor` property, a `new` of one, or `new.target`. A table read
        under a key only the run knows (`_Way.unkeyed`) may select what the table inherits,
        `valueOf` handing it back, so it is a way no call shows, unless *own_keys* has such a key
        taken for one of the literal's own: an assumption only a caller that has argued it may make.
        Memoized per function and assumption, with the notes of what finding the calls read
        (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`, `_find_calls_shown`).
        """
        return self._answers.shown_calls.answer(
            (function, own_keys),
            lambda notes: self._find_calls_shown(function, own_keys, notes),
        )

    def _find_calls_shown(
        self,
        function: JsFunctionNode,
        own_keys: bool,
        notes: ReadNotes,
    ) -> _ShownCalls:
        """
        The answer of `_calls_shown`, found anew, noting in *notes* what the search followed besides
        the read paths it asks: each name it follows, with its values, what it is and its
        references, and the bindings a copy Annex B makes ties it to; the units its references and
        its declarations stand in; the unit of the function and the one around it; and the function
        as a body walked. A function written as the value of a property of an object literal, or
        followed through a class, is reached through what the whole program does with the literal
        or the class, so the search notes that it read the whole program.
        """
        calls: list[ShownCall] = []
        complete = not self.reached_without_its_name(function)
        extended = False
        root = constructed_class(function) or function
        pending: list[tuple[Node, bool, bool]] = [(root, True, True)]
        seen: set[Node] = {root}
        while pending:
            held, forwards, names_root = pending.pop()
            cls = held if isinstance(held, (JsClassDeclaration, JsClassExpression)) else None
            if cls is not None or _written_in_a_literal(held):
                notes.whole = True
            if cls is not None and (
                _constructed_without_its_name(cls)
                or self._extends_beyond_the_program(cls)
            ):
                complete = False
            direct = self._invocation_of(held)
            if direct is not None and forwards:
                calls.append(direct)
            for way in self._names_calling(held):
                if way is None:
                    complete = False
                    continue
                self._note_followed(way, notes)
                if self.reached_without_a_read(way.binding):
                    complete = False
                if way.alone is not None and strip_parens(self.singular_value(way.binding)) is not way.alone:
                    complete = False
                for read in way.nodes:
                    if read in way.unkeyed and not own_keys:
                        complete = False
                        continue
                    call = self._invocation_of(read)
                    subclass = _extended_by(read)
                    if call is not None:
                        if forwards:
                            calls.append(call)
                    elif subclass is not None:
                        extended = extended or names_root
                        supers = _super_calls(subclass)
                        calls.extend(ShownCall(call, call.arguments) for call in supers or ())
                        if subclass not in seen:
                            seen.add(subclass)
                            pending.append((subclass, supers is None, False))
                    elif (
                        not (way.table and isinstance(read, JsIdentifier))
                        and self.name_holding(read) is not None
                    ):
                        if read not in seen:
                            seen.add(read)
                            pending.append((read, forwards, names_root))
                    elif not read_is_only_tested(read):
                        complete = False
        if (
            complete
            and any(isinstance(call.node, JsNewExpression) for call in calls)
            and self.constructions_may_be_hidden()
        ):
            complete = False
        for node in (function, function.parent):
            if node is not None and (unit := self.unit_of(node)) is not None:
                notes.looked_at(unit)
        notes.read(function, ReadKind.CALLEE)
        return _ShownCalls(calls, complete, extended)

    def _note_followed(self, way: _Way, notes: ReadNotes) -> None:
        """
        Note in *notes* that the name of *way* was followed (`_find_calls_shown`).
        """
        binding = way.binding
        named = [binding]
        for copy in (*binding.copies_made, *binding.copies_received):
            named.extend((copy.block, copy.var))
        for name in named:
            for kind in _FOLLOWED:
                notes.read(name, kind)
        for node in (*way.nodes, *binding.declarations):
            if (unit := self.unit_of(node)) is not None:
                notes.looked_at(unit)

    @property
    def units(self) -> UnitTree:
        """
        The units of the program (`refinery.lib.scripts.analysis.units.UnitTree`), as the model
        lists them for the tree it was last built or updated over.
        """
        return self._units

    def unit_of(self, node: Node) -> Node | None:
        """
        The unit whose code holds *node* (`refinery.lib.scripts.js.analysis.units.MODEL_UNITS`):
        the node itself where it is one, or `None` where it stands in the script outside every unit.
        """
        unit = node if node in self._pieces else covering_unit(MODEL_UNITS, node)
        return unit if unit in self._pieces else None

    def _root_listed_above(self, node: Node) -> Node | None:
        """
        The root of the unit nearest above *node*, *node* itself where it is one, among the units
        the model lists (`units`), which nest as their roots stand in one another: the program
        where no unit root stands above *node*, and `None` where the nearest one is the root of a
        unit the model does not list, such as one an edit since the model was built or updated
        wrote. A part of a unit root that its unit does not cover, such as the key of a field, has
        that root above it all the same, though the unit around the root holds it (`unit_of`).
        """
        pieces = self._pieces
        is_unit = MODEL_UNITS.is_unit
        cursor = node
        while cursor not in pieces:
            if is_unit(cursor):
                return None
            if (parent := cursor.parent) is None:
                return self._units.root if cursor is self.root else None
            cursor = parent
        return cursor

    def _outside(self, nodes: Iterable[_Referencing], exclude: Node) -> list[_Referencing]:
        """
        The nodes of *nodes* that do not lie in the subtree of *exclude*. A name has no node below
        it, so leaving out the subtree of a name leaves out that name alone, which is found without
        reading anything above it. For any other node the units decide (`_stands_in`), so that the
        answer reads the code of the unit holding each node and of the unit holding *exclude*, and
        no code of a unit between them.
        """
        if isinstance(exclude, JsIdentifier):
            return [node for node in nodes if node is not exclude]
        around = self._root_listed_above(exclude)
        return [node for node in nodes if not self._stands_in(node, exclude, around)]

    def _stands_in(self, node: Node, code: Node, around: Node | None) -> bool:
        """
        Whether *node* is *code* or lies below it, where *around* is the root listed above *code*
        (`_root_listed_above`): the units above *node* are climbed up to *around*, and only below
        *around* is the way up read, from *node* or from the root of the unit nested in *around*
        above it, up to *code* or *around*. Where the model lists no unit root above either node,
        the way up from *node* is read to the root.
        """
        unit = None if around is None else self._root_listed_above(node)
        if around is None or unit is None:
            return node is code or node.is_descendant_of(code)
        units = self._units
        start = node
        while unit is not around:
            if (holder := units.holding(unit)) is None:
                return False
            start, unit = unit, holder
        if code is around:
            return True
        cursor: Node | None = start
        while cursor is not None and cursor is not around:
            if cursor is code:
                return True
            cursor = cursor.parent
        return False

    def unit_as_read(self, node: Node) -> Node | None:
        """
        The unit whose code held *node* when a computation read it (`unit_of`): where an edit since
        detached *node* together with that unit, which the model then dropped, the root of that
        unit as the parents of *node* still name it, which the report of the edit names as a unit
        dropped (`refinery.lib.scripts.js.analysis.changes.ModelChange.dropped_units`).
        """
        if (unit := self.unit_of(node)) is not None or is_attached(node):
            return unit
        found = node if MODEL_UNITS.is_unit(node) else covering_unit(MODEL_UNITS, node)
        return None if found.is_program else found

    def _binding_value_channels(
        self,
        binding: Binding | None,
        arguments: dict[Binding | None, Node | None] | None = None,
        *,
        ignore_dynamic_rebinds: bool = False,
        compound_stores: bool = False,
        past_entry: bool = False,
    ) -> tuple[list[tuple[Node, Node]], bool]:
        """
        The readable value channels of *binding* as `(site, value)` pairs — the node whose execution
        installs the value, and the value expression — plus the completeness verdict `binding_values`
        documents. One derivation feeds `binding_values`, `values_at_call`, `singular_value`, and
        `binding_establishment_sites`, so they can never disagree about which channels a binding
        has. With *arguments* — a call's parameter-to-argument map — a parameter declaration of a
        covered binding is a readable channel carrying the mapped argument, the `values_at_call`
        reading; without it, a parameter declaration is an unseen channel. With
        *ignore_dynamic_rebinds* the dynamic-rebind conjunct is left out of the completeness
        verdict: the channels answer the one value the text spells, and whether a rebind crosses a
        given read stays the caller's ordering question over `binding_dynamic_rebind_sites`. With
        *compound_stores*, a store `compound_store` reads is a channel whose value is that store.
        With *past_entry*, the declaration of a parameter is no channel at all, the
        `values_past_entry` reading of one its first statement overwrites. The value of a
        lone-assignment channel is returned with its parentheses stripped, the normalization every
        consumer of `singular_value` has always received there.
        """
        if binding is None or not binding.declarations:
            return [], False
        channels: list[tuple[Node, Node]] = []
        complete = (
            ignore_dynamic_rebinds
            or not self.binding_maybe_reassigned_dynamically(binding)
        ) and not self.kept_by_the_host(binding)
        if binding.supplied_by_host and not any(
            isinstance(declaration_named_by(declaration), JsFunctionDeclaration)
            for declaration in binding.declarations
        ):
            complete = False
        for declaration in binding.declarations:
            parent = declaration.parent
            if (named := declaration_named_by(declaration)) is not None:
                copy = _copy_received_by(binding, named)
                if copy is None or (not copy.conditional and self.copy_stores_the_function(copy)):
                    channels.append((named, named))
                else:
                    complete = False
            elif isinstance(parent, JsVariableDeclarator) and parent.id is declaration:
                if declaration in binding.stored_elsewhere:
                    continue
                if loop_head_assigns(parent):
                    complete = False
                if parent.init is not None:
                    channels.append((parent, parent.init))
            elif (
                arguments is not None
                and binding in arguments
                and (parameter := _declared_parameter(declaration)) is not None
            ):
                argument = arguments[binding]
                default = parameter[2]
                if argument is not None:
                    channels.append((declaration, argument))
                if default is not None:
                    channels.append((declaration, default))
                elif argument is None:
                    complete = False
            elif past_entry and _declared_parameter(declaration) is not None:
                continue
            else:
                complete = False
        for write in binding.writes:
            if isinstance(write.parent, JsVariableDeclarator):
                self.read_around(write)
            stored = stored_value(write)
            if stored is None and compound_stores:
                stored = compound_store(write)
            if stored is None:
                complete = False
            else:
                channels.append((write, stored))
        return channels, complete

    @read_path(ReadKind.VALUES, subject='binding')
    def binding_value_sites(self, binding: Binding | None) -> list[ReferenceNode] | None:
        """
        Every node whose execution stores into *binding* (`Binding.store_sites`), or `None` where a
        value may arrive at no such node: the call writes the name before any statement runs
        (`Binding.written_at_entry`, a parameter, a catch or import binding, a function expression's
        own name), some access writes it without saying where (`Binding.has_indefinite_write`, a
        dynamic rebinding), the host supplies it, or a function it declares is in place before any
        statement of its scope runs. Ordering the sites against a point is the caller's, since that
        needs the dominance model this layer must not depend on.
        """
        if (
            binding is None
            or not binding.declarations
            or binding.written_at_entry
            or binding.has_indefinite_write
            or binding.supplied_by_host
            or self.binding_maybe_reassigned_dynamically(binding)
            or any(
                _where_it_stores(binding, declaration) is _DeclarationStore.ON_ENTRY
                for declaration in binding.declarations
            )
        ):
            return None
        return binding.store_sites

    @read_path(ReadKind.VALUES, subject='binding')
    def singular_value(self, binding: Binding | None) -> Node | None:
        """
        The single value node a *binding* provably holds: the sole entry of a complete
        `binding_values` answer. `None` when the binding is absent, stores more than one value, or has
        any channel the text does not spell — a name whose declaration carries a value and is then
        assigned holds two values across its life and is refused, as is every parameter. The value is
        what the name denotes wherever it is not in the value's temporal dead zone; a consumer that also
        needs the value established before a use orders it separately, since a bare-assignment binding
        reads `undefined` before its write. `EffectModel.function_of` is the function-typed specialization
        of this query, and it is the value-resolution the bare-assignment recognition sites route through
        instead of re-deriving binding shapes.
        """
        channels, complete = self._binding_value_channels(binding)
        if not complete or len(channels) != 1:
            return None
        return channels[0][1]

    @read_path(ReadKind.VALUES, subject='binding')
    def binding_establishment_sites(
        self, binding: Binding | None, *, ignore_dynamic_rebinds: bool = False,
    ) -> list[Node] | None:
        """
        The nodes that must all have executed before *binding*'s `singular_value` is installed, for a
        consumer that gates a use on execution order. An empty list when the value is hoisted into
        place before any statement runs — a function declaration — so no ordering is required; the
        declaration when the value is a function a copy Annex B makes stores there (`AnnexBCopy`);
        the declarator when the value is a `var`/`let`/`const` initializer, which is absent until that
        declarator runs; the class declaration when the value is a class, which is in its temporal
        dead zone until it runs; the recorded write when a lone assignment installs it
        (`f = function(){}`, the form namespace flattening leaves). `None` when the binding holds no
        single such value, so its presence cannot be ordered and the caller declines — decided by the
        same complete-singleton `binding_values` answer `singular_value` requires, so the two queries
        can never disagree about which bindings have an orderable value: one returns the value and
        the other the node that establishes it. With *ignore_dynamic_rebinds* that answer is read on
        the view `binding_values` documents, the one a positioned consumer orders rebind hazards
        against itself. Ordering the returned nodes against the use is the caller's job, since that
        needs the dominance model this layer must not depend on.
        """
        if binding is None:
            return None
        channels, complete = self._binding_value_channels(
            binding, ignore_dynamic_rebinds=ignore_dynamic_rebinds)
        if not complete or len(channels) != 1:
            return None
        site, _ = channels[0]
        if isinstance(site, JsFunctionDeclaration):
            return [site] if _copy_received_by(binding, site) is not None else []
        return [site]

    def is_shadowed(self, name: str, at: Node, outer: Scope) -> bool:
        """
        Whether *name*, referenced at *at*, resolves to a binding declared strictly inside *outer*
        rather than in *outer* itself or an enclosing scope. This replaces the various hand-rolled
        shadowing checks: a name shadowed below *outer* does not refer to *outer*'s binding.
        """
        binding = None
        if isinstance(at, JsIdentifier) and at.name == name:
            binding = self._copy_written_at(at)
        if binding is None:
            binding = self.lookup(name, self._node_scope.get(at))
        if binding is None:
            return False
        return outer.contains(binding.scope, strict=True)

    def _copy_written_at(self, node: Node) -> Binding | None:
        """
        The `var` Annex B copies the function into where *node* is the name of a function declared
        in a block: the declaration writes that name as well as declaring its own.
        """
        if not isinstance(node, JsIdentifier) or (own := self._binding_of.get(node)) is None:
            return None
        copy = _copy_made_by(own, node.parent)
        return None if copy is None else copy.var

    def may_run_as_strict(self, node: Node) -> bool:
        """
        Whether the code at *node* may run as strict code: the file may be an ES module, which is
        strict code throughout whatever its text says, or the text makes it strict.
        """
        return self.file_kind.may_be_an_es_module or strict_at(node)

    def annex_b_var_home_of(self, declaration: JsFunctionDeclaration) -> Node | None:
        """
        The function, script or static block whose `var` names the function *declaration* declares,
        or `None` where nothing outside the block holding it ever does, as `annex_b_var_home`
        answers it. A declaration written directly in the list of a body (`hoists_its_functions`) is
        answered by that rule, which reads no code but that of the body; for one written in a block,
        the answer is read off the copy Annex B makes of it (`AnnexBCopy`), which this model made by
        that rule, so no climb over the code around the declaration reads the lexical names on the
        way to the home. A copy that writes the `arguments` its home already has declares no `var`
        (`annex_b_target`).
        """
        if declaration.id is None:
            return None
        held = statement_list_holding(declaration)
        if held is not None and hoists_its_functions(held):
            return annex_b_var_home(declaration, self.file_kind)
        block = self.binding_of(declaration.id)
        if block is None or (copy := _copy_made_by(block, declaration)) is None:
            return None
        home = _scope_node_of(copy.var)
        return None if _writes_own_arguments(declaration, home, self.file_kind) else home

    def annex_b_copy_observed(self, declaration: JsFunctionDeclaration) -> bool:
        """
        Whether anything may observe the copy Annex B makes of the function *declaration*, declared
        in a block, or the `var` that copy declares: the `var` is read, written, named in a `with`
        body, exported, carried by an object handed to a call, reachable by reflection, or reached
        by code outside the file (`reached_from_outside`), as a browser navigates once the copy
        stores a function declared in a block at the top of a script under the name `location`. A
        write observes the `var` because without it the same assignment lands on whatever the name
        means outside the function, or creates a global. A declaration this model was not built
        over may be observed.
        """
        if declaration.id is None:
            return False
        block = self.binding_of(declaration.id)
        if block is None:
            return True
        copy = _copy_made_by(block, declaration)
        return copy is not None and (
            copy.observed
            or bool(self.writes_of(copy.var))
            or copy.var.has_indefinite_write
            or self.reflection_can_reach(copy.var)
            or self.reached_from_outside(copy.var)
        )

    def declaration_may_land(
        self,
        names: set[str],
        scope: Scope,
        *,
        exclude: Collection[Binding] = (),
    ) -> bool:
        """
        Whether declarations of *names* may be introduced directly in *scope*: none of them captures
        a use already meaningful there (`would_capture`), and none lands on a binding the host
        supplies (`Binding.supplied_by_host`), which no identifier of the text spells for that walk
        to find. At the top of a CommonJS file a `let` of a parameter's name makes Node refuse the
        file as CommonJS, and a `var` of it starts out holding what the host passed rather than
        `undefined`.

        None lands on a property of the global object a host reads (`lands_on_the_host`) or the
        program reads through the object (`lands_where_the_program_reads`) either: a `Function`
        body declaring `var onload` and spliced at the top would install a load handler the window
        then calls once more, and one declaring `var helper` would show the program a
        `globalThis.helper` it did not see. A pass that can give such a declaration another name
        asks both first and asks here about the name it chose.
        """
        if any(
            self.lands_on_the_host(name, scope) or self.lands_where_the_program_reads(name, scope)
            for name in names
        ):
            return False
        for name in names:
            binding = scope.bindings.get(name)
            if binding is not None and binding.supplied_by_host:
                return False
        return not self.would_capture(names, scope, exclude=exclude)

    def would_capture(
        self, names: set[str], scope: Scope, *, exclude: Collection[Binding] = (),
    ) -> bool:
        """
        Whether introducing a binding for any of *names* directly in *scope* would capture an
        identifier already meaningful there. Every use-position occurrence of one of *names* within
        *scope*, including in a nested function that would close over the new binding, must already
        resolve to a binding strictly nested below *scope* (see `is_shadowed`); otherwise that
        occurrence — free, inherited from an enclosing scope, or bound in *scope* itself — would be
        rebound by the introduced declaration.

        A use resolving to a binding in *exclude* is skipped: the edit the caller asks this for
        deletes that binding with the same splice that introduces the declaration, so the use is
        carried off rather than captured. The natural binding is what decides membership — a
        resolution walked past an excluded binding answers where the name would land *after* the
        edit, which is the question the callers below `_admit_reflected_body` ask of their free
        names, not the one this capture rule asks of a use the tree still holds.
        """
        return next(self._capturing_uses(names, scope, exclude), None) is not None

    def captured_names(
        self, names: set[str], scope: Scope, *, exclude: Collection[Binding] = (),
    ) -> set[str]:
        """
        Those of *names* for which `would_capture` holds, read in one walk of *scope*.
        """
        return {node.name for node in self._capturing_uses(names, scope, exclude)}

    def _capturing_uses(
        self, names: set[str], scope: Scope, exclude: Collection[Binding],
    ) -> Iterator[JsIdentifier]:
        for node in name_uses_in_scope(names, scope):
            binding = (
                self._copy_written_at(node)
                or self.lookup(node.name, self._node_scope.get(node))
            )
            if binding in exclude:
                continue
            if binding is None or not scope.contains(binding.scope, strict=True):
                yield node

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.WITH_STATEMENT,))
    def has_reflection_surface(self) -> bool:
        """
        Whether the program still contains a construct through which code could reference a global
        by name at runtime: a value-read of the `eval` or `Function` intrinsic in any form — a
        direct or indirect call, an alias (`var e = eval`), a comma sequence (`(0, eval)`), or a
        member access (`window.eval`, `g['Function']`) — a string-valued timer, a dynamic property
        read on the global object (`window[expr]`), a `with` statement, or a span of source this
        model never read, which may spell a name nothing here records. Computed conservatively
        (over-reporting is safe): while any such surface remains, a dead global must not be removed,
        because reflective code may read it. A computed global *write* names no global
        (`has_opaque_global_write` owns that question) and is not counted here.
        """
        return self._facts().with_statement or bool(self.opaque_reflection_sites())

    @read_path(
        ReadKind.PROGRAM,
        facts=(ProgramFact.IMPORT_DECLARATION, ProgramFact.WITH_STATEMENT, ProgramFact.UNREAD_SOURCE_SITES),
    )
    def has_unorderable_construct(self) -> bool:
        """
        Whether the program holds, anywhere, a construct that may rebind or run anything at a point
        no ordering places: a static import declaration, a `with` statement, or a span of source
        this model never read (`is_unread_source`), the script itself among them, as the spans are
        filed under the script (`_unread_source_sites`).
        """
        facts = self._facts()
        if facts.import_declaration or facts.with_statement:
            return True
        return bool(self._unread_source_sites(self.root))

    def _facts(self) -> ProgramFacts:
        """
        The facts of the program (`ProgramFacts`), which the build finds once the references and
        the names holding the global object are recorded; a question that reads them before is
        refused.
        """
        facts = self._layers.facts
        if facts is None:
            raise RuntimeError('the facts of the program are read before the build found them')
        return facts

    @read_path(ReadKind.STANDING, subject='function', facts=(ProgramFact.SPELLS_CALLER,))
    def reached_without_its_name(self, function: Node) -> bool:
        """
        Whether *function* may be called, constructed or handed out where no reference of a name
        holding it stands: the program may read the `caller` of a function (`spells_caller`), which
        is whichever function called the one it is read on; the body may reach the function through
        its own `arguments` (`arguments_name_their_function`); or the body reads `new.target`
        (`references_new_target`), which is the function itself wherever `new` runs it. The one
        answer every reader asking how a function may be invoked or obtained shares, memoized per
        function. The body is read where it shares `arguments` and `new.target` with *function*
        (`walk_receiver_scope`): the code of *function*, which holds the heritage and computed keys
        of a class nested in it, and of the arrows nested in it, which are noted as looked at
        (`_read_the_receiver_scope_of`), and nothing below a regular function nested in it.
        """
        self._read_the_receiver_scope_of(function)
        cached = self._answers.reached_unnamed.get(function)
        if cached is None:
            cached = self._answers.reached_unnamed[function] = (
                self.spells_caller()
                or arguments_name_their_function(function)
                or references_new_target(function)
            )
        return cached

    def _read_the_receiver_scope_of(self, function: Node) -> None:
        """
        Note, in the computation in progress where it notes the code around a node, that the code
        of every unit nested in *function* that shares its `arguments` and `new.target`
        (`walk_receiver_scope`) was looked at: the arrows nested in it, and the arrows nested in
        those. A class is no unit: its heritage and computed keys are code of the unit around it.
        """
        if not notes_the_code_around():
            return
        units = self.units
        pending = [function]
        while pending:
            if not units.knows(unit := pending.pop()):
                continue
            for inner in units.nested_in(unit):
                if isinstance(inner, JsArrowFunctionExpression):
                    read_the_code_of(inner)
                    pending.append(inner)

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.SPELLS_CALLER,))
    def spells_caller(self) -> bool:
        """
        Whether the program may read the `caller` of a function: it spells the name as a property
        it reads or destructures, in a string, or as a name that no binding of the program holds,
        which a `with` body may resolve to a property. In sloppy mode `g.caller` is whichever
        function called `g`, so such a program can reach every function that calls another one
        without naming it. A variable named `caller` and a key of that name in an object literal or
        a class read no such property. A fact of the program (`ProgramFacts`).
        """
        return self._facts().spells_caller

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.SPELLS_ARGUMENTS,))
    def spells_arguments(self) -> bool:
        """
        Whether the program may read the `arguments` of a function, in the sense `spells_caller`
        reads `caller`: outside strict mode `g.arguments` is the `arguments` object of the call of
        `g` that is running, and in JScript writing an element of it writes the parameter it maps.
        A program that spells the name only as the `arguments` of its own functions reads no such
        property. A fact of the program (`ProgramFacts`).
        """
        return self._facts().spells_arguments

    def _may_read_property_at(self, node: Node, name: str) -> bool:
        """
        Whether *node* may read the property *name* of a function, in the sense of `spells_caller`.
        """
        if isinstance(node, (JsStringLiteral, JsTemplateLiteral)):
            return string_spells(node, name)
        if isinstance(node, JsMemberExpression) and node.computed:
            return key_spells(node, name)
        if not isinstance(node, JsIdentifier) or node.name != name:
            return False
        parent = node.parent
        if isinstance(parent, JsProperty) and isinstance(parent.parent, JsObjectPattern):
            return True
        if names_a_property(node):
            return isinstance(parent, JsMemberExpression)
        return node not in self._binding_of and self.resolve(node) is None

    def host_reaches_global(self, name: str) -> bool:
        """
        Whether a host reads what the file stores under *name* from outside the file, in one of two
        ways. The host *environment* reads the property *name* of the global object: it calls the
        event handler stored there, navigates to the address stored there, or keeps it for the next
        page (`refinery.lib.scripts.js.analysis.environment.HostEnvironment.reads_stored_value`).
        Or the analyst declared the name one a host calls by name (`_names_an_entrypoint`), which
        finds what global code finds under it. A question about a binding asks `named_by_the_host`,
        which tells the two apart.
        """
        return self.environment.reads_stored_value(name) or self._names_an_entrypoint(name)

    def _names_an_entrypoint(self, name: str) -> bool:
        """
        Whether the analyst declared *name* one a host calls by name (*entrypoints*).
        """
        return names_an_entrypoint(self.options.entrypoints, name)

    def lands_on_the_host(self, name: str, scope: Scope) -> bool:
        """
        Whether a `var` or function declaration of *name* in *scope* would be a property of the
        global object the host has a part in: *scope* is the top scope of a script, and the host
        reads the property (`host_reaches_global`) or holds it before the script runs
        (`refinery.lib.scripts.js.analysis.environment.HostEnvironment.holds`). A declaration that
        lands there in place of one that bound a name of its own body stores into what the host
        reads, or reads what the host put there. A `let` there shadows it, or is refused with a
        `SyntaxError` where the property cannot be redefined.
        """
        return (
            scope is self.root_scope
            and not self.file_kind.scopes_declarations_to_the_file
            and (self.host_reaches_global(name) or self.environment.holds(name))
        )

    def lands_where_the_program_reads(self, name: str, scope: Scope) -> bool:
        """
        Whether a `var` or function declaration of *name* in *scope* would be a property of the
        global object the program reads through the object: *scope* is the top scope of a script,
        and the program reads the object under the key *name* (`global_keys_read`), as
        `typeof globalThis.g` does. A declaration that lands there in place of one that bound a
        name of its own body, or of a key of an object, gives that read a value it did not see.
        """
        return (
            scope is self.root_scope
            and not self.file_kind.scopes_declarations_to_the_file
            and name in self.global_keys_read()
        )

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.GLOBAL_KEYS_READ,))
    def global_keys_read(self) -> frozenset[str]:
        """
        The keys under which the program reads the global object through the object
        (`_global_keys_read_at`): what a declaration of the top scope of a script stores under one
        of them is seen there, where no reference to the declaration shows it. A fact of the
        program (`ProgramFacts`).
        """
        return self._facts().global_keys_read

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def named_by_the_host(self, binding: Binding) -> bool:
        """
        Whether a host may reach *binding* by name: the host *environment* reads the property of
        the global object under that name
        (`refinery.lib.scripts.js.analysis.environment.HostEnvironment.reads_stored_value`) and the
        binding is that property (`_is_the_global_property`), or the host calls it by name
        (`called_by_name`). A declared object is reached as much as a declared function, and the
        host converts a value stored in `location` or `name` to a string, which calls the methods it
        carries.
        """
        if self.environment.reads_stored_value(binding.name) and self._is_the_global_property(binding):
            return True
        return self.called_by_name(binding)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def kept_by_the_host(self, binding: Binding) -> bool:
        """
        Whether *binding* is a property of the global object that keeps a value of its own when the
        script stores one: the host holds it before the script runs
        (`refinery.lib.scripts.js.analysis.environment.HostEnvironment.keeps_its_own_value`), such
        as the `status` of a browser window, which keeps a string, or its `top`, which keeps the
        window, and the binding is a `var` at the top of a script or the one Annex B gives a
        function declared in a block there, neither of which declares a property of its own, or a
        name the script never declares. A store into such a name also finds a property the global
        object inherits, such as the `self` of a dedicated worker, which has no setter
        (`refinery.lib.scripts.js.analysis.environment.HostEnvironment.inherits_a_property_keeping_its_own_value`);
        a `var` declares a property of its own in front of that one. What a read of it gives is not
        what the file stored. A function declared at the top of the script replaces such a property
        with a variable of its own, where the copy Annex B makes of one declared in a block stores
        into it: a function declaration of the name no copy is made of where it runs.
        """
        environment = self.environment
        return (
            binding.kind in (BindingKind.VAR, BindingKind.FUNCTION, BindingKind.IMPLICIT_GLOBAL)
            and (
                environment.keeps_its_own_value(binding.name)
                or binding.kind is BindingKind.IMPLICIT_GLOBAL
                and environment.inherits_a_property_keeping_its_own_value(binding.name)
            )
            and self.reaches_global_object(binding)
            and not any(
                isinstance(function := declaration_named_by(declaration), JsFunctionDeclaration)
                and _copy_received_by(binding, function) is None
                for declaration in binding.declarations
            )
        )

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def called_by_the_host(self, binding: Binding) -> bool:
        """
        Whether a host may call the function *binding* holds: the host *environment* calls the
        event handler stored in the property of the global object under that name
        (`refinery.lib.scripts.js.analysis.environment.HostEnvironment.calls_handler`), and the
        binding is that property (`_is_the_global_property`), as a window calls its `onload`; or
        the host calls it by name (`called_by_name`).
        """
        if self.environment.calls_handler(binding.name) and self._is_the_global_property(binding):
            return True
        return self.called_by_name(binding)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def called_by_name(self, binding: Binding) -> bool:
        """
        Whether a host calls *binding* by its name, which the analyst declared one it calls
        (`_names_an_entrypoint`), and finds the binding there as global code does
        (`global_code_finds`), itself or through the `var` Annex B copies it into: a page's
        `onclick="run()"` finds a top-level `let run` of a script, which is no property of the
        global object.
        """
        return self._names_an_entrypoint(binding.name) and _itself_or_its_annex_b_copy(
            binding, self.global_code_finds
        )

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _is_the_global_property(self, binding: Binding) -> bool:
        """
        Whether *binding* is the property of the global object under its name
        (`reaches_global_object`), itself or through the `var` Annex B copies it into. The name
        alone does not decide it: a nested binding, a `let`, or anything a module scopes to the file
        never becomes a property of the global object.
        """
        return _itself_or_its_annex_b_copy(binding, self.reaches_global_object)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def reached_from_outside(self, binding: Binding) -> bool:
        """
        Whether code outside the file may reach *binding* by name at some point through the global
        object, reading what it holds, keeping a value of its own in it, or calling it: a host reads
        it (`named_by_the_host`), the host keeps a value of its own in it (`kept_by_the_host`), or
        code outside the file calls it (`called_from_outside`). An importer reaching an export is
        not among them: that is `Binding.exported`, which a caller asks beside this. A pass that
        could delete such a declaration or a store into it, fold a read of one into its value, or
        relocate one out of the global scope asks here before doing so, so that the answer is one
        predicate's rather than each pass's own.
        """
        return (
            self.named_by_the_host(binding)
            or self.kept_by_the_host(binding)
            or self.called_from_outside(binding)
        )

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def called_from_outside(self, binding: Binding) -> bool:
        """
        Whether code outside the file may call the function *binding* holds, by its name through
        the global object: a host calls it (`called_by_the_host`), or the file is a library,
        holding nothing but function declarations at its top (`declares_only_functions`), and
        *binding* names one of them as a property of the global object, which code that loads the
        library calls once the file has run. A pass asking where or how often a function runs asks
        here; one asking whether what a name holds is read asks `reached_from_outside`.
        """
        if self.called_by_the_host(binding):
            return True
        return (
            self.declares_only_functions()
            and self.reaches_global_object(binding)
            and any(
                isinstance(function := declaration.parent, JsFunctionDeclaration)
                and function.parent is self.root
                for declaration in binding.declarations
            )
        )

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def reached_without_a_read(self, binding: Binding) -> bool:
        """
        Whether code may reach *binding* where no read of it in the file stands: an importer reads
        it as an export, the call writes it on entry (`Binding.written_at_entry`), a body the file
        does not read is handed the object carrying it
        (`Binding.reachable_through_a_handed_object`), reflection reaches it
        (`reflection_can_reach`), or code outside the file reaches it by name
        (`reached_from_outside`). A reader asking whether the reads of a name are every way to what
        it holds asks here.
        """
        return (
            binding.exported
            or binding.written_at_entry
            or binding.reachable_through_a_handed_object
            or self.reflection_can_reach(binding)
            or self.reached_from_outside(binding)
        )

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def seen_without_its_name(self, binding: Binding) -> bool:
        """
        Whether code of the program may see *binding* in a way no identifier spelling its name
        shows: by what the model recorded of the binding (`Binding.seen_without_a_spelling`) or by
        reflection (`reflection_can_reach`). A pass that deletes, moves or renames a declaration
        because no spelling of its name is left asks here.

        Code outside the file is not among the answers: what such code does with a name differs by
        what the pass changes, so a pass removing a function asks `called_from_outside` and one
        removing a store `reached_from_outside` beside this. A listing is not among the answers of
        `reached_without_a_read` either, which a fold asks: a listing yields the name and never the
        value, so it reads nothing a fold could carry past it.
        """
        return binding.seen_without_a_spelling or self.reflection_can_reach(binding)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def importer_may_run_first(self, binding: Binding) -> bool:
        """
        Whether *binding* is exported from a module an importer can run in before its body has
        finished (`module_may_be_reentered`), so the importer can read it at a point the file's
        text does not order.
        """
        return binding.exported and self.module_may_be_reentered()

    def callable_from_outside(self, function: Node) -> bool:
        """
        Whether code outside the file can call *function* while the file's own text still runs, at
        a point that text does not order: a host calls a function it names (`called_by_the_host`)
        whenever the script hands it control, and an importer in an import cycle calls an export,
        one exported by name or an anonymous `export default function`, before the module's body
        has finished (`importer_may_run_first`). The functions of a library
        (`called_from_outside`) are not among them, and neither are the exports an importer outside
        every cycle reaches: code that loads the file calls those once it has run.
        """
        names = self.function_names(function)
        for binding in () if names is None else names.bindings:
            if self.importer_may_run_first(binding) or self.called_by_the_host(binding):
                return True
        return (
            isinstance(function.parent, JsExportDefaultDeclaration)
            and self.module_may_be_reentered()
        )

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.TRUSTED_ROOTS_WRITTEN,))
    def writes_a_trusted_root(self) -> bool:
        """
        Whether the code writes a built-in whose methods a fold runs
        (`refinery.lib.scripts.js.builtins.PURE_INTRINSIC_ROOTS`) by its name: the name stands in
        another role than a read, as the target of an assignment, an update or a pattern, or the
        code assigns to or updates a property read directly off the name. A fact of the program
        (`ProgramFacts`); what reads the whole program, such as a declaration of the name, a
        reflection surface or a store on the global object under a key only the runtime resolves,
        is for its readers to add.
        """
        return self._facts().trusted_roots_written

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.INSTALLS,))
    def installs_in_code(self) -> GlobalInstalls:
        """
        What the code installs that a read or a store of a global name may run, as far as the code
        of each unit tells (`_install_at`): whether it calls an installer, and the keys it installs
        under, `None` where an install bounds them by none. A fact of the program
        (`ProgramFacts`); what reads the whole program, such as a reflection surface, a store on
        the global object under a key only the runtime resolves or a write of the bare name
        `__proto__`, is for its readers to add. What the tests of each unit assumed of a key they
        could not read is recorded in `assumed_keys` where this is asked, since an answer that rests
        on it is wrong once a fold spells such a key as an installer: what the units recorded since
        it was asked last assumed, which costs what the updates since then built again.
        """
        facts = self._facts()
        self._kept.facts.take_install_assumptions(self.assumed_keys)
        return facts.installs

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.DECLARES_ONLY_FUNCTIONS,))
    def declares_only_functions(self) -> bool:
        """
        Whether the top level of the file holds function declarations and nothing else. A fact of
        the program (`ProgramFacts`).
        """
        return self._facts().declares_only_functions

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.CONSTRUCTORS_ESCAPE, ProgramFact.CONSTRUCTS_UNSEEN,))
    def constructions_may_be_hidden(self) -> bool:
        """
        Whether a function the program constructs may be constructed with arguments no call the
        text shows passes it: a constructor may escape (`constructors_may_escape`), or the program
        constructs one without naming it (`_constructs_unseen`), through a `constructor` property or
        through `new.target`. Facts of the program (`ProgramFacts`).
        """
        facts = self._facts()
        return facts.constructors_escape or facts.constructs_unseen

    def _extends_beyond_the_program(self, cls: JsClassDeclaration | JsClassExpression) -> bool:
        """
        Whether the class *cls* inherits from a constructor the program does not declare, a built-in
        such as `Array`, `Promise` or `RegExp` among them, whose methods construct a new instance of
        the class an instance has (`Symbol.species`) with arguments of their own: its `extends`
        clause, followed through the classes of the program it names, ends at anything but a class
        without one or a function of the program.
        """
        seen: set[int] = set()
        while id(cls) not in seen:
            seen.add(id(cls))
            heritage = strip_parens(cls.super_class)
            if heritage is None:
                return False
            if not isinstance(heritage, JsIdentifier):
                return True
            binding = self.resolve(heritage)
            if binding is None:
                return True
            value = strip_parens(self.singular_value(binding))
            if isinstance(value, (JsFunctionDeclaration, JsFunctionExpression)):
                return False
            if not isinstance(value, (JsClassDeclaration, JsClassExpression)):
                return True
            cls = value
        return True

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.CONSTRUCTORS_ESCAPE,))
    def constructors_may_escape(self) -> bool:
        """
        Whether a constructor may run on a receiver or with arguments of the program's choice: the
        program spells `"constructor"` in a string or in a concatenation of constant strings, reads
        a `constructor` property other than to construct with it, compare it, read its name or test
        it, or destructures one. An instance reaches the function that built it through that
        property, and so does its prototype. A fact of the program (`ProgramFacts`).
        """
        return self._facts().constructors_escape

    def strings_still_unseen(self) -> frozenset[str]:
        """
        The names of `refinery.lib.scripts.js.keys.STRINGS_READ_ANYWHERE` whose readers answer no
        for this program, so that a string spelling one anywhere would change an answer: one
        spelling `constructor` lets a constructor escape (`constructors_may_escape`), one spelling
        `caller` may read the function that called another (`spells_caller`), and one spelling
        `arguments` may read the `arguments` of the call of a function that runs
        (`spells_arguments`).
        """
        unseen: set[str] = set()
        if not self.constructors_may_escape():
            unseen.add('constructor')
        if not self.spells_caller():
            unseen.add('caller')
        if not self.spells_arguments():
            unseen.add('arguments')
        return frozenset(unseen)

    def literal_shows_a_name(self, replaced: Node, text: str, string: bool) -> bool:
        """
        Whether a value whose key is *text*, a string where *string* says so and otherwise a number,
        a boolean or `null`, written in place of *replaced*, shows this model a fact it does not
        record: an answer assumed that *replaced*, or a parenthesis or a concatenation the value
        completes, is none of the names a reader looked for, and the key read there is one of them
        (`refinery.lib.scripts.js.keys.KeyAssumptions.revealed_by`); or a string on that climb
        spells a name whose readers look at every string and still answer no
        (`strings_still_unseen`). The climb starts at *replaced*, which still stands in the tree,
        and builds each string from the one below it (`refinery.lib.scripts.js.keys.spelled_upward`).

        Every other such write leaves the answers no more permissive than they were. A reader of a
        key without a text either records that it read it as none of the names it looked for
        (`refinery.lib.scripts.js.keys.KeyAssumptions.assume`), or reads it as a key that may be
        any (`refinery.lib.scripts.js.keys.key_may_be`), which only grows more permissive once the
        key is known; a reader that records nothing answers no only where no is the stricter
        answer.
        """
        assumed = self.assumed_keys
        unseen = self.strings_still_unseen()
        return any(
            spelled in unseen or assumed.revealed_by(node, spelled)
            for node, spelled in spelled_upward(replaced, text, string)
        )

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.OBSERVED_HAND_OVER, ProgramFact.OPAQUE_GLOBAL_WRITES,))
    def has_opaque_global_write(self) -> bool:
        """
        Whether the program stores a property on the global object under a key only the runtime
        resolves (`window[expr] = x`), or installs one there under such a key
        (`opaque_global_write`), so an intrinsic or a script-scope name may hold something else
        than what the text spells once the program runs. The read-naming question
        `has_reflection_surface` answers is unaffected by such a write — storing a property names
        nothing and runs nothing — but the *replacement* questions are not: a written key may be
        `Math`, `String`, or the name a top-level `var` carries, so a consumer that trusts an
        intrinsic by name, or that a script-scope binding keeps its spelled value, refuses while
        this holds.

        Detection is model-aware, distinct from the spelling-level exemption
        `_is_reflective_member` grants the same sites: a base may be the global object here
        (`may_be_the_global_object`), so a local holding the object (`var g = globalThis;
        g[k] = 1`) and the receiver a sloppy call supplies a write through (`this[k] = 1`) are
        both counted, not only its spelled names — the alias would otherwise store a global under
        a key the spelling never saw, and the receiver is the one spelling a callee can choose
        freely. Every store form counts
        (`is_member_write_target`: plain and compound assignment, update, `delete`, `for-in`/`for-of`
        heads, destructuring patterns), so the fact stands on its own wherever a consumer consults it.
        The sites are a fact of the program (`ProgramFacts`), which the build finds once it has
        recorded the references through the global object: which member accesses reach the object
        depends on the names holding it, which that step finds from the writes it records, so an
        answer taken inside it would depend on how far it had got; asked there, the conservative
        `True` is answered instead of a partial fact.
        """
        if self._recording_def_use:
            return True
        return self._layers.observed_hand_over or bool(self._facts().opaque_global_writes)

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.OPAQUE_GLOBAL_WRITES,))
    def _located_opaque_global_writes(self) -> list[JsMemberExpression]:
        answers = self._answers
        if answers.opaque_global_write_sites is None:
            answers.opaque_global_write_sites = list(self._facts().opaque_global_writes)
        return answers.opaque_global_write_sites

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.OBSERVED_HAND_OVER, ProgramFact.OPAQUE_GLOBAL_WRITES,))
    def opaque_global_write_sites(self) -> list[JsMemberExpression] | None:
        """
        The member expressions storing a property on the global object under a key only the runtime
        resolves — the located form of the fact `has_opaque_global_write` reports, for a consumer
        that orders the fact's consequences rather than refusing on it. `None` when the fact holds
        without a site to order: an observed hand-over of the object to a callee that may write it,
        or an answer taken while the reference-recording walk is still running, where the boolean
        answers `True` for the same reason. A consumer that turns sites into kills treats `None` as
        volatility it cannot locate.
        """
        if self._recording_def_use:
            return None
        sites = self._located_opaque_global_writes()
        if sites or not self._layers.observed_hand_over:
            return sites
        return None

    def opaque_global_write_replacement_sites(self, binding: Binding) -> list[JsMemberExpression] | None:
        """
        The opaque global writes that could replace the value *binding* holds, or `None` when that
        question cannot be answered in sites. Only a property of the global object is replaceable,
        in some way the file may run (`_global_object_may_hold`), so any other binding answers
        `None`: its reflection hazards, if any, are not this write's. Such a property under a
        reflection surface answers `None` too, since any surface could write the name from anywhere,
        and so does the fact when it holds without a site (`opaque_global_write_sites`). `None`
        therefore means the binding is reflection-reachable for reasons no located site spells, and
        a consumer that turned sites into kills keeps the value volatile instead.
        """
        if not self._global_object_may_hold(binding) or self.has_reflection_surface():
            return None
        return self.opaque_global_write_sites()

    def _global_code_may_name(self, binding: Binding) -> bool:
        """
        Whether code running in the global scope, which every reflective surface but a direct `eval`
        runs, can name *binding* in some way the file may run: it finds the binding
        (`global_code_finds`), or the binding leaves its name to a global where it is absent
        (`_leaves_its_name_to_a_global`).
        """
        return self._finds_in_global_code(binding) or self._leaves_its_name_to_a_global(binding)

    def _global_object_may_hold(self, binding: Binding) -> bool:
        """
        Whether *binding* is a property of the global object in some way the file may run, which a
        store into the object under a key only the runtime knows may replace: it is one
        (`reaches_global_object`), or it leaves its name to the global object where it is absent
        (`_leaves_its_name_to_a_global`). A top-level `let`, `const` or `class` of a script is not,
        and no such store reaches it.
        """
        return self.reaches_global_object(binding) or self._leaves_its_name_to_a_global(binding)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def replaceable_by_an_opaque_global_write(self, binding: Binding) -> bool:
        """
        Whether a store into the global object under a key only the runtime resolves may replace
        the value of *binding*: it is a property of the object in some way the file may run
        (`_global_object_may_hold`), and the program makes such a store (`has_opaque_global_write`),
        which may hold without a site to order, as a hand-over of the object to a callee that may
        write it does (`opaque_global_write_sites`). One of the two channels of code the model cannot
        read that a complete `binding_values` answer leaves out; the other is reflective code, which
        may name the binding (`reachable_by_opaque_reflection`).
        """
        return self._global_object_may_hold(binding) and self.has_opaque_global_write()

    def _leaves_its_name_to_a_global(self, binding: Binding) -> bool:
        """
        Whether *binding* is one of the top scope that may be absent, which leaves its name to a
        global in the reading without it (`Binding.may_be_absent`).
        """
        return binding.may_be_absent and binding.scope is self.root_scope

    def _named_by_code_of_its_function(self, binding: Binding) -> bool:
        """
        Whether *binding* belongs to its function, or to the function a CommonJS host wraps around
        the file, in some way the file may run, so that a direct `eval` there can name it: every
        binding global code alone names is left out (`_global_code_may_name`). A binding of the top
        scope that may be absent is both, the file's own where it exists and a global's name where
        it does not (`Binding.may_be_absent`).
        """
        return binding.may_be_absent or not self._global_code_may_name(binding)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def reflection_can_reach(self, binding: Binding) -> bool:
        """
        Whether a runtime name lookup could read or write *binding* without a reference this model
        records. Derived over the precise dynamic-scope facts. A global is reachable through any
        reflective surface — `eval`, `Function`, a string timer, dynamic global access, `with` — all
        of which run in the global scope, so it defers to the whole-program
        `has_reflection_surface`, and, where it is a property of the global object
        (`_global_object_may_hold`), by an opaque global write rebinding its name
        (`has_opaque_global_write`), which no reference records either. A function-local is
        reachable only from within its own function and only by name: a `with` body that names
        it (a `dynamic_references` entry), a direct `eval` in the function
        (`local_reachable_by_direct_eval`), or a span of the function this model never read
        (`unread_source_can_reach`), which may spell the name where nothing records that it does.
        A `with` that never names it cannot reach it, and reflective code in the global scope
        cannot name a local — so the local answer is exact, while the global one stays
        conservative (any surface).

        Where the file is a module of either kind a declaration of the top-level scope is scoped to
        the file: global-scope code cannot name it, so it is reached the way a function-local is,
        from the file's own text only (`reflection_can_reach_from_its_scope`). An implicit global
        stays a global.

        A function declared in a block is reached wherever the `var` Annex B copies it into is
        (`AnnexBCopy.observed`): code run from a string at the top of a script calls such a
        function through the copy, never through the binding of the block.
        """
        return _itself_or_its_annex_b_copy(binding, self._reflection_can_name)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _reflection_can_name(self, binding: Binding) -> bool:
        """
        Whether a runtime name lookup could read or write *binding* under its own name, as
        `reflection_can_reach` describes it.
        """
        if self._global_code_may_name(binding):
            if self.has_reflection_surface() or binding.name in self.trusted_text_sites().named:
                return True
            return self.replaceable_by_an_opaque_global_write(binding)
        return self.reflection_can_reach_from_its_scope(binding)

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.TRUSTED_TEXT_SITES,))
    def trusted_text_sites(self) -> TextSites:
        """
        The sites running code the trusting model reads from texts the program spells
        (`_trusted_code_at`), with the names those texts spell: code may name the binding of each of
        them there, as a reflective surface may name any anywhere. Filed with the direct `eval`
        sites, before any fact of the program is found (`ProgramLayers`).
        """
        return self._layers.trusted_text_sites

    def _trusted_text_sites_naming(self, binding: Binding) -> tuple[TextSite, ...]:
        """
        The sites running code the trusting model reads from texts the program spells that may name
        *binding* (`trusted_text_sites`): those whose texts spell its name, where code global code
        runs can name it, and the direct `eval` calls in its own function whose texts spell its name
        or are not read whole, where code of its function can.
        """
        sites = self.trusted_text_sites()
        named = sites.named.get(binding.name, ())
        owner = binding.scope.var_scope
        naming: list[TextSite] = []
        if owner is None or binding.kind is BindingKind.IMPLICIT_GLOBAL or self._global_code_may_name(binding):
            naming.extend(named)
        if owner is not None and self._named_by_code_of_its_function(binding):
            naming.extend(
                site for site in (*named, *sites.unread)
                if site.direct and site.node.is_descendant_of(owner.node)
            )
        return tuple(dict.fromkeys(naming))

    def reflection_can_reach_from_its_scope(self, binding: Binding) -> bool:
        """
        Whether code standing in the scope of *binding* that this model cannot read could name it: a
        `with` body that names it, a direct `eval` in its function, or a span of that function this
        model never read. The scope of an implicit global is the global scope, where every
        reflective surface runs. Code in the global scope outside the file is not asked about, which
        is the whole question for a binding scoped to a function or to a module and one half of it
        for a declaration of a script's top scope (`reflection_can_reach`).
        """
        owner = binding.scope.var_scope
        if owner is None or binding.kind is BindingKind.IMPLICIT_GLOBAL:
            return (
                self.has_reflection_surface()
                or self.has_opaque_global_write()
                or binding.name in self.trusted_text_sites().named
            )
        return (
            bool(binding.dynamic_refs)
            or self._function_has_direct_eval(owner.node)
            or bool(self._unread_source_sites(owner.node))
            or bool(self._trusted_text_sites_naming(binding))
        )

    def reachable_by_opaque_reflection(self, binding: Binding) -> bool:
        """
        Whether an opaque reflective surface — a value-read of `eval` or `Function`, a string timer,
        a dynamic access on the global object, or a span of source this model never read — could
        name *binding* at runtime with no reference this model records. Unlike
        `reflection_can_reach`, a `with` body is not counted: a `with` that names the binding is
        attributed precisely as a `dynamic_references` entry, so a caller that already consults
        `dynamic_refs` needs only the opaque surfaces here, the ones that leave no attributable
        reference. A global is reachable through any such surface, all of which run in the global
        scope; a function-local only through a direct `eval` or an unread span in its own function,
        since a surface running in the global scope cannot name a local. The boolean companion of
        `reflection_surface_sites` — true exactly when that site list is non-empty.
        """
        return bool(self.reflection_surface_sites(binding))

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def rewritable_by_code_it_cannot_read(self, binding: Binding) -> bool:
        """
        Whether code this model cannot read may store a value into *binding* where no write it
        records says so: an opaque reflective surface that can name it
        (`reachable_by_opaque_reflection`), or, where the binding is a property of the global
        object, a store into the object under a key only the runtime resolves
        (`has_opaque_global_write`). These are the stores a complete `binding_values` answer leaves
        out for a binding of the script. Unlike `reflection_can_reach`, a `with` body is not
        counted: what one names is a dynamic reference, and `binding_maybe_reassigned_dynamically`
        answers for the stores among them. A function declared in a block is rewritten wherever the
        `var` Annex B copies it into is (`AnnexBCopy.observed`), as `reflection_can_reach` reads it.
        """
        return _itself_or_its_annex_b_copy(binding, self._rewritable_under_its_name)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _rewritable_under_its_name(self, binding: Binding) -> bool:
        """
        Whether code this model cannot read may store a value into *binding* under its own name, as
        `rewritable_by_code_it_cannot_read` describes it.
        """
        if self.reachable_by_opaque_reflection(binding):
            return True
        return self.replaceable_by_an_opaque_global_write(binding)

    def reflection_surface_sites(self, binding: Binding) -> list[Node]:
        """
        The AST nodes of the opaque reflective surfaces that could name *binding* at runtime with no
        reference this model records — the points no reflected invocation of it can precede. A
        caller ranks a definition against these to prove it runs before every such invocation, the
        site-level companion of `reachable_by_opaque_reflection`. For a global (script-scope)
        binding they are the whole-program opaque surfaces (`opaque_reflection_sites`), each
        running in the global scope and able to name any global; for a function-local, the direct
        `eval` sites in its owning function (`_direct_eval_sites`) and the spans of that function
        this model never read (`_unread_source_sites`), the only opaque surfaces that stand in the
        local's own scope and can name it. Either also has the sites running code the trusting
        model reads from texts that may name it (`_trusted_text_sites_naming`), where the code is
        built: code built there runs there or later, so a definition ranked before the site is
        ranked before every run. Empty exactly when the binding is not opaque-reflection reachable.
        A `with` surface is not included — a `with` that names the binding is attributed as a
        `dynamic_references` entry a caller consults separately.
        """
        owner = binding.scope.var_scope
        texts = [site.node for site in self._trusted_text_sites_naming(binding)]
        if owner is None or self._global_code_may_name(binding):
            return [*self.opaque_reflection_sites(), *texts]
        return [*self._direct_eval_sites(owner.node), *self._unread_source_sites(owner.node), *texts]

    @read_path(ReadKind.STANDING)
    def runs_code_naming_nothing_of_the_file(self, site: Node) -> bool:
        """
        Whether the reflective surface *site* runs code that names nothing the file binds: code
        built from texts the site spells (`_code_run_at`), which reaches nothing past the names it
        spells (`suspected_code_reaches_past_its_names`), none of them a name a lookup finds from
        the scope the code runs in (`looked_up_from`), with no `with` body around a direct `eval`,
        whose object may answer any of them. Code built from text reaches more only through a code
        runner of the file, which is a surface of its own, and through the global object, which
        the reading counts. A site the model never read is opaque.
        """
        if (code := self._code_run_at(site)) is None:
            return False
        call, scope, function, sources = code
        if scope is None or not self.knows(call):
            return False
        read_the_code_of(self.unit_of(call))
        cursor = scope
        while cursor is not None:
            if cursor.is_dynamic:
                return False
            cursor = cursor.parent
        environment = self.environment
        for source in sources:
            if (reading := read_code(source, function, nested=True)) is None or reading.escapes:
                return False
            if any(self.looked_up_from(name, scope) is not None for name in reading.names):
                return False
            if suspected_code_reaches_past_its_names(source, function, environment):
                return False
        return True

    def _code_run_at(self, site: Node) -> tuple[Node, Scope | None, bool, list[str]] | None:
        """
        The code the reflective surface *site* runs where the site builds it from texts it spells:
        the call running it, the scope the code runs in, whether the code is a function a
        constructor builds, and every source the code may be
        (`refinery.lib.scripts.js.keys.spelled_code_texts`). A direct `eval` runs its code in the
        scope of the call; an `eval` read and called on the spot and a string timer run theirs in
        the global scope; a `Function` read and called or constructed on the spot builds a
        function of the global scope from its texts
        (`refinery.lib.scripts.js.analysis.texts.built_function_source`), the last the body and the
        others its parameters, under every choice of them up to `_MOST_BUILT_FUNCTIONS`. `None` for
        any other site, and where a value of an argument may be any text.
        """
        builds = False
        if isinstance(site, JsCallExpression):
            if is_direct_eval_call(site):
                call: Node | None = site
            elif _is_string_timer(site, UNHELD):
                call = site
            else:
                return None
        elif isinstance(site, JsIdentifier) and site.name in REFLECTIVE_INTRINSICS:
            call = _call_through_a_comma(site)
            builds = site.name == 'Function'
        elif isinstance(site, JsMemberExpression) and key_is(site, REFLECTIVE_INTRINSICS, NO_IS_STRICTER):
            call = call_of(site)
            builds = key_is(site, _FUNCTION_KEY, NO_IS_STRICTER)
        else:
            return None
        if not isinstance(call, (JsCallExpression, JsNewExpression)) or not call.arguments:
            return None
        if builds:
            choices: list[tuple[str, ...]] = []
            for argument in call.arguments:
                if (texts := spelled_code_texts(argument)) is None:
                    return None
                choices.append(texts)
            if math.prod(len(texts) for texts in choices) > _MOST_BUILT_FUNCTIONS:
                return None
            sources = [built_function_source(parameters, body) for *parameters, body in itertools.product(*choices)]
        elif not isinstance(call, JsCallExpression) or (texts := spelled_code_texts(call.arguments[0])) is None:
            return None
        else:
            sources = list(texts)
        direct = is_direct_eval_call(call) and not builds
        return call, self.scope_of(call) if direct else self.root_scope, builds, sources

    def local_reachable_by_direct_eval(self, binding: Binding) -> bool:
        """
        Whether a direct `eval` positioned to name *binding* could read or write it with no reference this
        model records. True only for a function-local whose owning function — or a closure nested inside
        it, which inherits its scope — contains a direct `eval`, the one reflective surface that runs in
        the caller's own scope and can therefore name a local. False for a global: an opaque global-scope
        surface can name any global, but that is what the whole-program `reflection_can_reach` answers, and
        freezing every global on it is an over-approximation the caller must choose to accept, not a fact
        this query asserts. The `with` surface is not counted — a `with` body's accesses are attributed
        precisely as `dynamic_references`, so only the opaque `eval` case needs this per-function answer.
        A binding of the top scope that may be absent is a local of the CommonJS wrapper where it
        exists, and counts as one (`_named_by_code_of_its_function`).
        """
        owner = binding.scope.var_scope
        if owner is None or not self._named_by_code_of_its_function(binding):
            return False
        return self._function_has_direct_eval(owner.node)

    def unread_source_can_reach(self, binding: Binding) -> bool:
        """
        Whether a span of source this model never read stands where it could name *binding*. Such a
        span is text the file holds at a definite position, and nothing says what it references, so
        everything in scope where it stands may be read or written by it with no reference this
        model records. A binding of the script is within reach of every span in the file; a
        function-local only of one inside its own function, since no span outside it can name a
        local.

        This is not folded into the `eval` answers, even though both surfaces are opaque, because
        the two are known to different degrees. Whether an `eval` anywhere in a file rebinds a given
        global is a question about text no one has, and freezing every global on it is the
        over-approximation `local_reachable_by_direct_eval` documents as refused; an unread span is
        the file's own text, standing in one place, and refusing to count it is what drops the write
        that text spells.
        """
        owner = binding.scope.var_scope
        if owner is None or self._global_code_may_name(binding):
            return bool(self._unread_source_sites(self.root))
        return bool(self._unread_source_sites(owner.node))

    def free_name_reachable_by_direct_eval(self, node: Node) -> bool:
        """
        Whether a direct `eval` could have installed a binding that a free name at *node* reads instead
        of the global one. `resolve` answering `None` means this model saw no declaration of the name,
        which is not the same as there being none: `eval('var undefined = 4')` declares one that no
        reference here records, and a read of that name afterwards is the binding, not the global.

        Only `var` and function declarations escape an `eval` — a `let` inside one lives in a scope
        discarded with the call — so a binding it installs lands in the var scope the call itself stands
        in, and is visible at *node* exactly when that var scope contains *node*'s scope. This is the
        mirror of `local_reachable_by_direct_eval`, which asks whether an `eval` can name a binding that
        already exists and therefore counts one nested *below* the binding's owner; a nested `eval`
        declares into its own function and so is not counted here.

        An `eval` whose own argument contains *node* is excluded, and that exclusion is about order
        rather than scope: the arguments of a call are evaluated before the call runs, so the code the
        `eval` is about to execute cannot have declared anything the argument reads. Without it,
        `eval(atob('...'))` — the shape most of this tool's corpus is written in — would refuse to read
        `atob` on the strength of the very `eval` it is decoding the body of.
        """
        scope = self.scope_of(node)
        if scope is None:
            return True
        return self._an_eval_before_declares(
            node,
            lambda owner: owner is None or owner.contains(scope),
        )

    def direct_eval_declares_below(self, node: Node, outer: Scope) -> bool:
        """
        Whether a direct `eval` could have installed a `var` that a name written at *node* finds
        before its lookup reaches the scope *outer*: one whose var scope contains the scope of
        *node* and lies strictly inside *outer*. The bounded form of
        `free_name_reachable_by_direct_eval`, for a caller about to declare the name in *outer*.
        """
        scope = self.scope_of(node)
        if scope is None:
            return True
        return self._an_eval_before_declares(
            node,
            lambda owner: owner is None or (
                owner.contains(scope)
                and outer.contains(owner, strict=True)
            ),
        )

    def _an_eval_before_declares(self, node: Node, where: Callable[[Scope | None], bool]) -> bool:
        """
        Whether *where* holds of the var scope of a direct `eval` that can have run before *node* is
        evaluated, or of `None` where the scope of one is unknown: of any of them but those whose
        own argument holds *node*, which is evaluated before its `eval` runs
        (`free_name_reachable_by_direct_eval`).
        """
        sites = self._direct_eval_sites(self.root)
        return bool(sites) and self._one_of_these_evals_before_declares(node, sites, where)

    @read_path(ReadKind.WHOLE)
    def _one_of_these_evals_before_declares(
        self,
        node: Node,
        sites: Sequence[Node],
        where: Callable[[Scope | None], bool],
    ) -> bool:
        """
        `_an_eval_before_declares` where the program holds the direct `eval` sites *sites*: whether
        the argument of one holds *node* is read off every node above *node*, a read of the whole
        program.
        """
        enclosing = {id(node)}
        cursor = node.parent
        while cursor is not None:
            enclosing.add(id(cursor))
            cursor = cursor.parent
        for site in sites:
            if any(id(argument) in enclosing for argument in getattr(site, 'arguments', ())):
                continue
            site_scope = self.scope_of(site)
            if where(site_scope.var_scope if site_scope is not None else None):
                return True
        return False

    def bare_name_reaches_the_host(self, name: str, at: Node) -> bool:
        """
        Whether a bare *name* read at *at* denotes what the host supplies under that name: nothing
        binds it where *at* stands, not even an assignment the model records as an
        `IMPLICIT_GLOBAL`, no `with` body between *at* and the global scope may supply it from its
        object, and no direct `eval` may have declared it (`free_name_reachable_by_direct_eval`).
        *at* need not be an identifier, so a pass can ask before it writes the name there, as one
        that rewrites a `this` to `globalThis` must.
        """
        scope = self.scope_of(at)
        return (
            scope is not None
            and self.lookup(name, scope) is None
            and not crosses_dynamic_scope(scope)
            and not self.free_name_reachable_by_direct_eval(at)
        )

    @read_path(
        ReadKind.VALUES,
        subject='binding',
        facts=(ProgramFact.DIRECT_EVAL_SITES, ProgramFact.UNREAD_SOURCE_SITES, ProgramFact.TRUSTED_TEXT_SITES),
    )
    def binding_dynamic_rebind_sites(self, binding: Binding) -> list[Node] | None:
        """
        The AST nodes at which a dynamic scope could rebind *binding*, or `None` for a rebind that
        holds no node to order: the write a call makes on entry (`written_at_entry`), which the text
        does not spell, and one by code the trusting model reads from a text that runs at a point no
        site places (`_text_kill_sites`), whose sites are a leg of their own. The located form of
        `binding_maybe_reassigned_dynamically`, which is re-derived from this answer, so the two
        can never disagree about which bindings are volatile: a consumer that gets a list holds a
        hazard per node, and one that gets `None` holds the nodeless kill. Each leg of the boolean
        contributes its nodes — a write through an object that aliases the binding
        (`indefinite_writes`), a `with`-body reference whose role is not a plain read, a direct
        `eval` in the owning function, and a span of source the model never read — with the two
        scope lines the boolean draws drawn identically: the eval leg is a function-local's only
        (a global is not frozen on a global-scope surface, and a binding of the top scope that may
        be absent is a local of the CommonJS wrapper where it exists), and the unread-source leg
        reaches a global from anywhere in the file but a local only from its own function. An
        empty list is a binding no dynamic scope can rebind. Memoized per binding once the model is
        built: while it is, the references made through objects aliasing a binding are still being
        recorded, and an answer taken then would depend on how far that had got.
        """
        self.read_around_the_dynamic_references_of(binding)
        stored = self._answers.dynamic_rebind_sites
        if binding in stored:
            return stored[binding]
        sites = self._dynamic_rebind_sites_of(binding)
        if self._built:
            stored[binding] = sites
        return sites

    def _dynamic_rebind_sites_of(self, binding: Binding) -> list[Node] | None:
        if binding.written_at_entry:
            return None
        if (texts := self._text_kill_sites(binding)) is None:
            return None
        owner = binding.scope.var_scope
        sites: list[Node] = [*binding.indefinite_writes, *texts]
        if owner is not None and self._named_by_code_of_its_function(binding):
            sites.extend(self._direct_eval_sites(owner.node))
        if owner is None or self._global_code_may_name(binding):
            sites.extend(self._unread_source_sites(self.root))
        else:
            sites.extend(self._unread_source_sites(owner.node))
        sites.extend(ref for ref in binding.dynamic_refs if self.dynamic_reference_may_store(ref))
        return sites

    def binding_maybe_reassigned_dynamically(self, binding: Binding) -> bool:
        """
        Whether a dynamic scope could rebind *binding* — give the name a new value through a surface
        the static `writes` set does not record. A `with` body that names it as an assignment target
        may rebind it (the target may instead be a property of the `with` object, but may equally be
        this binding, so it is treated as a possible rebind), a direct `eval` in its owning function
        can rebind it opaquely, and so can a span of source this model never read
        (`unread_source_can_reach`), whose text may spell an assignment to the name. A member write
        or method call through the name does not rebind it — the name keeps its value — so only a
        dynamic reference whose role is not a plain read counts. A write through an object that
        aliases the binding — `indefinite_writes` — is counted here too: it replaces the value under
        the name while leaving no entry that says with what. A consumer that judges a binding's
        value stable from `writes` alone must also consult this, since none of these reassignments
        leaves a `writes` entry; a script-scope binding reassigned only through an opaque `eval`
        stays the documented residual, as `local_reachable_by_direct_eval` reports it false there.
        The boolean form of `binding_dynamic_rebind_sites`: true exactly when that answer is
        `None` or holds a node.
        """
        sites = self.binding_dynamic_rebind_sites(binding)
        return sites is None or bool(sites)

    def binding_reflection_kill_sites(self, binding: Binding) -> list[Node] | None:
        """
        The AST nodes at which a reflective surface could change the value *binding* holds — the
        located kills a flow query orders a read against — or `None` when the question has no
        located answer.

        A binding global code names (`_global_code_may_name`) answers `None` under any
        whole-program reflective surface, which could write the name from anywhere. Without one, a
        property of the global object is replaceable only by an opaque global write, and the
        existing `opaque_global_write_replacement_sites` answer is the whole of it, while a
        top-level `let`, `const` or `class` of a script, which no store into the object reaches,
        answers no site; either also changes where code the trusting model reads from a text that
        spells its name runs, and answers `None` where that code may run at a point no site places
        (`_text_kill_sites`). A function-local can change value only
        through a surface standing in its own scope: a direct `eval` in its owning function or a
        span of that function this model never read (`reflection_surface_sites`), or a reference a
        `with` body resolves at runtime (`dynamic_references`). Every `with`-governed reference
        counts, read or not — reading the bare name consults the `with` object first, and a getter
        there runs code that can rebind the local — so only a located answer keeps that hazard
        orderable rather than refusing on it. Each site is a node a consumer that has ordered a
        definition against a use can also order the kill against; `None` is the volatility it
        cannot.
        """
        if (texts := self._text_kill_sites(binding)) is None:
            return None
        owner = binding.scope.var_scope
        if owner is None or self._global_object_may_hold(binding):
            if (sites := self.opaque_global_write_replacement_sites(binding)) is None:
                return None
            return [*sites, *texts]
        if self._global_code_may_name(binding):
            return None if self.has_reflection_surface() else texts
        return self.reflection_surface_sites(binding) + self.dynamic_references(binding)

    def _text_kill_sites(self, binding: Binding) -> list[Node] | None:
        """
        The sites at which code the trusting model reads from texts the program spells may change
        the value of *binding* (`_trusted_text_sites_naming`), or `None` where such code may run at
        a point no site places: a function built from texts and stored, a timer, or code that
        leaves code behind (`TextSite.runs_here`).
        """
        sites = self._trusted_text_sites_naming(binding)
        if not all(site.runs_here for site in sites):
            return None
        return [site.node for site in sites]

    @read_path(ReadKind.VALUES)
    def holds_what_the_host_passed(self, binding: Binding) -> bool:
        """
        Whether *binding* is supplied by the host and still holds what the host passed wherever it
        is read: nothing in the file declares or writes it, and no direct `eval` or span of source
        this model never read stands where it could. Where the ES-module reading leaves the name to
        a global, no reflective surface may reach it either.
        """
        return (
            binding.supplied_by_host
            and not binding.declarations
            and not binding.writes
            and self.binding_dynamic_rebind_sites(binding) == []
            and not (binding.may_be_absent and self.reflection_can_reach(binding))
        )

    @read_path(ReadKind.PROGRAM)
    def module_exports_unread(self) -> bool:
        """
        Whether nothing reads what the file stores in `module.exports`. Outside the file, only code
        that loads it reads its exports, and the run assumes none does unless told otherwise
        (`exports_read_outside`). Node's module registry is part of loading: a file reaching itself
        through `require.cache`, `require.main`, `process.mainModule` or a `require` or `import()`
        of its own path reads its exports as a loader does. Inside the file, the object the store
        replaces is read through the `module` the host passed, which is therefore named only as the
        target of a store `module.exports = v`, as the operand of `typeof`, or compared with `null`,
        and through the `arguments` of the function the host wraps around the file, which the file
        does not name, nor reaches through a function's `caller`. The answer is kept with the notes
        of what deciding it read (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`): what
        `module` and the `arguments` of the wrapper are, the values and references of `module`, the
        code of the units holding those references, and the facts of the program the questions
        about them read.
        """
        return self._answers.module_exports_unread.answer(None, self._compute_module_exports_unread)

    def _compute_module_exports_unread(self, notes: ReadNotes) -> bool:
        if self.exports_read_outside or not self.file_kind.may_be_commonjs:
            return False
        bindings = self.root_scope.bindings
        module = bindings.get('module')
        if module is None:
            return False
        for kind in (ReadKind.RESOLUTION, ReadKind.VALUES, ReadKind.REFERENCES):
            notes.read(module, kind)
        if not self.holds_what_the_host_passed(module):
            return False
        if self.reflection_can_reach(module) or self.local_reachable_by_direct_eval(module):
            return False
        if self.dynamic_references(module):
            return False
        references = self.references(module)
        for reference in references:
            if (unit := self.unit_of(reference)) is not None:
                notes.looked_at(unit)
        if not all(_tests_or_replaces_the_exports(reference) for reference in references):
            return False
        arguments = bindings.get('arguments')
        if arguments is not None:
            notes.read(arguments, ReadKind.RESOLUTION)
            notes.read(arguments, ReadKind.REFERENCES)
            if arguments.supplied_by_host and any(True for _ in self.references(arguments)):
                return False
        return not self.spells_caller()

    def supplied_from_outside(self, binding: Binding | None) -> bool:
        """
        Whether a name resolving to *binding* holds something the file does not supply: it resolves
        to no binding, so to a global the host may define, or to one the host passed and the file
        never replaces (`holds_what_the_host_passed`). A callee read through such a name runs
        nothing the file declares.
        """
        return binding is None or self.holds_what_the_host_passed(binding)

    def binding_never_reassigned(self, binding: Binding) -> bool:
        """
        Whether *binding* holds one value for its whole lifetime: it is never written after its
        declaration, statically (`writes`) or through a dynamic scope
        (`binding_maybe_reassigned_dynamically`). This is the value-stability contract a caller needs
        before treating the binding's initializer as its value everywhere — distinct from the
        orderability contract `dynamic_refs` expresses (whether every reference can be ranked), which a
        `with`-body read violates while a stable value does not. It does not itself require a single
        declaration; a caller that needs one checks `declarations` alongside.
        """
        return not self.writes_of(binding) and not self.binding_maybe_reassigned_dynamically(binding)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def reaches_global_object(self, binding: Binding) -> bool:
        """
        Whether *binding* is a property of the global object at runtime, which a read through the
        object such as `globalThis.x` finds: a binding global code finds under its name
        (`global_code_finds`) that is an implicit global or a `var` or function declaration. A
        top-level `let`, `const` or `class` of a script is no such property, although global code
        finds it under its name.
        """
        return self.global_code_finds(binding) and (
            binding.kind is BindingKind.IMPLICIT_GLOBAL or binding.is_hoisted
        )

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def global_code_finds(self, binding: Binding) -> bool:
        """
        Whether code running in the global scope finds *binding* under its name, in every way the
        file may run: a later script of the page, the event handler attribute of an element, a
        `Function` body, an indirect `eval`, a string timer, and a host calling the name. That is an
        implicit global, and where the file is a script, every declaration of its top scope itself,
        a `let`, `const` or `class` as much as a `var` or a function. A binding of a block nested
        below the top scope, and anything a module of either kind scopes to the file, is found by no
        such code.
        """
        return self._finds_in_global_code(binding)

    def _finds_in_global_code(self, binding: Binding) -> bool:
        """
        `global_code_finds` for a question that reads what *binding* is already.
        """
        if binding.scope is not self.root_scope:
            return False
        if binding.kind is BindingKind.IMPLICIT_GLOBAL:
            return True
        return not self.file_kind.scopes_declarations_to_the_file

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.MODULE_MAY_BE_REENTERED,))
    def module_may_be_reentered(self) -> bool:
        """
        Whether code of another module can run after this module is linked and before its body has
        finished (`lets_another_module_run`). A module in an import cycle with this one can then
        call an exported function before the declarations after its definition have run. A module
        that imports nothing is in no cycle and runs its whole body before any importer does, so
        every importer calls into it after its last statement.
        """
        return self._layers.module_may_be_reentered

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.DIRECT_EVAL_SITES,))
    def _direct_eval_sites(self, function: Node) -> Sequence[Node]:
        """
        The direct `eval` call sites within *function* — every call whose callee, once parentheses are
        stripped, is the bare identifier `eval` (see `is_direct_eval_call`), the one reflective surface
        that runs in the function's own scope and can therefore name its locals. Nested functions are
        included, since a direct `eval` in a closure inherits the enclosing locals. The `with` surface is
        not scanned — a `with` body's accesses are attributed precisely as dynamic references — so only
        direct eval needs a per-function answer. Filed for every scope owning variables while the
        model is built (`_record_def_use_references`), and computed once and memoized for any other
        node.

        The trusting model (`trust_eval`) answers no sites: a direct `eval` whose argument cannot be
        resolved is the one surface that model assumes inert, so every consumer that freezes a local
        on it — the rebind hazards, the reflection surfaces, the install question a free name asks —
        loses the eval leg alone, and the other legs a `with` body or an unread span carries keep
        refusing.
        """
        if self.trust_eval:
            return []
        return self._filed_direct_eval_sites(function)

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.DIRECT_EVAL_SITES,))
    def holds_a_direct_eval(self, function: Node) -> bool:
        """
        Whether the code of *function*, the functions nested in it included, holds a direct `eval`
        call, whatever this model assumes such a call to do: a question of the code, read off the
        sites the model files, of which `_direct_eval_sites` gives the trusting model none.
        """
        return bool(self._filed_direct_eval_sites(function))

    def _filed_direct_eval_sites(self, function: Node) -> Sequence[Node]:
        """
        The direct `eval` call sites within *function* as the model files them for a scope that owns
        variables, or computed once and memoized for any other node.
        """
        return _filed_sites(
            self._layers.direct_eval_sites,
            self._answers.direct_eval_sites,
            function,
            is_direct_eval_call,
        )

    def _function_has_direct_eval(self, function: Node) -> bool:
        return bool(self._direct_eval_sites(function))

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.UNREAD_SOURCE_SITES,))
    def _unread_source_sites(self, function: Node) -> Sequence[Node]:
        """
        The spans within *function* that this model never read — text the parser could not read, and
        a construct the file ended inside (see `is_unread_source`). Each stands where the function's
        own locals are in scope and says nothing about what it references, so it can name any of
        them with no reference this model records, exactly as a direct `eval` can. Nested functions
        are included, since a span inside one names the enclosing locals too. Filed and memoized the
        way `_direct_eval_sites` is.
        """
        return _filed_sites(
            self._layers.unread_source_sites,
            self._answers.unread_source_sites,
            function,
            is_unread_source,
        )

    def _reads_reflective_intrinsic(self, node: JsIdentifier) -> bool:
        """
        Whether *node* obtains the genuine `eval`/`Function` intrinsic as a value: a read of the bare name
        in a use position that resolves to no binding, so it denotes the intrinsic rather than a local
        shadow. Naming the intrinsic as a value is itself the reflective surface — once obtained it can be
        aliased, sequenced (`(0, eval)(...)`), or passed on, all beyond what this model tracks — so the read
        alone is conclusive, with no need to follow where the value flows. A binding site that declares the
        name (`function eval(){}`, `var Function`) introduces a shadow rather than reading the intrinsic,
        and a name that resolves to such a shadow is not the intrinsic, so neither is a surface.
        """
        if node.name not in REFLECTIVE_INTRINSICS:
            return False
        if not self.is_reference(node):
            return False
        if reference_role(node) is not Role.READ:
            return False
        return self.lookup(node.name, self._node_scope.get(node)) is None

    @staticmethod
    def _name_read_as_global_code(node: JsIdentifier) -> str | None:
        """
        The name the read of `eval` at *node* has global code read, where it is the callee of an
        indirect `eval` of a name, `(0, eval)('name')` or `(0, eval)('typeof name')`: the spelling
        into which the reflection pass turns such a read of a packed body, which global code reads
        as the global object's property of that name, or as no name at all. `None` for any other
        read. Whether the call reaches what the text does not show depends on the name
        (`_reads_a_wrapper_name_as_global_code`).
        """
        if node.name != 'eval':
            return None
        sequence = node.parent
        if not isinstance(sequence, JsSequenceExpression) or sequence.expressions[-1] is not node:
            return None
        if not all(isinstance(e, (JsNumericLiteral, JsStringLiteral)) for e in sequence.expressions[:-1]):
            return None
        call = call_of(sequence)
        if not isinstance(call, JsCallExpression) or len(call.arguments) != 1:
            return None
        text = call.arguments[0]
        if not isinstance(text, JsStringLiteral) or text.value is None:
            return None
        name = text.value.removeprefix('typeof ')
        if not is_identifier_name(name) or name in RESERVED_WORD_NAMES:
            return None
        return name

    def _reads_a_wrapper_name_as_global_code(self, name: str, notes: ReadNotes) -> bool:
        """
        Whether an indirect `eval` reading *name* as global code (`_name_read_as_global_code`)
        reads a name the CommonJS wrapper binds, so that the call does nothing else, reaches nothing
        the text does not show, and is no reflective surface. The name has to be one the host binds
        around the file (`Binding.supplied_by_host`) that global code does not see and that no
        access through the global object reaches: under a module reading, a store
        `globalThis.name = v` is recorded against the file's binding of the name, and the call would
        read what it stored. Any other name read this way may be the global object or an intrinsic,
        whose value goes on unseen. Read off the binding as published where the question is asked,
        which a hand-over of the global object recorded later in the build changes; *notes* note
        what it read of the binding.
        """
        binding = self.root_scope.bindings.get(name)
        if binding is None:
            return False
        for kind in (ReadKind.RESOLUTION, ReadKind.VALUES, ReadKind.REFERENCES):
            notes.read(binding, kind)
        return (
            binding.supplied_by_host
            and not self.reaches_global_object(binding)
            and not binding.indefinite_writes
            and not binding.reachable_through_a_handed_object
            and all(isinstance(reference, JsIdentifier) for reference in self.references(binding))
        )

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.CODE_LOADS,))
    def code_load_sites(self) -> list[Node]:
        """
        The calls by which the program has Node's `require` load code its text does not hold
        (`_loads_code_from_outside`): a file, a package, or a built-in module that runs code. What
        such code does is unknown; what a loaded module commonly does is set up globals, such as a
        `window` for code written for a page or an AMD `define`. A question that orders a point
        against code the text does not hold takes these as sites
        (`refinery.lib.scripts.js.analysis.tampering.TamperingModel`, and the `typeof` of a global
        name through
        `refinery.lib.scripts.js.analysis.tampering.TamperingModel.code_load_may_precede`). They
        are no reflection surface: that would withdraw every trust the whole program is asked for
        from a file that holds one in a function it never calls. A fact of the program
        (`ProgramFacts`).
        """
        answers = self._answers
        if answers.code_load_sites is None:
            answers.code_load_sites = list(self._facts().code_loads)
        return answers.code_load_sites

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.IMPORTS_CODE,))
    def imports_code(self) -> bool:
        """
        Whether the file has the host load code its text does not hold before its body runs: an
        `import` or an `export … from` declaration (`lets_another_module_run`) naming a module
        that is not a built-in one running no code (`_declaration_loads_code`). The host links and
        evaluates every such module before the first statement of the file, wherever the
        declaration stands, so no point of the file is ordered before the load. A fact of the
        program (`ProgramFacts`).
        """
        return self._facts().imports_code

    def _declaration_loads_code(
        self,
        declaration: JsImportDeclaration | JsExportAllDeclaration | JsExportNamedDeclaration,
    ) -> bool:
        """
        Whether *declaration* is an `import` or an `export … from` declaration
        (`lets_another_module_run`) naming a module that runs code the text does not hold
        (`specifier_loads_code`). Such a declaration stands only at the top of a module, where it is
        the whole of the code of its unit.
        """
        if not lets_another_module_run(declaration):
            return False
        source = declaration.source
        return self.specifier_loads_code(None if source is None else source.value)

    def _host_require_name(self, node: JsIdentifier | JsMemberExpression) -> JsIdentifier | None:
        """
        The name through which *node* may read the host's `require`: *node* itself where it is a
        reference spelled `require`, and the `module` of the member `module.require`, which is the
        same function; `None` for any other node. Whether the name holds what the host passed
        decides whether *node* reads it (`may_hold_what_the_host_passed`).
        """
        if isinstance(node, JsMemberExpression):
            base = strip_parens(node.object)
            if (
                isinstance(base, JsIdentifier)
                and base.name == 'module'
                and key_is(node, _REQUIRE, self.assumed_keys)
            ):
                return base
            return None
        if node.name == 'require' and self.is_reference(node):
            return node
        return None

    @read_path(ReadKind.VALUES)
    def _loads_through_names_holding_require(
        self,
        holders: Iterable[JsVariableDeclarator],
    ) -> list[JsCallExpression]:
        """
        The calls that load code through a name holding nothing but the host's `require`
        (`_holds_nothing_but`): `var r = require`, `var r = module.require`, and a name declared to
        hold such a name, as `r` in `var q = require, r = q`. *holders* are the declarators of the
        program whose value is a read of `require` (`_UnitFacts.holders`); each call through such a
        name is found the way a call of `require` is (`_loads_code_from_outside`). The calls are
        found from the bindings as published when the facts of the program are, so no fact of a
        unit rests on a declarator in another.
        """
        held: list[tuple[Binding, JsIdentifier]] = []
        seen: set[Binding] = set()
        for declarator in holders:
            value = strip_parens(declarator.init)
            if not isinstance(value, (JsIdentifier, JsMemberExpression)) or (name := self._host_require_name(value)) is None:
                continue
            if not isinstance(declarator.id, JsIdentifier) or (binding := self.binding_of(declarator.id)) is None:
                continue
            if binding not in seen and self._holds_nothing_but(binding, declarator):
                seen.add(binding)
                held.append((binding, name))
        loads: list[JsCallExpression] = []
        while held:
            binding, name = held.pop()
            for read in binding.reads:
                if not isinstance(read, JsIdentifier):
                    continue
                if (load := self._loads_code_from_outside(read, name)) is not None:
                    loads.append(load)
                    continue
                declarator = read.parent
                if (
                    isinstance(declarator, JsVariableDeclarator)
                    and declarator.init is read
                    and isinstance(declarator.id, JsIdentifier)
                    and (alias := self.binding_of(declarator.id)) is not None
                    and alias not in seen
                    and self._holds_nothing_but(alias, declarator)
                ):
                    seen.add(alias)
                    held.append((alias, name))
        return loads

    @staticmethod
    def _holds_nothing_but(binding: Binding, declarator: JsVariableDeclarator) -> bool:
        """
        Whether *binding* holds the value *declarator* gives it and nothing else: it is declared
        there alone, its declarator stores into it, and nothing else stores into it, spelled or not,
        before its scope runs or through an object handed on.
        """
        return (
            binding.declarations == (declarator.id,)
            and not binding.writes
            and not binding.indefinite_writes
            and not binding.dynamic_refs
            and not binding.stored_elsewhere
            and not binding.copies_received
            and not binding.written_at_entry
            and not binding.reachable_through_a_handed_object
        )

    def _loads_code_from_outside(self, node: JsIdentifier | JsMemberExpression, name: JsIdentifier) -> JsCallExpression | None:
        """
        The call `require(m)` *node* is the callee of, where it calls the host's `require` and may
        load code the text does not hold: *m* is not a string naming a built-in module that runs no
        code (`specifier_loads_code`). *name* is the name through which *node* may read the host's
        `require` (`_host_require_name`), and it does where the name resolves to no binding or to
        the one the host passed that the file does not declare or assign. `None` where *node* is no
        such callee. A name holding nothing but a read of `require` is followed to its calls, each
        of which is a site where it names a module that may run code; a `require` read for anything
        else is not followed: real programs hold it under another name (`global.r = require`) and
        call it with built-in names, and a site at every such read would order nothing after it.
        """
        if not self.may_hold_what_the_host_passed(name):
            return None
        call = enclosing_operator(node)
        if not isinstance(call, JsCallExpression) or strip_parens(call.callee) is not node:
            return None
        arguments = call.arguments
        if len(arguments) == 1 and isinstance(module := strip_parens(arguments[0]), JsStringLiteral):
            if not self.specifier_loads_code(module.value):
                return None
        return call

    @read_path(ReadKind.VALUES)
    def may_hold_what_the_host_passed(self, name: JsIdentifier) -> bool:
        """
        Whether the name *name* may read what the CommonJS host passed under it: it resolves to no
        binding, or to the one the host passed that the file does not declare or assign.
        """
        binding = self.resolve(name)
        return binding is None or (binding.supplied_by_host and not binding.declarations and not binding.writes)

    def specifier_loads_code(self, specifier: str | None) -> bool:
        """
        Whether loading the module *specifier* names runs code the file's text does not hold: it is
        not a built-in module that runs none (`node_require_runs_no_code`), nor `vm` under the
        trusting model, which assumes the code it runs inert since the program hands it as data.
        """
        if specifier is None:
            return True
        if node_require_runs_no_code(specifier):
            return False
        return not (self.trust_eval and specifier in ('vm', 'node:vm'))

    def _computed_read_aliases_a_global(self, member: JsMemberExpression) -> bool:
        """
        Whether *member* reads an unknown global under a runtime key through a name the file gives
        the global object — `g[k]` where `var g = globalThis`. `_is_reflective_member` recognizes
        the same read on a base spelled as the global object (`globalThis[k]`); an alias holds the
        object under another name, so a read of it under a key only the runtime resolves names any
        global just as the spelled base does, and is the same surface. A plain write (`g[k] = x`)
        stores a property and reads nothing, and is left to `has_opaque_global_write` as on the
        spelled base. The base is asked through the forms that hand a value on (`object_leaves`):
        `(c ? {} : g)[k]` may read any global.
        """
        if key_text(member) is not None or is_simple_assignment_target(member):
            return False
        return any(self.names_the_global_object(leaf) for leaf in object_leaves(member.object))

    def _is_opaque_surface(self, node: Node) -> bool:
        """
        Whether *node* is an opaque reflective surface: a span of source this model never read, an
        `import()`, a value-read of the `eval`/`Function` intrinsic, a reflective global-object
        member, a string-valued timer, or a destructuring of a reflective intrinsic out of the
        global object. A `with` statement is a surface of the whole program only and no opaque one.

        The unread span is tested before the shapes are, because a construct the file ended inside
        is one of those shapes: an unterminated call is a call, and what matters about it is the
        source that never followed it rather than what it would compute.

        The trusting model (`trust_eval`) declines to count the surfaces of the kinds it assumes
        inert, the question `_surface_is_trusted` answers per node, so the whole-program surface
        and the site list lose exactly those and keep the rest. A read of `eval` reading a name as
        global code is a surface here; the name decides whether it stays one
        (`opaque_reflection_sites`).
        """
        if is_unread_source(node):
            return True
        if isinstance(node, JsImportExpression):
            return True
        if isinstance(node, JsIdentifier):
            return self._reads_reflective_intrinsic(node) and not self._surface_is_trusted(node)
        if isinstance(node, JsMemberExpression):
            surface = (
                _is_reflective_member(node, self.assumed_keys, self._trusted_surface_keys())
                or self._computed_read_aliases_a_global(node)
            )
            return surface and not self._surface_is_trusted(node)
        if isinstance(node, JsCallExpression):
            return not self._surface_is_trusted(node) and _is_string_timer(node, self.assumed_keys)
        if isinstance(node, (JsVariableDeclarator, JsAssignmentExpression)):
            return self._destructures_a_reflective_intrinsic(node) and not self._surface_is_trusted(node)
        return False

    def _trusted_surface_keys(self) -> frozenset[str]:
        """
        The keys of a member read the model takes for no reflective surface
        (`_surface_is_trusted`).
        """
        return _TRUSTED_SURFACE_KEYS if self.trust_eval else frozenset()

    def _surface_is_trusted(self, node: Node) -> bool:
        """
        Whether the reflective surface at *node* is of a kind the trusting model assumes inert, so
        the surface walk declines to count it. The covered kinds are the ones that run code
        supplied as data this model cannot read: the callee read that spells a direct `eval` call,
        the `Function` intrinsic obtained as a value — a bare read of the name, a member key
        naming it, a `constructor` key whose yield flows onward or that builds code where it is
        read, or a destructuring of it out of the global object — and a string timer whose first
        argument is not a function literal.

        What is never trusted is a spelling of `eval` other than a direct call's callee — a value
        read of the bare name, an `eval` member key, a destructuring, or a destructuring key only
        the runtime resolves (`{[k]: e}`), which may extract `eval` — because that is indirect eval,
        which runs in the global scope; and a computed read of an unknown global consults no code
        this model cannot read. A span of source this model never read, a `with` body, and an
        `import()` reach this walk through their own branches and stay kept under both models.
        """
        if not self.trust_eval:
            return False
        if isinstance(node, JsCallExpression):
            return True
        if isinstance(node, JsIdentifier):
            if node.name == 'Function':
                return True
            return node.name == 'eval' and self._is_the_callee_of_a_direct_eval_call(node)
        if isinstance(node, JsMemberExpression):
            return key_is(node, _TRUSTED_SURFACE_KEYS, NO_IS_STRICTER)
        if isinstance(node, (JsVariableDeclarator, JsAssignmentExpression)):
            pattern = node.id if isinstance(node, JsVariableDeclarator) else node.left
            if not isinstance(pattern, JsObjectPattern):
                return False
            exposure = _pattern_reflective_exposure(pattern)
            return 'eval' not in exposure.named and not exposure.dynamic_key
        return False

    @staticmethod
    def _is_the_callee_of_a_direct_eval_call(node: JsIdentifier) -> bool:
        """
        Whether the read of `eval` at *node* is the callee that spells a direct `eval` call — the
        one position of the name the trusting model counts as the covered kind. Every other read of
        the name hands the intrinsic out for an indirect call, which no model trusts.
        """
        call = call_of(node)
        return call is not None and is_direct_eval_call(call)

    def _destructures_a_reflective_intrinsic(
        self, node: JsVariableDeclarator | JsAssignmentExpression,
    ) -> bool:
        """
        Whether *node* binds one of the reflective intrinsics out of the global object: an object
        pattern whose source may be the object (`may_be_the_global_object`) and that names `eval` or
        `Function` among its keys, or reads one under a key only the runtime resolves. `const {eval}
        = globalThis` is the same value-read of the intrinsic that the bare name spells — the pattern
        reads the property off the object and binds its value — so it is a reflection surface just as
        the bare spelling is, and `const {[k]: e} = globalThis` is the destructuring counterpart of
        the computed member read `globalThis[k]` (`_is_reflective_member`): its key may resolve to
        `eval` at runtime, so it is a surface too. A pattern destructuring anything else, or the same
        names out of any other object, binds a value the program chose and is no surface.
        """
        if isinstance(node, JsVariableDeclarator):
            pattern, source = node.id, node.init
        else:
            pattern, source = node.left, node.right
        if not isinstance(pattern, JsObjectPattern) or not self.may_be_the_global_object(source):
            return False
        exposure = _pattern_reflective_exposure(pattern)
        return bool(exposure.named) or exposure.dynamic_key

    @read_path(ReadKind.PROGRAM, facts=_OPAQUE_SURFACE_FACTS)
    def opaque_reflection_sites(self) -> list[Node]:
        """
        The AST nodes of the whole-program opaque reflective surfaces — a value-read of the
        `eval`/`Function` intrinsic, a reflective global-object member, a string-valued timer, an
        `import()`, or a span of source this model never read. A `with` statement is not opaque (its
        body's accesses are attributed as dynamic references) and is excluded. The surfaces are a
        fact of the program (`ProgramFacts`), and a read of `eval` reading a name as global code is
        left out where the name is one the wrapper binds (`_reads_a_wrapper_name_as_global_code`),
        which is asked of the bindings as published when the question is first asked of this
        version; empty exactly when the program has no opaque surface. The answer is kept with the
        notes of what deciding it read of the bindings of those names
        (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`).
        """
        return self._answers.opaque_surface_sites.answer(None, self._find_opaque_reflection_sites)

    def _find_opaque_reflection_sites(self, notes: ReadNotes) -> list[Node]:
        notes.read_facts(_OPAQUE_SURFACE_FACTS)
        facts = self._facts()
        exempt = {
            site for site, name in facts.read_as_global_code
            if self._reads_a_wrapper_name_as_global_code(name, notes)
        }
        return [site for site in facts.reflection_surfaces if site not in exempt]

    def _build_def_use(self):
        """
        Record every reference of the program against the binding it reaches, and find the facts
        that read the whole program, from what each unit gives them: what its identifiers record
        (`_record_uses`) and what its code gives the rest (`_UnitLayers`), kept from the model
        before for every unit whose part reads nothing that changed. The identifier references come
        first, the names holding the global object are found from the values those write, and only
        then is each member access classified: whether `w.g = 2` writes the global `g` depends on
        whether `w` holds the object, wherever in the program `w` is given it. Each step publishes
        what it recorded before the next reads it (`_publish`). The facts of the program
        (`ProgramFacts`) are found once the references through the global object are published,
        before the steps that read them: a hand-over of the global object is judged with them.

        The hand-overs are judged against the model as the steps before them leave it, and so where
        there is one to judge, every binding the hand-overs or the copies Annex B makes gave
        references in the update before is published without those before they are judged again.
        """
        growth = self._growth
        self._update.touched = {*growth.bindings_declared(), *growth.absence_changes()}
        self._recording_def_use = True
        self._create_implicit_globals()
        growth.settle()
        self._record_def_use_references()
        self._publish(1)
        holders = self._holders_of_the_global_object()
        self._layers = replace(
            self._layers,
            global_object_holders=holders.held,
            global_object_wide_holders=holders.wide,
        )
        self._record_member_references()
        self._recording_def_use = False
        self._publish(2)
        self._record_program_facts()
        self._record_arguments_alias_references()
        sites = self._gated_hand_overs()
        if sites:
            for binding in (*self._kept.handed.holding(), *self._kept.copied.holding()):
                growth.hold(binding)
        self._publish(3)
        self._record_global_object_alias_references(sites)
        self._publish(4)
        self._record_copy_reads()
        self._publish(5)
        self._kept.deleted = self._scan_deleted_host_globals()

    def _settle_update(self) -> _UpdateSettled:
        """
        End the update `_build_def_use` made: where it follows edits, note every binding a
        declaration or write of which in a unit the update built or recorded again may store
        another value than before (`_stores_again`) with the bindings the build publishes, forget
        what the update found changed (`_UpdateState`), and answer what the report of the update
        names of it besides (`_UpdateSettled`).
        """
        update = self._update
        built = set(update.built)
        if (since := update.since) is not None:
            self._growth.store_again(self._stores_again(built, since))
        self._update = _UpdateState()
        return _UpdateSettled(
            frozenset(unit for unit in (*update.due, *update.named_again) if unit not in built),
            frozenset(update.refiled),
            MappingProxyType({binding: frozenset(units) for binding, units in update.moved.items()}),
            frozenset(update.rejudged),
        )

    def _stores_again(self, built: AbstractSet[Node], since: int) -> set[Binding]:
        """
        The bindings a declaration or write of which, in a unit the update following the edits
        after the epoch *since* built (*built*) or recorded again, may store another value than
        before (`_may_store_another_value`): every one of a new unit, and of another unit those
        the rule finds, from the nodes the unit had before where it was built again.
        """
        from refinery.lib.scripts.js.analysis.pieces import Region
        update = self._update
        before = dict(zip(update.gone, update.pieces_gone))
        stored: set[Binding] = set()
        for unit in (*built, *(unit for unit in update.due if unit not in built)):
            known: set[Node] | None = None
            if unit in built:
                if (old := before.get(unit)) is None:
                    stored.update(binding for binding, _ in self._sites_in(unit))
                    continue
                known = {item.unit if isinstance(item, Region) else item for item in old.walk}
                known.add(unit)
            for binding, site in self._sites_in(unit):
                if binding not in stored and _may_store_another_value(site, unit, known, update.resolved_again, since):
                    stored.add(binding)
        return stored

    def _sites_in(self, unit: Node) -> Iterator[tuple[Binding, Node]]:
        """
        The declarations and writes of the code of *unit*, each with the binding it declares or
        writes: the identifiers its piece declares, the declarators whose store lands in another
        binding with the `var` they declare, what a statement at the top declares at the top of
        the file, the writes, with a value or without, that its identifiers, its member accesses
        through the global object and its `arguments` objects record, and its dynamic references:
        one past a `with` stores where it is a target (`dynamic_reference_may_store`), which an edit
        around it can make it or stop it being while the lists name the same nodes.
        """
        piece = self._pieces[unit]
        yield from piece.declarations
        yield from piece.misdirected
        if (top := piece.top) is not None:
            script = self.root_scope.bindings
            for declared in (*top.hoisted, *top.imported, *top.lexical):
                if (binding := script.get(declared.name)) is not None:
                    yield binding, declared.identifier
        kept = self._kept
        for group in (kept.identifier_refs, kept.member_refs, kept.arguments_refs):
            for binding, listed in group.of.get(unit, {}).items():
                for _, kind, node in _uses_of(listed):
                    if kind is not _UseList.READS:
                        yield binding, node

    def _published_groups(self) -> tuple[_ReferenceGroup | _HandedReferences | _CopyReads, ...]:
        """
        The groups of the references of bindings in the order `_build_def_use` records them: the
        identifiers, the member accesses through the global object, the `arguments` objects, the
        hand-overs of the global object and the copies Annex B makes.
        """
        kept = self._kept
        return (*self._per_unit_groups(), kept.handed, kept.copied)

    def _publish(self, stage: int) -> None:
        """
        Publish the bindings the build holds (`refinery.lib.scripts.js.analysis.pieces.Growth`)
        with what it found of them up to *stage*: what each declares, and the references the first
        *stage* groups of `_build_def_use` hold of it (`_published_groups`), with what those say
        of the binding: whether a reference captures it or reaches it through an object aliasing
        it, whether it is exported, and whether a call may reach it through an object it is handed.
        Stage 0 publishes what each binding declares, stage 1 every binding held with its
        identifier references; a later stage publishes the bindings held since the stage before
        and again those the group of this stage holds references of. A binding the build dropped
        is not published.
        """
        growth = self._growth
        update = self._update
        groups = self._published_groups()[:stage]
        held = growth.held
        if stage == 1:
            bindings = list(held)
        else:
            bindings = held[update.published:]
            if stage and update.stage < stage:
                later = groups[-1]
                bindings.extend(binding for binding in held[:update.published] if later.has(binding))
        dropped = growth.bindings_dropped() if stage else frozenset()
        exported = self._kept.exported.units if stage else {}
        handed = self._kept.handed
        for binding in bindings:
            if binding in dropped:
                continue
            if (grown := growth.declared(binding)) is not None:
                binding.declarations = tuple(grown.declarations)
                binding.copies_made = tuple(grown.copies_made)
                binding.copies_received = tuple(grown.copies_received)
                binding.stored_elsewhere = _frozen(grown.stored_elsewhere)
            parts = [uses for group in groups if (uses := group.uses_of(binding)) is not None]
            if len(parts) == 1:
                binding.reads, binding.writes, binding.dynamic_refs, binding.indefinite_writes = parts[0]
            else:
                binding.reads = tuple(itertools.chain.from_iterable(uses.reads for uses in parts))
                binding.writes = tuple(itertools.chain.from_iterable(uses.writes for uses in parts))
                binding.dynamic_refs = tuple(itertools.chain.from_iterable(uses.dynamic_refs for uses in parts))
                binding.indefinite_writes = tuple(itertools.chain.from_iterable(uses.indefinite_writes for uses in parts))
            binding.captured = any(group.captured(binding) for group in groups)
            binding.referenced_through_an_alias = any(group.has(binding) for group in groups[1:])
            binding.exported = binding in exported
            binding.reachable_through_a_handed_object = stage > 3 and handed.reaches(binding)
        update.published = len(held)
        update.stage = max(update.stage, stage)

    def _record_program_facts(self) -> None:
        """
        Find the facts of the program (`ProgramFacts`) from what each unit gives them
        (`_facts_in`), kept from the model before for every unit whose part reads nothing that
        changed: the part of a unit is found again where its record is due, where a binding one of
        its references reaches came to hold the global object or stopped holding it, and where a
        binding whose published state decides whether a call of it loads code changed in what that
        decision reads (`_HOST_PARTS`). The loads through a name holding nothing but `require` are
        found again at every update, from the declarators the parts hold and the bindings as
        published (`_loads_through_names_holding_require`).
        """
        parts = self._kept.facts
        update = self._update
        for unit in update.gone:
            parts.forget(unit)
        growth = self._growth
        readers = parts.host_readers
        changed = [
            binding for binding in update.touched
            if binding in readers.units and growth.parts_changed(binding) & _HOST_PARTS
        ]
        due = {*update.due, *readers.naming(changed), *self._units_asking_about(update.holders_flipped)}
        pieces = self._pieces
        for unit in due:
            parts.record(unit, self._facts_in(pieces[unit]))
        for unit in update.reordered:
            parts.touch(unit)
        placement = _Placement(self, lambda piece: piece.walk)
        parts.merge(placement)
        root = self.root
        surfaces = parts.surfaces
        if is_unread_source(root):
            surfaces = (root, *surfaces)
        code_loads = parts.code_loads
        if parts.holding:
            through = self._loads_through_names_holding_require(
                declarator for holders in parts.holding.values() for declarator in holders
            )
            code_loads = tuple(sorted(
                (*code_loads, *through),
                key=lambda load: placement.of_item(cast(Node, strip_parens(load.callee))),
            ))
        facts = ProgramFacts(
            surfaces,
            parts.read_as_global_code,
            parts.holds(_Fact.WITH_STATEMENT),
            parts.holds(_Fact.IMPORT_DECLARATION),
            parts.holds(_Fact.IMPORTS_CODE),
            parts.opaque_writes,
            parts.holds(_Fact.DISPATCH_SURFACE),
            parts.holds(_Fact.SPELLS_CALLER),
            parts.holds(_Fact.SPELLS_ARGUMENTS),
            parts.holds(_Fact.CONSTRUCTOR_ESCAPES),
            parts.holds(_Fact.CONSTRUCTS_UNSEEN),
            code_loads,
            bool(root.body) and not parts.holds(_Fact.NOT_A_FUNCTION),
            parts.holds(_Fact.WRITES_A_TRUSTED_ROOT),
            parts.installs(),
            frozenset(parts.global_keys),
        )
        self._layers = replace(self._layers, facts=facts)

    def _facts_in(self, piece: Piece) -> _UnitFacts:
        """
        What the code of *piece* gives the facts of the program (`_UnitFacts`), read off the code
        of its unit, what the lookups of its references found, which names hold the global object,
        and the published state of the bindings through which it may call the host's `require`.
        """
        facts: set[_Fact] = set()
        surfaces: list[tuple[int, Node]] = []
        read_as_global_code: list[tuple[int, JsIdentifier, str]] = []
        writes: list[tuple[int, JsMemberExpression]] = []
        loads: list[tuple[int, JsCallExpression]] = []
        hosts: set[Binding] = set()
        holders: list[JsVariableDeclarator] = []
        global_keys: set[str] = set()
        concatenations: list[JsBinaryExpression] = []
        keys: set[str] = set()
        assumed = KeyAssumptions()
        unit = piece.unit
        if piece.top is not None and not isinstance(unit, JsFunctionDeclaration):
            facts.add(_Fact.NOT_A_FUNCTION)
        if piece.runs_another_module and isinstance(unit, _MODULE_DECLARATIONS) and self._declaration_loads_code(unit):
            facts.add(_Fact.IMPORTS_CODE)
        for index, node in enumerate(piece.walk):
            if not isinstance(node, Node):
                continue
            if self._is_opaque_surface(node):
                surfaces.append((index, node))
                if isinstance(node, JsIdentifier) and (name := self._name_read_as_global_code(node)) is not None:
                    read_as_global_code.append((index, node, name))
            elif isinstance(node, JsWithStatement):
                facts.add(_Fact.WITH_STATEMENT)
            if isinstance(node, JsImportDeclaration):
                facts.add(_Fact.IMPORT_DECLARATION)
            if isinstance(node, JsMemberExpression) and opaque_global_write(node, self.may_be_the_global_object):
                writes.append((index, node))
            if self._reaches_dispatch_surface(node):
                facts.add(_Fact.DISPATCH_SURFACE)
            if self._may_read_property_at(node, 'caller'):
                facts.add(_Fact.SPELLS_CALLER)
            if self._may_read_property_at(node, 'arguments'):
                facts.add(_Fact.SPELLS_ARGUMENTS)
            if isinstance(node, JsBinaryExpression):
                if node.operator == '+':
                    concatenations.append(node)
            elif _lets_a_constructor_escape(node):
                facts.add(_Fact.CONSTRUCTOR_ESCAPES)
            if _constructs_unseen(node, self.assumed_keys):
                facts.add(_Fact.CONSTRUCTS_UNSEEN)
            if _writes_a_trusted_root(node):
                facts.add(_Fact.WRITES_A_TRUSTED_ROOT)
            if (install := self._install_at(node, assumed)) is not None:
                if install.keys is None:
                    facts.add(_Fact.INSTALLS_UNBOUNDED)
                else:
                    facts.add(_Fact.INSTALLS)
                    keys.update(install.keys)
            if isinstance(node, (JsIdentifier, JsMemberExpression)) and (name := self._host_require_name(node)) is not None:
                if (binding := self.resolve(name)) is not None:
                    hosts.add(binding)
                if (load := self._loads_code_from_outside(node, name)) is not None:
                    loads.append((index, load))
                if isinstance(declarator := node.parent, JsVariableDeclarator) and declarator.init is node:
                    holders.append(declarator)
            global_keys.update(self._global_keys_read_at(node))
            if (code := self._trusted_code_at(node)) is not None and code[1] is None:
                surfaces.append((index, node))
        if _Fact.CONSTRUCTOR_ESCAPES not in facts and concatenation_spells(concatenations, 'constructor'):
            facts.add(_Fact.CONSTRUCTOR_ESCAPES)
        return _UnitFacts(
            _frozen(facts),
            tuple(surfaces),
            tuple(read_as_global_code),
            tuple(writes),
            tuple(loads),
            _frozen(hosts),
            _frozen(keys),
            assumed.items(),
            tuple(holders),
            _frozen(global_keys),
        )

    def _trusted_code_at(self, node: Node) -> tuple[TextSite, frozenset[str] | None] | None:
        """
        The site *node* is, with the names the code it runs spells, where *node* is a surface the
        trusting model takes for inert (`_surface_is_trusted`) and the code it runs is handed to it
        as texts the program spells (`refinery.lib.scripts.js.keys.code_texts`); `None` for any
        other node. The names are those of the code the texts are as the language builds it, under
        every choice of the texts (`_read_program`, `_read_built_function`), and `None` where the
        parser does not read that code whole: such code may name anything. That holds where the site
        certainly builds code; the `constructor` of a value may build none, as that of a string or
        of a regular expression builds neither from `'/'`, and a text there the parser does not read
        is read as naming nothing. Code the trusting model
        can read is no data it assumes inert: it reads and writes the names it spells wherever it
        stays packed, so the site is one at which code may name each of them at runtime
        (`trusted_text_sites`). Outside the trusting model the surface is opaque and may name every
        global already.

        The code runs at the site (`TextSite.runs_here`) where it is a direct `eval`, or a function
        built and called on the spot, and leaves no code behind that may run later
        (`refinery.lib.scripts.js.analysis.texts.CodeReading.leaves_code`).
        """
        if not self.trust_eval:
            return None
        assumed = self.assumed_keys
        direct = False
        if isinstance(node, JsIdentifier):
            if not self._reads_reflective_intrinsic(node) or not self._surface_is_trusted(node):
                return None
            if (call := _call_through_a_comma(node) if node.name == 'Function' else call_of(node)) is None:
                return None
            if not call.arguments:
                return None
            if node.name == 'Function':
                reading = self._read_construction(call, ('function',), assumed)
                immediate = call_of(call) is not None
            elif isinstance(call, JsCallExpression):
                reading = self._read_evaluation(call, assumed)
                immediate = direct = True
            else:
                return None
        elif isinstance(node, JsMemberExpression):
            if (
                not self._surface_is_trusted(node)
                or not _is_reflective_member(node, assumed, frozenset())
                or (call := call_of(node)) is None
                or not call.arguments
            ):
                return None
            if key_is(node, _FUNCTION_KEY, NO_IS_STRICTER):
                reading = self._read_construction(call, ('function',), assumed)
            elif (reading := self._read_construction(call, FUNCTION_KINDS, assumed)) is None:
                return None
            immediate = call_of(call) is not None
        elif isinstance(node, JsCallExpression) and _is_string_timer(node, assumed):
            reading = self._read_evaluation(node, assumed)
            immediate = False
        else:
            return None
        if reading is None or reading.escapes:
            return TextSite(node, False, direct), None
        if not reading.names:
            return None
        runs_here = immediate and not reading.leaves_code and reading.names.isdisjoint(STRING_EVAL_NAMES)
        return TextSite(node, runs_here, direct), reading.names

    def _read_construction(
        self,
        call: JsCallExpression | JsNewExpression,
        kinds: Sequence[str],
        assumptions: KeyAssumptions,
    ) -> CodeReading | None:
        """
        What the function the construction *call* builds of one of *kinds* spells
        (`_read_built_function`), an argument without a text checked by *assumptions* against the
        same reading made again (`_texts_read_differently`).
        """
        environment = self.environment
        again = functools.partial(_read_built_function, call, kinds, UNHELD, environment, _never)
        return _read_built_function(call, kinds, assumptions, environment, self._text_matters(again))

    def _read_evaluation(self, call: JsCallExpression, assumptions: KeyAssumptions) -> CodeReading | None:
        """
        What the program the call *call* of `eval` or of a timer runs spells (`_read_program`), an
        argument without a text checked by *assumptions* against the same reading made again
        (`_texts_read_differently`).
        """
        environment = self.environment
        again = functools.partial(_read_program, call, UNHELD, environment, _never)
        return _read_program(call, assumptions, environment, self._text_matters(again))

    def _text_matters(self, again: Callable[[GivenTexts], CodeReading | None]) -> TextMatters:
        """
        What the reading *again* of a site reveals of the texts an argument it read as no text may
        give (`_texts_read_differently`), weighed against the names the program declared where an
        argument was read so (`_note_the_declared_names`) and those it declares then.
        """
        self._note_the_declared_names()
        return functools.partial(_texts_read_differently, self.assumed_keys, self._names_declared_now, again)

    def _note_the_declared_names(self) -> None:
        """
        Keep the names the program declares in any of its scopes, as the update in progress builds
        them, with the names declared where an argument was read as no text
        (`refinery.lib.scripts.js.keys.KeyAssumptions.declared`), once for the update: an argument
        a build read as no text is read so again by each update that builds its unit again, and a
        declaration an update in between removed for that reading is weighed as the first reading
        weighed it.
        """
        if not self._update.declared_noted:
            self.assumed_keys.declared.update(self._names_declared_now())
            self._update.declared_noted = True

    def _names_declared_now(self) -> frozenset[str]:
        """
        The names the program declares in any of its scopes, as they stand.
        """
        names: set[str] = set()
        scopes = [self.root_scope]
        while scopes:
            scope = scopes.pop()
            names.update(scope.bindings)
            scopes.extend(scope.children)
        return frozenset(names)

    def _global_keys_read_at(self, node: Node) -> Iterator[str]:
        """
        The keys under which *node* reads the global object through the object: a member access
        that is no plain store, a `delete` and an update included, under a key the text spells, as
        `globalThis.g`, `typeof this.g` or `delete window.g`; a test whether the object carries a
        property under such a key (`presence_test`), as `'g' in globalThis` and `o.hasOwnProperty`
        ask; and each property of an object pattern taking its value from the object, as
        `var { g: q } = globalThis`. The base is one that may be the global object once the program
        runs (`may_be_the_global_object`), the `this` of a function called without a receiver among
        them. What the object carries under each key is seen there.
        """
        if isinstance(node, JsMemberExpression):
            if not self.may_be_the_global_object(node.object):
                return
            if is_simple_assignment_target(node) or (key := key_text(node)) is None:
                return
            yield key
        elif (test := presence_test(node)) is not None:
            subject, asked = test
            if not self.may_be_the_global_object(subject):
                return
            if (key := expression_key(strip_parens(asked))) is not None:
                yield key
        elif isinstance(node, (JsVariableDeclarator, JsAssignmentExpression)):
            pattern, source = (node.id, node.init) if isinstance(node, JsVariableDeclarator) else (node.left, node.right)
            if not isinstance(pattern, JsObjectPattern) or not self.may_be_the_global_object(source):
                return
            for prop in pattern.properties:
                if isinstance(prop, JsProperty) and (key := key_text(prop)) is not None:
                    yield key

    def _install_at(self, node: Node, assumed: KeyAssumptions) -> GlobalInstalls | None:
        """
        What *node* installs that a read or a store of a global name may run, as far as its code
        tells (`installs_in_code`), recording what it assumes of a key it cannot read in *assumed*,
        or `None` where it installs nothing. A member naming an installer
        (`refinery.lib.scripts.js.keys.accessor_install_method`) installs under the keys of the
        call its callee reads the installer off it in, through the forms that hand it on
        (`refinery.lib.scripts.js.keys.call_reading_an_installer`); a computed key that names no
        installer statically is not one. The installer read otherwise than as what a call calls, a
        call spreading its arguments from the first on, which names no object the install is made
        on, an install without a key, a pattern binding an installer out of an object
        (`_destructures_an_installer`), and a write of `__proto__` on what may be the global object,
        which swaps in a prototype that may carry an inherited setter, install under keys no one
        bounds.
        """
        if _destructures_an_installer(node, assumed):
            return ANY_INSTALL
        if not isinstance(node, JsMemberExpression):
            return None
        if accessor_install_method(node, assumed) is not None:
            call = call_reading_an_installer(node)
            if call is None or isinstance(call_argument(call, 0), JsSpreadElement):
                return ANY_INSTALL
            keys: set[str] = set()
            for callee, receiver in installers_read(call):
                if callee is not node:
                    continue
                for install in installs_read_off(call, callee, receiver):
                    if install.key is None:
                        return ANY_INSTALL
                    keys.add(install.key)
            return GlobalInstalls(False, frozenset(keys))
        if (
            is_member_write_target(node)
            and self.may_be_the_global_object(node.object)
            and key_is(node, _PROTO_KEY, assumed)
        ):
            return ANY_INSTALL
        return None

    def _record_copy_reads(self):
        """
        Record, against the block binding of each function declared in a block, the read the copy
        Annex B makes of it where the declaration runs, wherever something observes the copy. The
        declaration stands in for the read (`ReferenceNode`). It is recorded last because whether
        the copy is observed is read off every other reference the `var` has. The reads are kept
        and found again for the block bindings the build published again or dropped, and for those
        whose copies land in a `var` it published again.
        """
        copied = self._kept.copied
        growth = self._growth
        dropped = growth.bindings_dropped()
        blocks: set[Binding] = {binding for binding in dropped if binding in copied.merged}
        for binding in growth.held:
            if binding.copies_made or binding in copied.merged:
                blocks.add(binding)
            blocks.update(copy.block for copy in binding.copies_received)
        node_scope = self._node_scope
        for block in blocks:
            reads: tuple[ReferenceNode, ...] = ()
            if block not in dropped:
                reads = tuple(copy.declaration for copy in block.copies_made if copy.observed)
            captured = any(block.captured_from(node_scope.get(node)) for node in reads)
            if copied.give(block, reads, captured):
                growth.hold(block)
                self._update.rejudged.add(block)

    def _exported_by(self, declaration: JsExportNamedDeclaration | JsExportDefaultDeclaration) -> Iterator[Binding]:
        """
        The bindings one `export` ties to the outside, which are `Binding.exported`. A declaration
        written under an export (`export var a`, `export function`/`class`, and `export default` of
        a named function or class) exports the binding it declares; a sourceless list
        (`export { a }`, `export { a as q }`) exports the binding each specifier's local half
        names. A list carrying a `from` clause and a re-export name a binding of the module the
        clause spells, nothing local, and are passed over here.
        """
        if isinstance(declaration, JsExportDefaultDeclaration):
            yield from self._declared_under_export(declaration.declaration)
        elif declaration.declaration is not None:
            yield from self._declared_under_export(declaration.declaration)
        elif declaration.source is None:
            for specifier in declaration.specifiers:
                if isinstance(specifier, JsErrorNode):
                    continue
                if isinstance(specifier.local, JsIdentifier):
                    if (binding := self.resolve(specifier.local)) is not None:
                        yield binding

    def _declared_under_export(self, declaration: Node | None) -> Iterator[Binding]:
        """
        The bindings a declaration written under an export declares. A `var`/`let`/`const` exports
        every name its declarators bind, descending through destructuring; a function or class
        declaration exports its own name. An expression under `export default` declares no binding
        and is read like any other value.
        """
        if isinstance(declaration, JsVariableDeclaration):
            for declarator in declaration.declarations:
                if isinstance(declarator, JsVariableDeclarator):
                    for ident in pattern_identifiers(declarator.id):
                        if (binding := self.binding_of(ident)) is not None:
                            yield binding
        elif isinstance(declaration, (JsFunctionDeclaration, JsClassDeclaration)):
            if isinstance(declaration.id, JsIdentifier):
                if (binding := self.binding_of(declaration.id)) is not None:
                    yield binding

    def _record_def_use_references(self):
        """
        Record what the identifiers of every unit whose record is due record against bindings
        (`_record_uses`), and what its code gives the facts of the whole program
        (`_UnitLayers`): the direct `eval` calls and the unread spans filed under every scope
        owning variables, which `_direct_eval_sites` and `_unread_source_sites` answer from, the
        bindings an export ties to the outside, and whether another module may run before this one
        has finished. Besides the units `_look_up_references` found due, the units of which a
        reference of a free name now reaches an implicit global or no longer does are due. Those
        facts are facts of the tree the model is built from like every other: a pass holding the
        model across its own edits would otherwise read them off the edited tree, where an `eval` it
        spliced away no longer stands while the writes the splice made are missing from the model.
        """
        due = self._update.due
        names = self._update.root_names = self._growth.names_changed(self.root_scope)
        for name in names:
            due.update(self._leaving.get((self.root_scope, name)))
            due.update(self._leaving.get((None, name)))
        self._record_uses()
        pieces = self._pieces
        parts = self._kept.parts
        refile = any(unit in self._kept.reflecting for unit in self._update.reordered)
        refile_texts = any(unit in self._kept.texting for unit in self._update.reordered)
        self._update.deletes_changed = not names.isdisjoint(GLOBAL_OBJECT_ALIASES)
        holders_due = self._update.holders_due = set()
        self._update.holders_unasked = set()
        hold = self._growth.hold
        for unit in (*self._update.gone, *due):
            if (before := parts.pop(unit, None)) is None:
                continue
            refile = refile or bool(before.reflective)
            refile_texts = refile_texts or bool(before.text_sites)
            self._update.deletes_changed = self._update.deletes_changed or bool(before.deletes)
            holders_due.update(before.holders)
            holders_due.update(self._holders_named(before.held_names))
            for binding in before.exports:
                hold(binding)
            self._forget_layers(unit)
        results = self._kept.holder_results
        for unit in due:
            part = self._layers_in(pieces[unit])
            if part != _NO_LAYERS:
                parts[unit] = part
            holders_due.update(key for key in part.asked if key not in results)
            refile = refile or bool(part.reflective)
            refile_texts = refile_texts or bool(part.text_sites)
            self._update.deletes_changed = self._update.deletes_changed or bool(part.deletes)
            holders_due.update(part.holders)
            holders_due.update(self._holders_named(part.held_names))
            for binding in part.exports:
                hold(binding)
            self._record_layers(unit, part)
        self._file_reflective_sites(refile)
        self._file_text_sites(refile_texts)
        self._layers = replace(
            self._layers,
            direct_eval_sites=MappingProxyType(self._kept.eval_filed),
            unread_source_sites=MappingProxyType(self._kept.unread_filed),
            module_may_be_reentered=bool(self._kept.reentering),
        )

    def _layers_in(self, piece: Piece) -> _UnitLayers:
        """
        What the code of *piece* gives the facts of the whole program (`_UnitLayers`), read off the
        code of its unit and what the lookups of its references found.
        """
        found = self._found
        deletes: list[tuple[JsMemberExpression, str | None]] = []
        for node in piece.deletes:
            target = strip_parens(node.operand)
            if not isinstance(target, JsMemberExpression):
                continue
            for base in object_leaves(target.object):
                if not isinstance(base, JsIdentifier) or base.name not in GLOBAL_OBJECT_ALIASES:
                    continue
                reached = found.get(base)
                if reached is _Unresolved.FREE:
                    deletes.append((target, base.name))
                elif reached is _Unresolved.DYNAMIC:
                    deletes.append((target, None))
        holders: set[Binding] = set()
        for target in piece.holder_stores:
            for binding in (self.declarator_store_binding(target), self.resolve(target)):
                if binding is not None:
                    holders.add(binding)
        held: set[Binding] = set()
        held_always = False
        for site in piece.hand_overs:
            if not isinstance(site, Node):
                continue
            needs = self._holding_needs(site)
            if needs is _Holding.ALWAYS:
                held_always = True
            else:
                held.update(needs)
        return _UnitLayers(
            tuple((index, site) for index, site in enumerate(piece.reflective) if isinstance(site, Node)),
            _frozen([binding for declaration in piece.exports for binding in self._exported_by(declaration)]),
            piece.runs_another_module,
            tuple(deletes),
            _frozen(holders),
            _frozen([name for store in piece.global_holder_stores if (name := _key_a_store_spells(store)) is not None]),
            _frozen(held),
            held_always,
            _frozen([*self._holders_asked_in(piece)]),
            tuple(
                (index, node) for index, node in enumerate(piece.identifiers)
                if isinstance(node, JsIdentifier) and node.name == 'arguments' and self.is_reference(node)
            ),
            tuple(
                (index, *code) for index, node in enumerate(piece.walk)
                if isinstance(node, Node) and (code := self._trusted_code_at(node)) is not None
            ),
        )

    def _holders_named(self, names: Iterable[str]) -> Iterator[_HolderKey]:
        """
        The holders a store through a spelling of the global object under one of *names* may give
        a value: the binding of the scope of the script under the name (`_globals_named`), and the
        value a call of it gives where that is judged (`_Called`), since the store may give the
        name a function.
        """
        results = self._kept.holder_results
        for binding in self._globals_named(names):
            yield binding
            if (called := _Called(binding)) in results:
                yield called

    def _globals_named(self, names: Iterable[str]) -> Iterator[Binding]:
        """
        The bindings of the scope of the script under *names*.
        """
        root = self.root_scope.bindings
        for name in names:
            if (binding := root.get(name)) is not None:
                yield binding

    def _record_layers(self, unit: Node, part: _UnitLayers) -> None:
        """
        File what *part*, the part of *unit*, gives the facts of the whole program.
        """
        if part.reflective:
            self._kept.reflecting.add(unit)
        self._kept.exported.record(unit, part.exports)
        if part.reenters:
            self._kept.reentering.add(unit)
        if part.deletes:
            self._kept.deleting.add(unit)
        self._kept.holder_targets.record(unit, part.holders)
        self._kept.holder_names.record(unit, part.held_names)
        self._kept.hand_over_held.record(unit, part.held)
        self._kept.holder_asked.record(unit, part.asked)
        if part.held_always:
            self._kept.held_always.add(unit)
        if part.arguments:
            self._kept.arguments_units.add(unit)
        if part.text_sites:
            self._kept.texting.add(unit)

    def _forget_layers(self, unit: Node) -> None:
        """
        Forget what the part of *unit* gave the facts of the whole program.
        """
        self._kept.reflecting.discard(unit)
        self._kept.exported.forget(unit)
        self._kept.reentering.discard(unit)
        self._kept.deleting.discard(unit)
        self._kept.holder_targets.forget(unit)
        self._kept.holder_names.forget(unit)
        self._update.holders_unasked.update(self._kept.holder_asked.of.get(unit, ()))
        self._kept.hand_over_held.forget(unit)
        self._kept.holder_asked.forget(unit)
        self._kept.held_always.discard(unit)
        self._kept.arguments_units.discard(unit)
        self._kept.texting.discard(unit)

    def _file_text_sites(self, refile: bool) -> None:
        """
        File the sites running code the trusting model reads from texts the program spells, in
        source order (`trusted_text_sites`). Where no unit holding such a site changed, moved among
        the others or was dropped, what was filed stays; where the record changes, the fact is noted
        (`_UpdateState.refiled`).
        """
        if refile:
            placement = _Placement(self, lambda piece: piece.walk)
            parts = self._kept.parts
            sites = sorted(
                (((*placement(unit), index), (site, names)) for unit in self._kept.texting for index, site, names in parts[unit].text_sites),
                key=_BY_PLACE,
            )
            record = TextSites.of(item for _, item in sites)
            if record != self._kept.text_sites:
                self._update.refiled.add(ProgramFact.TRUSTED_TEXT_SITES)
                self._kept.text_sites = record
        self._layers = replace(self._layers, trusted_text_sites=self._kept.text_sites)

    def _file_reflective_sites(self, refile: bool) -> None:
        """
        File the direct `eval` calls and the unread spans of the program under every scope owning
        variables they stand below (`_direct_eval_sites`, `_unread_source_sites`), in source order:
        a site under the node of every such scope it stands in, and the script itself first where
        it is an unread span. Where no unit holding a site changed, moved among the others or was
        dropped, and no such scope was opened or closed, what was filed stays. The facts of the
        program whose sites filed under some scope changed are noted (`_UpdateState.refiled`): a
        scope with none filed under it, opened or closed, changes neither.
        """
        eval_filed = self._kept.eval_filed
        unread_filed = self._kept.unread_filed
        evals_before = {node: eval_filed[node] for node in self._kept.filed_sites if eval_filed[node]}
        unread_before = {node: unread_filed[node] for node in self._kept.filed_sites if unread_filed[node]}
        closed = {scope.node for piece in self._update.pieces_gone for scope in piece.scopes if scope.is_var_scope}
        opened: set[Node] = {self.root}
        pieces = self._pieces
        for unit in self._update.built:
            opened.update(scope.node for scope in pieces[unit].scopes if scope.is_var_scope)
        for node in closed - opened:
            del eval_filed[node]
            del unread_filed[node]
            refile = True
        for node in opened:
            if node not in eval_filed:
                eval_filed[node] = ()
                unread_filed[node] = ()
                refile = True
        unread_root = is_unread_source(self.root)
        if unread_root != self._kept.unread_root:
            self._kept.unread_root = unread_root
            refile = True
        if not refile:
            return
        for node in self._kept.filed_sites:
            if node in eval_filed:
                eval_filed[node] = ()
                unread_filed[node] = ()
        placement = _Placement(self, lambda piece: piece.reflective)
        parts = self._kept.parts
        sites = sorted(
            (((*placement(unit), index), site) for unit in self._kept.reflecting for index, site in parts[unit].reflective),
            key=_BY_PLACE,
        )
        eval_sites: dict[Node, list[Node]] = {}
        unread_sites: dict[Node, list[Node]] = {}
        if unread_root:
            unread_sites[self.root] = [self.root]
        for _, site in sites:
            filed = eval_sites if is_direct_eval_call(site) else unread_sites
            cursor: Node | None = site
            while cursor is not None:
                if cursor in eval_filed:
                    filed.setdefault(cursor, []).append(site)
                cursor = cursor.parent
        for node, found in eval_sites.items():
            eval_filed[node] = tuple(found)
        for node, found in unread_sites.items():
            unread_filed[node] = tuple(found)
        self._kept.filed_sites = {*eval_sites, *unread_sites}
        refiled = self._update.refiled
        if evals_before != {node: eval_filed[node] for node in eval_sites}:
            refiled.add(ProgramFact.DIRECT_EVAL_SITES)
        if unread_before != {node: unread_filed[node] for node in unread_sites}:
            refiled.add(ProgramFact.UNREAD_SOURCE_SITES)

    def _scan_deleted_host_globals(self) -> frozenset[str]:
        """
        The host-conditional global names the program deletes off a global-object alias anywhere
        (`delete globalThis.Buffer`, `delete window['setTimeout']`), whose presence the pinned host
        would otherwise assert. The scan is flow-insensitive: a delete on any path, reachable or
        not, withholds the name program-wide, which over-keeps a read's throw and so stays sound. It
        keys on the wide `GLOBAL_OBJECT_ALIASES`, not the same-realm subset, because `top` and
        `frames` name this realm's own global object in an unframed document, so a delete spelled
        through one there removes the name here too; withholding on a framed document's cross-realm
        delete only over-keeps a throw, which stays sound. It is the empty set under the default
        `universal` environment, which withholds nothing and so needs no scan, keeping an unpinned
        run free of the walk. A delete reached through a variable holding the global object rather
        than through an alias spelling is not modelled, the limit the rest of the global-object
        analysis shares.

        The deletions are those the units give (`_UnitLayers`), and the names are found again only
        where a unit deleting one changed or a spelling of the global object became an implicit
        global or stopped being one.
        """
        if self.environment is HostEnvironment.universal:
            return frozenset()
        if not self._update.deletes_changed:
            return self._kept.deleted
        root = self.root_scope.bindings
        deleted: set[str] = set()
        for unit in self._kept.deleting:
            for target, spelling in self._kept.parts[unit].deletes:
                if spelling is not None and spelling in root:
                    continue
                name = key_named(target, self.assumed_keys)
                if name is not None:
                    deleted.add(name)
        return frozenset(deleted)

    def _reached_outside(self, node: JsIdentifier, binding: Binding) -> Binding | None:
        """
        What the name of *node*, a reference to a binding that may be absent, means outside the
        scope of *binding*, which the reading without *binding* resolves it to
        (`Binding.may_be_absent`).
        """
        if binding.scope.parent is None:
            return None
        return self.lookup(node.name, binding.scope.parent, cross_dynamic=True)

    def _dynamically_reached(self, node: JsIdentifier, scope: Scope | None) -> Binding | None:
        """
        The binding a reference that did not resolve statically could reach across a dynamic scope.
        A name inside a `with` body resolves to `None` — it may denote a property of the `with`
        object or a lexical binding — so the def-use walk would otherwise drop it. Only a name that
        crosses a dynamic scope is a candidate; continuing the lookup past that boundary finds the
        lexical binding it may touch, on whose `dynamic_refs` the reference is recorded. A
        genuinely free name that crosses no dynamic scope (an external global the program never
        declares) reaches nothing, as does one whose cross-boundary lookup still finds no binding.
        """
        if not crosses_dynamic_scope(scope):
            return None
        return self.lookup(node.name, scope, cross_dynamic=True)

    def _declared_lookup(self, node: JsIdentifier) -> tuple[Binding | _Unresolved, Scope | None]:
        """
        The binding the reference *node* reaches among the declared bindings, where its lookup
        ends, by `lookup` from the scope of the node, but with no implicit global standing: the
        binding found or how the lookup ended without one (`_Unresolved`), and the scope it ended
        at, `None` past the scope of the script.
        """
        name = node.name
        scope = self._node_scope.get(node)
        while scope is not None:
            binding = scope.bindings.get(name)
            if binding is not None and binding.kind is not BindingKind.IMPLICIT_GLOBAL:
                return binding, scope
            if scope.is_dynamic:
                return _Unresolved.DYNAMIC, scope
            scope = scope.parent
        return _Unresolved.FREE, None

    def _reached(self, node: JsIdentifier) -> Binding | None:
        """
        The binding the reference *node* reaches, `lookup` from its scope, from what its lookup
        among the declared bindings found (`_look_up_references`): a free name reaches the implicit
        global of its name, where one stands.
        """
        found = self._found[node]
        if found is _Unresolved.FREE:
            return self.root_scope.bindings.get(node.name)
        if found is _Unresolved.DYNAMIC:
            return None
        return found

    def _look_up_references(
        self,
        update: UnitUpdate,
        built: Mapping[Node, Piece],
        gone: Mapping[Node, Piece],
        reordered: list[Node],
        changes: ScopeChanges,
        absent: frozenset[Binding],
        since: int | None,
    ) -> None:
        """
        Find what the lookup of each reference of the program reaches among the declared bindings
        (`_declared_lookup`), keeping what was found for the references of a piece kept from the
        model before, which the edits after the epoch *since* changed (`None` where the model is
        built from scratch). The references of a piece built again or new (*built*) are looked up,
        and those of a piece built again or dropped (*gone*, with the units *update* dropped) are
        forgotten. Of a kept piece, only the lookups that leave the scopes it opens are looked up
        again (`_look_up_unit` files them): those of a name a scope its code stands below came to
        declare that ended above that scope, those that ended at a scope that stopped declaring
        their name, those of the name of a binding that may now be absent where it could not
        before, or the other way round (*absent*), and all of them where a scope its code stands
        below got another parent or became dynamic or no longer is (`changes`).

        What a unit gives the references and the facts of the whole program (`_build_def_use`) is
        due again where the unit was built again or new, where one of its references was looked up
        again, and where a binding its identifiers reach may now be absent where it could not
        before, or the other way round (*absent*); what a unit whose piece was built again or
        dropped gave is forgotten. The units that stand elsewhere among the others than they did
        (*reordered*, `_reordered`) have what they give put in its new place.
        """
        due: set[Node] = set()
        for unit, piece in gone.items():
            self._forget_lookups(unit, piece)
        moved = self._units_below(update.units, changes.moved, built)
        for unit, piece in built.items():
            self._look_up_unit(unit, piece)
            due.add(unit)
        pieces = self._pieces
        for unit in moved:
            self._forget_lookups(unit, pieces[unit])
            self._look_up_unit(unit, pieces[unit])
            due.add(unit)
        again: dict[Node, set[str]] = {}
        for scope, name in changes.gained:
            for unit in self._passing_through(scope, name):
                again.setdefault(unit, set()).add(name)
        for scope, name in changes.lost:
            for unit in self._leaving.get((scope, name)):
                again.setdefault(unit, set()).add(name)
        users = self._kept.identifier_refs.users
        for binding in absent:
            for unit in users.get(binding):
                if unit in pieces:
                    again.setdefault(unit, set()).add(binding.name)
        for unit, names in again.items():
            if unit not in built and unit not in moved:
                due.add(unit)
                self._look_up_again(unit, names)
        self._update = _UpdateState(
            list(gone),
            list(gone.values()),
            list(built),
            reordered,
            due,
            [unit for unit in gone if unit not in built],
            since,
        )

    def _reordered(self, update: UnitUpdate, built: Mapping[Node, Piece], gone: Mapping[Node, Piece]) -> list[Node]:
        """
        The units that stand elsewhere among the others than they did, with the units nested in
        them, whose references are merged again in the order the code now has: of the units a
        listing holds now and held before, those that stand in another order among each other, and
        the units a listing holds now that it did not hold before and that are not new, which an
        edit moved there from elsewhere. The listings are the statements at the top where the
        script listed them again (*update*) and the units nested in each piece built (*built*),
        against those nested in the piece it had before (*gone*). Where no piece was built again
        and the script listed nothing again, as in a first build, no unit stands elsewhere.
        """
        if not gone and not update.relisted:
            return []
        pieces = self._pieces
        new = set(update.new)
        moved: list[Node] = []

        def compare(before: Sequence[Node], after: Sequence[Node]) -> None:
            listed = {id(unit) for unit in before}
            kept = listed & {id(unit) for unit in after}
            first = [unit for unit in before if id(unit) in kept]
            second = [unit for unit in after if id(unit) in kept]
            if any(a is not b for a, b in zip(first, second)):
                moved.extend(second)
            moved.extend(unit for unit in after if id(unit) not in listed and unit not in new)

        root = self.root
        if (statements := update.relisted.get(root)) is not None:
            compare(statements, update.units.nested_in(root))
        for unit, piece in built.items():
            before = () if (old := gone.get(unit)) is None else old.identifiers
            compare(
                [item.unit for item in before if not isinstance(item, Node)],
                [item.unit for item in piece.identifiers if not isinstance(item, Node)],
            )
        reordered: list[Node] = []
        seen: set[Node] = set()
        while moved:
            unit = moved.pop()
            if unit in seen:
                continue
            seen.add(unit)
            reordered.append(unit)
            if (piece := pieces.get(unit)) is not None:
                moved.extend(item.unit for item in piece.identifiers if not isinstance(item, Node))
        return reordered

    def _units_below(self, units: UnitTree, scopes: frozenset[Scope], built: Mapping[Node, Piece]) -> set[Node]:
        """
        The units of kept pieces whose code stands at or below one of *scopes*, each of which a
        piece built again (*built*) opened: the units nested in the unit of that piece, looked
        through the unit tree *units*, that stand below the scope.
        """
        if not scopes:
            return set()
        pieces = self._pieces
        below: set[Node] = set()
        for unit, piece in built.items():
            if scopes.isdisjoint(piece.scopes):
                continue
            pending = list(units.nested_in(unit))
            while pending:
                inner = pending.pop()
                pending.extend(units.nested_in(inner))
                if inner in built:
                    continue
                cursor: Scope | None = pieces[inner].standing
                while cursor is not None:
                    if cursor in scopes:
                        below.add(inner)
                        break
                    cursor = cursor.parent
        return below

    def _misdirected_stores(
        self,
        built: Mapping[Node, Piece],
        gone: Mapping[Node, Piece],
    ) -> Iterator[tuple[Binding, JsIdentifier]]:
        """
        Every declarator of the program whose store lands in another binding than the `var` it
        declares, with that `var` (`Piece.misdirected`), from the units whose pieces hold one, which
        are kept across updates: those of a piece built again or dropped (*gone*) are forgotten and
        those of a piece built (*built*) noted.
        """
        storing = self._kept.storing
        storing.difference_update(gone)
        storing.update(unit for unit, piece in built.items() if piece.misdirected)
        pieces = self._pieces
        for unit in storing:
            yield from pieces[unit].misdirected

    def _copies_in_order(
        self,
        built: Mapping[Node, Piece],
        gone: Mapping[Node, Piece],
        moved: Collection[Node],
    ) -> tuple[AnnexBCopy, ...]:
        """
        The copies Annex B makes in the units of the program, in the order a walk of the program
        makes them: a copy of a unit at the place of its unit among the others, where a nested unit
        stands as a `Region` of the copies of the unit around it (`_Placement`). The copies and the
        units making them are kept across updates and put in order again only where a piece making
        copies was built or built again or dropped (*built*, *gone*), or a unit making copies stands
        elsewhere among the others than it did (*moved*, `_reordered`).
        """
        copying = self._kept.copying
        merge = not copying.isdisjoint(gone)
        copying.difference_update(gone)
        for unit, piece in built.items():
            if any(isinstance(item, AnnexBCopy) for item in piece.copies):
                copying.add(unit)
                merge = True
        if not merge and copying:
            merge = not copying.isdisjoint(moved)
        if not merge:
            return self._kept.copies
        placement = _Placement(self, lambda piece: piece.copies)
        pieces = self._pieces
        placed = [
            ((*placement(unit), index), copy)
            for unit in copying
            for index, copy in enumerate(pieces[unit].copies)
            if isinstance(copy, AnnexBCopy)
        ]
        placed.sort(key=_BY_PLACE)
        copies = self._kept.copies = tuple(copy for _, copy in placed)
        return copies

    def _copies_at_the_top(self) -> list[AnnexBCopy]:
        """
        The copies Annex B makes into the bindings of the script, which the statements at the top
        make, in the order of the statements.
        """
        index = self._top_index
        script = self.root_scope
        statements = sorted((unit for unit in self._kept.copying if id(unit) in index), key=lambda unit: index[id(unit)])
        return [
            copy for statement in statements for copy in self._pieces[statement].copies
            if isinstance(copy, AnnexBCopy) and copy.var.scope is script
        ]

    def _look_up_unit(self, unit: Node, piece: Piece) -> None:
        """
        Look up every reference of the piece *piece* of *unit* (`_look_up_references`), and file
        the unit where the lookups that leave the scopes it opens ended (`_filing`).
        """
        found = self._found
        opened = {id(scope) for scope in piece.scopes}
        filing: set[tuple[Scope | None, str]] = set()
        for node in piece.identifiers:
            if not isinstance(node, JsIdentifier) or node in found or not self.is_reference(node):
                continue
            reached, end = self._declared_lookup(node)
            found[node] = reached
            filing.update(self._filing(node.name, reached, end, opened))
        self._file(unit, filing)

    def _look_up_again(self, unit: Node, names: AbstractSet[str]) -> None:
        """
        Look up again the references of *unit* that have one of *names*, and file the unit again
        for those names where their lookups now end (`_filing`).
        """
        piece = self._pieces[unit]
        found = self._found
        opened = {id(scope) for scope in piece.scopes}
        filing: set[tuple[Scope | None, str]] = set()
        for node in piece.identifiers:
            if isinstance(node, JsIdentifier) and node.name in names and node in found:
                reached, end = self._declared_lookup(node)
                found[node] = reached
                filing.update(self._filing(node.name, reached, end, opened))
        for end, name in self._unfile(unit):
            if name not in names:
                filing.add((end, name))
        self._file(unit, filing)

    def _filing(
        self,
        name: str,
        reached: Binding | _Unresolved,
        end: Scope | None,
        opened: Container[int],
    ) -> Iterator[tuple[Scope | None, str]]:
        """
        Where a lookup of *name* that reached *reached* and ended at *end*, made from the code of a
        unit opening the scopes with the ids *opened*, is filed: where it ended (`None` past the
        scope of the script) if that is no scope the unit opens, which a scope it passes through
        coming to declare the name or the scope it ended at ceasing to changes. A lookup that ended
        at a `with` or at a binding that may be absent also means what its name means beyond that
        scope (`_dynamically_reached`, `_reached_outside`), so it is filed at its end and where a
        lookup among the declared bindings from beyond it ends too.
        """
        if end is not None and (
            reached is _Unresolved.DYNAMIC
            or isinstance(reached, Binding) and reached.may_be_absent
        ):
            yield end, name
            beyond = end.parent
            while beyond is not None:
                binding = beyond.bindings.get(name)
                if binding is not None and binding.kind is not BindingKind.IMPLICIT_GLOBAL:
                    break
                beyond = beyond.parent
            yield beyond, name
        elif end is None or id(end) not in opened:
            yield end, name

    def _file(self, unit: Node, filing: AbstractSet[tuple[Scope | None, str]]) -> None:
        """
        File *unit* under every end scope and name of *filing*, noting them for the unit: an edit
        may rename an identifier in place before the unit is forgotten.
        """
        for key in filing:
            self._leaving.add(key, unit)
        if filing:
            self._filed[unit] = tuple(itertools.chain.from_iterable(filing))

    def _unfile(self, unit: Node) -> Iterator[tuple[Scope | None, str]]:
        """
        Take *unit* out of every end scope and name it is filed under, and answer them.
        """
        filed = self._filed.pop(unit, ())
        for end, name in zip(filed[0::2], filed[1::2]):
            key = cast('tuple[Scope | None, str]', (end, name))
            self._leaving.discard(key, unit)
            yield key

    def _passing_through(self, scope: Scope, name: str) -> Iterator[Node]:
        """
        The units filed for a lookup of *name* that passed through *scope* and ended above it: those
        filed at a scope enclosing *scope*, or past the scope of the script, that stand at or below
        *scope*.
        """
        pieces = self._pieces
        above = scope.parent
        while True:
            for unit in self._leaving.get((above, name)):
                cursor: Scope | None = pieces[unit].standing
                while cursor is not None and cursor is not above:
                    if cursor is scope:
                        yield unit
                        break
                    cursor = cursor.parent
            if above is None:
                return
            above = above.parent

    def _forget_lookups(self, unit: Node, piece: Piece) -> None:
        """
        Forget what the lookups of the references of *unit*, whose piece is *piece*, found, and
        take the unit out of where it is filed.
        """
        found = self._found
        for node in piece.identifiers:
            if isinstance(node, JsIdentifier):
                found.pop(node, None)
        for _ in self._unfile(unit):
            pass

    def _uses_in(self, piece: Piece) -> _UnitUses:
        """
        What the identifiers of *piece* record against the bindings they reach: a reference is a
        read, a write or both of the binding it resolves to; one that resolves to nothing past a
        `with` is a dynamic reference of what its name means past the `with`, and one of a binding
        that may be absent is a dynamic reference of what its name means outside the scope of that
        binding too (`Binding.may_be_absent`). A `var` declarator whose store lands in another
        binding of its name records that store as a plain store in its place would. Each use is
        placed by the index of its identifier among the identifiers of the piece.
        """
        of: dict[Binding, list[int | _UseList | ReferenceNode]] = {}
        captured: set[Binding] = set()
        seen: set[int] = set()

        def use(binding: Binding | None, index: int, kind: _UseList, node: ReferenceNode) -> None:
            if binding is not None:
                of.setdefault(binding, []).extend((index, kind, node))

        for index, node in enumerate(piece.identifiers):
            if not isinstance(node, JsIdentifier) or id(node) in seen:
                continue
            seen.add(id(node))
            scope = self._node_scope.get(node)
            if node in self._misdirected:
                reached = self._misdirected[node]
                if reached is None:
                    use(self._dynamically_reached(node, scope), index, _UseList.DYNAMIC_REFS, node)
                else:
                    use(reached, index, _UseList.WRITES, node)
                    if reached.captured_from(scope):
                        captured.add(reached)
                continue
            if not self.is_reference(node):
                continue
            binding = self._reached(node)
            if binding is None:
                use(self._dynamically_reached(node, scope), index, _UseList.DYNAMIC_REFS, node)
                continue
            role = reference_role(node)
            if role is not Role.WRITE:
                use(binding, index, _UseList.READS, node)
            if role is not Role.READ:
                use(binding, index, _UseList.WRITES, node)
            if binding.captured_from(scope):
                captured.add(binding)
            if binding.may_be_absent:
                use(self._reached_outside(node, binding), index, _UseList.DYNAMIC_REFS, node)
        return {binding: (binding in captured, *uses) for binding, uses in of.items()}

    def _record_uses(self) -> None:
        """
        Record what the identifiers of every unit whose record is due record against bindings
        (`_uses_in`), and merge again the references of every binding a record that changed names
        or whose units stand in another order, which are published again. Where the update
        follows edits, the nodes above a reference that reaches another binding than before are
        noted (`_note_resolved_again`).
        """
        group = self._kept.identifier_refs
        pieces = self._pieces
        update = self._update
        for unit in update.dropped:
            group.forget(unit)
        for unit in update.due:
            uses = self._uses_in(pieces[unit])
            if update.since is not None:
                self._note_resolved_again(unit, group.of.get(unit), uses)
            group.record(unit, uses)
        for unit in update.reordered:
            group.touch(unit)
        placement = _Placement(self, lambda piece: piece.identifiers)
        moving = group.merge(placement, self._growth.hold)
        update.touched.update(moving)
        update.note_moved(moving)

    def _note_resolved_again(self, unit: Node, before: _UnitUses | None, after: _UnitUses) -> None:
        """
        Note every node of *unit* at or above a reference of its identifiers that reaches another
        binding than it did, or reaches it another way (`_UpdateState.resolved_again`), from what
        the unit recorded before (*before*) and records now (*after*): a reference recorded against
        a binding in a list in one of them and not in the other. A name a `with` statement came to
        stand around or stopped standing around is recorded against the same binding in another
        list, and resolves to none while the `with` stands (`resolve`). A node an edit put in or
        took out counts as well, and the nodes above it hold an edit anyway.
        """
        def reaching(uses: _UnitUses | None) -> set[tuple[ReferenceNode, Binding, _UseList]]:
            if not uses:
                return set()
            return {(node, binding, kind) for binding, listed in uses.items() for _, kind, node in _uses_of(listed)}

        noted = self._update.resolved_again
        for node, _, _ in reaching(before) ^ reaching(after):
            cursor: Node | None = node
            while cursor is not None and cursor is not unit and cursor not in noted:
                noted.add(cursor)
                cursor = cursor.parent

    def _free_writes_in(self, piece: Piece) -> Mapping[str, int]:
        """
        The names the free writes among the identifiers of *piece* write, each with the index of
        the first of them: a write of a name that no declaration binds where it stands.
        """
        found = self._found
        free: dict[str, int] = {}
        for index, node in enumerate(piece.identifiers):
            if (
                isinstance(node, JsIdentifier)
                and node.name not in free
                and found.get(node) is _Unresolved.FREE
                and reference_role(node) is not Role.READ
            ):
                free[node.name] = index
        return free

    def _creations_in(self, piece: Piece) -> tuple[Mapping[str, int], frozenset[str]]:
        """
        The globals the writes through a spelling of the global object among the member accesses
        of *piece* create (`_global_an_alias_write_creates`), each with the index of the first
        access creating it, and the spellings no declaration binds that such writes go through,
        whose being written by a free write decides whether a write through them creates anything.
        """
        found = self._found
        created: dict[str, int] = {}
        spellings: set[str] = set()
        for index, member in enumerate(piece.members):
            if not isinstance(member, JsMemberExpression) or not is_member_write_target(member):
                continue
            base = strip_parens(member.object)
            if (
                isinstance(base, JsIdentifier)
                and base.name in GLOBAL_OBJECT_ALIASES
                and found.get(base) is _Unresolved.FREE
            ):
                spellings.add(base.name)
            name = self._global_an_alias_write_creates(member)
            if name is not None and name not in created:
                created[name] = index
        return created, _frozen(spellings)

    def _create_implicit_globals(self):
        """
        Give every implicitly-declared global a binding at script scope, so that the def-use pass that
        follows resolves its references to it like any other binding. A name becomes an implicit global
        when the program writes it — an assignment, update, or `for-in`/`for-of` target — without it
        resolving to any lexical binding, which in sloppy mode creates a property on the global object.
        A write through a member access on a global-object alias (`globalThis.g = ...`) likewise creates
        the named global; the reference itself — the alias write, and any alias read — is recorded
        against the binding by `_build_def_use` like any other reference, so this pass establishes
        existence only. A write that resolves through a dynamic scope is skipped: inside a `with` body
        the target may be a property of the `with` object rather than a global, so the model cannot
        claim a global binding.

        The writes through an alias are judged once every name the program writes has its binding,
        and all of them before any creates its global: each is judged against the declarations and
        the globals plain writes create alone, so whether a spelling is bound to something else does
        not depend on which write comes first, and a global one of them creates under a spelling
        (`globalThis.window = 1`) does not change what a write through that spelling writes.

        What each unit writes is kept (`_Written`): the free writes of a unit are found again where
        its record is due, and its writes through an alias also where a spelling they go through
        became the name of a free write or stopped being one. The scope of the script holds a global
        while some unit writes its name that way and no declaration binds it, also where the
        declaration is what went, and its bindings are put in order again where a global came, the
        first write of a name is another or stands elsewhere, or a global came to be made by the
        other kind of write alone (`_order_the_script`).
        """
        pieces = self._pieces
        update = self._update
        growth = self._growth
        root = self.root_scope
        free = self._kept.free_writes
        for unit in update.gone:
            free.forget(unit)
        for unit in update.due:
            free.record(unit, self._free_writes_in(pieces[unit]))
        freed, free_moved = free.settle(_Placement(self, lambda piece: piece.identifiers), update.reordered)
        for name in freed:
            if name in free.writers:
                growth.binding(root, name, BindingKind.IMPLICIT_GLOBAL)
        created = self._kept.created_globals
        spellings = self._kept.creation_spellings
        for unit in update.gone:
            created.forget(unit)
            spellings.forget(unit)
        for unit in {*update.due, *spellings.naming(freed)}:
            written, through = self._creations_in(pieces[unit])
            created.record(unit, written)
            spellings.record(unit, through)
        made, made_moved = created.settle(_Placement(self, lambda piece: piece.members), update.reordered)
        for name in made:
            if name in created.writers:
                growth.binding(root, name, BindingKind.IMPLICIT_GLOBAL)
        for name in growth.undeclared(root):
            if name in free.writers or name in created.writers:
                growth.binding(root, name, BindingKind.IMPLICIT_GLOBAL)
        regrouped = False
        for name in freed | made:
            binding = root.bindings.get(name)
            implicit = binding is not None and binding.kind is BindingKind.IMPLICIT_GLOBAL
            if name in free.writers or name in created.writers:
                regrouped = regrouped or implicit
            elif implicit:
                growth.withdraw(root, name)
        script = self._script
        if script.unsorted or free_moved or made_moved or regrouped or growth.appended(root):
            self._order_the_script()
            script.unsorted = False

    def _order_the_script(self) -> None:
        """
        Put the bindings of the scope of the script in the order a build from scratch declares them
        in (`refinery.lib.scripts.js.analysis.pieces.ScriptState.put_in_order`): what the host binds
        and what the statements at the top declare first, then the globals free writes make, by the
        first of them, then those writes through a spelling of the global object make.
        """
        free = self._kept.free_writes.first
        created = self._kept.created_globals.first
        identifiers = _Placement(self, lambda piece: piece.identifiers)
        members = _Placement(self, lambda piece: piece.members)

        def implicit(name: str) -> tuple[int, ...]:
            if (written := free.get(name)) is not None:
                return (0, *identifiers(written[0]), written[1])
            unit, index = created[name]
            return (1, *members(unit), index)

        self._script.put_in_order(self._top_index, implicit)

    def global_alias_member_name(self, member: JsMemberExpression) -> str | None:
        """
        The name of the global that a member access on a global-object alias references
        (`globalThis.g`, `window['g']` → `g`), or `None` when *member* is not such an access. The alias
        must be an unshadowed `GLOBAL_OBJECT_ALIASES` identifier (a local `window` names an ordinary
        object, not the global) with a statically known property name, and the access must not cross a
        dynamic scope, where the alias could be rebound or the target could be a `with`-object property —
        in either case the model cannot claim the reference denotes a global.

        A `this` where the top level holds one denotes the global object only where the file is a
        script (`file_kind`): in an ES module it denotes nothing, and in a CommonJS file that file's
        exports.
        """
        return self._global_alias_member_name(member, self._base_is_the_global_object)

    def _global_alias_member_name(
        self,
        member: JsMemberExpression,
        base_is_the_global_object: Callable[[Node | None], bool],
    ) -> str | None:
        """
        The name `global_alias_member_name` answers, where *base_is_the_global_object* tells
        whether the base of *member* is the global object.
        """
        if (
            self.file_kind.scopes_declarations_to_the_file
            and isinstance(strip_parens(member.object), JsThisExpression)
        ):
            return None
        return self._global_member_name(member, base_is_the_global_object, self.assumed_keys)

    @read_path(ReadKind.PROGRAM)
    def may_name_a_global(self, member: JsMemberExpression, assumptions: KeyAssumptions) -> str | None:
        """
        The name of the global that a member access *may* reference once the program runs, read
        through `may_be_global_object_base` rather than through the spelling alone, or `None`. A
        key read as naming nothing is recorded in *assumptions*, the record of whoever holds the
        answer (`refinery.lib.scripts.js.keys.key_named`).

        The reading half of `global_alias_member_name`, and separate from it because the two answers
        are spent on opposite things. This one is recorded as a reference, where admitting an access
        whose receiver turns out to be another object keeps a declaration nothing reaches. That one
        drives a rewrite, where the same admission renames a method's own property to a global:
        `refinery.lib.scripts.js.deobfuscation.reflection` resolves a member callee through it, and
        a `this.eval(...)` answered as the global `eval` rewrites a call to an ordinary method.

        No binding is minted from this answer. `_global_an_alias_write_creates` keeps the
        spelling question, because a minted global is a name every intrinsic-trust and reflection
        reader then sees, and one minted from a receiver that was some other object withdraws trust
        the file never gave up.
        """
        return self._global_member_name(
            member,
            lambda base: self._may_be_the_object_read_off_itself(base, assumptions),
            assumptions,
        )

    def _global_member_name(
        self,
        member: JsMemberExpression,
        base_is_the_global_object: Callable[[Node | None], bool],
        assumptions: KeyAssumptions,
    ) -> str | None:
        base = strip_parens(member.object)
        if not base_is_the_global_object(base):
            return None
        if crosses_dynamic_scope(self._node_scope.get(member)):
            return None
        return key_named(member, assumptions)

    def _base_is_the_global_object(self, base: Node | None) -> bool:
        """
        Whether *base* is the global object under the narrow reading: the spelling says so, and the
        name it is spelled with is not bound to anything else. A local `window` names an ordinary
        object, so the two questions are one answer here, and every reader that drives a rewrite
        gets that answer.
        """
        return is_global_object_base(base) and not self._is_bound_here(base)

    def _holds_the_global_object(self, node: Node | None) -> bool:
        """
        Whether *node* is the global object: spelled as one, or a name the file gives it to
        (`names_the_global_object`). A program meant to run in a browser and in something else
        names it once — `var w = window || {}` — and every read through that name afterwards reads
        a global property, which `_base_is_the_global_object` cannot see, because the name it is
        asked about is `w`. A spelling the file stores on the object is still one
        (`_spelled_and_only_stored`).
        """
        return (
            self._base_is_the_global_object(node)
            or self._spelled_and_only_stored(node)
            or self.names_the_global_object(node)
        )

    def _spelled_and_only_stored(self, node: Node | None) -> bool:
        """
        Whether *node* is a spelling of the global object (`GLOBAL_OBJECT_ALIASES`) whose binding
        is an implicit global: a name no declaration of the file binds and the file only stores
        into, as `window.globalThis = window` does, which mints the binding. The store may give the
        name another object, and only the readers recording a reference ask this, where taking the
        name for the global object records a reference too many and keeps a declaration, while
        refusing it deletes one the program still reads through it. The rewriting reading,
        `_base_is_the_global_object`, keeps refusing every bound name.
        """
        node = strip_parens(node)
        if not isinstance(node, JsIdentifier) or node.name not in GLOBAL_OBJECT_ALIASES:
            return False
        binding = self.lookup(node.name, self._node_scope.get(node))
        return binding is not None and binding.is_implicit_global

    def may_be_the_global_object(self, node: Node | None) -> bool:
        """
        Whether *node* may be the global object once the program runs, asked of each node that may
        give it its value (`object_leaves`): spelled as one and not bound to something else, a
        receiver any call may supply (`this`), or a name any value of which the file gives the
        object. The node-level form of the base question `may_name_a_global` asks of a member
        access, so a consumer deciding whether a write, an install, or a hand-over reached the
        global object shares this one reading rather than each spelling a narrower one — the miss of
        one narrower spelling is how a written global went unrecorded while the fold kept trusting
        it. This is `_holds_the_global_object` widened by the receiver a call supplies, which
        `may_be_global_object_base` states, and by the forms that hand a value on. Only a reader
        recording a reference asks this, and the argument for admitting a receiver that turns out to
        be another object is written there.
        """
        return any(
            (may_be_global_object_base(leaf) and not self._is_bound_here(leaf))
            or self._spelled_and_only_stored(leaf)
            or self.may_hold_the_global_object(leaf)
            for leaf in object_leaves(node)
        )

    def _may_be_the_object_read_off_itself(self, node: Node | None, assumptions: KeyAssumptions) -> bool:
        """
        Whether *node* may be the global object (`may_be_the_global_object`) or a property of what
        may be the object under a key spelling it, as `window.window` and `self.globalThis` read
        the object off itself. A key read as naming nothing is recorded in *assumptions*, the record
        of whoever holds the answer (`refinery.lib.scripts.js.keys.key_is`). Only the reader
        recording a reference asks this (`may_name_a_global`): a receiver admitted for any `this`
        makes `this.frames` one too, which only keeps a declaration there, and would make a store
        through it a write that may replace any global elsewhere.
        """
        if self.may_be_the_global_object(node):
            return True
        return any(
            isinstance(leaf, JsMemberExpression)
            and key_may_be(leaf, GLOBAL_OBJECT_ALIASES)
            and self._may_be_the_object_read_off_itself(leaf.object, assumptions)
            and key_is(leaf, GLOBAL_OBJECT_ALIASES, assumptions)
            for leaf in object_leaves(node)
        )

    def _is_bound_here(self, node: Node | None) -> bool:
        return (
            isinstance(node, JsIdentifier)
            and self.lookup(node.name, self._node_scope.get(node)) is not None
        )

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.GLOBAL_OBJECT_HOLDERS,))
    def names_the_global_object(self, node: Node | None) -> bool:
        """
        Whether *node* is a name the file gives the global object under the held reading
        (`_Level.HELD`), so a property read on it may be a read of a global: one of the holders
        `_holders_of_the_global_object` finds (`_holder_key_of`). ANY value stored under the name
        being the object is enough (`_values_a_holder_is_judged_by`), and completeness is not asked:
        the callers record a reference, where one admission too many keeps a declaration and one
        refusal too many deletes one, so admitting is this answer's safe direction — a name that
        held the object on one branch of its life records the reads made through it even where
        another branch gave it something else. Parentheses are looked through, as they are for a
        name spelled as the object (`is_global_object_base`). A name the file never declares counts
        as well: an implicit global the file assigns by name, and the binding
        `_global_an_alias_write_creates` mints for a name the file installs on the global object
        through a spelling of it.

        The values hold wherever the name is not in their temporal dead zone, and nothing here orders
        an establishing definition before the read. A caller driving a rewrite has to — and needs the
        complete-singleton reading `singular_value` gives, not this one.
        """
        held = self._layers.global_object_holders
        return bool(held) and (key := self._holder_key_of(node)) is not None and key in held

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.GLOBAL_OBJECT_WIDE_HOLDERS,))
    def may_hold_the_global_object(self, node: Node | None) -> bool:
        """
        Whether *node* is a name or a call the file may give the global object under the wide
        reading (`_Level.WIDE`), which takes the receiver any call may supply for the object, as
        `may_be_global_object_base` does, and what a call may give: `var r = this` gives `r` the
        object wherever a callback or a handler runs the function around it without a receiver, and
        `G()` gives it where `G` may run a function returning it. It holds wherever
        `names_the_global_object` does.
        """
        wide = self._layers.global_object_wide_holders
        return bool(wide) and (key := self._holder_key_of(node)) is not None and key in wide

    def _holder_key_of(self, node: Node | None) -> _HolderKey | None:
        """
        The holder of the global object (`_HolderKey`) that *node* is, through parentheses, by the
        kind of leaf it is (`object_leaf_kind`): the binding a name reaches, the value a call gives
        where the function it runs is a name (`_Called`) or a function written in place
        (`_Returned`, `function_a_call_runs`), and `None` for anything else, a `this` among it,
        which may be the object under the wide reading by itself (`_source_of`). Only the code of
        the unit holding *node* is read, so a unit asking about the holder of one of its nodes asks
        about nothing outside it.
        """
        node = strip_parens(node)
        if node is None:
            return None
        kind = object_leaf_kind(node)
        if kind is LeafKind.NAME and isinstance(node, JsIdentifier):
            return self.resolve(node)
        if kind is not LeafKind.CALL or not isinstance(node, JsCallExpression):
            return None
        function = function_a_call_runs(node)
        if isinstance(function, JsIdentifier):
            return None if (binding := self.resolve(function)) is None else _Called(binding)
        return None if function is None else _Returned(function)

    def _holders_asked_in(self, piece: Piece) -> Iterator[_HolderKey]:
        """
        The holders other than names the code of *piece* asks about (`_holder_key_of`): the value
        of each call it holds of a name or of a function written in place. Every one of them is
        judged (`_holders_of_the_global_object`), so no reading takes one nothing judged for one
        holding nothing.
        """
        for item in piece.walk:
            if isinstance(item, JsCallExpression):
                if (key := self._holder_key_of(item)) is not None and not isinstance(key, Binding):
                    yield key

    def _units_asking_about(self, holders: Iterable[_HolderKey]) -> set[Node]:
        """
        The units whose code asks about one of *holders*: every unit with a reference to a name
        among them, and every unit asking about one of the others (`_holders_asked_in`). These are
        recorded again where one of them came to hold the global object or stopped holding it.
        """
        users = self._kept.identifier_refs.users
        asked = self._kept.holder_asked
        units: set[Node] = set()
        for key in holders:
            if isinstance(key, Binding):
                units.update(users.get(key))
            else:
                units.update(asked.units.get(key))
        return units

    def _holders_of_the_global_object(self) -> GlobalObjectHolders:
        """
        Every holder (`_HolderKey`) the text gives the global object, directly or through any number
        of others, under the held reading and under the wide one (`_Level`). A name is judged by the
        values stored under it where a value which may be the object is stored into it
        (`_values_a_holder_is_judged_by`), every other holder by the code it reads
        (`_holder_judgment`), and each node that may give such a value its value (`object_leaves`)
        by one rule (`_source_of`). A value may be the object where such a node is spelled as one,
        so that the guard `A || B` and the choice `c ? A : B` a program writes to survive a host
        lacking the name it prefers may be the object wherever `A` is; a name passes on whatever it
        holds, a call of a name or of a function written in place whatever the functions it may run
        return under the wide reading, and a `this` may be the object under the wide reading.

        What each holder is judged to be is kept across updates and read again only where the code
        it read changed: a name where a unit recorded again stores into it, where its record
        changed, where the scope of the script came or changed under a name a store through the
        object names, where the update dropped it, and every one where a spelling of the global
        object became an implicit global or stopped being one; any other holder where a unit or a
        binding its judgment read changed (`_HolderWatch`) and where a unit first asks about it
        (`_holders_asked_in`). The holders holding the object are found again downstream of those
        whose judgment changed (`_reclose`). The holders that came to hold the object or stopped
        holding it at either level are `_UpdateState.holders_flipped`.
        """
        kept = self._kept
        update = self._update
        candidates = kept.holder_targets.units
        named = kept.holder_names.units
        results = kept.holder_results
        judge = update.holders_due
        judge.update(binding for binding in update.touched if binding in candidates)
        names: AbstractSet[str] | _Units[str] = update.root_names
        if not names.isdisjoint(GLOBAL_OBJECT_ALIASES):
            judge.update(candidates)
            judge.update(key for key in results if isinstance(key, Binding))
            names = named
        judge.update(self._globals_named(name for name in names if name in named))
        dropped = self._growth.bindings_dropped()
        judge.update(binding for binding in dropped if binding in results)
        judge.update(kept.holder_watch.due((*update.gone, *update.due), (*update.touched, *dropped)))
        stored: dict[Node, tuple[Node, ...]] = {}
        changed: dict[_HolderKey, tuple[_Level | None, tuple[_HolderKey, ...]] | None] = {}
        queued: set[_HolderKey] = set(judge)
        pending = list(queued)
        while pending:
            key = pending.pop()
            judgment = self._holder_judgment(key, stored)
            if not isinstance(key, Binding):
                if judgment is None:
                    kept.holder_watch.forget(key)
                else:
                    kept.holder_watch.record(key, judgment.units, judgment.bindings)
            result = None if judgment is None else (judgment.level, judgment.sources)
            before = results.get(key)
            if result == before:
                continue
            changed[key] = before
            if result is None:
                del results[key]
                continue
            results[key] = result
            for source in result[1]:
                if not isinstance(source, Binding) and source not in results and source not in queued:
                    queued.add(source)
                    pending.append(source)
        previous = kept.holders
        dependents = kept.holder_dependents
        unheld: set[_HolderKey] = set(update.holders_unasked)
        for key, before in changed.items():
            for source in () if before is None else before[1]:
                if (keys := dependents.get(source)) is not None:
                    keys.discard(key)
                    unheld.add(source)
                    if not keys:
                        del dependents[source]
            if (after := results.get(key)) is not None:
                for source in after[1]:
                    dependents.setdefault(source, set()).add(key)
        swept = self._sweep_holders(unheld)
        if not changed and not swept:
            update.holders_flipped = frozenset()
            return previous
        held: set[_HolderKey] = set(previous.held)
        wide = set(previous.wide)
        _reclose(held, changed, dependents, results, _Level.HELD, _names_only)
        _reclose(wide, changed, dependents, results, _Level.WIDE)
        wide.difference_update(swept)
        found = kept.holders = GlobalObjectHolders(
            frozenset(key for key in held if isinstance(key, Binding)),
            frozenset(wide),
        )
        update.holders_flipped = (found.held ^ previous.held) | (found.wide ^ previous.wide)
        return found

    def _sweep_holders(self, candidates: Iterable[_HolderKey]) -> set[_HolderKey]:
        """
        Forget each holder other than a name among *candidates* that no unit asks about
        (`_holders_asked_in`) and that passes the object on to no name and to no holder a unit asks
        about, directly or through others, together with the holders it passes it on to: a model
        built from scratch judges only the holders a unit asks about and those a name or such a
        holder is judged by. Forgetting a holder makes the sources of its judgment candidates in
        turn. Answer the holders forgotten.
        """
        kept = self._kept
        results = kept.holder_results
        dependents = kept.holder_dependents
        asked = kept.holder_asked.units
        swept: set[_HolderKey] = set()
        pending: list[_HolderKey] = [key for key in candidates if not isinstance(key, Binding)]
        while pending:
            start = pending.pop()
            if start in swept or start not in results:
                continue
            reached: set[_HolderKey] = {start}
            climb: list[_HolderKey] = [start]
            while climb:
                for dependent in dependents.get(climb.pop(), ()):
                    if dependent not in reached:
                        reached.add(dependent)
                        climb.append(dependent)
            if [key for key in reached if isinstance(key, Binding) or key in asked]:
                continue
            for key in reached:
                _, sources = results.pop(key)
                kept.holder_watch.forget(key)
                dependents.pop(key, None)
                for source in sources:
                    if (keys := dependents.get(source)) is not None:
                        keys.discard(key)
                        if not keys:
                            del dependents[source]
                    pending.append(source)
            swept.update(reached)
        return swept

    def _holder_judgment(self, key: _HolderKey, stored: dict[Node, tuple[Node, ...]]) -> _HolderJudgment | None:
        """
        What *key* is judged to be (`_HolderJudgment`), or `None` where it is not judged: a name no
        value which may be the global object is stored into, and a holder whose function or name
        the program no longer holds. *stored* is handed to `object_leaves`.
        """
        if isinstance(key, Binding):
            values = self._values_a_holder_is_judged_by(key)
            return None if values is None else self._holding_of(values, stored)
        if isinstance(key, _Called):
            return self._judged_call_of_a_name(key.binding)
        if key.function not in self._pieces:
            return None
        return self._judged_return(key.function, stored)

    def _judged_call_of_a_name(self, binding: Binding) -> _HolderJudgment | None:
        """
        What a call of the name *binding* gives (`_Called`): what each function a value stored under
        the name may be or may bind (`function_bound_by`) returns (`_Returned`), and what a call of
        each name such a value may be gives, a function stored into the name through a property of
        the global object among them, as a store to `globalThis.G` stores one into `G`. Every value
        counts, as for a name holding the object (`_values_a_holder_is_judged_by`); a value that is
        none of these, such as a property read, runs code the text does not show, which passes
        nothing on here. The judgment reads the units holding the declarations and the writes of the
        name and the stores through the global object under its name.
        """
        if binding.scope.bindings.get(binding.name) is not binding:
            return None
        values: list[Node] = []
        if binding.declarations:
            found, _ = self.binding_values(binding, ignore_dynamic_rebinds=True)
            values.extend(found or ())
        elif binding.kind is BindingKind.IMPLICIT_GLOBAL:
            values.extend(value for write in binding.writes if (value := stored_value(write)) is not None)
        values.extend(self._values_stored_through_the_object(binding) or ())
        sources: list[_HolderKey] = []
        for value in values:
            for leaf in object_leaves(value):
                if (bound := function_bound_by(leaf)) is not None:
                    leaf = bound
                if isinstance(leaf, FUNCTION_NODES):
                    sources.append(_Returned(leaf))
                elif isinstance(leaf, JsIdentifier) and (called := self.resolve(leaf)) is not None:
                    sources.append(_Called(called))
        units = {unit for node in (*binding.declarations, *binding.writes) if (unit := self.unit_of(node)) is not None}
        units.update(self._kept.holder_names.units.get(binding.name))
        return _HolderJudgment(None, tuple(sources), frozenset(units), frozenset({binding}))

    def _judged_return(self, function: Node, stored: dict[Node, tuple[Node, ...]]) -> _HolderJudgment:
        """
        What a call of *function* gives (`_Returned`): what the arguments of the `return` statements
        of its own code may be (`_holding_of`), or the body of an arrow written as an expression,
        which the held reading admits for no call (`_names_only`). A generator and an `async`
        function return an object of their own, which passes nothing on.
        """
        units = frozenset({function})
        if getattr(function, 'generator', False) or getattr(function, 'is_async', False):
            return _HolderJudgment(None, (), units)
        if isinstance(function, JsArrowFunctionExpression) and not isinstance(function.body, JsBlockStatement):
            values: list[Node] = [] if function.body is None else [function.body]
        else:
            values = [
                item.argument for item in self._pieces[function].walk
                if isinstance(item, JsReturnStatement) and item.argument is not None
            ]
        return self._holding_of(values, stored)._replace(units=units)

    def _values_a_holder_is_judged_by(self, binding: Binding) -> list[Node] | None:
        """
        The values the text stores under *binding* that decide whether it holds the global object
        (`_holding_of`), or `None` where it is not judged. Where a unit stores what may be the
        object into the name (`refinery.lib.scripts.js.analysis.pieces.holder_store`), those are
        the values `binding_values` reads for a name the file declares, and for a name the file
        only assigns without declaring it, as `w` in `w = globalThis`, the value of each plain `=`
        to it (`stored_value`): a store through such a name reaches the object as surely as one
        through a declared name, while what a read of it gives back is no question asked here.
        The values stored into it through a spelling of the object are among them
        (`_values_stored_through_the_object`), as `self.window = self` gives `window` the object.
        """
        values: list[Node] | None = None
        if binding in self._kept.holder_targets.units:
            if binding.declarations:
                values, _ = self.binding_values(binding, ignore_dynamic_rebinds=True)
            elif binding.kind is BindingKind.IMPLICIT_GLOBAL:
                values = [value for write in binding.writes if (value := stored_value(write)) is not None]
        if (through := self._values_stored_through_the_object(binding)) is not None:
            values = [*(values or ()), *through]
        return values

    def _values_stored_through_the_object(self, binding: Binding) -> list[Node] | None:
        """
        The values of the stores of what may be the global object or a function into *binding*
        through a spelling of the object (`_UnitLayers.held_names`), or `None` where no such store
        names it or it is no property of the object (`reaches_global_object`). Whether a store
        through a spelling writes the global of its name is read the way `global_alias_member_name`
        reads it, which asks nothing of the names holding the object that these values decide.
        """
        units = self._kept.holder_names.units.get(binding.name)
        if (
            not units
            or self.root_scope.bindings.get(binding.name) is not binding
            or not self.reaches_global_object(binding)
        ):
            return None
        return [
            store.right for unit in units for store in self._pieces[unit].global_holder_stores
            if store.right is not None and self._global_a_holder_store_names(store) == binding.name
        ]

    def _global_a_holder_store_names(self, store: JsAssignmentExpression) -> str | None:
        """
        The name of the global *store* writes, a store of what may be the global object through a
        spelling of the object (`refinery.lib.scripts.js.analysis.pieces.global_holder_store`),
        or `None` where the spelling denotes another object or the key is not spelled
        (`global_alias_member_name`).
        """
        target = strip_parens(store.left)
        if not isinstance(target, JsMemberExpression):
            return None
        return self.global_alias_member_name(target)

    def _holding_of(
        self,
        values: list[Node],
        known: dict[Node, tuple[Node, ...]],
    ) -> _HolderJudgment:
        """
        The level at which one of *values* may be the global object by itself, and the holders whose
        object they pass on (`_holders_of_the_global_object`). Each node that may give a value its
        value is asked (`object_leaves`, which *known* is handed to, and `_source_of`), so that a
        name given the object on one branch of a choice, as `c ? window : self` gives it, holds it.
        """
        level: _Level | None = None
        sources: list[_HolderKey] = []
        for value in values:
            for leaf in object_leaves(value, known):
                found, source = self._source_of(leaf)
                if found is not None and (level is None or found > level):
                    level = found
                if source is not None:
                    sources.append(source)
        return _HolderJudgment(level, tuple(sources))

    def _source_of(self, leaf: Node) -> tuple[_Level | None, _HolderKey | None]:
        """
        What the node *leaf*, one that may give a value its value (`object_leaves`), passes on of
        the global object, by the kind of leaf it is (`object_leaf_kind`): spelled as the object
        under the narrow reading (`_base_is_the_global_object`), it is the object under the held
        reading; any other `this` may be it under the wide one, as `may_be_global_object_base` reads
        it; a name passes on what it holds and a call of a name or of a function written in place
        what it gives (`_holder_key_of`); and reading the object off itself
        (`_base_read_off_itself`) passes on what its base does.
        """
        kind = object_leaf_kind(leaf)
        if kind is None:
            return None, None
        if self._base_is_the_global_object(leaf):
            return _Level.HELD, None
        if kind is LeafKind.READ_OFF:
            base = self._base_read_off_itself(leaf)
            return (None, None) if base is None else self._source_of(base)
        if kind is LeafKind.THIS:
            return _Level.WIDE, None
        return None, self._holder_key_of(leaf)

    def _base_read_off_itself(self, node: Node | None) -> Node | None:
        """
        The base off which *node* reads what the base holds under keys it spells: a chain of member
        accesses, each under a spelling of the global object (`GLOBAL_OBJECT_ALIASES`), as
        `window.self` and `g.globalThis` read the object off itself where the base is it. `None`
        where a key of the chain spells another name. A key only the runtime resolves is read as
        none of them, which the model records (`refinery.lib.scripts.js.keys.key_is`): a name given
        `window[k]` would otherwise hold the object wherever an obfuscator reads a global under a
        decoded key.
        """
        node = strip_parens(node)
        while isinstance(node, JsMemberExpression):
            if not key_is(node, GLOBAL_OBJECT_ALIASES, self.assumed_keys):
                return None
            node = strip_parens(node.object)
        return node

    def _global_an_alias_write_creates(self, member: JsMemberExpression) -> str | None:
        """
        The name of the global a write through a member access on a global-object alias
        (`globalThis.g = ...`) creates, which gets an implicit-global binding where the name is
        otherwise undeclared, so the def-use pass resolves the reference to it; `None` where
        *member* is no such write. Only a write creates a global property, so a read establishes
        nothing; the write itself is recorded against the binding by `_build_def_use` like any other
        reference, so this establishes existence only.

        The binding minted here is one nothing reads a value out of: it carries no declaration, so
        both value queries decline for it, and all it does is give a reference somewhere to resolve
        to instead of standing free. A write through the `this` of a top level mints one where the
        file is a script; in a module of either kind that `this` is not the global object
        (`global_alias_member_name`).

        The spelling is judged against the declarations and the globals plain writes create alone
        (`_spelled_and_unbound`): a global another write through a spelling creates
        (`globalThis.window = 1`) does not bind the spelling, whichever of the writes runs first and
        whichever update judged them.
        """
        if not is_member_write_target(member):
            return None
        return self._global_alias_member_name(member, self._spelled_and_unbound)

    def _spelled_and_unbound(self, base: Node | None) -> bool:
        """
        Whether *base* is spelled as the global object (`is_global_object_base`) under a name that
        no declaration binds where it stands and no plain write makes a global of.
        """
        if not is_global_object_base(base):
            return False
        name = strip_parens(base)
        if not isinstance(name, JsIdentifier):
            return True
        return self._found.get(name) is _Unresolved.FREE and name.name not in self._kept.free_writes.writers

    def _record_member_references(self) -> None:
        """
        Record the references performed through member accesses on the global object against the
        bindings of the globals they name (`_member_uses_in`), kept per unit: the accesses of a unit
        are judged again where its record is due, where the binding the base of one of them reaches
        came to hold the global object or stopped holding it (`_UpdateState.holders_flipped`), and
        where the scope of the script came to bind a name one of them names or stopped binding it.
        """
        group = self._kept.member_refs
        named = self._kept.member_names
        pieces = self._pieces
        for unit in self._update.gone:
            named.forget(unit)
        for unit in self._update.dropped:
            group.forget(unit)
        named_again = self._update.named_again
        named_again.update(named.naming(self._update.root_names))
        due = {*self._update.due, *named_again, *self._units_asking_about(self._update.holders_flipped)}
        for unit in due:
            uses, names = self._member_uses_in(pieces[unit])
            group.record(unit, uses)
            named.record(unit, names)
        for unit in self._update.reordered:
            group.touch(unit)
        placement = _Placement(self, lambda piece: piece.members)
        moving = group.merge(placement, self._growth.hold)
        self._update.touched.update(moving)
        self._update.note_moved(moving)

    def _member_uses_in(self, piece: Piece) -> tuple[_UnitUses, frozenset[str]]:
        """
        What the member accesses of *piece* that may name a global (`may_name_a_global`) record
        against the binding of that global, and the names of the globals they name. Such an access
        is recorded exactly as an ordinary identifier reference is: `reference_role` decides whether
        it reads, writes, or both. The binding must already exist: `_global_an_alias_write_creates`
        established one for an alias write, while a read of an undeclared global stays free. The
        member node stands in for the referencing identifier the global has none of (see
        `Binding`), and its write is a definite one, the one write through an aliasing object whose
        target the text spells. Without the read half a `globalThis.g` read would leave the binding
        looking unreferenced, so a remover could drop a live global whose only use is through the
        alias. Read through `may_name_a_global`, a receiver a call may supply the global object for
        is recorded too: nothing is created from that answer, so the widest it can be wrong is to
        keep a declaration a reader never reaches.
        """
        root = self.root_scope.bindings
        of: dict[Binding, list[int | _UseList | ReferenceNode]] = {}
        captured: set[Binding] = set()
        names: set[str] = set()
        for index, member in enumerate(piece.members):
            if not isinstance(member, JsMemberExpression):
                continue
            name = self.may_name_a_global(member, self.assumed_keys)
            if name is None:
                continue
            names.add(name)
            binding = root.get(name)
            if binding is None:
                continue
            role = reference_role(member)
            uses = of.setdefault(binding, [])
            if role is not Role.WRITE:
                uses.extend((index, _UseList.READS, member))
            if role is not Role.READ:
                uses.extend((index, _UseList.WRITES, member))
            if binding.captured_from(self._node_scope.get(member)):
                captured.add(binding)
        return {binding: (binding in captured, *uses) for binding, uses in of.items()}, _frozen(names)

    def _record_arguments_alias_references(self):
        """
        Record, against each parameter binding, the references made through an `arguments` object whose
        elements alias the parameters, exactly as a reference through a global-object alias is recorded
        by `_record_member_references`. The two are the same situation: a binding reached through an
        object rather than by its own name, which the identifier walk therefore does not see.
        Without this a body that only ever reads `arguments[0]` leaves its first parameter looking
        unreferenced, and a remover drops the write whose value that read answers with.

        `has_mapped_arguments` decides which functions have such an object at all, so a strict body, an
        arrow, and any list holding a default, a rest element or a destructuring pattern contribute
        nothing.

        Where the object is reached is `walk_receiver_scope`: an arrow reads the enclosing `arguments`
        and is descended, a nested function has its own and is not.

        An element access is attributed to the parameter it names. The read half of that access is a
        definite read of the parameter, and the write half never is: §10.2.11 maps an element onto a
        parameter only at a position the call supplied an argument for, so `arguments[0] = 9` writes
        the first parameter when the call passed one and creates an ordinary property when it passed
        none. Nothing in the text of the function says which, so the write is recorded as an
        `indefinite_writes` entry — a kill that names no value — and not as a definition a fold
        could answer with. A bare use of the object is asked what its governing construct can do with
        it: one that observes identity alone — a `typeof`, a truth test, a `for-in` head — is
        recorded as nothing, and one that reads every element and nothing else — a spread, a
        `for-of` head — as a read of each parameter. `_observes_identity_alone` and
        `_reads_every_element_alone` carry the argument for every admitted position, and an
        indefinite write recorded at one of them would refuse every fold in the function for a use
        that cannot write anything. Every use those two decline — the object handed to a call, the
        object bound to a second name — is recorded as a read of every parameter and an indefinite
        write of every one of them: reading is what makes a write to a parameter observable, which
        is the fact a remover needs, and the object may reach code that writes any element.
        `arguments[i] = v` for an `i` the model cannot read is recorded the same way, since it may
        write any single one and recording a definition of each would let a fold answer with a value
        only one of them can hold.

        The name is resolved rather than matched, because a body may bind `arguments` itself — as a
        parameter, a lexical declaration, a `var` given a value, or a catch parameter — and may also
        assign over the one it was given. In either case the name denotes something whose elements
        alias nothing, so attributing an access to a parameter would credit the parameter with a
        write the program never makes. Such a function is left alone entirely rather than up to the
        point of the rebinding, because which accesses run before it is a question about flow that a
        walk over the text does not answer. `_displaces_arguments` decides it.

        A function expression whose own name is `arguments` is not one of those: that name is bound
        in an environment the object's own shadows, so the body still reads the mapped object. The
        scope model records the two as one binding, which is why the binding's kind is admitted as
        well as `ARGUMENTS` here rather than only it.

        A name that resolves to nothing is still taken for the object where it stands: resolution
        answers `None` for a free name and across a `with`, neither of which is evidence that something
        else was bound.

        The function a CommonJS host wraps around the file has an `arguments` of its own too, whose
        elements alias the wrapper's parameters in their order
        (`refinery.lib.scripts.js.analysis.environment.COMMONJS_WRAPPER_PARAMETERS`), and its
        references are recorded the same way, where the file may be CommonJS and its text leaves the
        top sloppy.

        The references are recorded per unit (`_arguments_uses_in`) and kept: the object a code
        reads and the parameters it aliases (`_arguments_of`) are found again for a function whose
        record is due or whose `arguments` the update recorded something else for, and for the
        script, and the references of a unit again where its record is due or what its code reads
        changed. A code no unit reads the object of any more is forgotten.
        """
        group = self._kept.arguments_refs
        users = self._kept.arguments_users
        receivers = self._kept.receivers
        update = self._update
        left: set[Node] = set()
        for unit in update.gone:
            left.update(users.of.get(unit, ()))
            users.forget(unit)
        for unit in update.dropped:
            group.forget(unit)
        due = update.due
        judged = {*left, *(unit for unit in due if unit in receivers)}
        if self.root in receivers:
            judged.add(self.root)
        for binding in update.touched:
            judged.update(self._kept.owning.get(binding, ()))
        redo = set(due)
        for receiver in judged:
            if (aliased := receivers.get(receiver)) is None:
                continue
            if receiver not in users.units:
                self._forget_receiver(receiver)
                continue
            if (now := self._arguments_of(receiver)) != aliased:
                self._note_receiver(receiver, now)
                redo.update(users.units.get(receiver))
        for unit in redo:
            left.update(users.of.get(unit, ()))
            receiver = self._receiver_of_code(unit) if unit in self._kept.arguments_units else None
            if receiver is None:
                group.forget(unit)
                users.forget(unit)
                continue
            users.record(unit, (receiver,))
            if (aliased := receivers.get(receiver)) is None:
                aliased = self._note_receiver(receiver, self._arguments_of(receiver))
            own, params = aliased
            if own is None or params is None:
                group.forget(unit)
            else:
                group.record(unit, self._arguments_uses_in(self._kept.parts[unit], own, params))
        for unit in self._update.reordered:
            group.touch(unit)
        for receiver in left:
            if receiver in receivers and receiver not in users.units:
                self._forget_receiver(receiver)
        update.note_moved(group.merge(_ArgumentsPlacement(self, lambda piece: piece.identifiers), self._growth.hold))

    def _note_receiver(
        self,
        receiver: Node,
        aliased: tuple[Binding | None, tuple[Binding | None, ...] | None],
    ) -> tuple[Binding | None, tuple[Binding | None, ...] | None]:
        """
        Keep *aliased* as what the `arguments` of *receiver* is and aliases (`_arguments_of`),
        filed under the binding of the object.
        """
        self._forget_receiver(receiver)
        self._kept.receivers[receiver] = aliased
        if (own := aliased[0]) is not None:
            self._kept.owning.setdefault(own, set()).add(receiver)
        return aliased

    def _forget_receiver(self, receiver: Node) -> None:
        """
        Forget what the `arguments` of *receiver* is and aliases.
        """
        aliased = self._kept.receivers.pop(receiver, None)
        if aliased is None or (own := aliased[0]) is None:
            return
        owners = self._kept.owning[own]
        owners.discard(receiver)
        if not owners:
            del self._kept.owning[own]

    def _receiver_of_code(self, unit: Node) -> Node | None:
        """
        The code whose `arguments` the code of *unit* reads (`walk_receiver_scope`): the unit itself
        where it is a function that is not an arrow, what the code around an arrow reads, the
        script for a statement at the top, and none for a static block or the initializer of a
        field, neither of which has an `arguments` object.
        """
        while isinstance(unit, JsArrowFunctionExpression):
            unit = covering_unit(MODEL_UNITS, unit)
        if isinstance(unit, (JsFunctionExpression, JsFunctionDeclaration)):
            return unit
        if unit is self.root or stands_at_the_top(unit):
            return self.root
        return None

    def _arguments_of(self, receiver: Node) -> tuple[Binding | None, tuple[Binding | None, ...] | None]:
        """
        The binding the name `arguments` has in the code of *receiver*, a function or the script,
        where one decides whether that code reads an `arguments` object whose elements alias its
        parameters, and those parameters in their order where it does, `None` where it does not
        (`_record_arguments_alias_references`).
        """
        if isinstance(receiver, JsScript):
            if not self.file_kind.may_be_commonjs or strict_at(receiver):
                return None, None
            own = self.root_scope.bindings.get('arguments')
            if own is None or not own.supplied_by_host or _displaces_arguments(own, receiver):
                return own, None
            return own, tuple(self.root_scope.bindings.get(name) for name in COMMONJS_WRAPPER_PARAMETERS)
        if not isinstance(receiver, (JsFunctionExpression, JsFunctionDeclaration)):
            return None, None
        if not has_mapped_arguments(receiver, strict=False) or strict_at(receiver):
            return None, None
        own = self.lookup('arguments', self.function_scope(receiver))
        if own is None or own.kind not in (BindingKind.ARGUMENTS, BindingKind.FUNC_NAME):
            return own, None
        if _displaces_arguments(own, receiver):
            return own, None
        params = _last_positions([
            self.binding_of(param) if isinstance(param, JsIdentifier) else None
            for param in receiver.params
        ])
        return own, tuple(params)

    def _arguments_uses_in(
        self,
        part: _UnitLayers,
        own: Binding,
        params: Sequence[Binding | None],
    ) -> _UnitUses:
        """
        What the references named `arguments` of one unit (`_UnitLayers.arguments`) record against
        *params* through the object *own* whose elements alias them, by position
        (`_record_arguments_alias_references`).
        """
        of: dict[Binding, list[int | _UseList | ReferenceNode]] = {}
        captured: set[Binding] = set()

        def record(binding: Binding | None, index: int, node: ReferenceNode, role: Role) -> None:
            if binding is None:
                return
            uses = of.setdefault(binding, [])
            if role is not Role.WRITE:
                uses.extend((index, _UseList.READS, node))
            if role is not Role.READ:
                uses.extend((index, _UseList.INDEFINITE_WRITES, node))
            if binding.captured_from(self._node_scope.get(node)):
                captured.add(binding)

        for index, node in part.arguments:
            denotes = self.resolve(node)
            if denotes is not None and denotes is not own:
                continue
            access = enclosing_member_access(node)
            if access is not None and denotes is not None:
                named = _aliased_parameter_positions(access, len(params))
                if named is not None:
                    role = reference_role(access)
                    for position in named:
                        record(params[position], index, access, role)
                    continue
            if access is None:
                governor = enclosing_operator(node)
                if _observes_identity_alone(governor, node):
                    continue
                if _reads_every_element_alone(governor, node):
                    for binding in params:
                        record(binding, index, node, Role.READ)
                    continue
            site: JsIdentifier | JsMemberExpression = node if access is None else access
            may_write = access is None or reference_role(access) is not Role.READ
            for binding in params:
                record(binding, index, node, Role.READ)
                if may_write:
                    record(binding, index, site, Role.WRITE)
        return {binding: (binding in captured, *uses) for binding, uses in of.items()}

    def _record_global_object_alias_references(self, sites: Iterable[Node]):
        """
        Record, against every binding a classic script's global object carries, the references a
        call may make through the object once it is handed one, but only for a hand-over the callee
        could read a property through. `a(globalThis, 'q')` and `a(this, 'q')` both give `a` an
        object whose properties are the script's top-level declarations, and a body that writes one
        of them writes the declaration — which no identifier in the text names, so the identifier
        walk sees nothing. A call that never reads a property of the object it is handed reaches no
        declaration through it, and admitting one there freezes every fold in the file for a
        reference the program never makes.

        `global_object_argument_is_observed` decides, per hand-over, whether the callee could read a
        property. An observed hand-over records the same way `_record_arguments_alias_references`
        does — a read of every binding, so a declaration reached only through the object is not
        removed, and an indefinite write of every one, so a fold does not carry a value across a
        write the callee made. Which properties the callee touches is not decided, and every binding
        is admitted, for the reason the argument list is admitted whole: a value only some of them
        can hold is not a definition of any of them. An unobserved hand-over records nothing, and
        the union is taken across hand-overs — a binding stays reachable if any one is observed.
        The references are held once for every binding they reach (`_HandedReferences`).

        The gate runs in two phases because it reads `singular_value` to resolve a callee, and the
        record it is about to make is an indefinite write that would make that query decline. Every
        hand-over is judged first, against the model as it stands before this method writes anything,
        and only then are the observed ones recorded. `_build_def_use` finds the names holding the
        global object in the same order for the same reason — an answer read out of a walk still
        recording the writes it depends on would depend on how far the walk had got, not on what the
        program says.

        The object is recognized by `_holds_the_global_object`, so only the `this` a script's top
        level holds is one. A `this` inside a function is the receiver its call supplied, and
        admitting it costs every fold in a file that hands one to anything: a self-defending
        wrapper passes its own `this` to a call, and a run that took it for the global object
        leaves that sample twenty times its deobfuscated size. `may_be_global_object_base`
        admits every `this` for the opposite reason — there the wrong answer only keeps a
        declaration alive, and here it freezes the file.

        Only an argument is read. A `return` of the object hands it to a caller the text still
        shows, and taking that for an escape refuses `refinery.lib.scripts.js.deobfuscation
        .globalfinder` the very function whose removal makes the object nameable, leaving the two
        obfuscated samples that use a finder at their original size.

        The same walk collects the uses that see which names the object carries
        (`_names_seen`), because one of them is a hand-over: a listing of the object's keys
        is a call handed the object, and judging it a trusted builtin needs the answer about the
        other hand-overs first. A hand-over and a use that sees names are both recognized wherever
        the object stands wrapped in a value-preserving form (`call_whose_argument_may_be`,
        `_global_object_subject`): `f((t(), globalThis))` hands `f` the object as surely as
        `f(globalThis)` does, and a `for-in` over `(t(), globalThis)` enumerates its names as
        surely as one over `globalThis` does. A hand-over wrapped that way is admitted without
        the precise judgment `global_object_argument_is_observed` gives a direct one, which reads
        the argument itself and not what it may evaluate to; the safe answer is the observed one.
        """
        observed: list[ReferenceNode] = []
        listings: list[tuple[JsIdentifier | JsThisExpression, JsIdentifier, str]] = []
        seen: list[JsIdentifier | JsThisExpression] = []
        spelled: list[tuple[Binding, JsIdentifier | JsThisExpression]] = []
        for node in sites:
            judgment = self._hand_over_at(node)
            if judgment.observed is not None:
                observed.append(judgment.observed)
            if judgment.listing is not None:
                listings.append(judgment.listing)
            if judgment.seen is not None:
                seen.append(judgment.seen)
            if judgment.spelled is not None:
                spelled.append(judgment.spelled)
        trusted, declined = self._trusted_listings(listings, observed)
        observed.extend(declined)
        if observed:
            # A callee that could read a property of the object it was handed could write one under
            # a key no text spells, which is the opaque global write's own question, so an observed
            # hand-over makes that fact hold: `t(globalThis)` and `Reflect.set(globalThis, …)` are
            # otherwise invisible to every consumer of `has_opaque_global_write`. The walk runs
            # even where no binding exists to record against, because the fact is not a binding's.
            self._layers = replace(self._layers, observed_hand_over=True)
        seeing, carried = self._names_seen(trusted, seen)
        tests: dict[Binding, list[ReferenceNode]] = {}
        for binding, node in spelled:
            tests.setdefault(binding, []).append(node)
        changed = self._kept.handed.judged(
            self.root_scope,
            tuple(observed),
            seeing,
            carried,
            {binding: tuple(nodes) for binding, nodes in tests.items()},
            self._node_scope.get,
        )
        self._update.rejudged.update(changed)
        for binding in changed:
            self._growth.hold(binding)

    def _gated_hand_overs(self) -> list[Node]:
        """
        The sites of the hand-overs of the global object (`hand_over_site`) that may hold the object
        (`_holding_needs`), in source order: those of the units with a site that holds it whatever
        the names holding it are, and those of the units with a site that holds it where a name now
        holding the object does. No other site gives `_hand_over_at` anything to judge.
        """
        holders = self._layers.global_object_holders
        units = {*self._kept.held_always, *self._kept.hand_over_held.naming(holders)}
        placement = _Placement(self, lambda piece: piece.hand_overs)
        sites: list[tuple[tuple[int, ...], Node]] = []
        for unit in units:
            for index, site in enumerate(self._pieces[unit].hand_overs):
                if not isinstance(site, Node):
                    continue
                needs = self._holding_needs(site)
                if needs is _Holding.ALWAYS or not needs.isdisjoint(holders):
                    sites.append(((*placement(unit), index), site))
        sites.sort(key=_BY_PLACE)
        return [site for _, site in sites]

    def _holding_needs(self, site: Node) -> _Holding | frozenset[Binding]:
        """
        What decides whether *site*, a site of a hand-over of the global object
        (`hand_over_site`), holds the object for `_hand_over_at` to judge, as far as the code of its
        unit tells: `_Holding.ALWAYS` where it does whatever the names holding the object are, or
        the bindings of which one holding the object makes it hold it, none where it never does. A
        name or a `this` handed to a call is the one to hold it; for a `for-in`, an object spread
        into an object literal, or a test whether an object carries a property (`presence_test`),
        any of the values that object may evaluate to (`_names_an_object_may_be`).
        """
        if isinstance(site, (JsIdentifier, JsThisExpression)):
            if call_whose_argument_may_be(site) is None:
                return frozenset()
            leaves: list[Node] = [site]
        elif isinstance(site, JsForInStatement):
            leaves = [*_names_an_object_may_be(site.right)]
        elif isinstance(site, JsSpreadElement):
            leaves = [*_names_an_object_may_be(site.argument)]
        elif (test := presence_test(site)) is not None:
            leaves = [*_names_an_object_may_be(test[0])]
        else:
            return frozenset()
        needs: set[Binding] = set()
        for leaf in leaves:
            need = self._holding_need(leaf)
            if need is _Holding.ALWAYS:
                return need
            if need is not None:
                needs.add(need)
        return frozenset(needs)

    def _holding_need(self, node: Node) -> _Holding | Binding | None:
        """
        What decides whether *node*, a name or a `this`, holds the global object
        (`_holds_the_global_object`), as far as the code of its unit tells: it does whatever the
        names holding the object are (`_Holding.ALWAYS`), it does where the binding it reaches holds
        the object, or it never does (`None`). A spelling of the object no declaration binds holds
        it, also where the file only stores into the name (`_spelled_and_only_stored`), and so does
        the `this` of a script; the `this` of a function is no holder under the held reading
        (`_Level`).
        """
        if isinstance(node, JsThisExpression):
            return _Holding.ALWAYS if is_the_this_of_a_script(node) else None
        if not isinstance(node, JsIdentifier):
            return None
        reached = self._found.get(node)
        if isinstance(reached, Binding):
            return reached
        if node.name in GLOBAL_OBJECT_ALIASES:
            return _Holding.ALWAYS
        return None

    def _hand_over_at(self, node: Node) -> _HandOver:
        """
        What the site *node* of the hand-overs of a piece (`hand_over_site`) does with the global
        object: hands it to a call that may read a property of it, lists its keys, enumerates its
        names, copies them into an object literal (`{...window}`), or asks whether it carries the
        name of a script binding that reaches it
        (`presence_test`, `_record_global_object_alias_references`), which a key only the run
        computes may be.
        """
        if isinstance(node, (JsIdentifier, JsThisExpression)):
            call = call_whose_argument_may_be(node)
            if call is None or not self._holds_the_global_object(node):
                return _HandOver()
            if (listing := self._listing_of_keys(node, call)) is not None:
                return _HandOver(listing=(node, *listing))
            if _enclosing_call(node) is None or self.global_object_argument_is_observed(node):
                return _HandOver(observed=node)
            return _HandOver()
        if isinstance(node, JsForInStatement):
            return _HandOver(seen=self._global_object_subject(node.right))
        if isinstance(node, JsSpreadElement):
            return _HandOver(seen=self._global_object_subject(node.argument))
        if (test := presence_test(node)) is not None:
            tested, asked = test
            subject = self._global_object_subject(tested)
            if subject is None:
                return _HandOver()
            key = expression_key(strip_parens(asked))
            if key is None:
                return _HandOver(seen=subject)
            binding = self.root_scope.bindings.get(key)
            if binding is not None and self.reaches_global_object(binding):
                return _HandOver(spelled=(binding, subject))
        return _HandOver()

    def _listing_of_keys(
        self,
        node: Node,
        call: JsCallExpression | JsNewExpression,
    ) -> tuple[JsIdentifier, str] | None:
        """
        The name `Object` and the key of the listing (`_KEY_LISTINGS`) whose first argument may
        evaluate to *node*, as in `Object.keys(node)`, or `None` where it is no such argument.
        Only the spelling is read; whether the name denotes the builtin is `_trusted_listings`'
        question.
        """
        from refinery.lib.scripts.js.analysis.intrinsics import denoting_leaves
        if not isinstance(call, JsCallExpression) or not call.arguments:
            return None
        if not any(leaf is node for leaf in denoting_leaves(call.arguments[0])):
            return None
        callee = strip_parens(call.callee)
        if not isinstance(callee, JsMemberExpression):
            return None
        builtin = strip_parens(callee.object)
        if not isinstance(builtin, JsIdentifier) or builtin.name != 'Object':
            return None
        if not key_is(callee, _KEY_LISTINGS, self.assumed_keys):
            return None
        key = key_text(callee)
        assert key is not None
        return builtin, key

    def _global_object_subject(self, node: Node | None) -> JsIdentifier | JsThisExpression | None:
        """
        The identifier or `this` holding the global object among those *node* may evaluate to
        (`_names_an_object_may_be`), or `None`.
        """
        for leaf in _names_an_object_may_be(node):
            if self._holds_the_global_object(leaf):
                return leaf
        return None

    def _trusted_listings(
        self,
        listings: list[tuple[JsIdentifier | JsThisExpression, JsIdentifier, str]],
        observed: list[ReferenceNode],
    ) -> tuple[
        list[tuple[JsIdentifier | JsThisExpression, JsIdentifier, str]],
        list[JsIdentifier | JsThisExpression],
    ]:
        """
        The arguments of *listings* split into those whose call runs the builtin listing it spells,
        so the call yields the names of the global object and nothing else, and those it does not:
        nothing binds the builtin's name where the call stands (`bare_name_reaches_the_host`), the
        program writes no property of the builtin under the listing's key
        (`IntrinsicWrites.key_written`), and neither a reflective surface, a write to the global
        object under a runtime key, nor a hand-over the program observes elsewhere may replace the
        builtin unseen. A listing failing any of these is a hand-over like every other, and an
        observed hand-over anywhere in the program refuses them all: it is about to make
        `has_opaque_global_write` hold, which the model does not answer yet while this recording
        still runs.

        The write scan is built over the model as it stands, every other reference recorded, and
        not taken from `refinery.lib.scripts.js.analysis.cache.ModelCache`, which builds it over
        the finished model. Answers the scan stores on the way may depend on the references this
        step is about to record, and are dropped again (`_drop_stored_answers`).
        """
        if not listings:
            return [], []
        reachable = (
            not observed
            and not self.has_reflection_surface()
            and not self.has_opaque_global_write()
        )
        candidates = [
            (node, builtin, key) for node, builtin, key in listings
            if reachable and self.bare_name_reaches_the_host(builtin.name, builtin)
        ]
        trusted: list[tuple[JsIdentifier | JsThisExpression, JsIdentifier, str]] = []
        if candidates:
            from refinery.lib.scripts.js.analysis.intrinsics import build_intrinsic_writes
            writes = build_intrinsic_writes(self)
            trusted = [
                (node, builtin, key) for node, builtin, key in candidates
                if not writes.key_written(builtin.name, key)
            ]
        self._drop_stored_answers()
        held = {node for node, _, _ in trusted}
        return (
            trusted,
            [node for node, _, _ in listings if node not in held],
        )

    def _drop_stored_answers(self):
        """
        Replace every stored answer (`StoredAnswers`) with none. An answer taken while the build
        still records references holds for the references recorded so far rather than for the
        program, so the build drops them before it records the hand-overs of the global object and
        again when it ends.
        """
        self._answers = StoredAnswers()

    def _names_seen(
        self,
        listings: list[tuple[JsIdentifier | JsThisExpression, JsIdentifier, str]],
        seen: list[JsIdentifier | JsThisExpression],
    ) -> tuple[tuple[ReferenceNode, ...], frozenset[Binding]]:
        """
        The uses that see every name the global object carries without reading what any of them
        holds, collected by `_record_global_object_alias_references`, and the bindings the object
        carries (`reaches_global_object`), each of which they read: the trusted *listings*
        (`Object.keys(globalThis)`) naming the string-keyed properties (`_STRING_KEY_LISTINGS`),
        and then each subject of a `for-in` and each right side of an `in` holding the object or
        evaluating to it through a value-preserving form (*seen*). The node holding the object
        stands in for the reference. A spelled-key `in` reads the one binding it names and no other
        (`_HandedReferences`).

        A read and no write, because none of them can run a body or reach a value: a listing yields
        strings, `in` a boolean, `for-in` the keys, and the value under a key is reached through a
        member access that `has_reflection_surface` already answers for. A top-level `let`,
        `const` or `class` of a script is no property of the object, and none of them sees it.
        """
        seeing = (*(node for node, _, key in listings if key in _STRING_KEY_LISTINGS), *seen)
        if not seeing:
            return (), frozenset()
        carried = frozenset(
            binding for binding in self.root_scope.bindings.values()
            if self.reaches_global_object(binding)
        )
        return seeing, carried

    def global_object_argument_is_observed(self, node: Node) -> bool:
        """
        Whether the call *node* is handed to could read a property of the global object *node*
        stands for. An unobserved hand-over lets the globals the object carries stay foldable; an
        observed one, or one the model cannot resolve, is admitted whole the way it always has been.

        The callee is resolved to the function it runs: a function written in place, a name whose
        one value is a function, or a name whose one value is the zero-argument IIFE a self-defending
        wrapper's factory is, whose single returned function is the one that runs. A callee resolving
        to none of these is not read, so its object is observed. A function that reaches its own
        `arguments` is observed too, because an element of that object is the handed argument under
        another name, which the parameter walk does not follow.

        The argument is matched to the parameter it binds by position; a list with a rest, default,
        or destructuring element is not matched and its object is observed. An argument past the last
        parameter binds nothing the callee can name and is not observed. A parameter reflection can
        reach is observed. Otherwise `_parameter_is_observed` asks the body.
        """
        call = _enclosing_call(node)
        if call is None:
            return True
        function = self.target_function_of_call(call)
        if function is None:
            return True
        if references_own_arguments(function):
            return True
        mapping = self._argument_parameter_map(call, function)
        if mapping is None:
            return True
        parameter = next((b for b, argument in mapping.items() if argument is node), None)
        if parameter is None:
            return False
        if self.reflection_can_reach(parameter):
            return True
        return self._parameter_is_observed(function, parameter, mapping, {id(function)}, 0)

    @read_path(ReadKind.VALUES)
    def target_function_of_call(self, call: JsCallExpression | JsNewExpression) -> JsFunctionNode | None:
        """
        The function *call* runs, as far as it resolves without leaving the text: the callee written
        as a function, a name whose one value is a function, or a name whose one value is a
        zero-argument IIFE returning a single function — the shape the self-defending wrapper's
        factory takes. `None` when the callee resolves to none of these. A named callee is read
        through `singular_value`, the complete-singleton reading: a name that may hold another value
        — a parameter, or a declaration value later overwritten — resolves to `None`, and every
        consumer treats an unresolved callee as the observed hand-over.
        """
        callee = strip_parens(call.callee)
        if isinstance(callee, FUNCTION_NODES):
            return callee
        if not isinstance(callee, JsIdentifier):
            return None
        value = self.singular_value(self.resolve(callee))
        if value is None:
            return None
        value = strip_parens(value)
        if isinstance(value, FUNCTION_NODES):
            return value
        if isinstance(value, JsCallExpression) and not value.arguments:
            inner = strip_parens(value.callee)
            if isinstance(inner, FUNCTION_NODES):
                return _sole_returned_function(inner)
        return None

    @read_path(ReadKind.CALLEE)
    def _argument_parameter_map(
        self,
        call: JsCallExpression | JsNewExpression,
        function: JsFunctionNode,
    ) -> dict[Binding | None, Node | None] | None:
        """
        A map from each parameter binding of *function* to the argument *call* supplies for it by
        position, or `None` when a parameter is not a plain name — a rest, default, or destructuring
        element the model cannot bind by position — or when an argument is a spread, whose element
        count is not known until it runs, so no argument after it aligns with a parameter by index. A
        parameter the call gives no argument for maps to `None`.
        """
        if any(not isinstance(parameter, JsIdentifier) for parameter in function.params):
            return None
        if any(isinstance(strip_parens(argument), JsSpreadElement) for argument in call.arguments):
            return None
        mapping: dict[Binding | None, Node | None] = {}
        for index, parameter in enumerate(function.params):
            if not isinstance(parameter, JsIdentifier):
                continue
            argument = strip_parens(call.arguments[index]) if index < len(call.arguments) else None
            mapping[self.binding_of(parameter)] = argument
        return mapping

    @read_path(ReadKind.CALLEE)
    def _parameter_is_observed(
        self,
        function: JsFunctionNode,
        parameter: Binding | None,
        mapping: dict[Binding | None, Node | None],
        visiting: set[int],
        depth: int,
    ) -> bool:
        """
        Whether *function*'s body reads a property of the object bound to *parameter*. The parameter
        as the base of a member access reads one; the receiver an `apply`/`call` hands to a function
        that reads its own `this` does; a receiver handed to a `this`-free function does not, because
        that function never reads it. Every other use — returned, aliased, enumerated, handed on as
        a plain argument — is taken for an observation. The whole subtree is walked and each
        identifier resolved, so a use inside a nested closure that captures the parameter counts, and
        a shadowing binding of the same name does not.
        """
        if depth > _HANDED_OBJECT_OBSERVATION_DEPTH:
            return True
        for reference in function.walk():
            if not isinstance(reference, JsIdentifier) or not self.is_reference(reference):
                continue
            if self.resolve(reference) is not parameter:
                continue
            if enclosing_member_access(reference) is not None:
                return True
            if self._apply_receiver_is_safe(reference, mapping, visiting, depth) is not True:
                return True
        return False

    def _apply_receiver_is_safe(
        self,
        node: Node,
        mapping: dict[Binding | None, Node | None],
        visiting: set[int],
        depth: int,
    ) -> bool | None:
        """
        For a *node* that denotes the handed object: `True` when it is the `thisArg` of an
        `apply`/`call` that provably never reads the object; `False` when it is such a receiver but
        that is not proven; and `None` when *node* is not used as such a receiver at all, the case
        the caller reads as an observation. A named target is judged over every value it can hold
        during this call — `values_at_call`, so the argument mapped to a target parameter and every
        value assigned over it are weighed alike — and the receiver is safe only when that set is
        complete, non-empty, and every value never reads the receiver
        (`_apply_target_value_observes_the_receiver`). Every target — a name or a function written
        in place — presumes the intrinsic `apply` is what the dispatch finds, so any target is
        refused while a reflection surface stands, since reflected code can replace that intrinsic
        with a forwarder no matter which function the name holds — and this subsumes every way
        reflection could reach the target binding itself — and likewise while text can reach the
        prototype surface the dispatch walks (`_dispatch_surface_reachable`) or stores a property
        on the global object under a runtime key (`has_opaque_global_write`), which may replace
        the intrinsic the same way; a named target is
        further refused when the program installs properties through it
        (`_properties_installed_through`), which can shadow the intrinsic on the object alone.
        """
        parent = enclosing_operator(node)
        if not isinstance(parent, JsCallExpression):
            return None
        callee = strip_parens(parent.callee)
        if not isinstance(callee, JsMemberExpression):
            return None
        if not key_is(callee, _CALL_OR_APPLY, self.assumed_keys):
            return None
        if not parent.arguments or strip_parens(parent.arguments[0]) is not node:
            return None
        if not self.intrinsic_dispatch_trusted():
            return False
        target = strip_parens(callee.object)
        if isinstance(target, FUNCTION_NODES):
            return not self._function_observes_its_this(target, visiting, depth + 1)
        if not isinstance(target, JsIdentifier):
            return False
        binding = self.resolve(target)
        if binding is None:
            return False
        if self._properties_installed_through(binding):
            return False
        values, complete = self.values_at_call(binding, mapping)
        if not complete or not values:
            return False
        return not any(
            self._apply_target_value_observes_the_receiver(value, visiting, depth)
            for value in values
        )

    def _apply_target_value_observes_the_receiver(
        self,
        value: Node,
        visiting: set[int],
        depth: int,
    ) -> bool:
        """
        Whether *value*, dispatched as the target of an `apply`/`call`, may read the handed
        receiver. A function reads it exactly when it reads its own `this`
        (`_function_observes_its_this`). A `null` literal and an unshadowed `undefined` never do,
        because the apply then throws before the object is touched — and the obfuscator's
        self-defending wrapper writes `payload = null` after applying, so refusing them would
        refuse the wrapper's own fold. Every other value is taken for a reader.
        """
        value = strip_parens(value) or value
        if isinstance(value, FUNCTION_NODES):
            return self._function_observes_its_this(value, visiting, depth + 1)
        if isinstance(value, JsNullLiteral):
            return False
        if (
            isinstance(value, JsIdentifier)
            and value.name == 'undefined'
            and self.resolve(value) is None
        ):
            return False
        return True

    def _properties_installed_through(self, binding: Binding) -> bool:
        """
        Whether the text may install a property on the object *binding* holds, or on a prototype
        that object dispatches through — the two ways an own or inherited name can come to shadow
        an intrinsic a consumer trusts. Judged over every recorded read by what its position lets
        code do with the object, refusing wherever the answer would otherwise depend on code the
        model does not read. A member write anywhere on the access chain installs (`t.apply = f`,
        `t[k] = f`, and through the chain, `t.__proto__.apply = f`). A read whose chain passes a
        key that is not statically known, reaches the prototype surface, or names an accessor
        installer may perform or reveal an install (`_DISPLACING_CHAIN_KEYS`). Any escape hands
        the object to code that may install on it under another name — an alias, a call argument,
        which is how a `defineProperty` or an `Object.assign` receives its target, a return. A
        `VERDICT_READ` forwards nothing, so it is neither. A plain rebind of the name is a write
        of the binding rather than of the object, weighed by `values_at_call` and recorded as a
        write, so it never appears among the reads walked here. Which key an install stores is
        never asked: a computed write names no fixed key, and refusing every install keeps the
        answer independent of the folds that would reveal one.
        """
        for reference in binding.reads:
            role = container_reference_role(reference)
            if role is ContainerRole.MEMBER_WRITE:
                return True
            if role is ContainerRole.REBIND:
                continue
            if role is ContainerRole.ESCAPE:
                return True
            access = enclosing_member_access(reference)
            while access is not None:
                if key_may_be(access, _DISPLACING_CHAIN_KEYS):
                    return True
                access = enclosing_member_access(access)
        return False

    def intrinsic_dispatch_trusted(self) -> bool:
        """
        Whether a call of `call` or `apply` on a function finds the built-in: no reflection surface
        stands, through which code could replace it, nothing is stored on the global object under
        a runtime key (`has_opaque_global_write`), and no text reaches the prototype surface the
        dispatch walks (`_dispatch_surface_reachable`), `Function.prototype` among it. The one
        answer every reader that counts on such a call reaching the built-in asks.
        """
        return not (
            self.has_reflection_surface()
            or self.has_opaque_global_write()
            or self._dispatch_surface_reachable()
        )

    def _invocation_of(self, read: Node) -> ShownCall | None:
        """
        The call that invokes the value read at *read* (`_invocation`), where one that goes through
        `call` or `apply` finds the built-in (`intrinsic_dispatch_trusted`).
        """
        invocation = _invocation(read)
        if invocation is None:
            return None
        call, through_a_method = invocation
        if through_a_method and not self.intrinsic_dispatch_trusted():
            return None
        return call

    @read_path(ReadKind.PROGRAM, facts=(ProgramFact.DISPATCH_SURFACE,))
    def _dispatch_surface_reachable(self) -> bool:
        """
        Whether text can obtain and then write through the prototype surface an `apply`/`call`
        dispatch walks. A write there may replace the intrinsic the dispatch is trusted to find, so
        while one is possible anywhere, no receiver hand-over is safe. A `getPrototypeOf`/
        `setPrototypeOf` member reaches the surface as a call and counts on sight, since an alias
        of it leaves no chain to climb. A `__proto__` or `constructor` key yields the surface as a
        value and counts exactly when what it yields is written through or flows onward
        (`_prototype_surface_escapes`): the obfuscator's own defense reads `.constructor(...)`
        merely to invoke it, and a gate refusing every such read would refuse the corpus it exists
        to fold. The `Function` intrinsic, read by its name, under a key naming it, or destructured,
        counts where it reaches its prototype (`_function_reaches_its_prototype`): the trusting
        model takes what it runs for inert and does not count its read as a reflection surface,
        but a write through its prototype is no code it runs. A key is read by
        `refinery.lib.scripts.js.keys.key_is`, which records one it cannot read. A fact of the
        program (`ProgramFacts`).
        """
        return self._facts().dispatch_surface

    def _reaches_dispatch_surface(self, node: Node) -> bool:
        """
        Whether *node* lets text touch the prototype surface an `apply`/`call` dispatch walks, in
        the sense of `_dispatch_surface_reachable`.
        """
        if isinstance(node, JsMemberExpression):
            if _member_reaches_dispatch_surface(node, self.assumed_keys):
                return True
            return (
                not is_member_write_target(node)
                and _function_reaches_its_prototype(node)
                and key_is(node, _FUNCTION, self.assumed_keys)
            )
        if isinstance(node, JsIdentifier):
            return (
                node.name == 'Function'
                and self._reads_reflective_intrinsic(node)
                and _function_reaches_its_prototype(node)
            )
        if isinstance(node, (JsVariableDeclarator, JsAssignmentExpression)):
            return self._destructures_a_reflective_intrinsic(node)
        return False

    @read_path(ReadKind.CALLEE, subject='function')
    def function_reads_its_receiver(self, function: JsFunctionNode) -> bool:
        """
        Whether *function* reads the `this` a call of it supplies (`_function_observes_its_this`):
        a regular function naming `this` in its own receiver scope or running a direct `eval`, and
        no arrow.
        """
        return self._function_observes_its_this(function, set(), 0)

    def _function_observes_its_this(
        self,
        function: JsFunctionNode,
        visiting: set[int],
        depth: int,
    ) -> bool:
        """
        Whether *function* reads the `this` its caller supplies. An arrow has none of its own and
        reads the enclosing one, so a receiver handed to it is never read; a regular function that
        names `this` anywhere in its own receiver scope reads it, and so does one that runs a direct
        `eval` there or holds a span there this model never read, either of which may name it. A
        nested regular function has a receiver of its own. The bound and the *visiting* set take a
        function that hands `this` on to itself, or a chain too deep to follow, for a reader.
        """
        if depth > _HANDED_OBJECT_OBSERVATION_DEPTH or id(function) in visiting:
            return True
        if isinstance(function, JsArrowFunctionExpression):
            return False
        if any(
            receiver_owner(site) is function
            for site in (*self._direct_eval_sites(function), *self._unread_source_sites(function))
        ):
            return True
        return any(isinstance(node, JsThisExpression) for node in walk_receiver_scope(function))
