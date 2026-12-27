"""
What a program does with a name an obfuscator chose for a part it added: the parts of a string array
(`refinery.lib.scripts.js.deobfuscation.stringarray`), the guards and the traps that protect the
code (`refinery.lib.scripts.js.deobfuscation.antidbg`,
`refinery.lib.scripts.js.deobfuscation.debugtrap`). The program was written before the name was
chosen, so only code whose text says the name uses what it holds; a use the text does not spell,
such as an access to the global object under a key the program computes or by code that is handed
the object, means another name.
"""
from __future__ import annotations

import re

from typing import AbstractSet, Iterator

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.intrinsics import IntrinsicWrites
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    BindingKind,
    SemanticModel,
    call_through_a_comma,
    call_whose_argument_may_be,
    declares_without_storing,
    is_direct_eval_call,
    strict_at,
)
from refinery.lib.scripts.js.analysis.reads import apart
from refinery.lib.scripts.js.analysis.texts import (
    HeldBySource,
    built_function_source,
    read_code,
)
from refinery.lib.scripts.js.keys import (
    UNHELD,
    code_texts,
    expression_key,
    key_text,
    keys_spelled_by,
)
from refinery.lib.scripts.js.lexer import is_identifier_name
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsErrorNode,
    JsFunctionDeclaration,
    JsIdentifier,
    JsMemberExpression,
    JsStringLiteral,
    JsTemplateLiteral,
    JsVariableDeclarator,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.utf16 import from_code_units


def spells_the_name(reference: Node, name: str) -> bool:
    """
    Whether *reference*, a node the model takes for a use of a binding named *name*
    (`refinery.lib.scripts.js.analysis.model.ReferenceNode`), says that name in the text: it is the
    name, it is the property of that name of the global object, or it is that object where a call is
    passed the name beside it. A property under a key no text gives does not say it, and neither
    does the object where a call is passed nothing else. The names the program reads off the object
    in another way are the model's to tell
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.lands_where_the_program_reads`).
    """
    if isinstance(reference, JsFunctionDeclaration):
        return True
    if isinstance(reference, JsIdentifier) and reference.name == name:
        return True
    if isinstance(reference, JsMemberExpression):
        return key_text(reference) == name
    call = call_whose_argument_may_be(reference)
    return call is not None and any(name in keys_spelled_by(argument) for argument in call.arguments)


def spelled_outside(model: SemanticModel, binding: Binding, inside: AbstractSet[int]) -> list[Node]:
    """
    The uses of *binding*, and of each `var` Annex B copies it into, that say its name at a node
    that is none of *inside*. The uses no node shows are `used_where_no_node_shows` to tell.
    """
    return [
        node
        for named in (binding, *(copy.var for copy in binding.copies_made))
        for node in (
            *model.references(named),
            *model.dynamic_references(named),
            *named.indefinite_writes,
        )
        if id(node) not in inside and spells_the_name(node, named.name)
    ]


def used_where_no_node_shows(model: SemanticModel, binding: Binding, trusted: bool) -> bool:
    """
    Whether something uses *binding*, or a `var` Annex B copies it into, where no node of the tree
    says so: an importer or a host that calls it by name (`_named_by_the_host`), a read of the
    global object under its name (`read_off_the_global_object`), or code held as a text
    (`_said_in_a_text`). *trusted* says that an obfuscator chose the name.
    """
    return (
        any(named.exported for named in (binding, *(copy.var for copy in binding.copies_made)))
        or _named_by_the_host(model, binding, trusted)
        or read_off_the_global_object(model, binding)
        or _said_in_a_text(model, binding)
    )


def _named_by_the_host(model: SemanticModel, binding: Binding, trusted: bool) -> bool:
    """
    Whether a host reaches *binding* by its name
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.named_by_the_host`). The host was written
    before the name was chosen as well: where the name is *trusted* to be one an obfuscator chose, a
    pattern the analyst gave for what the host calls, as `*` or `On*`, does not mean each name it
    happens to match.
    """
    if not model.named_by_the_host(binding):
        return False
    return (
        not trusted
        or binding.name in model.options.entrypoints
        or model.environment.reads_stored_value(binding.name)
    )


def read_off_the_global_object(model: SemanticModel, binding: Binding) -> bool:
    """
    Whether the program reads *binding*, or a `var` Annex B copies it into, off the global object
    under a key its text gives, as `'D' in globalThis` and `var {D: d} = globalThis` do.
    """
    return any(
        model.lands_where_the_program_reads(named.name, named.scope)
        for named in (binding, *(copy.var for copy in binding.copies_made))
    )


def _said_in_a_text(model: SemanticModel, binding: Binding) -> bool:
    """
    Whether code the tree holds as a text means *binding*, or a `var` Annex B copies it into, by its
    name (`_leaves_open`): a text that is run at a place where code may name it
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reflection_surface_sites`), as
    `eval('D(0)')` does, or source the parser could not read.
    """
    return any(
        _leaves_open(source, named.name, keeps_its_declarations)
        for named in (binding, *(copy.var for copy in binding.copies_made))
        for site in model.reflection_surface_sites(named)
        for source, keeps_its_declarations in _code_held_at(model, site, named)
    )


def _code_held_at(model: SemanticModel, site: Node, binding: Binding) -> Iterator[tuple[str, bool]]:
    """
    The code *site*, a place at which the program may run code that names *binding* where no node
    says so, holds as a text, with whether what the code declares at its top stays its own: the
    source the parser could not read, or what a call that runs a text spells of it, where the texts
    a constructor builds a function from are read as that function
    (`refinery.lib.scripts.js.analysis.texts.built_function_source`). The code of a direct `eval`
    stands where the call does: another binding of the name may hide *binding* there, and what the
    code declares lands in the function around the call, unless it is strict.
    """
    if isinstance(site, JsErrorNode):
        yield site.text, False
        return
    call = site if isinstance(site, JsCallExpression) else call_through_a_comma(site)
    if call is None or not call.arguments:
        return
    if _builds_a_function(site):
        *parameters, body = (code_texts(argument, UNHELD) or ('',) for argument in call.arguments)
        for text in body:
            yield built_function_source([texts[0] for texts in parameters], text), True
        return
    keeps_its_declarations = False
    if is_direct_eval_call(call):
        scope = model.scope_of(call)
        if model.lookup(binding.name, scope, cross_dynamic=True) is not binding:
            return
        keeps_its_declarations = strict_at(call) or scope is None or scope.var_scope is not binding.scope.var_scope
    for text in code_texts(call.arguments[0], UNHELD):
        yield text, keeps_its_declarations


def _builds_a_function(site: Node) -> bool:
    """
    Whether *site* reads a constructor that builds a function from the texts it is passed: one named
    `Function`, by itself or as a property, or the `constructor` of a value.
    """
    if isinstance(site, JsMemberExpression):
        return key_text(site) in ('Function', 'constructor')
    return isinstance(site, JsIdentifier) and site.name == 'Function'


_held_names: HeldBySource[frozenset[str]] = HeldBySource()


def _leaves_open(source: str, name: str, keeps_its_declarations: bool) -> bool:
    """
    Whether the code *source* means by *name* what the code around it does (`_names_left_open`). In
    code the parser does not read whole, the name means that wherever it stands as a word of its
    own.
    """
    if name not in source:
        return False
    if (reading := read_code(source)) is None:
        return re.search(F'(?<![\\w$]){re.escape(name)}(?![\\w$])', source) is not None
    return name in reading.names and name in _names_left_open(source, keeps_its_declarations)


def _names_left_open(source: str, keeps_its_declarations: bool) -> frozenset[str]:
    """
    The names by which the code *source*, which the parser reads whole, means what the code around
    it does (`_names_of_the_code_around`).
    """
    held, names = _held_names.get(source, keeps_its_declarations)
    if not held or names is None:
        with apart():
            model = build_semantic_model(JsParser(from_code_units(source)).parse())
            names = frozenset(_names_of_the_code_around(model, keeps_its_declarations))
        _held_names.put(source, keeps_its_declarations, names)
    return names


def _names_of_the_code_around(model: SemanticModel, keeps_its_declarations: bool) -> Iterator[str]:
    """
    The names by which the code *model* was built over means what the code around it does: those it
    refers to and declares nowhere itself, the keys it spells on what may be the global object, and
    those it declares at its top, unless *keeps_its_declarations* says that these stay its own. A
    parameter of a function in it is none of them, and neither is a key of any other object. Where
    it runs code from a text, each string it holds that is code gives its own.
    """
    yield from model.global_keys_read()
    if not keeps_its_declarations:
        yield from (name for name, declared in model.root_scope.bindings.items() if declared.is_hoisted)
    runs_a_text = model.has_reflection_surface()
    for node in model.root.walk():
        if isinstance(node, JsIdentifier):
            if model.is_reference(node):
                binding = model.resolve(node)
                if binding is None or binding.kind is BindingKind.IMPLICIT_GLOBAL:
                    yield node.name
        elif isinstance(node, JsMemberExpression):
            if (key := key_text(node)) is not None and model.may_be_the_global_object(node.object):
                yield key
        elif runs_a_text and isinstance(node, (JsStringLiteral, JsTemplateLiteral)):
            text = expression_key(node)
            if text and is_identifier_name(text):
                yield text
            elif text and read_code(text, nested=True) is not None:
                yield from _names_left_open(text, False)


def reached_through_the_global_object(
    model: SemanticModel,
    writes: IntrinsicWrites,
    binding: Binding,
    trusted: bool,
) -> bool:
    """
    Whether code may reach *binding* through the global object: code the program hands the object,
    unless the name is *trusted* to be one an obfuscator chose, which such code would have to say,
    or a store of that name the text makes on the object, where the binding is a property of it
    (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.name_placed`).
    """
    if binding.reachable_through_a_handed_object and not trusted:
        return True
    return model.reaches_global_object(binding) and writes.name_placed(binding.name)


def is_written_only_by_itself(
    model: SemanticModel,
    writes: IntrinsicWrites,
    binding: Binding,
    holder: JsFunctionDeclaration | JsVariableDeclarator,
    trusted: bool,
) -> bool:
    """
    Whether every store into *binding* happens inside *holder*, the function it declares or the
    declarator giving it one. A function that overwrites itself, as some decoders of a string array
    do, stores inside; a store anywhere else means a call may reach some other function under the
    same name. A second declaration of the name is such a store: a later function declaration of it
    is the one the name holds, and a `var` of it with a value replaces the function where it runs,
    where one without a value stores nothing
    (`refinery.lib.scripts.js.analysis.model.declares_without_storing`). Where the name is *trusted*
    to be one an obfuscator chose, only a store whose text says it counts, where it stands
    (`spells_the_name`) or on the global object, as *writes* tells
    (`reached_through_the_global_object`).
    """
    if binding.exported or reached_through_the_global_object(model, writes, binding, trusted):
        return False
    if holder.id not in binding.declarations:
        return False
    if not all(name is holder.id or declares_without_storing(name) for name in binding.declarations):
        return False
    stores = [
        *binding.writes,
        *binding.indefinite_writes,
        *(ref for ref in model.dynamic_references(binding) if model.dynamic_reference_may_store(ref)),
    ]
    return all(
        store.is_descendant_of(holder) or trusted and not spells_the_name(store, binding.name)
        for store in stores
    )
