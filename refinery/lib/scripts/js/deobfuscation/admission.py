"""
Which calls of named functions the interpreter may run, and the interpreter a run of one gets. The
function evaluator folds the calls this admits, and the recovery of state machines runs them on the
values a machine computes.
"""
from __future__ import annotations

import math
import weakref

from functools import partial
from typing import TYPE_CHECKING, AbstractSet, Callable, Hashable, Iterable, Iterator, NamedTuple

if TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.cache import ModelCache
    from refinery.lib.scripts.js.values import Value

from refinery.lib.scripts import Node, kept_results, tree_root
from refinery.lib.scripts.analysis.components import strongly_connected_components
from refinery.lib.scripts.js.analysis.changes import (
    ASKED_OF_THE_RUN,
    TOLD_THE_RUN,
    EffectChange,
    Fact,
    FlowChange,
    ModelChange,
    RecordChange,
    ReportChain,
    RunFact,
    ScanChange,
    Standing,
    TamperingChange,
)
from refinery.lib.scripts.js.analysis.effects import AnchoredTrust, EffectModel
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    Scope,
    SemanticModel,
    call_supplies_an_arguments_object,
    declared_once,
)
from refinery.lib.scripts.js.analysis.reach import Holder, KeptAnswers, NoteIndex, holders, reached
from refinery.lib.scripts.js.analysis.reads import (
    NotedAnswers,
    ReadKind,
    ReadNotes,
    apart,
    computing,
    notes_the_run,
    take,
)
from refinery.lib.scripts.js.deobfuscation.helpers import (
    binding_constant,
    held_constant,
    is_reference,
    names_global_value,
    references_receiver_this,
    walk_scope,
)
from refinery.lib.scripts.js.deobfuscation.interpreter import (
    InterpreterError,
    IrreducibleExpression,
    JsInterpreter,
    _ThrowSignal,
    is_runtime_name,
    named_parameters,
    names_runtime_builtin,
)
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsBlockStatement,
    JsCallExpression,
    JsCatchClause,
    JsClassDeclaration,
    JsClassExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsFunctionNode,
    JsIdentifier,
    JsMemberExpression,
    JsReturnStatement,
    JsScript,
    JsSwitchCase,
    JsSwitchStatement,
    JsVariableDeclaration,
    JsVariableDeclarator,
    strip_parens,
)
from refinery.lib.scripts.js.values import GLOBAL_VALUE_NAMES
from refinery.lib.scripts.modelcache import KeptResultDisagrees, ModelCacheBase


def _bindings_read_by(model: SemanticModel, expression: Node) -> list[Binding]:
    """
    The bindings *expression* reads where it is evaluated; a function written in it runs elsewhere.
    """
    return [
        read for node in walk_scope(expression)
        if isinstance(node, JsIdentifier) and (read := model.resolve(node)) is not None
    ]


def _bindings_its_value_reads(model: SemanticModel, binding: Binding) -> list[Binding]:
    """
    The bindings the one value the text gives *binding*
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.singular_value`) reads where it is
    evaluated (`_bindings_read_by`), *binding* itself left out.
    """
    value = model.singular_value(binding)
    if value is None:
        return []
    return [read for read in _bindings_read_by(model, value) if read is not binding]


def _is_value_closed(
    func: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression,
    known: set[str],
    model: SemanticModel,
) -> bool:
    """
    Check whether a function's body is closed enough for the interpreter to evaluate a call to
    it: every part of it a call computes (`_computed_parts`) references only its own parameters,
    names declared within its body, the names in *known* (a function already proven pure or a
    binding holding a constant), registry built-ins, and well-known globals. This is the *value*
    precondition — every name the interpreter needs is resolvable — and is deliberately separate
    from the *effect* precondition that a call writes no observable state, which
    `refinery.lib.scripts.js.analysis.effects.EffectModel` decides.
    """
    parameters = named_parameters(func)
    if parameters is None:
        return False
    body = func.body
    if body is None:
        return True
    local_names = {name for name, _ in parameters}
    _collect_declared_names(body, local_names)
    for position, (_, default) in enumerate(parameters):
        if default is None:
            continue
        earlier = {name for name, _ in parameters[:position]}
        if not _default_is_value_closed(default, earlier, local_names, known, model):
            return False
    if isinstance(func, (JsFunctionDeclaration, JsFunctionExpression)) and isinstance(func.id, JsIdentifier):
        local_names.add(func.id.name)
    if references_receiver_this(body):
        return False
    for part in _computed_parts(body):
        for node in walk_scope(part):
            if not isinstance(node, JsIdentifier) or not is_reference(node) or node.name in local_names:
                continue
            name = node.name
            if name in known:
                continue
            if names_runtime_builtin(node, model) or names_global_value(node, model):
                continue
            if name == 'arguments' and call_supplies_an_arguments_object(model, func):
                continue
            return False
    return True


def _default_is_value_closed(
    default: Node,
    earlier: set[str],
    local_names: set[str],
    known: set[str],
    model: SemanticModel,
) -> bool:
    """
    Whether a parameter's *default* has an answer for every name it reads where it is evaluated:
    before the body runs, in a scope holding the *earlier* parameters. It may read those, the names
    in *known*, registry built-ins and well-known globals. It reads no other name of the function's
    own, *local_names*: a later parameter or the parameter itself is still in its dead zone, and a
    name the body declares is not yet declared there, so the default reads the binding outside. A
    function written in a default closes over that scope and the receiver it reads is the call's,
    so neither is evaluated.
    """
    if references_receiver_this(default):
        return False
    for node in default.walk():
        if isinstance(node, FUNCTION_NODES) or isinstance(node, (JsClassDeclaration, JsClassExpression)):
            return False
        if not isinstance(node, JsIdentifier) or not is_reference(node):
            continue
        name = node.name
        if name in earlier:
            continue
        if name in local_names:
            return False
        if name in known or names_runtime_builtin(node, model) or names_global_value(node, model):
            continue
        return False
    return True


def _computed_parts(body: Node) -> list[Node]:
    """
    The parts of a function's *body* a call computes, which is all of it but for one shape: a body
    that opens with a switch whose every case is a `return` of an expression with nothing but
    expression statements ahead of it, a lookup by key. A case may read names the call cannot
    resolve: a `return` of an expression the interpreter cannot reduce is spliced into the call site
    with the parameters substituted, and the interpreter refuses a call that reaches a statement
    ahead of it which it cannot reduce. The discriminant, the case tests and every statement after
    the switch are computed.
    """
    if not isinstance(body, JsBlockStatement) or not body.body:
        return [body]
    switch, *after = body.body
    if not isinstance(switch, JsSwitchStatement) or switch.discriminant is None or not switch.cases:
        return [body]
    tests: list[Node] = []
    for case in switch.cases:
        if not isinstance(case, JsSwitchCase) or not case.body:
            return [body]
        *evaluated, returned = case.body
        if not all(isinstance(statement, JsExpressionStatement) for statement in evaluated):
            return [body]
        if not isinstance(returned, JsReturnStatement) or returned.argument is None:
            return [body]
        if case.test is not None:
            tests.append(case.test)
    return [switch.discriminant, *tests, *after]


def _collect_declared_names(body, names: set[str]) -> None:
    if not isinstance(body, JsBlockStatement):
        return
    for node in walk_scope(body):
        if isinstance(node, JsVariableDeclaration):
            for decl in node.declarations:
                if isinstance(decl, JsVariableDeclarator) and isinstance(decl.id, JsIdentifier):
                    names.add(decl.id.name)
        if isinstance(node, JsFunctionDeclaration) and isinstance(node.id, JsIdentifier):
            names.add(node.id.name)
        if isinstance(node, JsCatchClause) and isinstance(node.param, JsIdentifier):
            names.add(node.param.name)


def _unresolved_names(
    func: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression,
    known: set[str],
    model: SemanticModel,
) -> set[str]:
    """
    Return the set of external names referenced by *func* that are not locally declared, not in
    *known*, and not well-known globals or runtime names. A name the body only assigns with `=`
    and never reads is left out, a write-only temporary. A name it reads is kept, whether or not
    it also assigns it first: another run of the function, or code outside it, may read what it
    stores, which the effect summary decides
    (`refinery.lib.scripts.js.analysis.effects.EffectModel`), and a compound assignment (`+=`,
    `|=`) reads the external binding it writes.
    """
    body = func.body
    if body is None:
        return set()
    local_names = {p.name for p in func.params if isinstance(p, JsIdentifier)}
    _collect_declared_names(body, local_names)
    if isinstance(func, (JsFunctionDeclaration, JsFunctionExpression)) and isinstance(func.id, JsIdentifier):
        local_names.add(func.id.name)
    read: set[str] = set()
    host_supplied: set[str] = set()
    claimed: set[str] = set()
    for node in walk_scope(body, include_root_body=True):
        if not isinstance(node, JsIdentifier) or not is_reference(node):
            continue
        name = node.name
        if name in local_names:
            continue
        if isinstance(node.parent, JsAssignmentExpression) and node.parent.left is node:
            if node.parent.operator != '=':
                read.add(name)
        else:
            read.add(name)
            if names_runtime_builtin(node, model) or names_global_value(node, model):
                host_supplied.add(name)
            elif name == 'arguments' and call_supplies_an_arguments_object(model, func):
                host_supplied.add(name)
            elif name in GLOBAL_VALUE_NAMES or is_runtime_name(name):
                claimed.add(name)
    external_names: set[str] = set()
    for name in read:
        if name in known:
            continue
        if name in host_supplied and name not in claimed:
            continue
        external_names.add(name)
    return external_names


def is_evaluable(
    func: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression,
    known: set[str],
    model: SemanticModel,
) -> bool:
    """
    Whether every name a call to *func* reads has an answer, given the *known* names: its body is
    value-closed (`_is_value_closed`), or it is a function expression or an arrow that reads no
    receiver `this` and whose other free names it only ever assigns and never reads
    (`_unresolved_names`).
    """
    if _is_value_closed(func, known, model):
        return True
    return (
        not isinstance(func, JsFunctionDeclaration)
        and func.body is not None
        and not references_receiver_this(func.body)
        and not _unresolved_names(func, known, model)
    )


def _stands_in(model: SemanticModel, node: Node, func: JsFunctionNode) -> bool:
    """
    Whether *node* stands in *func*, a function whose code is read: a scope of the code of *func*
    holds *node* (`refinery.lib.scripts.js.analysis.model.Scope.introduced_within`).
    """
    scope = model.scope_of(node)
    return scope is not None and scope.introduced_within(func)


def _established_outside(model: SemanticModel, binding: Binding, function: JsFunctionNode) -> bool:
    """
    Whether no write establishing the value of *binding* stands in *function*, read as a question
    of the values of the binding.
    """
    def outside() -> bool:
        sites = model.binding_establishment_sites(binding)
        return sites is not None and not any(site is function or _stands_in(model, site, function) for site in sites)
    return model.reading_the_values_of(binding, outside)


def _the_same(mine: object, theirs: object) -> bool:
    """
    Whether two answers of the admission are the same value: numbers by their bits, so that `NaN` is
    `NaN` and a zero keeps its sign, and lists, tuples and objects element by element.
    """
    if isinstance(mine, float) and isinstance(theirs, float):
        if math.isnan(mine) or math.isnan(theirs):
            return math.isnan(mine) and math.isnan(theirs)
        return mine == theirs and math.copysign(1.0, mine) == math.copysign(1.0, theirs)
    if type(mine) is not type(theirs):
        return False
    if isinstance(mine, (list, tuple)):
        assert isinstance(theirs, (list, tuple))
        return len(mine) == len(theirs) and all(map(_the_same, mine, theirs))
    if isinstance(mine, dict):
        assert isinstance(theirs, dict)
        return mine.keys() == theirs.keys() and all(_the_same(mine[key], theirs[key]) for key in mine)
    return mine == theirs


def _offset(node: Node) -> int:
    return node.offset


def _resolved(scope: Scope | None, name: str) -> Binding | None:
    """
    The binding *name* resolves to from *scope* outward, or `None` where no scope binds it.
    """
    current = scope
    while current is not None and name not in current.bindings:
        current = current.parent
    return None if current is None else current.bindings[name]


_READ: frozenset[type[ReportChain]] = frozenset({
    ModelChange,
    RecordChange,
    ScanChange,
    EffectChange,
    FlowChange,
    TamperingChange,
})
"""
The states whose reports name a change of what deciding whether a call of a function may be run
reads.
"""


class _Answer(NamedTuple):
    """
    What `KeptPurity` holds for one function: whether a call of it may be run where it is in place
    (*pure*), the functions whose answers deciding it read (*read*), and notes of nothing but the
    facts of the state of the run that deciding it asked and told (*run*), which a computation
    taking the answer takes.
    """
    pure: bool
    read: frozenset[JsFunctionNode]
    run: ReadNotes


class _Reading(NamedTuple):
    """
    What deciding whether a call of a function may be run reads of it once (`KeptPurity._read`):
    the notes of the decision (*notes*); whether a name holds the function unambiguously and its
    summary lets a call be replaced by its value (*held*); and, for every name its body reads that
    resolves to a binding, the function that binding holds unambiguously, if any, and whether it
    holds a constant no write inside the function establishes (*names*).
    """
    notes: ReadNotes
    held: bool
    names: dict[str, tuple[JsFunctionNode | None, bool]]

    @property
    def functions(self) -> frozenset[JsFunctionNode]:
        return frozenset(function for function, _ in self.names.values() if function is not None)


class KeptPurity:
    """
    For every function of one tree, whether a call of it may be run where it is in place
    (`CallAdmission.is_pure`), kept with the tree (`refinery.lib.scripts.kept_results`) under the
    options of the models, and brought up to the tree the models describe by every admission built
    over it before the admission answers anything (`KeptPurity.current`): every answer is one about
    the tree the admission was built for, as the run building it found it.

    A function is admitted where a name holds it unambiguously
    (`refinery.lib.scripts.js.analysis.effects.EffectModel.unambiguous_function`, the filter the
    interpreter resolves nested callees through), its summary lets a call be replaced by its value,
    and every name its body reads is known: a name holding an admitted function, or a binding
    holding a constant that no write inside the function establishes. The answers are the least
    fixpoint of these conditions, worked out for one strongly connected group of the functions that
    read each other's answers at a time, a group after every group it reads, found without recursion
    (`refinery.lib.scripts.analysis.components.strongly_connected_components`): every member of a
    group starts out not admitted, and a member is admitted once its body is evaluable
    (`is_evaluable`) with what is known.

    Each answer is kept with the notes of what deciding it read, held in an index (*index*) as the
    answer about its function. An answer that reads the answer of another function notes that read
    (`refinery.lib.scripts.js.analysis.reads.ReadKind.ADMITTED`) and takes none of the notes of that
    answer. An update decides again the answers of the functions the model made or built again,
    of those whose notes name something that changed
    (`refinery.lib.scripts.js.analysis.reach.reached`), and of those that got an answer about the
    state of the run they would not get now; then every group holding a function whose answer
    reads one that changed, a group after every group it reads, and the functions reading the
    answers that changed, and so on: a change stops where an answer stays as it was. The functions
    whose answer an update changed or dropped are listed (*changes*), so that a reader standing at
    a position of that list knows what changed since (`KeptPurity.changed_since`). The list holds
    them weakly: a function nothing else holds is one no reader took an answer about.

    The constant of a binding a `var`, `let` or `const` declares once is kept across edits as an
    answer about the name declaring it, held in the index like the answers about functions
    (*declared*). Every other constant of a binding and the value of every method chain an update
    or an admission works out are kept for the version of the tree and the answers about the state
    of the run (*constants*, *chains*), which every admission built there answers with, and so is
    what working one out told the run (`_told`).
    """

    def __init__(self, model: SemanticModel):
        self.model = model
        self.index = NoteIndex()
        self.answers: KeptAnswers[_Answer] = KeptAnswers(self.index, Holder.ANSWER)
        self.standing: Standing | None = None
        self.version: int | None = None
        self.changes: list[weakref.WeakSet[Node]] = []
        self.declared: KeptAnswers[tuple[bool, Value]] = KeptAnswers(self.index, Holder.ANSWER)
        self.constants: NotedAnswers[Binding, tuple[bool, Value]] = NotedAnswers()
        self.chains: NotedAnswers[Node, tuple[bool, Value]] = NotedAnswers()
        self._asked: set[Binding] = set()
        self._telling: dict[int, tuple[ReadNotes, AbstractSet[Fact]]] = {}
        self._run: tuple[bool, ...] | None = None

    @staticmethod
    def _key(models: ModelCache) -> tuple[type, Hashable]:
        return KeptPurity, models.model_options

    @classmethod
    def kept(cls, models: ModelCache) -> KeptPurity | None:
        """
        The answers the tree of *models* keeps under their options, as they stand, or `None`.
        """
        held = kept_results(models.root).get(cls._key(models))
        return held if isinstance(held, KeptPurity) else None

    @classmethod
    def forget(cls, models: ModelCache) -> None:
        """
        Keep no answers with the tree of *models* under their options.
        """
        kept_results(models.root).pop(cls._key(models), None)

    @classmethod
    def brought_up_to_date(cls, models: ModelCache) -> KeptPurity:
        """
        The answers the tree of *models* keeps, brought up to the tree as it stands, as building an
        admission over it does (`CallAdmission`).
        """
        return CallAdmission(models, models.root)._purity

    @classmethod
    def current(cls, admission: CallAdmission) -> KeptPurity:
        """
        The answers the tree of the models of *admission* keeps, brought up to the tree those models
        describe (`_update`), apart from every computation in progress; new answers where the tree
        keeps none, keeps them for another semantic model, or where what changed since they stood is
        not known. An update that raises leaves no answers with the tree, as an update of a kept
        model does (`refinery.lib.scripts.modelcache.KeptSlot`): the answers it already changed are
        listed nowhere, so the next admission decides every function again.
        """
        models = admission.cache
        model = admission.effects.model
        store = kept_results(models.root)
        key = cls._key(models)
        with apart():
            try:
                kept = store.get(key)
                if isinstance(kept, KeptPurity) and kept.model is model:
                    admission._purity = kept
                    if kept._update(admission):
                        return kept
                kept = store[key] = admission._purity = cls(model)
                kept._update(admission)
            except BaseException:
                cls.forget(models)
                raise
        return kept

    @property
    def position(self) -> int:
        """
        Where a reader of the answers stands in the list of what each update changed.
        """
        return len(self.changes)

    def changed_since(self, position: int) -> set[Node]:
        """
        The functions whose answer an update after *position* changed or dropped, of those that
        something else still holds.
        """
        found: set[Node] = set()
        for changed in self.changes[position:]:
            found.update(changed)
        return found

    def answer(self, function: Node) -> _Answer | None:
        """
        The answer held for *function*, or `None` where none is.
        """
        held = self.answers.kept(function)
        return None if held is None else held[0]

    def constant(self, admission: CallAdmission, binding: Binding) -> tuple[tuple[bool, Value], AbstractSet[Fact]]:
        """
        The constant *binding* holds (`CallAdmission._binding_constant`), worked out once: kept
        across edits as an answer about the one name declaring it where a `var`, `let` or `const`
        declares it once (*declared*), and for the version of the answers otherwise; and what
        working it out told the run (`_told`). A binding whose chain reads it back is no constant.
        """
        declared = declared_once(binding)
        if binding in self._asked and not self._answered(binding):
            return (False, None), frozenset()
        self._asked.add(binding)

        def compute(_: ReadNotes) -> tuple[bool, Value]:
            return admission._binding_constant(binding)

        try:
            if declared is None:
                answer = self.constants.answer(binding, compute)
                return answer, self._told(self.constants.kept(binding))
            answer = self.declared.answer_unsettled(declared, compute)
            return answer, self._told(self.declared.kept(declared))
        except BaseException:
            if not self._answered(binding):
                self._asked.discard(binding)
            raise

    def _answered(self, binding: Binding) -> bool:
        """
        Whether the constant of *binding* is kept (`constant`).
        """
        declared = declared_once(binding)
        return binding in self.constants if declared is None else declared in self.declared

    def work_out_the_names_read_by(self, admission: CallAdmission, chain: JsCallExpression) -> None:
        """
        Work out the constants (`constant`) of the names *chain* reads, and of the names their
        values read in turn, deepest first and each once, before the interpreter runs *chain*, so
        that it finds each of them kept where it asks. In a chain of names each given a value
        computed from the one before, the constant of the last name is then worked out one name after
        the other, and not one inside the other, which would take frames of the interpreter for
        every name.

        A name whose constant is being worked out is left to the run that asks about it, and so is
        every name from which the values lead to such a name or around a cycle: worked out now, it
        would be answered while the name it reads back is not, where the run of *chain* may never
        read it at all.
        """
        model = admission.effects.model

        def names_read_by(binding: Binding) -> Iterator[Binding]:
            return iter(model.reading_the_values_of(binding, partial(_bindings_its_value_reads, model, binding)))

        early: dict[Binding, bool] = {}
        order: list[Binding] = []
        for root in _bindings_read_by(model, chain):
            if root in early or root in self._asked:
                continue
            early[root] = True
            stack: list[tuple[Binding, Iterator[Binding]]] = [(root, names_read_by(root))]
            open_names = {root}
            while stack:
                current, names = stack[-1]
                for name in names:
                    if name in self._asked:
                        if not self._answered(name):
                            early[current] = False
                    elif name in open_names:
                        early[current] = False
                    elif name in early:
                        if not early[name]:
                            early[current] = False
                    else:
                        early[name] = True
                        open_names.add(name)
                        stack.append((name, names_read_by(name)))
                        break
                else:
                    stack.pop()
                    open_names.discard(current)
                    if early[current]:
                        order.append(current)
                    elif stack:
                        early[stack[-1][0]] = False
        for name in order:
            self.constant(admission, name)

    def chain(self, admission: CallAdmission, call: JsCallExpression) -> tuple[tuple[bool, Value], AbstractSet[Fact]]:
        """
        The value the method call *call* computes where it stands at the version of the answers
        (`CallAdmission._method_chain_value`), worked out once, read as the code of the unit holding
        *call*: what it reads of a function the chain names is read under the note of that
        function's code; and what working it out told the run (`_told`).
        """
        model = self.model
        answer = self.chains.answer(call, lambda _: model.reading_the_code_around(call, lambda: admission._method_chain_value(call)))
        return answer, self._told(self.chains.kept(call))

    def _told(self, held: tuple[object, ReadNotes] | None) -> AbstractSet[Fact]:
        """
        What working out the answer *held* holds told the run, found once for its notes.
        """
        if held is None:
            return frozenset()
        notes = held[1]
        told = self._telling.get(id(notes))
        if told is None:
            told = self._telling[id(notes)] = (notes, TOLD_THE_RUN & notes.every_fact())
        return told[1]

    def _update(self, admission: CallAdmission, checked: bool = True) -> bool:
        """
        Bring the answers up to the tree the models of *admission* describe
        (`refinery.lib.scripts.modelcache.ModelCacheBase.described`), where it is known what changed
        since they stood; whether it is. Inside a pin the tree moved past, that is the tree the pin
        holds the models of, which the answers are then kept for: the first update after the pin
        learns every edit made since. Where kept results are *checked* against those built from
        scratch (`refinery.lib.scripts.modelcache.ModelCacheBase`), so are the answers (`_check`).
        """
        models = admission.cache
        model = self.model
        version = models.described
        pending: set[Node] = set()
        dropped: set[Node] = set()
        if self.standing is None:
            pending.update(unit for unit in model.units.units if isinstance(unit, FUNCTION_NODES))
        elif version != self.version:
            self.declared.settle(model.unit_as_read)
            changed = self.standing.until(models.standing(_READ, self.index.states_named()))
            if not changed.knows(ModelChange, RecordChange):
                return False
            report = changed.known(ModelChange)
            for unit in report.dropped_units:
                if self.answers.forget(unit) is not None:
                    dropped.add(unit)
            for unit in (*report.new_units, *report.rebuilt_units):
                if isinstance(unit, FUNCTION_NODES):
                    pending.add(unit)
            pending.update(self._forgotten({node for _, node in reached(self.index, model, changed, frozenset())}))
        run = tuple(models.answers_yes(yes) for yes, _ in ASKED_OF_THE_RUN)
        if version != self.version or run != self._run:
            self.constants = NotedAnswers()
            self.chains = NotedAnswers()
            self._asked = set()
            self._telling = {}
        self._run = run
        pending.update(self._forgotten(self._answered_otherwise(models)))
        pending = {function for function in pending if model.units.knows(function)}
        changes = self._decide(admission, pending) | dropped
        if changes or self.standing is None:
            self.changes.append(weakref.WeakSet(changes))
        self.standing = models.standing(_READ, self.index.states_named())
        self.version = version
        if checked and ModelCacheBase.check_reuse:
            self._check(admission)
        return True

    def _forgotten(self, nodes: set[Node]) -> set[Node]:
        """
        Forget the constant kept for every declaring name among *nodes*, and give back the
        functions among them, whose answers are to be decided again.
        """
        functions: set[Node] = set()
        for node in nodes:
            if isinstance(node, FUNCTION_NODES):
                functions.add(node)
            elif node in self.declared:
                self.declared.forget(node)
        return functions

    def _answered_otherwise(self, models: ModelCache) -> set[Node]:
        """
        The functions and the declaring names of constants whose answer got an answer about the
        state of the run that it would not get now.
        """
        index = self.index
        found: set[Node] = set()
        unsettled = self.declared.unsettled()
        for yes, no in ASKED_OF_THE_RUN:
            other = no if models.answers_yes(yes) else yes
            found.update(node for node, notes in unsettled if other in notes.every_fact())
            if yes not in index.facts and no not in index.facts:
                continue
            found.update(node for _, node in index.owners_of(holders(index.facts.get(other))))
        return found

    def _readers_of(self, functions: set[Node]) -> set[Node]:
        """
        The functions whose answer read the answer of one of *functions*.
        """
        admitted = self.index.subjects[ReadKind.ADMITTED]
        found: set[Node] = set()
        for function in functions:
            found.update(node for _, node in self.index.owners_of(holders(admitted.get(function))))
        return found

    def _decide(self, admission: CallAdmission, pending: set[Node]) -> set[Node]:
        """
        Decide again the answers of *pending*, and of every function in a strongly connected group
        with one of them, a group after every group it reads; then every group a function of which
        read an answer that changed, and the functions reading those answers, until no answer
        changes. The functions whose answer changed, or which got one for the first time, are
        given back.
        """
        changes: set[Node] = set()
        final: set[Node] = set()
        frontier = pending
        while frontier:
            readings: dict[Node, _Reading] = {}

            def reading(function: Node) -> _Reading:
                found = readings.get(function)
                if found is None:
                    found = readings[function] = self._read(admission, function)
                return found

            def reads(function: Node) -> Iterable[Node]:
                if function in final:
                    return ()
                held = self.answer(function)
                if held is None or function in frontier:
                    return reading(function).functions
                return held.read

            for group in strongly_connected_components(sorted(frontier, key=_offset), reads):
                if all(member in final for member in group):
                    continue
                if not any(
                    member in frontier
                    or (held := self.answer(member)) is None
                    or not held.read.isdisjoint(changes)
                    for member in group
                ):
                    final.update(group)
                    continue
                for member, answer in self._fixpoint(group, reading).items():
                    held = self.answer(member)
                    if held is None or held.pure != answer.pure or held.run.facts != answer.run.facts:
                        changes.add(member)
                    self.answers.keep(member, answer, reading(member).notes, self.model.unit_as_read)
                final.update(group)
            frontier = self._readers_of(changes) - final
        return changes

    def _fixpoint(self, group: list[Node], reading: Callable[[Node], _Reading]) -> dict[Node, _Answer]:
        """
        The least fixpoint of the answers of *group*, a strongly connected group of functions
        reading each other's answers, every other answer they read being held: every member starts
        out not admitted, and a member is admitted once its body is evaluable with what is known
        (`_evaluable`), after which the members reading its answer are tried again.
        """
        admitted = dict.fromkeys(group, False)
        readers: dict[Node, list[Node]] = {member: [] for member in group}
        for member in group:
            for function in reading(member).functions:
                if function in readers:
                    readers[function].append(member)
        work = list(group)
        while work:
            member = work.pop()
            if admitted[member] or not self._evaluable(member, reading(member), admitted):
                continue
            admitted[member] = True
            work.extend(readers[member])
        answers: dict[Node, _Answer] = {}
        for member in group:
            found = reading(member)
            run = ReadNotes()
            if facts := frozenset(fact for fact in found.notes.every_fact() if isinstance(fact, RunFact)):
                run.read_facts(facts)
            answers[member] = _Answer(admitted[member], found.functions, run)
        return answers

    def _read(self, admission: CallAdmission, function: Node) -> _Reading:
        """
        What deciding whether a call of *function* may be run reads of it once, read as the
        computation of its unit with notes of its own
        (`refinery.lib.scripts.js.analysis.reads.computing`): what it reads of the code around the
        function as the code of the unit holding it, and what it reads of the code of the function
        and of the functions in it as the code of the function.
        """
        assert isinstance(function, (JsFunctionDeclaration, JsFunctionExpression, JsArrowFunctionExpression))
        effects = admission.effects
        model = self.model
        notes = ReadNotes()
        with computing(model, function, notes):
            around = model.units.holding(function)
            if around is None:
                names = model.function_names(function)
            else:
                names = model.reading_the_code_of(around, lambda: model.function_names(function))
            held = (
                names is not None
                and effects.unambiguous_function(names.own) is function
                and effects.summary_of(function).is_literal_replaceable
            )
            read = model.reading_the_code_below(function, lambda: self._names(admission, function)) if held else {}
        return _Reading(notes, held, read)

    def _names(
        self,
        admission: CallAdmission,
        function: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression,
    ) -> dict[str, tuple[JsFunctionNode | None, bool]]:
        """
        For every name the body of *function* reads that resolves, from the scope of the function
        outward, to a binding: the function the binding holds unambiguously, if any, and whether the
        binding holds a constant (`constant`) that no write inside *function* establishes. A nearer
        binding wins: a name rebound below the scope that holds the function or the constant, a
        parameter or a local, shadows it, as the name resolves inside the body.
        """
        body = function.body
        if body is None:
            return {}
        effects = admission.effects
        model = self.model
        scope = model.function_scope(function)
        read = {
            node.name for node in walk_scope(body, include_root_body=True)
            if isinstance(node, JsIdentifier) and is_reference(node)
        }
        found: dict[str, tuple[JsFunctionNode | None, bool]] = {}
        for name in read:
            binding = _resolved(scope, name)
            if binding is None:
                continue
            held = effects.unambiguous_function(binding)
            (constant, _), _ = self.constant(admission, binding)
            found[name] = (held, constant and _established_outside(model, binding, function))
        return found

    def _evaluable(self, function: Node, reading: _Reading, admitted: dict[Node, bool]) -> bool:
        """
        Whether the body of *function* is evaluable (`is_evaluable`) with the names *reading* finds
        known: a name holding a function admitted, as *admitted* holds the members of the group
        being decided and the answers held every other, or a binding holding a constant. Read as
        the computation of the unit of the function, with the notes of *reading*.
        """
        if not reading.held:
            return False
        assert isinstance(function, (JsFunctionDeclaration, JsFunctionExpression, JsArrowFunctionExpression))
        model = self.model

        def answered(other: JsFunctionNode) -> bool:
            if other in admitted:
                return admitted[other]
            held = self.answer(other)
            return held is not None and held.pure

        with computing(model, function, reading.notes):
            known = {
                name for name, (held, constant) in reading.names.items()
                if held is not None and model.reading_whether_admitted(held, lambda: answered(held)) or constant
            }
            return model.reading_the_code_below(function, lambda: is_evaluable(function, known, model))

    def _check(self, admission: CallAdmission) -> None:
        """
        Raise `refinery.lib.scripts.modelcache.KeptResultDisagrees` where an answer held differs
        from the one deciding every function of the tree from scratch gives, or where the answers
        held are not those of every function of the tree. The answers from scratch work out every
        constant and value of a method chain they read themselves: the admission answers from them
        while they are decided, so the check reads none of the answers held here and adds none.
        """
        fresh = KeptPurity(self.model)
        admission._purity = fresh
        try:
            fresh._update(admission, checked=False)
        finally:
            admission._purity = self
        mine = {function: held.pure for function in self.answers if (held := self.answer(function)) is not None}
        theirs = {function: held.pure for function in fresh.answers if (held := fresh.answer(function)) is not None}
        if mine != theirs:
            raise KeptResultDisagrees('the kept answers of which calls may be run differ from those decided from scratch')
        for name in self.declared:
            if (theirs_held := fresh.declared.kept(name)) is None:
                continue
            if (mine_held := self.declared.kept(name)) is not None and not _the_same(mine_held[0], theirs_held[0]):
                raise KeptResultDisagrees('a kept constant differs from the one worked out from scratch')


class CallAdmission:
    """
    Which calls of named functions the interpreter may run, for the tree one effect model was built
    over. A function is admitted as the answers the tree keeps for every function decide
    (`KeptPurity`), which the admission brings up to the tree its models describe when it is built.
    A call of one is admitted where it does not stand in the function's own body and the name it
    reads the callee through holds the function before it runs (`callee`). The interpreter that
    runs it is anchored at the call (`interpreter_at`).

    The constants of bindings and the values of method chains are kept with the notes of what
    working them out read (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`), which every
    computation taking one is handed: the constant of a name a `var`, `let` or `const` declares
    once across edits, and every other answer for the version of the tree (`KeptPurity`). A
    computation taking whether a call of a function may be run notes that read
    (`refinery.lib.scripts.js.analysis.reads.ReadKind.ADMITTED`) and what deciding it asked and
    told the run, which is told again.

    The admission answers for the effect model it is built over, `effects`, and asks the cache for
    the dominance and tampering models built beside it. A holder builds it where the tree is the one
    that model was built over, and a new one where the cache holds another effect model: what it
    derived from one tree is not an answer about another.
    """

    def __init__(self, cache: ModelCache, script: JsScript):
        self.cache = cache
        self.script = script
        self.effects: EffectModel = cache.effects
        self._purity = KeptPurity.current(self)

    def is_pure(self, func: JsFunctionNode) -> bool:
        """
        Whether a call of *func* may be run where it is in place, as the answers kept for every
        function decide it (`KeptPurity`), read as that answer
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_whether_admitted`); a
        function they hold no answer for, such as one a fold of the run wrote, is not admitted.
        """
        return self.effects.model.reading_whether_admitted(func, lambda: self._admitted(func))

    def _admitted(self, func: JsFunctionNode) -> bool:
        answer = self._purity.answer(func)
        if answer is None:
            return False
        if answer.run.facts:
            take(answer.run)
            self._tell_again(answer.run.facts)
        return answer.pure

    def _tell_again(self, facts: AbstractSet[Fact]) -> None:
        """
        Tell the run again what working out an answer kept beyond the computation that worked it out
        told it, of its *facts*, where the computation in progress notes what it tells the run
        (`refinery.lib.scripts.js.analysis.reads.notes_the_run`): a computation taking the answer
        tells the run what one working it out would.
        """
        if not notes_the_run():
            return
        records = self.cache.records
        if RunFact.REFUSED in facts:
            records.refuse()
        if RunFact.DEFERRED in facts:
            records.defer(self.cache.described)

    def holds(self, node: Node) -> bool:
        """
        Whether *node* is part of the tree the admission answers for. A question about any other
        node is refused, or answered on the interpreter's no-anchor arms.
        """
        return tree_root(node) is self.script

    def trust_at(self, node: Node) -> AnchoredTrust | None:
        """
        The trust questions at *node*, or `None` for a node outside the tree.
        """
        return self.cache.trust_at(node) if self.holds(node) else None

    def callee(self, call: JsCallExpression) -> JsFunctionNode | None:
        """
        The function *call* runs, where the call is admitted: its static callee is admitted, the
        call does not stand in that function's own body, and the name it reads the callee through
        holds the function before the call runs
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.callee_established_before`): a
        premature call reads a value that is absent, which the interpreted body must not silently
        replace with a result. The name holds the function where the call runs as the trust at the
        call says (`refinery.lib.scripts.js.analysis.effects.AnchoredTrust.function`): code the
        model cannot read that may run before the call may have given it another. Whether the call
        stands in the function is read off the scopes around the call, as the code around the unit
        holding the call.
        """
        func = self.effects.static_callee(call)
        if func is None or not self.is_pure(func):
            return None
        model = self.effects.model
        name = strip_parens(call.callee)
        if isinstance(name, JsIdentifier):
            trust = self.trust_at(call) or self.effects.program_trust()
            if trust.function(model.resolve(name)) is not func:
                return None
        if model.reading_the_code_around(call, lambda: _stands_in(model, call, func)):
            return None
        if not self.cache.dominance.callee_established_before(call):
            return None
        return func

    def known_names(self, scope: Scope | None, func: JsFunctionNode) -> set[str]:
        """
        The names *func*'s body reads that resolve, from *scope* outward, to something a call to
        *func* can be evaluated with: a function admitted (`is_pure`), or a binding that holds a
        constant (`binding_constant`) no write inside *func* establishes. A nearer binding wins: a
        name rebound below the scope that holds the admitted function or the constant, a parameter
        or a local, shadows it and is not known, matching how the name resolves inside the body
        being analyzed. Only the names the body reads are asked about. Whether the constant is in
        place when a call runs is asked for each call, through the callback of the interpreter
        `interpreter_at` builds.
        """
        effects = self.effects
        body = func.body
        if body is None:
            return set()
        model = effects.model
        names: set[str] = set()
        read = {
            node.name for node in walk_scope(body, include_root_body=True)
            if isinstance(node, JsIdentifier) and is_reference(node)
        }
        for name in read:
            binding = _resolved(scope, name)
            if binding is None:
                continue
            function = effects.unambiguous_function(binding)
            if function is not None and self.is_pure(function):
                names.add(name)
                continue
            if not self.binding_constant(binding)[0]:
                continue
            if _established_outside(model, binding, func):
                names.add(name)
        return names

    def binding_constant(self, binding: Binding) -> tuple[bool, Value]:
        """
        The constant *binding* holds once established, as
        `refinery.lib.scripts.js.deobfuscation.helpers.binding_constant` answers it for a value the
        text spells; where its one value is a method chain, the value the fold of that chain
        computes where it stands (`method_chain_value`), which the text need not be able to hold:
        a table of more strings than a fold may write, split from one string, is read without being
        written out. Kept across edits where a `var`, `let` or `const` declares the name once, and
        for the version of the tree otherwise (`KeptPurity.constant`).
        """
        answer, told = self._purity.constant(self, binding)
        self._tell_again(told)
        return answer

    def _binding_constant(self, binding: Binding) -> tuple[bool, Value]:
        """
        The constant *binding* holds (`binding_constant`), read as a question of its values: what
        it reads of the code of the value it is given is noted as such.
        """
        effects = self.effects
        model = effects.model

        def constant() -> tuple[bool, Value]:
            spelled = binding_constant(effects, binding)
            if spelled[0]:
                return spelled
            chain = strip_parens(model.singular_value(binding))
            if not isinstance(chain, JsCallExpression):
                return spelled
            known, value = self.method_chain_value(chain)
            if not known:
                return spelled
            return held_constant(effects, binding, value)
        return model.reading_the_values_of(binding, constant)

    def method_chain_value(self, call: JsCallExpression) -> tuple[bool, Value]:
        """
        The value *call*, a method call, computes where it stands, as `(True, value)`, or
        `(False, None)`: the shared gate admits it with the trust at *call*
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.call_is_foldable`) and the
        interpreter every fold runs in (`interpreter_at`) computes it. A JavaScript exception the
        call raises is the program's business and no value. Kept for the version of the tree
        (`KeptPurity.chain`), so that the chain a name is given is computed once, for the constant
        of that name and for the fold of the chain itself.
        """
        answer, told = self._purity.chain(self, call)
        self._tell_again(told)
        return answer

    def _method_chain_value(self, call: JsCallExpression) -> tuple[bool, Value]:
        if not self.holds(call) or not isinstance(strip_parens(call.callee), JsMemberExpression):
            return False, None
        if not self.effects.call_is_foldable(call, trust=self.trust_at(call)):
            return False, None
        self._purity.work_out_the_names_read_by(self, call)
        try:
            value = self.interpreter_at(call).eval_expression(call)
        except (InterpreterError, IrreducibleExpression, _ThrowSignal):
            return False, None
        return True, value

    def constant_at(self, binding: Binding | None, call: JsCallExpression) -> tuple[bool, Value]:
        """
        The constant *binding* holds while *call* runs, as `(True, value)`, or `(False, None)`: the
        binding must hold a constant (`binding_constant`) that is in place before *call* runs. This
        is the question the interpreter asks through its *constant* callback for a free name the
        folded body reads, and the one a constant argument of *call* is resolved by.
        """
        if binding is None:
            return False, None
        known, value = self.binding_constant(binding)
        if not known:
            return False, None
        if not self.holds(call) or not self.cache.dominance.binding_established_before(binding, call):
            return False, None
        return True, value

    def interpreter_at(self, call: JsCallExpression) -> JsInterpreter:
        """
        The interpreter every fold of *call* runs in. It is anchored at *call* and handed the
        tampering oracle, so the trust questions its arms ask are answered for the moment this call
        runs rather than the whole program — the decoder a file carries before the call it blocks
        still refuses it, the one guaranteed to run after does not. It asks this admission whether
        the name it resolves a function through holds it (`binding_established_before`) at the
        point it names, and knows a name declared outside the function it runs only as the constant
        `constant_at` finds that name holding when *call* runs.
        """
        return JsInterpreter(
            effects=self.effects,
            anchor=call,
            tampering=self.cache.tampering if self.holds(call) else None,
            established=self.binding_established_before,
            constant=lambda binding: self.constant_at(binding, call),
        )

    def binding_established_before(self, binding: Binding, reference: Node) -> bool:
        """
        Whether the one value *binding* holds is in place before *reference* runs.
        """
        return self.cache.dominance.binding_established_before(binding, reference)
