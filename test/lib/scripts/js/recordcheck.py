"""
The check the test suite makes of the records of the bindings of a JavaScript semantic model
(`refinery.lib.scripts.js.analysis.records`): every time a cache serves records that an update
changed, what a reader of each group of what a reader reads of a binding gets
(`refinery.lib.scripts.js.analysis.changes.RecordGroup`) is taken again for every binding and
compared with what it got when the records were served before, which the check keeps on the records
themselves so that it lives no longer than they do, together with the answer of every test a
reader asked of them since, and the one function holding every reference of each binding a reader
asked that of. A binding kept across the update whose group changed where the report of the update
names neither that group of the binding nor, for what reads them, the facts of the program it
reads, fails the read, while `checking` holds. A value is taken up to the code the units standing
in it cover, which is a body the value lends and not the value. A write that names no value and is
the target of no assignment or declarator, such as the global object handed to a call, stores what
the keys say that a destructuring around it reads on its way to the write, and nothing of the code
around it otherwise. What the check reads, it reads apart from the computation that asked for the
records (`refinery.lib.scripts.js.analysis.reads.apart`), which notes none of it.
"""
from __future__ import annotations

import typing

from dataclasses import dataclass

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis import records as records_module
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.changes import ProgramFact, RecordChange, RecordGroup
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    BindingKind,
    SemanticModel,
    StoredAnswers,
    _governing_target,
    stored_value,
)
from refinery.lib.scripts.js.analysis.pieces import copied
from refinery.lib.scripts.js.analysis import reads
from refinery.lib.scripts.js.analysis.records import RecordState
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.keys import KeyAssumptions, key_text
from refinery.lib.scripts.js.model import (
    JsAssignmentExpression,
    JsIdentifier,
    JsProperty,
    JsRestElement,
    JsVariableDeclarator,
)


class UnreportedRecordChange(AssertionError):
    pass


checking = [True]

_SITE_FACTS = frozenset({
    ProgramFact.DIRECT_EVAL_SITES,
    ProgramFact.UNREAD_SOURCE_SITES,
})

_VALUE_PARTS = (
    'declarations',
    'writes',
    'indefinite writes',
    'dynamic references',
    'declarations storing elsewhere',
    'copies made',
    'copies received',
    'what is stored',
    'what the copies store',
)

_SKIPPED = frozenset({
    'parent',
    'offset',
    'leading_comments',
    'trailing_comments',
})


def _content(node: Node | None, model: SemanticModel) -> tuple:
    if node is None:
        return ()
    found: list[object] = []
    stack = [node]
    while stack:
        item = stack.pop()
        found.append(type(item).__name__)
        if MODEL_UNITS.is_unit(item):
            found.append(id(item))
            stack.extend(child for child in item.children() if not MODEL_UNITS.covers(item, child))
            continue
        for name, value in vars(item).items():
            if name[0] != '_' and name not in _SKIPPED and isinstance(value, (str, int, float, bool)):
                found.append(value)
        if isinstance(item, JsIdentifier) and model.is_reference(item):
            found.append(id(model.resolve(item)))
        stack.extend(item.children())
    return tuple(found)


def _stored_indefinitely(write: Node, model: SemanticModel) -> tuple:
    parent = write.parent
    if isinstance(parent, JsAssignmentExpression) and parent.left is write:
        return (parent, parent.operator, parent.right, _content(parent.right, model))
    if isinstance(parent, JsVariableDeclarator) and parent.id is write:
        return (parent, parent.init, _content(parent.init, model))
    _, outermost = _governing_target(write)
    passed: list[tuple[str, str | None]] = []
    cursor = write
    while cursor is not outermost and (holder := cursor.parent) is not None:
        passed.append((type(holder).__name__, key_text(holder) if isinstance(holder, JsProperty) else None))
        cursor = holder
    return (write, tuple(passed))


@dataclass(frozen=True)
class _Seen:
    resolution: tuple
    values: tuple
    names: frozenset[str]
    unattributed: bool
    owners: object
    keys: object
    sites: tuple
    tests: dict[records_module.ReferenceTest, bool]


def _seen(model: SemanticModel, state: RecordState, binding: Binding, asked: list[records_module.ReferenceTest]) -> _Seen:
    tests = {test: records_module._failing(model, binding, test, None, True) is None for test in asked}
    resolution = (
        binding.kind,
        binding.scope,
        binding.captured,
        binding.written_at_entry,
        binding.reachable_through_a_handed_object,
        binding.referenced_through_an_alias,
        binding.exported,
        binding.supplied_by_host,
        binding.may_be_absent,
        binding.kind is BindingKind.PARAM and any(isinstance(item.parent, JsRestElement) for item in binding.declarations),
        bool(binding.reads),
    )
    stores: list[object] = []
    for declaration in binding.declarations:
        parent = declaration.parent
        value = parent.init if isinstance(parent, JsVariableDeclarator) else None
        stores.append((parent, value, _content(value, model)))
    for write in binding.writes:
        value = stored_value(write)
        stores.append((write.parent, getattr(write.parent, 'operator', None), value, _content(value, model)))
    for write in binding.indefinite_writes:
        stores.append(_stored_indefinitely(write, model))
    values = (
        binding.declarations,
        binding.writes,
        binding.indefinite_writes,
        binding.dynamic_refs,
        binding.stored_elsewhere,
        copied(binding.copies_made),
        copied(binding.copies_received),
        tuple(stores),
        tuple(model.copy_stores_the_function(copy) for copy in binding.copies_received),
    )
    names = state.names.answers.get(binding, frozenset())
    unattributed = state.unattributed.answers.get(binding, False)
    owners = state.owners.answers.get(binding)
    keys = state.keys.of(binding)
    _, complete = model._binding_value_channels(binding)
    rebinds = model._dynamic_rebind_sites_of(binding)
    sites = (complete, model.singular_value(binding), None if rebinds is None else tuple(rebinds))
    return _Seen(resolution, values, names, unattributed, owners, keys, sites, tests)


def _every_binding(model: SemanticModel) -> typing.Iterator[Binding]:
    pending = [model.root_scope]
    while pending:
        scope = pending.pop()
        yield from scope.bindings.values()
        pending.extend(scope.children)


@dataclass
class _Taken:
    change: RecordChange
    seen: dict[Binding, _Seen]
    homes: dict[Binding, Node | None]


def _take(state: RecordState) -> _Taken:
    model = state.model
    answers = model._answers
    keys = model.assumed_keys
    model._answers = StoredAnswers()
    model.assumed_keys = KeyAssumptions()
    asked: dict[Binding, list[records_module.ReferenceTest]] = {}
    for binding, test in state.tests:
        asked.setdefault(binding, []).append(test)
    try:
        return _Taken(
            state.change,
            {binding: _seen(model, state, binding, asked.get(binding, [])) for binding in _every_binding(model)},
            {binding: records_module._one_function_holding(binding) for binding in state.homes},
        )
    finally:
        model._answers = answers
        model.assumed_keys = keys


def _compare(before: _Taken, after: _Taken, change: RecordChange) -> None:
    sited = not _SITE_FACTS.isdisjoint(change.facts)
    for binding, now in after.seen.items():
        was = before.seen.get(binding)
        if was is None:
            continue
        groups = change.groups.get(binding, RecordGroup(0))
        missed: list[str] = []
        if was.resolution != now.resolution and RecordGroup.RESOLUTION not in groups:
            missed.append('resolution')
        if was.values != now.values and RecordGroup.VALUES not in groups:
            parts = [name for name, old, new in zip(_VALUE_PARTS, was.values, now.values) if old != new]
            missed.append(F'values ({", ".join(parts)})')
        if was.names != now.names and RecordGroup.NAMES not in groups:
            missed.append('built-in names')
        if was.unattributed != now.unattributed and RecordGroup.UNATTRIBUTED not in groups:
            missed.append('whether it may hold a built-in object no name leads to')
        if was.owners != now.owners and RecordGroup.OWNERS not in groups:
            missed.append('the roots whose objects a built-in object no name leads to it holds may be')
        if was.keys != now.keys and RecordGroup.KEYS not in groups:
            missed.append('what it holds as a key')
        if was.sites != now.sites and RecordGroup.VALUES not in groups and not sited:
            missed.append('values through the sites of the program')
        for test, holds in now.tests.items():
            if was.tests.get(test, holds) != holds and test.group not in groups:
                missed.append(F'the test {test.value}')
        if (
            binding in before.homes
            and binding in after.homes
            and before.homes[binding] is not after.homes[binding]
            and RecordGroup.ONE_FUNCTION not in groups
        ):
            missed.append('the one function holding every reference')
        if missed:
            raise UnreportedRecordChange(
                F'the records of {binding.name!r} ({binding.kind.name}) changed in {", ".join(missed)} unreported'
            )


_TAKEN = '_recordcheck_taken'


def _check(state: RecordState) -> None:
    kept = vars(state)
    held: _Taken | None = kept.get(_TAKEN)
    if held is not None and held.change is state.change:
        return
    now = _take(state)
    if held is not None:
        later = held.change.since()
        _compare(held, now, later)
    kept[_TAKEN] = now


def _note_asked(state: RecordState, binding: Binding, test: records_module.ReferenceTest, holds: bool) -> None:
    held: _Taken | None = vars(state).get(_TAKEN)
    if held is None or held.change is not state.change:
        return
    if (seen := held.seen.get(binding)) is not None:
        seen.tests.setdefault(test, holds)


def _note_asked_home(state: RecordState, binding: Binding, home: Node | None) -> None:
    held: _Taken | None = vars(state).get(_TAKEN)
    if held is None or held.change is not state.change:
        return
    if binding in held.seen:
        held.homes.setdefault(binding, home)


def install() -> typing.Callable[[], None]:
    served: property = vars(ModelCache)['binding_records']
    serve = served.fget
    assert serve is not None
    ask = records_module.BindingRecords.holds
    ask_home = records_module.BindingRecords.one_function_holding

    def checked(self: ModelCache):
        records = serve(self)
        if checking[0]:
            with reads.apart():
                _check(records._state)
        return records

    def asked(self: records_module.BindingRecords, binding: Binding, test: records_module.ReferenceTest) -> bool:
        state = self._state
        new = (binding, test) not in state.tests
        holds = ask(self, binding, test)
        if new and checking[0]:
            _note_asked(state, binding, test, holds)
        return holds

    def asked_home(self: records_module.BindingRecords, binding: Binding) -> Node | None:
        state = self._state
        new = binding not in state.homes
        home = ask_home(self, binding)
        if new and checking[0]:
            _note_asked_home(state, binding, home)
        return home

    setattr(ModelCache, 'binding_records', property(checked, doc=served.__doc__))
    setattr(records_module.BindingRecords, 'holds', asked)
    setattr(records_module.BindingRecords, 'one_function_holding', asked_home)

    def restore() -> None:
        setattr(ModelCache, 'binding_records', served)
        setattr(records_module.BindingRecords, 'holds', ask)
        setattr(records_module.BindingRecords, 'one_function_holding', ask_home)

    return restore
