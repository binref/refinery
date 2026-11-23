"""
The check the test suite makes of the records of the bindings of a JavaScript semantic model
(`refinery.lib.scripts.js.analysis.records`): every time a cache serves records that an update
changed, what a reader of each group of what a reader reads of a binding gets
(`refinery.lib.scripts.js.analysis.records.RecordGroup`) is taken again for every binding and
compared with what it got when the records were served before. A binding kept across the update
whose group changed where the report of the update names neither that group of the binding nor, for
what reads them, the facts of the program it reads, fails the read, while `checking` holds.
"""
from __future__ import annotations

import typing
import weakref

from dataclasses import dataclass

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis import records as records_module
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.changes import ProgramFact
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    BindingKind,
    SemanticModel,
    StoredAnswers,
    stored_value,
)
from refinery.lib.scripts.js.analysis.pieces import copied
from refinery.lib.scripts.js.analysis.records import RecordChange, RecordGroup, RecordState
from refinery.lib.scripts.js.keys import KeyAssumptions
from refinery.lib.scripts.js.model import FUNCTION_NODES, JsIdentifier, JsRestElement, JsVariableDeclarator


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
    'built-in names',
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
        if isinstance(item, FUNCTION_NODES):
            found.append(id(item))
            continue
        for name, value in vars(item).items():
            if name[0] != '_' and name not in _SKIPPED and isinstance(value, (str, int, float, bool)):
                found.append(value)
        if isinstance(item, JsIdentifier) and model.is_reference(item):
            found.append(id(model.resolve(item)))
        stack.extend(item.children())
    return tuple(found)


@dataclass(frozen=True)
class _Seen:
    resolution: tuple
    values: tuple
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
        parent = write.parent
        value = getattr(parent, 'right', None) if getattr(parent, 'left', None) is write else None
        stores.append((parent, getattr(parent, 'operator', None), value, _content(value, model)))
    values = (
        binding.declarations,
        binding.writes,
        binding.indefinite_writes,
        binding.dynamic_refs,
        binding.stored_elsewhere,
        copied(binding.copies_made),
        copied(binding.copies_received),
        tuple(stores),
        state.names.get(binding, frozenset()),
        tuple(model.copy_stores_the_function(copy) for copy in binding.copies_received),
    )
    _, complete = model._binding_value_channels(binding)
    rebinds = model._dynamic_rebind_sites_of(binding)
    sites = (complete, model.singular_value(binding), None if rebinds is None else tuple(rebinds))
    return _Seen(resolution, values, sites, tests)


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
        if was.sites != now.sites and RecordGroup.VALUES not in groups and not sited:
            missed.append('values through the sites of the program')
        for test, holds in now.tests.items():
            if was.tests.get(test, holds) != holds and test.group not in groups:
                missed.append(F'the test {test.value}')
        if missed:
            raise UnreportedRecordChange(
                F'the records of {binding.name!r} ({binding.kind.name}) changed in {", ".join(missed)} unreported'
            )


_taken: weakref.WeakKeyDictionary[RecordState, _Taken] = weakref.WeakKeyDictionary()


def _check(state: RecordState) -> None:
    held = _taken.get(state)
    if held is not None and held.change is state.change:
        return
    now = _take(state)
    if held is not None:
        later = held.change.since()
        _compare(held, now, later)
    _taken[state] = now


def install() -> typing.Callable[[], None]:
    served: property = vars(ModelCache)['binding_records']
    serve = served.fget
    assert serve is not None

    def checked(self: ModelCache):
        records = serve(self)
        if checking[0]:
            _check(records._state)
        return records

    setattr(ModelCache, 'binding_records', property(checked, doc=served.__doc__))

    def restore() -> None:
        setattr(ModelCache, 'binding_records', served)

    return restore
