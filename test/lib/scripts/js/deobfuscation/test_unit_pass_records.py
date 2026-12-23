from __future__ import annotations

import contextlib
import gc
import inspect
import weakref

from typing import Callable
from unittest import mock

from test import TestBase, backlog, lines_executed, opportunity, skipped_without_kept_looks
from test.lib.scripts.js.analysis.test_units import A_ROOT_GIVEN_ANOTHER_HOLDER
from test.lib.scripts.js.readguard import UnitReadRefused
from test.lib.scripts.js.run import deobfuscate_source, deobfuscate_with_only
from test.lib.scripts.keptcheck import checks

from refinery.lib import scripts
from refinery.lib.scripts import Node, Transformer, _clone_node, _replace_in_parent, set_child, set_child_list, set_value
from refinery.lib.scripts import unitpass as neutral_unitpass
from refinery.lib.scripts.analysis import units as units_module
from refinery.lib.scripts.js.analysis import assembly, records, summaries
from refinery.lib.scripts.js.analysis import reach as reach_module
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.completion import reaches_script_completion
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.model import SemanticModel, strict_at
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation import deobfuscate, passrecords
from refinery.lib.scripts.js.deobfuscation.helpers import PinnedUnitTransformer, make_numeric_literal, make_string_literal
from refinery.lib.scripts.js.deobfuscation import unitpass as js_unitpass
from refinery.lib.scripts.js.deobfuscation.passrecords import JsPassRecords, PassRecordDisagrees, UnitPassRefused
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBreakStatement,
    JsCallExpression,
    JsClassDeclaration,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsNumericLiteral,
    JsParenthesizedExpression,
    JsPropertyDefinition,
    JsReturnStatement,
    JsScript,
    JsStringLiteral,
    JsVariableDeclaration,
    JsVariableDeclarator,
    value_is_discarded,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.modelcache import ModelCacheBase
from refinery.lib.scripts.pipeline import PipelineObserver
from refinery.lib.scripts.unitpass import Reach

_LOOKS: list[str] = []

_THREE_FUNCTIONS = 'function f() { return 1; } function g() { return 2; } function h() { return 3; }'

_A_JUMP_PAST_THE_STORE_OF_X_IN_F = (
    'var x; function f() { b: { a: { break b; } x = 1; } return x; }'
    " function g() { return 'later'; } function u() { return 5; } console.log(f(), g(), u());"
)

_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING = (
    'function tamper(f) { [].constructor.prototype[k()] = f; }'
    " function waits() { return 'later'; }"
    ' function plain() { return 1; }'
    ' console.log(waits(), plain());'
)


def _parsed(source: str) -> JsScript:
    return JsParser(inspect.cleandoc(source)).parse()


def _printed(ast: Node) -> str:
    return ' '.join(JsSynthesizer().convert(ast).split())


def _driven(ast: JsScript, *transformers: type[Transformer], options: DeobfuscationOptions | None = None) -> JsScript:
    return deobfuscate_with_only(ast, *transformers, options=options)


def _looks_of(ast: JsScript, *transformers: type[Transformer], options: DeobfuscationOptions | None = None) -> list[str]:
    _LOOKS.clear()
    with checks(on=False):
        _driven(ast, *transformers, options=options)
    return list(_LOOKS)


def _named(root: Node, name: str) -> JsFunctionDeclaration:
    return next(node for node in root.walk() if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name)


def _declares(statement: Node, name: str) -> bool:
    return isinstance(statement, JsFunctionDeclaration) and statement.id is not None and statement.id.name == name


def _name(unit: Node) -> str:
    if isinstance(unit, JsFunctionDeclaration) and unit.id is not None:
        return unit.id.name
    if unit.parent is None:
        return 'program'
    return type(unit).__name__


def _literal_in(root: Node, name: str) -> JsNumericLiteral:
    return next(node for node in _named(root, name).walk() if isinstance(node, JsNumericLiteral))


def _models(transformer: Transformer, node: Node) -> ModelCache:
    root = scripts.tree_root(node)
    assert isinstance(root, JsScript)
    return model_cache(transformer, root)


def _string_returned(node: JsReturnStatement, value: str) -> bool:
    argument = node.argument
    return isinstance(argument, JsStringLiteral) and argument.value == value


def _now() -> JsReturnStatement:
    return JsReturnStatement(argument=make_string_literal('now'))


def _number(value: float) -> JsNumericLiteral:
    literal = make_numeric_literal(value)
    assert literal is not None
    return literal


class _Recording(UnitTransformer):

    def look(self, program: Node, unit: Node) -> None:
        _LOOKS.append(_name(unit))
        super().look(program, unit)


class _LookingAtEveryUnit(_Recording):
    pass


class _ReadingNestedUnits(_Recording):
    reach = Reach.NESTED


class _ReadingUnitsAround(_Recording):
    reach = Reach.AROUND


class _ReadingNestedUnitsDownToFunctions(_Recording):
    reach = Reach.NESTED
    nested_stops = FUNCTION_NODES


class _ReadingAroundTheReadsOfX(_ReadingNestedUnitsDownToFunctions):
    asks = True

    def visit_JsVariableDeclarator(self, node: JsVariableDeclarator):
        if isinstance(node.id, JsIdentifier) and node.id.name == 'x':
            model = _models(self, node).model
            binding = model.binding_of(node.id)
            assert binding is not None
            model.reading_around_the_reads_of(binding, lambda read: read.parent)
        return self.generic_visit(node)


class _ReadingTheValuesOfItsNames(_Recording):
    asks = True
    kinds = frozenset({ReadKind.VALUES})


class _AskingInFWhetherCounterIsRead(_Recording):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'f':
            model = _models(self, node).model
            if (binding := model.lookup('counter', model.root_scope)) is not None:
                binding.is_read
        return self.generic_visit(node)


class _FoldingWhereWritesAreFollowed(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'later') and _models(self, node).effects.builtin_writes_followed():
            return _now()
        return None


class _AskingWhetherWritesAreFollowedOutsideItsLooks(_Recording):
    asks = True

    def run(self, program: Node) -> None:
        self._followed = _models(self, program).effects.builtin_writes_followed()
        self.sweep(program)

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'later') and self._followed:
            return _now()
        return None


class _FoldsOnTheSettledTree(Transformer):

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if not isinstance(argument, JsStringLiteral) or not str(argument.value).startswith('later'):
            return None
        records = _models(self, node).records
        version = scripts.tree_version(scripts.tree_root(node))
        if not records.settled(version):
            records.defer(version)
            return None
        if argument.value == 'later-keep':
            return None
        return _now()


class _FoldingOnTheSettledTree(_FoldsOnTheSettledTree, _Recording):
    asks = True


class _FoldingOnTheSettledTreeInOneWalk(_FoldsOnTheSettledTree, Transformer):
    pass


class _DroppingTheTamper(Transformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        body = node.body
        if node.id is not None and node.id.name == 'tamper' and body is not None and body.body:
            set_child_list(body, 'body', [])
            self.mark_changed()
        return None


class _DroppingTheTamperOnceAFoldIsMade(_DroppingTheTamper):

    def visit_JsScript(self, node: JsScript):
        if "'now'" in _printed(node):
            self.generic_visit(node)
        return None


class _FoldingOnePlusOne(Transformer):

    def visit_JsBinaryExpression(self, node: JsBinaryExpression):
        left, right = node.left, node.right
        if node.operator == '+' and isinstance(left, JsNumericLiteral) and isinstance(right, JsNumericLiteral):
            return _number(left.value + right.value)
        return None


class _RaisingTwoToTwenty(Transformer):

    def visit_JsNumericLiteral(self, node: JsNumericLiteral):
        if node.value == 2:
            set_value(node, 'value', 20.0)
            self.mark_changed()
        return None


class _CountingDown(_Recording):

    sweeps: list[list[str]] = []

    def run(self, program: Node) -> None:
        while True:
            before = len(_LOOKS)
            self.changed, changed = False, self.changed
            self.sweep(program)
            _CountingDown.sweeps.append(_LOOKS[before:])
            swept = self.changed
            self.changed = changed or swept
            if not swept:
                break

    def visit_JsNumericLiteral(self, node: JsNumericLiteral):
        if node.value > 0:
            return _number(node.value - 1)
        return None


class _HoldingItsModelsAcrossItsSweeps(_Recording):

    def run(self, program: Node) -> None:
        with _models(self, program).pinned():
            self.sweep(program)
            self.sweep(program)


class _LookingAtGInEverySweep(_Recording):

    def run(self, program: Node) -> None:
        for unit in self.due(program):
            with self.looking(unit):
                pass
        with self.looking(_named(program, 'g')):
            pass


class _SayingItAsksNothingAndAsking(_Recording):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        model = _models(self, node).model
        if (binding := model.lookup('counter', model.root_scope)) is not None:
            binding.is_read
        return self.generic_visit(node)


class _TakingKeptAnswers(_Recording):
    asks = True

    def _answer(self, root: Node, name: str) -> bool:
        models = _models(self, root)

        def unread(notes: object = None) -> bool:
            model = models.model
            binding = model.lookup(name, model.root_scope)
            return binding is not None and not binding.is_read

        return models.answers_beside('_model', 'taken by the looks').answer(name, unread)

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if isinstance(argument, JsStringLiteral) and self._answer(node, str(argument.value)):
            return JsReturnStatement(argument=_number(0))
        return None


class _TakingFromAStoreEveryTakerShares(_TakingKeptAnswers):

    def _answer(self, root: Node, name: str) -> bool:
        models = _models(self, root)
        answers = models.beside('_model', 'taken by every taker', dict)
        if name not in answers:
            model = models.model
            binding = model.lookup(name, model.root_scope)
            answers[name] = binding is not None and not binding.is_read
        return answers[name]


class _Failure(Exception):
    pass


class _RaisingOnItsFirstRun(_Recording):

    raised: list[None] = []

    def run(self, program: Node) -> None:
        self.sweep(program)
        if not _RaisingOnItsFirstRun.raised:
            _RaisingOnItsFirstRun.raised.append(None)
            raise _Failure


class _ReadingTheModel(Transformer):

    def visit_JsScript(self, node: JsScript):
        _models(self, node).model
        return None


class _RecordingTheWholeProgram(Transformer):

    def visit_JsScript(self, node: JsScript):
        _LOOKS.append('the whole program')
        return None


class _FoldingAtEveryReturnWhereWritesAreFollowed(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        followed = _models(self, node).effects.builtin_writes_followed()
        if _string_returned(node, 'later') and followed:
            return _now()
        return None


def _deferring_or_counting_up_under_a_pin(transformer: Transformer, node: JsReturnStatement) -> JsReturnStatement | None:
    models = _models(transformer, node)
    argument = node.argument
    if _string_returned(node, 'later'):
        version = scripts.tree_version(scripts.tree_root(node))
        if models.records.settled(version):
            return _now()
        models.records.defer(version)
        return None
    if isinstance(argument, JsNumericLiteral) and argument.value == 2:
        models.model
        with models.pinned():
            if _replace_in_parent(argument, _number(3)):
                transformer.mark_changed()
            models.model
    return None


class _DeferringOrCountingUpUnderAPin(_Recording):
    asks = True
    self_converging = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        return _deferring_or_counting_up_under_a_pin(self, node)


class _DeferringOrCountingUpUnderAPinInOneWalk(Transformer):
    self_converging = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        return _deferring_or_counting_up_under_a_pin(self, node)


class _AskingInEveryFunctionAndRemovingGone(_Recording):
    asks = True
    self_converging = True
    reach = Reach.NESTED

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        model = _models(self, node).model
        if (binding := model.lookup('counter', model.root_scope)) is not None:
            binding.is_read
        return self.generic_visit(node)

    def look_at_program(self, program: Node) -> None:
        assert isinstance(program, JsScript)
        kept = [statement for statement in program.body if not _declares(statement, 'gone')]
        if len(kept) != len(program.body):
            set_child_list(program, 'body', kept)
            self.mark_changed()


class _ReadingNestedUnitsAndUnitsAround(_Recording):
    reach = Reach.NESTED | Reach.AROUND


class _FoldingANameThatHoldsString(_Recording):
    asks = True
    kinds = frozenset({ReadKind.NAMES})

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if not isinstance(argument, JsIdentifier):
            return None
        models = _models(self, node)
        binding = models.model.resolve(argument)
        if binding is None or models.binding_records.names_of(binding) != {'String'}:
            return None
        return JsReturnStatement(argument=JsIdentifier(name='String'))


class _VisitingAProgramParsedApart(_Recording):

    visited: list[str] = []

    def visit_JsIdentifier(self, node: JsIdentifier):
        _VisitingAProgramParsedApart.visited.append(node.name)
        return None

    def visit_JsExpressionStatement(self, node: JsExpressionStatement):
        if isinstance(node.expression, JsIdentifier) and node.expression.name == 'trigger':
            self.visit(_parsed('snippet;'))
        return self.generic_visit(node)


class _AddingAFunctionThenRenamingX(_Recording):
    self_converging = True

    def run(self, program: Node) -> None:
        assert isinstance(program, JsScript)
        if not any(_declares(statement, 'added') for statement in program.body):
            set_child_list(program, 'body', [_parsed('function added() { return x; }').body[0], *program.body])
            self.mark_changed()
        self.sweep(program)

    def visit_JsIdentifier(self, node: JsIdentifier):
        if node.name == 'x':
            set_value(node, 'name', 'z')
            self.mark_changed()
        return None


class _RemovingFBeforeItsSweep(_Recording):

    def run(self, program: Node) -> None:
        assert isinstance(program, JsScript)
        kept = [statement for statement in program.body if not _declares(statement, 'f')]
        if len(kept) != len(program.body):
            set_child_list(program, 'body', kept)
            self.mark_changed()
        self.sweep(program)


_MARKER: list[Node] = []


def _calls(statement: Node, name: str) -> bool:
    return (
        isinstance(statement, JsExpressionStatement)
        and isinstance(call := statement.expression, JsCallExpression)
        and isinstance(callee := call.callee, JsIdentifier)
        and callee.name == name
    )


class _AskingInGWhetherTheMarkerStandsWhereTheLookAtItReplacesIt(_Recording):
    asks = True
    _stands = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        marker = _MARKER[0]
        model = _models(self, node).model
        self._stands = scripts.is_attached(marker) and model.reading_the_code_of(marker, lambda: _calls(marker, 'marker'))
        return self.generic_visit(node)

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if not self._stands and isinstance(argument, JsIdentifier) and argument.name == 'flag':
            return JsReturnStatement(argument=_number(1))
        return None

    def visit_JsExpressionStatement(self, node: JsExpressionStatement):
        if node is _MARKER[0]:
            return _parsed('other();').body[0]
        return None


class _FoldingInGWhereFIsStrict(_Recording):
    asks = True

    def run(self, program: Node) -> None:
        body = _named(program, 'f').body
        self._strict = body is not None and strict_at(body.body[-1])
        self.sweep(program)

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if self._strict and isinstance(argument, JsIdentifier) and argument.name == 'flag':
            return JsReturnStatement(argument=_number(1))
        return None


class _MakingAFunctionThatWaits(_Recording):
    asks = True

    def run(self, program: Node) -> None:
        while True:
            self.changed, changed = False, self.changed
            self.sweep(program)
            swept = self.changed
            self.changed = changed or swept
            if not swept:
                break

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'make'):
            made = _parsed("(function () { return 'wait'; });").body[0]
            assert isinstance(made, JsExpressionStatement)
            return JsReturnStatement(argument=made.expression)
        if _string_returned(node, 'wait'):
            records = _models(self, node).records
            version = scripts.tree_version(scripts.tree_root(node))
            if not records.settled(version):
                records.defer(version)
        return None


class _RaisingInPlainOnceTheSumIsFolded(_Recording):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'plain' and 'var x = 2' in _printed(scripts.tree_root(node)):
            raise _Failure
        return self.generic_visit(node)


class _FoldingWhereArrayIsUnwritten(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'later') and _models(self, node).effects.trusted_intrinsic_name('Array'):
            return _now()
        return None


class _FoldingWhereTheBuiltInsArePristine(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'later') and _models(self, node).effects.intrinsics_pristine:
            return _now()
        return None


class _MarkingWhereTheCallOfHIsPure(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        call = node.argument
        if not isinstance(call, JsCallExpression) or not isinstance(call.callee, JsIdentifier) or call.callee.name != 'h':
            return None
        if not _models(self, node).effects.is_pure_call(call):
            return None
        return JsReturnStatement(argument=make_string_literal('pure'))


class _FoldingWhereNoFunctionWritesCounter(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        counter = models.model.lookup('counter', models.model.root_scope)
        if counter is None or models.effects.some_function_can_mutate(counter):
            return None
        return _now()


class _FoldingWhereEveryReadOfCounterIsDeleted(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        counter = models.model.lookup('counter', models.model.root_scope)
        if counter is None or not models.binding_records.holds(counter, records.ReferenceTest.ONLY_DELETED):
            return None
        return _now()


class _FoldingWhereNoWriterOfCounterEscapes(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        counter = models.model.lookup('counter', models.model.root_scope)
        if counter is None or models.effects.mutators_escape(counter):
            return None
        return _now()


class _FoldingHeldWhereTheNameArrayIsUnwritten(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'held'):
            return None
        if _models(self, node).effects.intrinsic_name_unwritten(JsIdentifier(name='Array')) is None:
            return None
        return JsReturnStatement(argument=make_string_literal('free'))


class _FoldingWhereXIsDeadOnEntryToF(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        x = models.model.lookup('x', models.model.root_scope)
        if x is None or not models.liveness.is_dead_on_entry(x, _named(models.root, 'f')):
            return None
        return _now()


class _FoldingWhereXIsDeadOnEntryToFHoldingLivenessAcrossTheSweep(_FoldingWhereXIsDeadOnEntryToF):

    def sweep(self, program: Node) -> None:
        epoch = scripts.tree_version(program)
        due = self.due(program)
        models = _models(self, program)
        with models.pinned():
            models.warm('_liveness')
            for unit in due:
                if scripts.tree_version(program) != epoch and not scripts.attached_since(unit, epoch):
                    continue
                with self.looking(unit):
                    self.look(program, unit)


class _FoldingWhereTheGraphsPlaceTheFirstStoreInF(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        store = next(item for item in _named(models.root, 'f').walk() if isinstance(item, JsAssignmentExpression))
        if models.control_flow.node_of(store) is None:
            return None
        return _now()


def _statement_before(node: JsReturnStatement) -> Node:
    body = node.parent
    assert body is not None and isinstance(statements := getattr(body, 'body', None), list)
    statement = statements[statements.index(node) - 1]
    assert isinstance(statement, JsExpressionStatement) and statement.expression is not None
    return statement.expression


class _FoldingWhereTheValueOfXIsStoredBeforeItIsRead(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        x = models.model.lookup('x', models.model.root_scope)
        value = None if x is None else models.model.singular_value(x)
        if value is None or not models.dominance.runs_before(value, _statement_before(node)):
            return None
        return _now()


def _initializer_of_the_first_statement(node: JsReturnStatement) -> Node:
    body = node.parent
    assert body is not None and isinstance(statements := getattr(body, 'body', None), list)
    declaration = statements[0]
    assert isinstance(declaration, JsVariableDeclaration) and declaration.declarations[0].init is not None
    return declaration.declarations[0].init


class _FoldingWhereTheReadBeforeTheReturnIsEstablished(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        read = _statement_before(node)
        assert isinstance(read, JsIdentifier)
        if not _models(self, node).read_established(read):
            return None
        return _now()


class _FoldingWhereTheValueOfXReachesItsLastReadUnchanged(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        x = models.model.lookup('x', models.model.root_scope)
        if x is None or not models.reaching.value_preserved(x, _initializer_of_the_first_statement(node), _statement_before(node)):
            return None
        return _now()


class _FoldingWhereNoOtherCodeChangesXInF(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later') and not _string_returned(node, 'asks'):
            return None
        model = _models(self, node).model
        x = model.lookup('x', model.root_scope)
        f = model.lookup('f', model.root_scope)
        function = None if f is None else model.singular_value(f)
        if x is None or function is None or _models(self, node).reaching.foreign_kills(x, function) != []:
            return None
        return _now() if _string_returned(node, 'later') else None


def _function_returning(node: JsReturnStatement) -> Node:
    body = node.parent
    assert body is not None and body.parent is not None
    return body.parent


class _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        tampering = _models(self, node).tampering
        if not tampering.every_invocation_discards_the_value(_function_returning(node), value_is_discarded):
            return None
        return _now()


class _FoldingInFWhereXIsDead(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        x = models.model.lookup('x', models.model.root_scope)
        if x is None or not x.is_dead:
            return None
        return _now()


class _FoldingInFWhereAHoldsAContainerNoCodeChanges(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        a = models.model.lookup('a', models.model.root_scope)
        if a is None or not models.effects.binding_is_immutable_container(a):
            return None
        return _now()


class _FoldingInFWhereHIsLeftInPlace(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        models = _models(self, node)
        if not models.effects.function_object_untouched(_named(models.model.root, 'h')):
            return None
        return _now()


class _FoldingInAFunctionHeldInANamedK(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        function = _function_returning(node)
        names = _models(self, node).model.function_names(function)
        if names is None or names.own.name != 'k':
            return None
        return _now()


class _FoldingInFWhereTheProgramRunsNoCodeItDoesNotHold(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later'):
            return None
        if _models(self, node).effects.may_run_code_it_does_not_hold():
            return None
        return _now()


class _FoldingInFWhereItsReturnGivesTheScriptItsValue(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        root = scripts.tree_root(node)
        if not _string_returned(node, 'later') or not isinstance(root, JsScript) or not reaches_script_completion(node, root):
            return None
        return _now()


class _FoldingInFWhereADirectEvalMayHaveDeclaredTheNameItReturns(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if not isinstance(argument, JsIdentifier) or not _models(self, node).model.free_name_reachable_by_direct_eval(argument):
            return None
        return _now()


class _FoldingInFWhereItsCodeIsStrict(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later') or not strict_at(node):
            return None
        return _now()


class _FoldingWhereTheBuiltInsAreIntactAtItsReturn(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later') or not _models(self, node).builtins_intact_at(node):
            return None
        return _now()


class _AskingWhetherTheBuiltInsAreIntactAtItsReturnAndFoldingInU(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'later'):
            _models(self, node).builtins_intact_at(node)
        elif _string_returned(node, 'fold-me'):
            return _now()
        return None


class _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if not _string_returned(node, 'later') or _models(self, node).builtins_intact_at(node):
            return None
        return _now()


class _AskingWhetherEachReturnRunsAtMostOnce(Transformer):

    def visit_JsScript(self, node: JsScript):
        cache = _models(self, node)
        for item in node.walk():
            if isinstance(item, JsReturnStatement):
                cache.tampering.at_most_once(item)
        return None


class _AskingTheSitesInFWhetherArrayIsWrittenInGAndFoldingInU(_Recording):
    asks = True

    def run(self, program: Node) -> None:
        while True:
            self.changed, changed = False, self.changed
            self.sweep(program)
            swept = self.changed
            self.changed = changed or swept
            if not swept:
                break

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'later'):
            _models(self, node).builtins_intact_at(node)
        elif _string_returned(node, 'held'):
            _models(self, node).effects.intrinsic_name_unwritten(JsIdentifier(name='Array'))
        elif _string_returned(node, 'fold-me'):
            return JsReturnStatement(argument=make_string_literal('folded'))
        return None


def _assuming():
    return mock.patch.object(ModelCache, 'assuming', new=property(lambda self: True))


_A_HAND_OVER_IN_E_BEFORE_F = (
    'function e() { k(globalThis); } function k(x) { return 0; } function f() { return "later"; }'
    ' function u() { return 5; } e(); console.log(f(), u());'
)

_A_HAND_OVER_IN_E_BEFORE_F_AND_A_FOLD_IN_U = (
    'function e() { k(globalThis); } function k(x) { return 0; } function f() { return "later"; }'
    ' function u() { return "fold-me"; } e(); console.log(f(), u());'
)

_TWO_HAND_OVERS_IN_E_AND_F_CALLED_TWICE = (
    'function e() { k(globalThis); k(globalThis); return 1; } function k(x) { return 0; } function f() { return "later"; }'
    ' function u() { return 5; } e(); console.log(f(), f(), u());'
)

_A_WITH_STATEMENT_IN_E = (
    'function e() { with (o) { k(); } } function f() { return "later"; } function u() { return 5; }'
    ' e(); console.log(f(), u());'
)

_NO_SITE_AND_U_CALLED_BEFORE_F = (
    'function k(x) { return 0; } function u() { return 5; } function f() { return "later"; } u(); console.log(f());'
)

_A_HAND_OVER_AFTER_A_FUNCTION_RUN_WHERE_IT_IS_WRITTEN = (
    'var a = 1; function k(x) { return 0; } function u() { return 5; }'
    ' console.log((function () { return "later"; })(), u()); k(globalThis);'
)

_A_FUNCTION_INSIDE_O = (
    "function o() { function f() { return 'later'; } return f(); } function u() { return 5; }"
    ' console.log(o(), u());'
)

_A_DIRECT_EVAL_IN_E_AND_A_FREE_NAME_RETURNED_BY_F = (
    'function e(s) { eval(s); } function f() { return undefined; } function u() { return 5; }'
    ' console.log(e, f(), u());'
)

_X_READ_BY_G = (
    "var x = 1; function f() { return 'later'; } function g() { return x; } function u() { return 5; }"
    ' console.log(f(), g, u());'
)

_A_WRITTEN_BY_G = (
    "var a = [1]; function f() { return 'later'; } function g() { a[0] = 2; } function u() { return 5; }"
    ' console.log(f(), g, u());'
)

_H_HELD_IN_K_TOUCHED_BY_T_AND_STORED_BY_W = (
    "function h() { return 1; } var k = h; function f() { k(); return 'later'; } function t() { k.x = 1; }"
    ' function w() { k = 2; } function u() { return 5; } console.log(f(), t, w, u());'
)

_A_FUNCTION_HELD_IN_H_INSIDE_O = (
    "function o() { var h = function () { return 'later'; }; return h(); } function u() { return 5; }"
    ' console.log(o(), u());'
)

_A_CALL_OF_A_GLOBAL_NOTHING_DEFINES = (
    "function f() { return 'later'; } function u() { return 5; } mystery(); console.log(f(), u());"
)


_G_RETURNED_BY_F = (
    "function g() { return 'later'; } function f() { return g(); } function u() { return 5; }"
    ' console.log(f(), u());'
)

_A_LET_DECLARED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F = (
    "console.log(g()); let x = 1; function f() { x; return 'later'; } function g() { return f(); }"
    ' function u() { return 5; } console.log(u());'
)

_X_WRITTEN_BY_H_WHICH_F_CALLS = (
    "var x = 1; function h() { x = 2; } function f() { var y = x; h(); x; return 'later'; }"
    ' function u() { return 5; } console.log(f(), u());'
)

_X_WRITTEN_THROUGH_H_WHICH_F_AND_K_ASK_ABOUT = (
    "var x = 1; function w() { x = 2; } function h() { w(); } function f() { x = 3; h(); return 'asks'; }"
    " function k() { return 'later'; } function u() { return 5; } console.log(f(), k(), u(), x);"
)

_V_WRITTEN_AFTER_THE_CALL_OF_F = (
    "function f() { v; return 'later'; } f(); v = 1; function u() { return 5; } console.log(u());"
)

_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F = (
    "console.log(g()); var x = 1; function f() { x; return 'later'; } function g() { return f(); }"
    ' function u() { return 5; } console.log(u());'
)

_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F_AND_K = (
    "console.log(g()); var x = 1; function f() { x; return 'later'; } function k() { x; return 'later'; }"
    ' function g() { return f() + k(); } function u() { return 5; } console.log(u());'
)

_X_STORED_AFTER_THE_CALL_OF_A_METHOD_READING_IT = (
    "var o = {}; o.m = function () { x; return 'later'; }; function g() { return o.m(); }"
    ' console.log(g()); var x = 1; function u() { return 5; } console.log(u());'
)

_UNRELATED = ' var unrelated = 3;'


def _calls_mystery(statement: Node) -> bool:
    return isinstance(statement, JsExpressionStatement) and 'mystery' in _printed(statement)


def _after_an_edit_in_u(source: str, pass_type: type[Transformer]) -> JsScript:
    ast = _parsed(source)
    _looks_of(ast, pass_type)
    set_value(_literal_in(ast, 'u'), 'value', 6.0)
    _looks_of(ast, pass_type)
    return ast


def _unrelated_changed(ast: JsScript) -> None:
    statement = ast.body[-1]
    assert isinstance(statement, JsVariableDeclaration) and statement.declarations[0].init is not None
    set_value(statement.declarations[0].init, 'value', 4.0)


def _body_replaced_by(ast: JsScript, name: str, source: str) -> None:
    body = _named(ast, name).body
    assert body is not None
    set_child_list(body, 'body', list(_parsed(source).body))


def _swapped_at_the_top(ast: JsScript, first: int, second: int) -> None:
    body = list(ast.body)
    body[first], body[second] = body[second], body[first]
    set_child_list(ast, 'body', body)


class _EmptyingGOnceAFoldIsMade(Transformer):

    def visit_JsScript(self, node: JsScript):
        body = _named(node, 'g').body
        if '\'now\'' in _printed(node) and body is not None and body.body:
            set_child_list(body, 'body', [])
            self.mark_changed()
        return None


class _MarkingWhereACallIsPure(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        call = node.argument
        if not isinstance(call, JsCallExpression) or not _models(self, node).effects.is_pure_call(call):
            return None
        return JsReturnStatement(argument=make_string_literal('pure'))


class _AskingOnceWhetherTheNameArrayIsUnwritten(_Recording):
    asks = True

    asked: list[None] = []

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'held') and not _AskingOnceWhetherTheNameArrayIsUnwritten.asked:
            _AskingOnceWhetherTheNameArrayIsUnwritten.asked.append(None)
            _models(self, node).effects.intrinsic_name_unwritten(JsIdentifier(name='Array'))
        return None


class _WritingOnMathOnceAFoldIsMade(Transformer):

    written: list[None] = []

    def visit_JsScript(self, node: JsScript):
        if '\'now\'' in _printed(node) and not _WritingOnMathOnceAFoldIsMade.written:
            _WritingOnMathOnceAFoldIsMade.written.append(None)
            set_child_list(node, 'body', [*node.body, _parsed('Math.added = 1;').body[0]])
            self.mark_changed()
        return None


class _DroppingTheWriteOnMath(Transformer):

    def visit_JsScript(self, node: JsScript):
        kept = [statement for statement in node.body if 'Math.added' not in _printed(statement)]
        if len(kept) != len(node.body):
            set_child_list(node, 'body', kept)
            self.mark_changed()
        return None


class _CountingDownAndFoldingTheFlagWhereAOneIsReturned(_Recording):

    def run(self, program: Node) -> None:
        while True:
            self.changed, changed = False, self.changed
            self.sweep(program)
            swept = self.changed
            self.changed = changed or swept
            if not swept:
                break

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if isinstance(argument, JsNumericLiteral) and argument.value in (1, 2):
            return JsReturnStatement(argument=_number(argument.value - 1))
        if isinstance(argument, JsIdentifier) and argument.name == 'flag':
            if 'return 1' in _printed(scripts.tree_root(node)):
                return JsReturnStatement(argument=make_string_literal('folded'))
        return None


class _AskingForTheEffectModel(Transformer):

    def visit_JsScript(self, node: JsScript):
        _models(self, node).effects
        return None


def _emptied(ast: JsScript, name: str) -> None:
    body = _named(ast, name).body
    assert body is not None
    set_child_list(body, 'body', [])


def _emptied_after_one_call(source: str, name: str, pass_type: type[Transformer]) -> JsScript:
    ast = _parsed(source)
    _looks_of(ast, pass_type)
    body = _named(ast, name).body
    assert body is not None
    set_child_list(body, 'body', [])
    _looks_of(ast, pass_type)
    return ast


def _emptied_after_two_calls(source: str, name: str, pass_type: type[Transformer]) -> JsScript:
    ast = _parsed(source)
    _looks_of(ast, pass_type)
    set_value(_literal_in(ast, 'u'), 'value', 6.0)
    _looks_of(ast, pass_type)
    _emptied(ast, name)
    _looks_of(ast, pass_type)
    return ast


class _AskingTheModelsAroundEveryPass(PipelineObserver):

    def before(self, group: str, transformer: type[Transformer], ast: Node) -> None:
        assert isinstance(ast, JsScript)
        strict_at(ast.body[0])
        ModelCache(ast).model.has_reflection_surface()

    def fork(self) -> PipelineObserver:
        return self


_VISITS: list[str] = []

_FUNCTIONS: dict[str, JsFunctionDeclaration] = {}

_CALLERS_OF_F = 'var x; function f() { return 1; } function g() { return f(); } function h() { return f(); } use(x);'

_CALLERS_OF_F_BEFORE_IT = 'var x; function g() { return f(); } function h() { return f(); } function f() { return 1; } use(x);'

_A_READER_AROUND_F = 'var x; function w() { function f() { return 1; } return f(); } use(w); use(x);'

_A_WALK_THROUGH_B = 'function a() { use(1); function b() { function n() { use(2); } use(n); } use(b); use(3); } use(a);'


def _parsed_with_its_functions(source: str) -> JsScript:
    ast = _parsed(source)
    _FUNCTIONS.clear()
    _FUNCTIONS.update((node.id.name, node) for node in ast.walk() if isinstance(node, JsFunctionDeclaration) and node.id is not None)
    return ast


def _without_the_use_of_x(ast: JsScript) -> None:
    set_child_list(ast, 'body', [statement for statement in ast.body if 'use(x)' not in _printed(statement)])


def _x_is_read_in(model: SemanticModel) -> bool:
    binding = model.lookup('x', model.root_scope)
    return binding is not None and binding.is_read


def _statement_replaced(ast: JsScript, name: str, old: str, new: str) -> None:
    body = _named(ast, name).body
    assert body is not None
    set_child_list(body, 'body', [_parsed(new).body[0] if _printed(statement) == old else statement for statement in body.body])


def _own_literal(function: JsFunctionDeclaration, value: float) -> JsNumericLiteral | None:
    body = function.body
    assert body is not None
    for statement in body.body:
        if isinstance(statement, JsFunctionDeclaration):
            continue
        for node in statement.walk():
            if isinstance(node, JsNumericLiteral) and node.value == value:
                return node
    return None


def _folded(transformer: Transformer, function: JsFunctionDeclaration, old: float, new: float) -> bool:
    literal = _own_literal(function, old)
    if literal is None or not _replace_in_parent(literal, _number(new)):
        return False
    transformer.mark_changed()
    return True


def _calls_with(statement: Node, call: str) -> bool:
    return isinstance(statement, JsExpressionStatement) and _printed(statement) == call


def _use_of_x_dropped(transformer: Transformer, function: JsFunctionDeclaration) -> bool:
    body = function.body
    assert body is not None
    kept = [statement for statement in body.body if not _calls_with(statement, 'use(x);')]
    if len(kept) == len(body.body):
        return False
    set_child_list(body, 'body', kept)
    transformer.mark_changed()
    return True


def _uses_ten(function: JsFunctionDeclaration) -> bool:
    body = function.body
    assert body is not None
    return any(_calls_with(statement, 'use(10);') for statement in body.body)


def _nested_function(function: JsFunctionDeclaration) -> JsFunctionDeclaration:
    body = function.body
    assert body is not None
    return next(statement for statement in body.body if isinstance(statement, JsFunctionDeclaration))


def _field_of_the_class_in(function: JsFunctionDeclaration) -> JsPropertyDefinition:
    body = function.body
    assert body is not None
    declaration = body.body[0]
    assert isinstance(declaration, JsClassDeclaration) and declaration.body is not None
    field = declaration.body.body[0]
    assert isinstance(field, JsPropertyDefinition)
    return field


def _the_one_in_the_key_of(field: JsPropertyDefinition) -> JsNumericLiteral | None:
    key = field.key
    assert key is not None
    return next((node for node in key.walk() if isinstance(node, JsNumericLiteral) and node.value == 1), None)


def _holds_six(field: JsPropertyDefinition) -> bool:
    value = field.value
    return isinstance(value, JsNumericLiteral) and value.value == 6


def _number_in_the_key_of_the_field_in(function: JsFunctionDeclaration) -> float:
    key = _field_of_the_class_in(function).key
    assert key is not None
    return next(node.value for node in key.walk() if isinstance(node, JsNumericLiteral))


def _disagreement_with_a_run_sparing_none(ast: JsScript, *transformers: type[Transformer]) -> str | None:
    try:
        with checks():
            _driven(ast, *transformers)
    except PassRecordDisagrees as disagreement:
        return str(disagreement)
    return None


class _ReadingTheCodeOfF(_Recording):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None:
            model = _models(self, node).model
            if node.id.name == 'f':
                self._decide_in_f(node, _x_is_read_in(model))
            else:
                f = _FUNCTIONS['f']
                model.reading_the_code_of(f, lambda: f.body)
        return self.generic_visit(node)

    def _decide_in_f(self, f: JsFunctionDeclaration, read: bool) -> None:
        pass


class _HoldingItsModelsAndReadingTheCodeOfF(PinnedUnitTransformer):
    asks = True

    def look(self, program: Node, unit: Node) -> None:
        _LOOKS.append(_name(unit))
        super().look(program, unit)

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None:
            model = self.held_models().model
            if node.id.name == 'f':
                _x_is_read_in(model)
            else:
                f = _FUNCTIONS['f']
                model.reading_the_code_of(f, lambda: f.body)
        return self.generic_visit(node)


class _ChangingFOnceXIsUnread(_ReadingTheCodeOfF):

    def _decide_in_f(self, f: JsFunctionDeclaration, read: bool) -> None:
        if not read:
            _folded(self, f, 1, 2)


class _ReadingTheCodeOfFInOneWalk(_ReadingTheCodeOfF):
    walks = True


class _RecordingTheCallsInOneWalk(UnitTransformer):
    walks = True

    def visit_JsExpressionStatement(self, node: JsExpressionStatement):
        _VISITS.append(_printed(node))
        return self.generic_visit(node)


class _AskingWhichNodeHoldsItsFunction(_Recording):

    def visit_JsFunctionExpression(self, node: JsFunctionExpression):
        if node is self._unit:
            node.parent
        return self.generic_visit(node)


class _TakingOffTheParenthesesAroundGOnceEChangesAndFoldingInGOnceTheyAreGone(PinnedUnitTransformer):
    asks = True

    def renews_after_edits(self) -> bool:
        return False

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None and node.id.name == 'd':
            model = self.held_models().model
            model.reading_the_code_of(_FUNCTIONS['e'], lambda: None)
        return self.generic_visit(node)

    def visit_JsVariableDeclaration(self, node: JsVariableDeclaration):
        if node is self._unit:
            model = self.held_models().model
            e = _FUNCTIONS['e']
            parentheses = node.declarations[0].init
            if (
                model.reading_the_code_of(e, lambda: _uses_ten(e))
                and isinstance(parentheses, JsParenthesizedExpression)
                and parentheses.expression is not None
            ):
                _replace_in_parent(parentheses, parentheses.expression)
                self.mark_changed()
        return self.generic_visit(node)

    def visit_JsFunctionExpression(self, node: JsFunctionExpression):
        if node is self._unit:
            model = self.held_models().model
            model.reading_the_code_of(_FUNCTIONS['d'], lambda: None)
            literal = next((item for item in node.walk() if isinstance(item, JsNumericLiteral) and item.value == 1), None)
            if not isinstance(node.parent, JsParenthesizedExpression) and literal is not None:
                _replace_in_parent(literal, _number(2))
                self.mark_changed()
        return self.generic_visit(node)


class _RenewingAtTheLookAfterAnEditAndFoldingInRWhereXIsUnread(PinnedUnitTransformer):
    walks = False
    asks = True

    def __init__(self):
        super().__init__()
        self._edited = False

    def _forget_edits(self) -> None:
        self._edited = False

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None:
            if self._edited:
                self.renew_models()
            model = self.held_models().model
            if node.id.name == 'q':
                e = _FUNCTIONS['e']
                if model.reading_the_code_of(e, lambda: _uses_ten(e)):
                    self._edited = _use_of_x_dropped(self, node) or self._edited
            elif node.id.name == 'd':
                model.reading_the_code_of(_FUNCTIONS['e'], lambda: None)
            elif node.id.name == 'r':
                model.reading_the_code_of(_FUNCTIONS['d'], lambda: None)
                if not _x_is_read_in(model):
                    self._edited = _folded(self, node, 5, 50) or self._edited
        return self.generic_visit(node)


class _RenamingGOnceItReturnsTwoAndFoldingInROnceTheFunctionInXIsNamedH(PinnedUnitTransformer):
    asks = True

    def renews_after_edits(self) -> bool:
        return False

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None:
            model = self.held_models().model
            if node.id.name == 'g' and _own_literal(node, 2) is not None:
                set_value(node.id, 'name', 'h')
                self.mark_changed()
            elif node.id.name == 'x':
                model.reading_the_code_of(_nested_function(node), lambda: None)
            elif node.id.name == 'r':
                x = _FUNCTIONS['x']
                if model.reading_the_code_of(x, lambda: _declares(_nested_function(x), 'h')):
                    _folded(self, node, 7, 8)
        return self.generic_visit(node)


class _FoldingTheKeyOfAFieldHoldingSixAndFoldingInROnceTheKeyOfTheFieldInXIsFolded(PinnedUnitTransformer):
    asks = True

    def renews_after_edits(self) -> bool:
        return False

    def visit_JsPropertyDefinition(self, node: JsPropertyDefinition):
        if node is self._unit and _holds_six(node) and (literal := _the_one_in_the_key_of(node)) is not None:
            set_value(literal, 'value', 2.0)
            self.mark_changed()
        return self.generic_visit(node)

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None:
            model = self.held_models().model
            if node.id.name == 'x':
                model.reading_the_code_of(_field_of_the_class_in(node), lambda: None)
            elif node.id.name == 'r':
                x = _FUNCTIONS['x']
                if model.reading_the_code_of(x, lambda: _number_in_the_key_of_the_field_in(x) == 2):
                    _folded(self, node, 7, 8)
        return self.generic_visit(node)


class _DroppingTheUseOfXInAOnceItUsesTenAndFoldingWhereXIsUnread(PinnedUnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None:
            if node.id.name == 'a' and _uses_ten(node) and _use_of_x_dropped(self, node):
                self.renew_models()
            elif node.id.name in ('b', 'c') and not _x_is_read_in(self.held_models().model):
                _folded(self, node, 5, 50)
        return self.generic_visit(node)


class _ReadingQFromRAndFoldingInRAfterBOnceBUsesFifty(PinnedUnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None:
            model = self.held_models().model
            if node.id.name == 'q':
                model.reading_the_code_of(_FUNCTIONS['n'], lambda: None)
            elif node.id.name == 'r':
                model.reading_the_code_of(_FUNCTIONS['q'], lambda: None)
            elif node.id.name == 'y' and _uses_ten(node) and _use_of_x_dropped(self, node):
                self.renew_models()
            elif node.id.name == 'b' and not _x_is_read_in(model):
                _folded(self, node, 5, 50)
        return self.generic_visit(node)

    def visit_JsExpressionStatement(self, node: JsExpressionStatement):
        r = _FUNCTIONS['r']
        if self._unit is r and _calls_with(node, 'use(7);'):
            if self.renewal_pending():
                self.renew_models()
            b = _FUNCTIONS['b']
            if self.held_models().model.reading_the_code_of(b, lambda: _own_literal(b, 50) is not None):
                _folded(self, r, 7, 70)
        return self.generic_visit(node)


_FUNCTION_EXPRESSIONS: dict[str, JsFunctionExpression] = {}


def _parsed_with_its_function_expressions(source: str) -> JsScript:
    ast = _parsed(source)
    _FUNCTION_EXPRESSIONS.clear()
    _FUNCTION_EXPRESSIONS.update(
        (node.id.name, node) for node in ast.walk() if isinstance(node, JsFunctionExpression) and node.id is not None
    )
    return ast


class _FoldingInROnceGStandsOutsideParentheses(PinnedUnitTransformer):
    asks = True

    def renews_after_edits(self) -> bool:
        return False

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node is self._unit and node.id is not None and node.id.name == 'r':
            g = _FUNCTION_EXPRESSIONS['g']
            if self.held_models().model.reading_the_code_of(g, lambda: not isinstance(g.parent, JsParenthesizedExpression)):
                _folded(self, node, 7, 8)
        return self.generic_visit(node)


class TestTheLooksOfAUnitPass(TestBase):

    def test_after_an_edit_inside_one_function_the_next_run_looks_at_that_function_and_at_no_other(self):
        ast = _parsed(_THREE_FUNCTIONS)
        self.assertEqual(_looks_of(ast, _LookingAtEveryUnit, _RaisingTwoToTwenty), ['f', 'g', 'h', 'program', 'g'])

    @skipped_without_kept_looks
    def test_a_second_call_after_an_edit_in_between_looks_at_the_units_the_edit_reached_and_no_others(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtEveryUnit)
        set_value(_literal_in(ast, 'h'), 'value', 30.0)
        self.assertEqual(_looks_of(ast, _LookingAtEveryUnit), ['h'])

    @skipped_without_kept_looks
    def test_after_an_edit_in_the_name_of_a_function_declared_in_another_the_next_run_looks_at_the_function_whose_name_it_is(self):
        ast = _parsed('function outer() { function inner() { return 1; } return inner(); } function other() { return 3; }')
        _looks_of(ast, _LookingAtEveryUnit)
        inner = _named(ast, 'inner')
        assert inner.id is not None
        set_value(inner.id, 'name', 'renamed')
        looks = _looks_of(ast, _LookingAtEveryUnit)
        self.assertIn('renamed', looks)
        self.assertNotIn('other', looks)

    @skipped_without_kept_looks
    def test_a_pass_reading_nested_units_also_looks_at_the_units_around_the_edit(self):
        ast = _parsed('function outer() { function inner() { return 1; } return 2; } function other() { return 3; }')
        _looks_of(ast, _ReadingNestedUnits)
        set_value(_literal_in(ast, 'inner'), 'value', 10.0)
        self.assertEqual(_looks_of(ast, _ReadingNestedUnits), ['inner', 'outer', 'program'])

    @skipped_without_kept_looks
    def test_a_pass_reading_nested_units_down_to_the_functions_looks_at_no_unit_around_an_edited_function(self):
        ast = _parsed('function outer() { function inner() { return 1; } return 2; } function other() { return 3; }')
        _looks_of(ast, _ReadingNestedUnitsDownToFunctions)
        set_value(_literal_in(ast, 'inner'), 'value', 10.0)
        self.assertEqual(_looks_of(ast, _ReadingNestedUnitsDownToFunctions), ['inner'])

    @skipped_without_kept_looks
    def test_a_pass_reading_nested_units_down_to_the_functions_looks_at_the_function_around_an_edited_static_block(self):
        ast = _parsed('function outer() { class C { static { use(1); } } return C; } function other() { return 3; }')
        _looks_of(ast, _ReadingNestedUnitsDownToFunctions)
        set_value(_literal_in(ast, 'outer'), 'value', 10.0)
        self.assertEqual(_looks_of(ast, _ReadingNestedUnitsDownToFunctions), ['JsStaticBlock', 'outer'])

    @skipped_without_kept_looks
    def test_a_pass_reading_nested_units_down_to_the_functions_looks_at_the_program_around_an_edited_statement(self):
        ast = _parsed('var a = 1; function other() { return 3; }')
        _looks_of(ast, _ReadingNestedUnitsDownToFunctions)
        literal = next(node for node in ast.body[0].walk() if isinstance(node, JsNumericLiteral))
        set_value(literal, 'value', 10.0)
        self.assertEqual(_looks_of(ast, _ReadingNestedUnitsDownToFunctions), ['JsVariableDeclaration', 'program'])

    @skipped_without_kept_looks
    def test_a_look_reading_around_the_reads_of_a_name_is_taken_again_once_a_unit_holding_one_changes_and_not_once_another_does(self):
        ast = _parsed(
            'function outer() { var x = 1; function inner() { return x + 1; }'
            ' function other() { return 2; } return inner() + other(); }'
        )
        _looks_of(ast, _ReadingAroundTheReadsOfX)
        set_value(_literal_in(ast, 'other'), 'value', 20.0)
        self.assertEqual(_looks_of(ast, _ReadingAroundTheReadsOfX), ['other'])
        set_value(_literal_in(ast, 'inner'), 'value', 10.0)
        self.assertEqual(_looks_of(ast, _ReadingAroundTheReadsOfX), ['inner', 'outer'])

    @skipped_without_kept_looks
    def test_a_pass_reading_the_units_around_also_looks_at_the_units_nested_in_the_edited_one(self):
        ast = _parsed('function outer() { function inner() { return 1; } return 2; } function other() { return 3; }')
        _looks_of(ast, _ReadingUnitsAround)
        literal = next(node for node in ast.body[0].walk() if isinstance(node, JsNumericLiteral) and node.value == 2)
        set_value(literal, 'value', 20.0)
        self.assertEqual(_looks_of(ast, _ReadingUnitsAround), ['inner', 'outer'])

    @skipped_without_kept_looks
    def test_a_pass_reading_the_values_of_the_names_its_code_uses_looks_again_at_a_function_naming_a_name_an_edit_gave_another_value(self):
        ast = _parsed('var x = 1; function f() { return x; } function g() { return 2; }')
        _looks_of(ast, _ReadingTheValuesOfItsNames)
        declaration = ast.body[0]
        assert isinstance(declaration, JsVariableDeclaration)
        set_value(next(node for node in declaration.walk() if isinstance(node, JsNumericLiteral)), 'value', 5.0)
        looks = _looks_of(ast, _ReadingTheValuesOfItsNames)
        self.assertIn('f', looks)
        self.assertNotIn('g', looks)

    @skipped_without_kept_looks
    def test_a_look_that_asked_about_a_binding_its_unit_does_not_name_is_taken_again_when_that_binding_changes(self):
        ast = _parsed('var counter = 0; function f() { return 1; } function g() { return 2; } console.log(counter);')
        _looks_of(ast, _AskingInFWhetherCounterIsRead)
        call = next(node for node in ast.walk() if isinstance(node, JsCallExpression))
        set_child_list(call, 'arguments', [])
        looks = _looks_of(ast, _AskingInFWhetherCounterIsRead)
        self.assertIn('f', looks)
        self.assertNotIn('g', looks)

    def test_a_look_that_got_no_to_whether_the_scan_follows_every_write_is_taken_again_when_an_edit_elsewhere_makes_it_yes(self):
        ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
        looks = _looks_of(ast, _FoldingWhereWritesAreFollowed, _DroppingTheTamper)
        self.assertIn("return 'now'", _printed(ast))
        self.assertEqual(looks.count('plain'), 1)

    def test_a_look_that_got_the_settled_tree_before_another_look_of_the_run_unsettled_it_settles_as_many_trees_as_one_walk(self):
        source = "function keeps() { return 'later-keep'; } function folds() { return 'later-fold'; } console.log(keeps(), folds());"
        settle = ConversionSettlement.settle
        outcomes = []
        for pass_type in (_FoldingOnTheSettledTree, _FoldingOnTheSettledTreeInOneWalk):
            ast = _parsed(source)
            with mock.patch.object(ConversionSettlement, 'settle', autospec=True, side_effect=settle) as settling:
                _looks_of(ast, pass_type)
            outcomes.append((_printed(ast), settling.call_count))
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertIn("return 'now'", outcomes[0][0])

    def test_what_a_look_told_the_run_is_told_again_by_a_run_that_spares_its_unit(self):
        ast = _parsed("function waits() { return 'later'; } var x = 1 + 1; console.log(waits(), x);")
        _looks_of(ast, _FoldingOnTheSettledTree, _FoldingOnePlusOne)
        self.assertEqual(_printed(ast), _printed(_parsed("function waits() { return 'now'; } var x = 2; console.log(waits(), x);")))

    def test_a_question_a_run_asks_outside_its_looks_makes_every_unit_due_when_its_answer_changes(self):
        ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
        looks = _looks_of(ast, _AskingWhetherWritesAreFollowedOutsideItsLooks, _DroppingTheTamper)
        self.assertIn("return 'now'", _printed(ast))
        self.assertEqual(looks.count('plain'), 2)

    @skipped_without_kept_looks
    def test_two_looks_taking_one_kept_answer_are_taken_again_when_what_computing_it_read_changes_and_a_look_taking_another_is_not(self):
        source = (
            'var counter = 0, other = 0;'
            " function f() { return 'counter'; } function g() { return 'other'; } function again() { return 'counter'; }"
            ' console.log(counter, other, f(), g(), again());'
        )
        for pass_type, again in ((_TakingKeptAnswers, {'f', 'again'}), (_TakingFromAStoreEveryTakerShares, {'f', 'g', 'again'})):
            with self.subTest(pass_type.__name__):
                ast = _parsed(source)
                _looks_of(ast, pass_type)
                call = next(node for node in ast.walk() if isinstance(node, JsCallExpression) and len(node.arguments) == 5)
                set_child_list(call, 'arguments', list(call.arguments[1:]))
                self.assertEqual(set(_looks_of(ast, pass_type)) & {'f', 'g', 'again'}, again)

    def test_the_first_run_on_a_tree_looks_at_every_unit(self):
        self.assertEqual(_looks_of(_parsed(_THREE_FUNCTIONS), _LookingAtEveryUnit), ['f', 'g', 'h', 'program'])

    def test_a_run_on_a_copy_of_the_tree_or_under_other_options_looks_at_every_unit(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtEveryUnit)
        copy = _clone_node(ast)
        assert isinstance(copy, JsScript)
        with self.subTest('a copy'):
            self.assertEqual(_looks_of(copy, _LookingAtEveryUnit), ['f', 'g', 'h', 'program'])
        with self.subTest('other options'):
            self.assertEqual(_looks_of(ast, _LookingAtEveryUnit, options=DeobfuscationOptions()), ['f', 'g', 'h', 'program'])

    def test_the_run_after_the_pass_raised_looks_at_every_unit(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _RaisingOnItsFirstRun.raised.clear()
        with self.assertRaises(_Failure):
            _looks_of(ast, _RaisingOnItsFirstRun)
        self.assertEqual(_looks_of(ast, _RaisingOnItsFirstRun), ['f', 'g', 'h', 'program'])

    def test_the_run_after_an_update_of_the_kept_model_raised_looks_at_every_unit(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtEveryUnit)
        set_value(_literal_in(ast, 'h'), 'value', 30.0)
        with mock.patch.object(assembly.ModelAssembler, 'assemble', side_effect=_Failure):
            with self.assertRaises(_Failure):
                _looks_of(ast, _ReadingTheModel)
        self.assertEqual(_looks_of(ast, _LookingAtEveryUnit), ['f', 'g', 'h', 'program'])

    def test_after_an_undone_speculation_the_next_run_looks_at_the_units_the_speculation_edited_and_no_others(self):
        ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
        looks = _looks_of(ast, _FoldingWhereWritesAreFollowed)
        self.assertIn("return 'later'", _printed(ast))
        self.assertEqual(looks, ['tamper', 'waits', 'plain', 'JsExpressionStatement', 'program', 'waits', 'waits'])

    def test_a_pass_sweeping_until_nothing_changes_looks_in_each_later_sweep_at_the_units_the_sweep_before_edited(self):
        ast = _parsed('function a() { return 2; } function b() { return 0; } function c() { return 1; }')
        _CountingDown.sweeps = []
        _looks_of(ast, _CountingDown)
        self.assertEqual(_CountingDown.sweeps[:4], [['a', 'b', 'c', 'program'], ['a', 'c'], ['a'], []])

    def test_a_pass_asking_for_its_due_units_while_it_holds_its_models_is_refused(self):
        with self.assertRaises(UnitPassRefused):
            _looks_of(_parsed(_THREE_FUNCTIONS), _HoldingItsModelsAcrossItsSweeps)

    @skipped_without_kept_looks
    def test_a_pass_looking_at_a_unit_that_is_not_due_is_refused(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtGInEverySweep)
        set_value(_literal_in(ast, 'f'), 'value', 7.0)
        with self.assertRaises(UnitPassRefused):
            _looks_of(ast, _LookingAtGInEverySweep)

    def test_a_pass_saying_it_asks_no_analysis_and_asking_one_is_refused_in_the_run(self):
        with self.assertRaises(UnitPassRefused):
            _looks_of(_parsed('var counter = 0; function f() { return 1; }'), _SayingItAsksNothingAndAsking)

    @skipped_without_kept_looks
    def test_a_later_run_costs_the_pass_and_its_records_work_that_does_not_grow_with_the_functions_the_edit_did_not_reach(self):
        modules = (neutral_unitpass, js_unitpass, passrecords, units_module)

        def work(count: int) -> int:
            functions = ' '.join(F'function u{index}() {{ return {index + 10}; }}' for index in range(count))
            ast = _parsed(F'{functions} function edited() {{ return 1; }}')
            _looks_of(ast, _LookingAtEveryUnit)
            set_value(_literal_in(ast, 'edited'), 'value', 5.0)
            with checks(on=False):
                return lines_executed(lambda: _driven(ast, _LookingAtEveryUnit), *modules)

        self.assertWorkDoesNotGrow(work, 20)

    @skipped_without_kept_looks
    def test_a_call_after_many_calls_whose_looks_took_a_store_every_taker_shares_does_the_work_of_a_call_after_few(self):
        modules = (neutral_unitpass, js_unitpass, passrecords, units_module, reach_module)

        def work(count: int) -> int:
            ast = _parsed(
                'var counter = 0, other = 0;'
                " function f() { var n = 1; return 'counter'; } function g() { return 'other'; } function again() { return 'counter'; }"
                ' console.log(counter, other, f(), g(), again());'
            )
            literal = next(node for node in _named(ast, 'f').walk() if isinstance(node, JsNumericLiteral))
            for step in range(count):
                _looks_of(ast, _TakingFromAStoreEveryTakerShares)
                set_value(literal, 'value', float(step + 2))
            _looks_of(ast, _TakingFromAStoreEveryTakerShares)
            call = next(node for node in ast.walk() if isinstance(node, JsCallExpression) and len(node.arguments) == 5)
            set_child_list(call, 'arguments', list(call.arguments[1:]))
            with checks(on=False):
                return lines_executed(lambda: _looks_of(ast, _TakingFromAStoreEveryTakerShares), *modules)

        self.assertWorkDoesNotGrow(work, 6)

    def test_a_unit_that_is_gone_is_held_by_no_note(self):
        ast = _parsed('var counter = 0; function f() { return 1; } function g() { return 2; } console.log(counter);')
        _looks_of(ast, _AskingInFWhetherCounterIsRead)
        gone = weakref.ref(_named(ast, 'f'))
        set_child_list(ast, 'body', [statement for statement in ast.body if statement is not gone()])
        _looks_of(ast, _AskingInFWhetherCounterIsRead)
        call = next(node for node in ast.walk() if isinstance(node, JsCallExpression))
        set_child_list(call, 'arguments', [])
        _looks_of(ast, _AskingInFWhetherCounterIsRead)
        gc.collect()
        self.assertIsNone(gone())

    def test_a_unit_a_self_converging_run_removed_is_held_by_no_note(self):
        ast = _parsed('var counter = 0; function gone() { return 1; } function kept() { return 2; } console.log(counter, kept());')
        gone = weakref.ref(_named(ast, 'gone'))
        _looks_of(ast, _AskingInEveryFunctionAndRemovingGone)
        set_value(_literal_in(ast, 'kept'), 'value', 3.0)
        _looks_of(ast, _AskingInEveryFunctionAndRemovingGone)
        gc.collect()
        self.assertIsNone(gone())

    @skipped_without_kept_looks
    def test_a_pass_reading_nested_units_and_units_around_looks_at_the_units_around_and_nested_in_the_edited_one_and_no_other(self):
        ast = _parsed(
            'function outer() { function inner() { function deep() { return 1; } return 2; } return 3; }'
            ' function other() { function nested() { return 4; } return 5; }'
        )
        _looks_of(ast, _ReadingNestedUnitsAndUnitsAround)
        literal = next(node for node in _named(ast, 'inner').walk() if isinstance(node, JsNumericLiteral) and node.value == 2)
        set_value(literal, 'value', 20.0)
        self.assertEqual(_looks_of(ast, _ReadingNestedUnitsAndUnitsAround), ['deep', 'inner', 'outer', 'program'])

    def test_a_run_whose_pin_holds_nothing_leaves_the_program_one_walk_leaves(self):
        source = "function waits() { return 'later'; } function counts() { return 2; } console.log(waits(), counts());"
        printed = []
        with mock.patch.object(ModelCacheBase, 'holding', False):
            for pass_type in (_DeferringOrCountingUpUnderAPin, _DeferringOrCountingUpUnderAPinInOneWalk):
                ast = _parsed(source)
                _looks_of(ast, pass_type)
                printed.append(_printed(ast))
        self.assertIn("return 'now'", printed[1])
        self.assertEqual(printed[0], printed[1])

    def test_the_run_after_an_update_of_the_kept_records_raised_looks_at_a_unit_naming_a_binding_whose_names_changed(self):
        ast = _parsed('var y = Math; var x = y; function f() { return x; } function g() { return 2; }')
        _looks_of(ast, _FoldingANameThatHoldsString)
        math = next(node for node in ast.walk() if isinstance(node, JsIdentifier) and node.name == 'Math')
        set_value(math, 'name', 'String')
        cache = ModelCache(ast, DeobfuscationOptions(trust_eval=True))
        cache.model
        with mock.patch.object(records, '_carry', side_effect=RecursionError), self.assertRaises(RecursionError):
            cache.binding_records
        _looks_of(ast, _FoldingANameThatHoldsString)
        self.assertIn('return String', _printed(ast))

    def test_a_run_adding_a_unit_before_its_first_sweep_looks_at_that_unit_in_the_sweep(self):
        ast = _parsed('function f() { return x; } console.log(f());')
        _looks_of(ast, _AddingAFunctionThenRenamingX)
        self.assertEqual(_printed(ast), _printed(_parsed('function added() { return z; } function f() { return z; } console.log(f());')))

    def test_a_run_removing_a_unit_before_its_first_sweep_does_not_look_at_that_unit(self):
        self.assertNotIn('f', _looks_of(_parsed(_THREE_FUNCTIONS), _RemovingFBeforeItsSweep))

    def test_a_look_that_read_the_code_of_a_statement_a_later_look_replaced_is_taken_again_at_the_next_run(self):
        ast = _parsed('function g() { return flag; } marker(); console.log(g());')
        _MARKER[:] = [ast.body[1]]
        _driven(ast, _AskingInGWhetherTheMarkerStandsWhereTheLookAtItReplacesIt)
        self.assertIn('return 1;', _printed(ast))

    def test_a_run_asking_outside_its_looks_where_code_stands_looks_at_every_unit_once_an_edit_changes_how_it_stands(self):
        ast = _parsed('function f() { return 0; } function g() { return flag; } console.log(f(), g());')
        _looks_of(ast, _FoldingInGWhereFIsStrict)
        _replace_in_parent(_named(ast, 'f'), _parsed("function f() { 'use strict'; return 0; }").body[0])
        _looks_of(ast, _FoldingInGWhereFIsStrict)
        self.assertIn('return 1;', _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_the_write_scan_about_a_name_is_taken_again_when_an_edit_elsewhere_changes_the_answer(self):
        source = "function f() { return 'later'; } function g() { Array.prototype.join = 1; } console.log(f(), g);"
        self.assertIn("return 'now'", _printed(_emptied_after_one_call(source, 'g', _FoldingWhereArrayIsUnwritten)))

    @skipped_without_kept_looks
    def test_a_look_that_read_a_fact_of_the_effect_model_is_taken_again_when_an_edit_elsewhere_changes_it(self):
        source = "function f() { return 'later'; } function g() { Math.floor = function () { return 1; }; } console.log(f(), g);"
        self.assertIn("return 'now'", _printed(_emptied_after_one_call(source, 'g', _FoldingWhereTheBuiltInsArePristine)))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_call_is_pure_is_taken_again_when_an_edit_in_a_function_the_callee_calls_makes_it_so(self):
        source = 'function k() { sink(1); } function h() { k(); return 1; } function f() { return h(); } console.log(f(), k, h);'
        self.assertIn("return 'pure'", _printed(_emptied_after_one_call(source, 'k', _MarkingWhereTheCallOfHIsPure)))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_function_may_write_a_name_is_taken_again_when_an_edit_elsewhere_leaves_none_that_does(self):
        source = 'var counter = 0; function f() { return \'later\'; } function g() { counter = 1; } console.log(f(), g, counter);'
        self.assertIn('return \'now\'', _printed(_emptied_after_one_call(source, 'g', _FoldingWhereNoFunctionWritesCounter)))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_every_read_of_a_name_is_deleted_is_taken_again_when_an_edit_elsewhere_removes_the_other_read(self):
        source = 'var counter = 0; function f() { return \'later\'; } function g() { return counter; } console.log(f(), g);'
        self.assertIn('return \'now\'', _printed(_emptied_after_one_call(source, 'g', _FoldingWhereEveryReadOfCounterIsDeleted)))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_name_is_dead_on_entry_to_its_function_is_taken_again_when_the_other_function_using_it_stops(self):
        ast = _parsed(
            "var x; function f() { x = 1; return 'later'; } function g() { return x; }"
            ' function h() { return 1; } console.log(f(), g, h);'
        )
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        set_value(_literal_in(ast, 'h'), 'value', 2.0)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        _emptied(ast, 'g')
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_name_is_dead_on_entry_to_its_function_is_not_taken_again_after_an_edit_it_read_nothing_of(self):
        ast = _parsed(
            "var x; function f() { x = 1; return 'later'; } function g() { return x; }"
            ' function h() { return 1; } console.log(f(), g, h);'
        )
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        set_value(_literal_in(ast, 'h'), 'value', 2.0)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        _emptied(ast, 'h')
        self.assertEqual(_looks_of(ast, _FoldingWhereXIsDeadOnEntryToF), ['h'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_name_is_dead_on_entry_to_another_function_is_taken_again_when_an_edit_changes_only_its_flow(self):
        ast = _parsed(_A_JUMP_PAST_THE_STORE_OF_X_IN_F)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        jump = next(node for node in _named(ast, 'f').walk() if isinstance(node, JsBreakStatement))
        assert jump.label is not None
        set_value(jump.label, 'name', 'a')
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_name_is_dead_on_entry_to_another_function_is_not_taken_again_after_an_edit_in_a_third(self):
        ast = _parsed(_A_JUMP_PAST_THE_STORE_OF_X_IN_F)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereXIsDeadOnEntryToF), ['u'])

    @skipped_without_kept_looks
    def test_a_pass_holding_liveness_across_its_sweep_looks_after_an_edit_in_a_third_function_at_that_function_alone(self):
        ast = _parsed(_A_JUMP_PAST_THE_STORE_OF_X_IN_F)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToFHoldingLivenessAcrossTheSweep)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToFHoldingLivenessAcrossTheSweep)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereXIsDeadOnEntryToFHoldingLivenessAcrossTheSweep), ['u'])

    @opportunity
    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_its_return_gives_the_script_its_value_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_A_FUNCTION_INSIDE_O, _FoldingInFWhereItsReturnGivesTheScriptItsValue)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingInFWhereItsReturnGivesTheScriptItsValue), ['u'])

    @opportunity
    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_an_eval_in_another_function_declared_a_name_is_not_taken_again_after_an_edit_in_a_third(self):
        options = DeobfuscationOptions(trust_eval=False)
        ast = _parsed(_A_DIRECT_EVAL_IN_E_AND_A_FREE_NAME_RETURNED_BY_F)
        _looks_of(ast, _FoldingInFWhereADirectEvalMayHaveDeclaredTheNameItReturns, options=options)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        _looks_of(ast, _FoldingInFWhereADirectEvalMayHaveDeclaredTheNameItReturns, options=options)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingInFWhereADirectEvalMayHaveDeclaredTheNameItReturns, options=options), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_its_code_is_strict_is_taken_again_when_the_function_around_it_becomes_strict(self):
        ast = _after_an_edit_in_u(_A_FUNCTION_INSIDE_O, _FoldingInFWhereItsCodeIsStrict)
        body = _named(ast, 'o').body
        assert body is not None
        set_child_list(body, 'body', [_parsed("'use strict';").body[0], *body.body])
        _looks_of(ast, _FoldingInFWhereItsCodeIsStrict)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_name_is_dead_is_taken_again_when_the_function_reading_it_stops(self):
        ast = _after_an_edit_in_u(_X_READ_BY_G, _FoldingInFWhereXIsDead)
        _emptied(ast, 'g')
        _looks_of(ast, _FoldingInFWhereXIsDead)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_name_is_dead_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_X_READ_BY_G, _FoldingInFWhereXIsDead)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingInFWhereXIsDead), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_name_holds_a_container_no_code_changes_is_taken_again_when_the_function_writing_it_stops(self):
        ast = _after_an_edit_in_u(_A_WRITTEN_BY_G, _FoldingInFWhereAHoldsAContainerNoCodeChanges)
        _emptied(ast, 'g')
        _looks_of(ast, _FoldingInFWhereAHoldsAContainerNoCodeChanges)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_name_holds_a_container_no_code_changes_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_A_WRITTEN_BY_G, _FoldingInFWhereAHoldsAContainerNoCodeChanges)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingInFWhereAHoldsAContainerNoCodeChanges), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_function_held_in_a_name_is_left_in_place_is_taken_again_when_the_function_touching_it_stops(self):
        ast = _after_an_edit_in_u(_H_HELD_IN_K_TOUCHED_BY_T_AND_STORED_BY_W, _FoldingInFWhereHIsLeftInPlace)
        _emptied(ast, 't')
        _looks_of(ast, _FoldingInFWhereHIsLeftInPlace)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_function_held_in_a_name_is_left_in_place_is_not_taken_again_after_an_edit_around_a_store(self):
        ast = _after_an_edit_in_u(_H_HELD_IN_K_TOUCHED_BY_T_AND_STORED_BY_W, _FoldingInFWhereHIsLeftInPlace)
        set_value(_literal_in(ast, 'w'), 'value', 3.0)
        self.assertEqual(_looks_of(ast, _FoldingInFWhereHIsLeftInPlace), ['w'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_the_names_of_its_function_is_taken_again_when_the_code_around_it_gives_it_another(self):
        ast = _after_an_edit_in_u(_A_FUNCTION_HELD_IN_H_INSIDE_O, _FoldingInAFunctionHeldInANamedK)
        declarator = next(node for node in _named(ast, 'o').walk() if isinstance(node, JsVariableDeclarator))
        assert isinstance(declarator.id, JsIdentifier)
        set_value(declarator.id, 'name', 'k')
        _looks_of(ast, _FoldingInAFunctionHeldInANamedK)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_the_names_of_its_function_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_A_FUNCTION_HELD_IN_H_INSIDE_O, _FoldingInAFunctionHeldInANamedK)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingInAFunctionHeldInANamedK), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_the_program_may_run_code_it_does_not_hold_is_taken_again_when_a_call_of_an_unknown_global_goes(self):
        ast = _after_an_edit_in_u(_A_CALL_OF_A_GLOBAL_NOTHING_DEFINES, _FoldingInFWhereTheProgramRunsNoCodeItDoesNotHold)
        set_child_list(ast, 'body', [statement for statement in ast.body if not _calls_mystery(statement)])
        _looks_of(ast, _FoldingInFWhereTheProgramRunsNoCodeItDoesNotHold)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_the_built_ins_are_intact_at_its_point_is_taken_again_when_the_one_site_before_it_goes(self):
        ast = _after_an_edit_in_u(_A_HAND_OVER_IN_E_BEFORE_F, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        self.assertNotIn("return 'now'", _printed(ast))
        _emptied(ast, 'e')
        _looks_of(ast, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_the_built_ins_are_intact_at_its_point_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_A_HAND_OVER_IN_E_BEFORE_F, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheBuiltInsAreIntactAtItsReturn), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_found_its_point_may_run_twice_beside_two_sites_is_not_taken_again_when_a_third_site_comes(self):
        ast = _after_an_edit_in_u(_TWO_HAND_OVERS_IN_E_AND_F_CALLED_TWICE, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        _body_replaced_by(ast, 'u', 'k(globalThis); return 5;')
        self.assertEqual(_looks_of(ast, _FoldingWhereTheBuiltInsAreIntactAtItsReturn), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_found_its_point_may_run_twice_beside_two_sites_is_not_taken_again_after_an_edit_beside_them(self):
        ast = _after_an_edit_in_u(_TWO_HAND_OVERS_IN_E_AND_F_CALLED_TWICE, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        set_value(_literal_in(ast, 'e'), 'value', 2.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheBuiltInsAreIntactAtItsReturn), ['e'])

    @skipped_without_kept_looks
    def test_a_look_that_found_its_point_may_run_twice_beside_two_sites_is_taken_again_when_every_site_goes(self):
        ast = _after_an_edit_in_u(_TWO_HAND_OVERS_IN_E_AND_F_CALLED_TWICE, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        self.assertNotIn("return 'now'", _printed(ast))
        _emptied(ast, 'e')
        _looks_of(ast, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_the_built_ins_are_intact_at_its_point_is_taken_again_when_a_with_statement_goes(self):
        ast = _after_an_edit_in_u(_A_WITH_STATEMENT_IN_E, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        self.assertNotIn("return 'now'", _printed(ast))
        _emptied(ast, 'e')
        _looks_of(ast, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_at_a_program_holding_a_with_statement_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_A_WITH_STATEMENT_IN_E, _FoldingWhereTheBuiltInsAreIntactAtItsReturn)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheBuiltInsAreIntactAtItsReturn), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_found_the_built_ins_intact_at_its_point_is_taken_again_when_a_site_comes_to_run_before_it(self):
        ast = _after_an_edit_in_u(
            _A_HAND_OVER_AFTER_A_FUNCTION_RUN_WHERE_IT_IS_WRITTEN,
            _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn,
        )
        self.assertNotIn("return 'now'", _printed(ast))
        _swapped_at_the_top(ast, 0, 4)
        _looks_of(ast, _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_found_the_built_ins_intact_at_its_point_is_taken_again_when_a_site_comes_in_a_function_called_before_it(self):
        ast = _after_an_edit_in_u(_NO_SITE_AND_U_CALLED_BEFORE_F, _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn)
        self.assertNotIn("return 'now'", _printed(ast))
        _body_replaced_by(ast, 'u', 'k(globalThis); return 5;')
        _looks_of(ast, _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_found_the_built_ins_intact_at_its_point_is_taken_again_when_a_site_comes_before_it_in_a_run_that_assumes(self):
        ast = _after_an_edit_in_u(_NO_SITE_AND_U_CALLED_BEFORE_F, _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn)
        _body_replaced_by(ast, 'u', 'k(globalThis); return 5;')
        with checks(on=False):
            _driven(ast, _AskingWhetherEachReturnRunsAtMostOnce)
        with _assuming():
            _looks_of(ast, _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_every_look_asking_the_built_ins_check_agrees_with_a_run_sparing_none_under_every_check(self):
        def emptying_e(ast: JsScript) -> None:
            _emptied(ast, 'e')

        def a_site_in_u(ast: JsScript) -> None:
            _body_replaced_by(ast, 'u', 'k(globalThis); return 5;')

        def a_literal_in(name: str) -> Callable[[JsScript], None]:
            return lambda ast: set_value(_literal_in(ast, name), 'value', 7.0)

        programs_and_edits = {
            'the one site before it goes': (_A_HAND_OVER_IN_E_BEFORE_F, emptying_e),
            'an edit in a third function': (_A_HAND_OVER_IN_E_BEFORE_F, a_literal_in('u')),
            'every site goes': (_TWO_HAND_OVERS_IN_E_AND_F_CALLED_TWICE, emptying_e),
            'a third site comes': (_TWO_HAND_OVERS_IN_E_AND_F_CALLED_TWICE, a_site_in_u),
            'an edit beside two sites': (_TWO_HAND_OVERS_IN_E_AND_F_CALLED_TWICE, a_literal_in('e')),
            'the program stops holding a with statement': (_A_WITH_STATEMENT_IN_E, emptying_e),
            'a site comes in a function called before it': (_NO_SITE_AND_U_CALLED_BEFORE_F, a_site_in_u),
            'a site comes to run before it': (
                _A_HAND_OVER_AFTER_A_FUNCTION_RUN_WHERE_IT_IS_WRITTEN,
                lambda ast: _swapped_at_the_top(ast, 0, 4),
            ),
        }
        for label, (source, edit) in programs_and_edits.items():
            for asking in (_FoldingWhereTheBuiltInsAreIntactAtItsReturn, _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn):
                for assuming in (False, True):
                    with self.subTest(label, asking=asking.__name__, assuming=assuming):
                        ast = _parsed(source)
                        with checks():
                            _driven(ast, asking)
                            edit(ast)
                            _driven(ast, _AskingWhetherEachReturnRunsAtMostOnce)
                            with _assuming() if assuming else contextlib.nullcontext():
                                _driven(ast, asking)

    @skipped_without_kept_looks
    def test_a_look_that_found_the_built_ins_intact_at_its_point_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(
            _A_HAND_OVER_AFTER_A_FUNCTION_RUN_WHERE_IT_IS_WRITTEN,
            _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn,
        )
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _MarkingWhereTheBuiltInsMayBeReplacedBeforeItsReturn), ['u'])

    @skipped_without_kept_looks
    def test_a_look_asking_whether_the_built_ins_are_intact_at_its_point_is_not_taken_again_after_a_first_run_that_folded_elsewhere(self):
        ast = _parsed(_A_HAND_OVER_IN_E_BEFORE_F_AND_A_FOLD_IN_U)
        with checks(on=False):
            _driven(ast, _AskingWhetherEachReturnRunsAtMostOnce)
        looks = _looks_of(ast, _AskingWhetherTheBuiltInsAreIntactAtItsReturnAndFoldingInU)
        self.assertEqual(_printed(_named(ast, 'u')), 'function u() { return \'now\'; }')
        self.assertEqual(looks.count('f'), 1)

    @opportunity
    @skipped_without_kept_looks
    def test_a_look_asking_whether_the_built_ins_are_intact_at_its_point_is_not_taken_again_after_a_folding_run_that_found_the_sites(self):
        ast = _parsed(_A_HAND_OVER_IN_E_BEFORE_F_AND_A_FOLD_IN_U)
        looks = _looks_of(ast, _AskingWhetherTheBuiltInsAreIntactAtItsReturnAndFoldingInU)
        self.assertEqual(_printed(_named(ast, 'u')), 'function u() { return \'now\'; }')
        self.assertEqual(looks.count('f'), 1)

    @skipped_without_kept_looks
    def test_a_look_that_saw_a_name_written_is_not_taken_again_in_a_later_sweep_for_that_write_where_another_look_asks_the_sites(self):
        ast = _parsed(
            'function f() { return "later"; } function g() { return "quiet"; } function u() { return 5; }'
            ' console.log(f(), g(), u());'
        )
        _looks_of(ast, _AskingTheSitesInFWhetherArrayIsWrittenInGAndFoldingInU)
        _body_replaced_by(ast, 'g', 'Array.x = 1; return "held";')
        _body_replaced_by(ast, 'u', 'return "fold-me";')
        self.assertEqual(_looks_of(ast, _AskingTheSitesInFWhetherArrayIsWrittenInGAndFoldingInU), ['g', 'u', 'u'])

    @skipped_without_kept_looks
    def test_a_look_that_read_the_graph_of_another_function_is_not_taken_again_after_the_first_edit_in_a_third(self):
        ast = _parsed(_A_JUMP_PAST_THE_STORE_OF_X_IN_F)
        _looks_of(ast, _FoldingWhereXIsDeadOnEntryToF)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereXIsDeadOnEntryToF), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_store_precedes_its_function_is_taken_again_when_the_caller_stops_calling_it(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        _emptied(ast, 'g')
        _looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_store_precedes_its_function_is_taken_again_when_the_store_is_moved_before_the_call(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        _swapped_at_the_top(ast, 0, 1)
        _looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_store_precedes_its_function_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead), ['u'])

    @opportunity
    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_store_precedes_its_function_is_not_taken_again_after_an_unrelated_edit_at_the_top(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F + _UNRELATED, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        _unrelated_changed(ast)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead), ['JsVariableDeclaration'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_store_precedes_its_function_is_taken_again_when_another_function_starts_calling_it(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        _body_replaced_by(ast, 'u', 'return f();')
        self.assertIn('f', _looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead))

    @skipped_without_kept_looks
    def test_two_looks_whose_answers_share_what_one_search_worked_out_are_taken_again_when_what_it_read_changes(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F_AND_K, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        _emptied(ast, 'g')
        _looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        self.assertEqual(_printed(ast).count("return 'now'"), 2)

    @skipped_without_kept_looks
    def test_two_looks_whose_answers_share_what_one_search_worked_out_are_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F_AND_K, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_store_precedes_a_method_is_taken_again_when_the_call_through_the_object_goes(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_A_METHOD_READING_IT, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        _emptied(ast, 'g')
        _looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_store_precedes_a_method_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_X_STORED_AFTER_THE_CALL_OF_A_METHOD_READING_IT, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheValueOfXIsStoredBeforeItIsRead), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_read_is_past_the_dead_zone_of_its_name_is_taken_again_when_the_caller_stops_calling_it(self):
        ast = _after_an_edit_in_u(_A_LET_DECLARED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F, _FoldingWhereTheReadBeforeTheReturnIsEstablished)
        _emptied(ast, 'g')
        _looks_of(ast, _FoldingWhereTheReadBeforeTheReturnIsEstablished)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_read_is_past_the_dead_zone_of_its_name_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_A_LET_DECLARED_AFTER_THE_CALL_OF_G_WHICH_CALLS_F, _FoldingWhereTheReadBeforeTheReturnIsEstablished)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheReadBeforeTheReturnIsEstablished), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_value_reaches_a_read_unchanged_is_taken_again_when_the_function_writing_it_stops(self):
        ast = _after_an_edit_in_u(_X_WRITTEN_BY_H_WHICH_F_CALLS, _FoldingWhereTheValueOfXReachesItsLastReadUnchanged)
        _emptied(ast, 'h')
        _looks_of(ast, _FoldingWhereTheValueOfXReachesItsLastReadUnchanged)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_value_reaches_a_read_unchanged_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_X_WRITTEN_BY_H_WHICH_F_CALLS, _FoldingWhereTheValueOfXReachesItsLastReadUnchanged)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheValueOfXReachesItsLastReadUnchanged), ['u'])

    @skipped_without_kept_looks
    def test_a_look_taking_what_may_change_a_name_in_a_function_from_another_look_is_taken_again_when_the_call_writing_it_stops(self):
        ast = _after_an_edit_in_u(_X_WRITTEN_THROUGH_H_WHICH_F_AND_K_ASK_ABOUT, _FoldingWhereNoOtherCodeChangesXInF)
        _emptied(ast, 'h')
        _looks_of(ast, _FoldingWhereNoOtherCodeChangesXInF)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_two_looks_that_asked_what_may_change_a_name_in_one_function_are_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_X_WRITTEN_THROUGH_H_WHICH_F_AND_K_ASK_ABOUT, _FoldingWhereNoOtherCodeChangesXInF)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereNoOtherCodeChangesXInF), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_every_call_discards_its_value_is_taken_again_when_a_caller_stops_using_it(self):
        ast = _after_an_edit_in_u(_G_RETURNED_BY_F, _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue)
        body = _named(ast, 'f').body
        assert body is not None
        set_child_list(body, 'body', [_parsed('g();').body[0]])
        _looks_of(ast, _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_every_call_discards_its_value_is_taken_again_when_another_function_starts_using_it(self):
        ast = _after_an_edit_in_u(_G_RETURNED_BY_F, _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue)
        _body_replaced_by(ast, 'u', 'return g();')
        self.assertIn('g', _looks_of(ast, _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_every_call_discards_its_value_is_not_taken_again_after_an_edit_in_a_third_function(self):
        ast = _after_an_edit_in_u(_G_RETURNED_BY_F, _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue), ['u'])

    @opportunity
    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_every_call_discards_its_value_is_not_taken_again_after_an_unrelated_edit_at_the_top(self):
        ast = _after_an_edit_in_u(_G_RETURNED_BY_F + _UNRELATED, _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue)
        _unrelated_changed(ast)
        self.assertEqual(_looks_of(ast, _FoldingWhereEveryCallOfItsFunctionDiscardsTheValue), ['JsVariableDeclaration'])

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_read_of_an_undeclared_name_is_established_is_taken_again_when_the_write_precedes_the_call(self):
        ast = _after_an_edit_in_u(_V_WRITTEN_AFTER_THE_CALL_OF_F, _FoldingWhereTheReadBeforeTheReturnIsEstablished)
        _swapped_at_the_top(ast, 1, 2)
        _looks_of(ast, _FoldingWhereTheReadBeforeTheReturnIsEstablished)
        self.assertIn("return 'now'", _printed(ast))

    @opportunity
    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_read_of_an_undeclared_name_is_established_is_not_taken_again_after_an_edit_elsewhere(self):
        ast = _after_an_edit_in_u(_V_WRITTEN_AFTER_THE_CALL_OF_F, _FoldingWhereTheReadBeforeTheReturnIsEstablished)
        set_value(_literal_in(ast, 'u'), 'value', 7.0)
        self.assertEqual(_looks_of(ast, _FoldingWhereTheReadBeforeTheReturnIsEstablished), ['u'])

    @skipped_without_kept_looks
    def test_a_look_that_found_no_node_of_the_graphs_for_an_expression_of_another_function_is_taken_again_when_an_edit_gives_it_one(self):
        ast = _parsed(
            'var x; function f() { x = 1; return x; }'
            " function g() { return 'later'; } function u() { return 5; } console.log(f(), g(), u());"
        )
        _looks_of(ast, _FoldingWhereTheGraphsPlaceTheFirstStoreInF)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        _looks_of(ast, _FoldingWhereTheGraphsPlaceTheFirstStoreInF)
        body = _named(ast, 'f').body
        assert body is not None
        set_child_list(body, 'body', [_parsed('for (;; x = 1) break;').body[0], *body.body[1:]])
        _looks_of(ast, _FoldingWhereTheGraphsPlaceTheFirstStoreInF)
        self.assertIn("return 'now'", _printed(ast))

    @skipped_without_kept_looks
    def test_two_looks_that_asked_whether_a_writer_of_a_name_escapes_are_taken_again_when_an_edit_elsewhere_ends_its_escape(self):
        source = (
            'var counter = 0; function w() { counter = 1; }'
            ' function f() { return \'later\'; } function again() { return \'later\'; }'
            ' function leak() { return w; } function u() { return 5; } w(); console.log(f(), again(), leak, u, counter);'
        )
        printed = _printed(_emptied_after_two_calls(source, 'leak', _FoldingWhereNoWriterOfCounterEscapes))
        self.assertEqual(printed.count('return \'now\''), 2)

    def test_a_look_that_asked_the_write_scan_about_a_name_is_taken_again_when_an_edit_changes_the_answer_while_the_run_assumes(self):
        ast = _parsed(
            'function tamper(f) { [].constructor.prototype[k()] = f; }'
            ' function waits() { return \'later\'; } function held() { return \'held\'; }'
            ' function g() { Array.prototype.join = 1; } console.log(waits(), held(), g);'
        )
        _looks_of(
            ast,
            _FoldingWhereWritesAreFollowed,
            _FoldingHeldWhereTheNameArrayIsUnwritten,
            _DroppingTheTamperOnceAFoldIsMade,
            _EmptyingGOnceAFoldIsMade,
        )
        self.assertIn('return \'free\'', _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_that_asked_whether_a_call_is_pure_is_not_taken_again_when_an_edit_changes_what_another_function_does(self):
        ast = _parsed(
            'function k() { sink(1); } function h() { k(); return 1; } function f() { return h(); }'
            ' function q() { sink(2); return 2; } function z() { return q(); } function u() { return 5; }'
            ' console.log(f(), z(), k, h, q, u);'
        )
        _looks_of(ast, _MarkingWhereACallIsPure)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        _looks_of(ast, _MarkingWhereACallIsPure)
        _emptied(ast, 'k')
        looks = _looks_of(ast, _MarkingWhereACallIsPure)
        self.assertIn('function f() { return \'pure\'; }', _printed(ast))
        self.assertNotIn('z', looks)

    @skipped_without_kept_looks
    def test_a_look_that_asked_the_write_scan_about_a_name_is_not_taken_again_when_an_edit_changes_what_is_written_on_another(self):
        ast = _parsed(
            'function held() { return \'held\'; } function g() { Array.prototype.join = 1; }'
            ' function m() { String.prototype.at = 1; } function u() { return 5; } console.log(held(), g, m, u);'
        )
        _looks_of(ast, _FoldingHeldWhereTheNameArrayIsUnwritten)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        _looks_of(ast, _FoldingHeldWhereTheNameArrayIsUnwritten)
        _emptied(ast, 'm')
        self.assertNotIn('held', _looks_of(ast, _FoldingHeldWhereTheNameArrayIsUnwritten))
        _emptied(ast, 'g')
        _looks_of(ast, _FoldingHeldWhereTheNameArrayIsUnwritten)
        self.assertIn('return \'free\'', _printed(ast))

    @skipped_without_kept_looks
    def test_the_run_after_an_update_of_the_kept_effect_model_raised_looks_at_a_unit_that_asked_for_a_summary_that_changed(self):
        ast = _parsed(
            'function k() { sink(1); } function h() { k(); return 1; } function f() { return h(); }'
            ' function u() { return 5; } console.log(f(), k, h, u);'
        )
        _looks_of(ast, _MarkingWhereACallIsPure)
        set_value(_literal_in(ast, 'u'), 'value', 6.0)
        _looks_of(ast, _MarkingWhereACallIsPure)
        _emptied(ast, 'k')
        cache = ModelCache(ast, DeobfuscationOptions(trust_eval=True))
        with mock.patch.object(summaries, 'update_summaries', side_effect=RecursionError), self.assertRaises(RecursionError):
            cache.effects
        _looks_of(ast, _MarkingWhereACallIsPure)
        self.assertIn('function f() { return \'pure\'; }', _printed(ast))

    @skipped_without_kept_looks
    def test_a_look_standing_at_a_report_of_the_effect_model_is_taken_again_when_an_edit_leaves_no_function_that_writes_a_name(self):
        source = (
            'var counter = 0; function f() { return \'later\'; } function g() { counter = 1; }'
            ' function u() { return 5; } console.log(f(), g, u, counter);'
        )
        self.assertIn('return \'now\'', _printed(_emptied_after_two_calls(source, 'g', _FoldingWhereNoFunctionWritesCounter)))

    @skipped_without_kept_looks
    def test_a_look_standing_at_a_report_of_the_effect_model_is_taken_again_when_an_edit_changes_a_fact_of_the_effect_model(self):
        source = (
            'function f() { return \'later\'; } function g() { Math.floor = function () { return 1; }; }'
            ' function u() { return 5; } console.log(f(), g, u);'
        )
        self.assertIn('return \'now\'', _printed(_emptied_after_two_calls(source, 'g', _FoldingWhereTheBuiltInsArePristine)))

    def test_a_pass_that_asked_the_write_scan_about_a_name_leaves_a_fold_standing_that_a_build_of_the_scan_between_edits_would_undo(self):
        source = (
            'function tamper(f) { [].constructor.prototype[k()] = f; }'
            ' function waits() { return \'later\'; } function held() { return \'held\'; } console.log(waits(), held());'
        )
        printed = []
        for asking in ((), (_AskingOnceWhetherTheNameArrayIsUnwritten,)):
            _AskingOnceWhetherTheNameArrayIsUnwritten.asked = []
            _WritingOnMathOnceAFoldIsMade.written = []
            ast = _parsed(source)
            _looks_of(
                ast,
                _FoldingWhereWritesAreFollowed,
                _WritingOnMathOnceAFoldIsMade,
                *asking,
                _DroppingTheWriteOnMath,
                _DroppingTheTamperOnceAFoldIsMade,
            )
            printed.append(_printed(ast))
        self.assertIn('return \'now\'', printed[0])
        self.assertEqual(printed[1], printed[0])

    @skipped_without_kept_looks
    def test_a_pass_whose_first_sweep_found_the_effect_model_built_looks_in_its_next_run_only_at_the_units_a_change_of_it_reaches(self):
        ast = _parsed(
            'function k() { sink(1); } function h() { k(); return 1; } function f() { return h(); }'
            ' function q() { sink(2); return 2; } function z() { return q(); } console.log(f(), z(), k, h, q);'
        )
        _looks_of(ast, _AskingForTheEffectModel, _MarkingWhereACallIsPure)
        _emptied(ast, 'k')
        looks = _looks_of(ast, _AskingForTheEffectModel, _MarkingWhereACallIsPure)
        self.assertIn('function f() { return \'pure\'; }', _printed(ast))
        self.assertNotIn('z', looks)

    def test_a_look_visiting_a_program_parsed_apart_visits_that_program_and_the_rest_of_its_own_unit_once(self):
        _VisitingAProgramParsedApart.visited = []
        _looks_of(_parsed('function outer() { trigger; function inner() { deep; } } other;'), _VisitingAProgramParsedApart)
        self.assertEqual(sorted(_VisitingAProgramParsedApart.visited), ['deep', 'inner', 'other', 'outer', 'snippet', 'trigger'])

    @skipped_without_kept_looks
    def test_a_look_reading_the_code_of_a_function_due_whose_look_changes_nothing_is_not_taken_again(self):
        ast = _parsed_with_its_functions(_CALLERS_OF_F)
        _looks_of(ast, _ReadingTheCodeOfF)
        _without_the_use_of_x(ast)
        looks = _looks_of(ast, _ReadingTheCodeOfF)
        self.assertIn('f', looks)
        self.assertNotIn('g', looks)
        self.assertNotIn('h', looks)

    @skipped_without_kept_looks
    def test_a_pass_holding_its_models_takes_no_look_reading_the_code_of_a_function_due_before_that_function(self):
        ast = _parsed_with_its_functions(_CALLERS_OF_F_BEFORE_IT)
        _looks_of(ast, _HoldingItsModelsAndReadingTheCodeOfF)
        _without_the_use_of_x(ast)
        looks = _looks_of(ast, _HoldingItsModelsAndReadingTheCodeOfF)
        self.assertIn('f', looks)
        self.assertNotIn('g', looks)
        self.assertNotIn('h', looks)

    @skipped_without_kept_looks
    def test_a_look_reading_the_code_of_a_function_whose_look_changes_it_is_taken_in_the_same_sweep(self):
        ast = _parsed_with_its_functions(_CALLERS_OF_F)
        _looks_of(ast, _ChangingFOnceXIsUnread)
        _without_the_use_of_x(ast)
        self.assertEqual(_looks_of(ast, _ChangingFOnceXIsUnread)[:3], ['f', 'g', 'h'])

    def test_in_a_walk_a_look_reading_the_code_of_a_function_nested_in_its_unit_is_taken_where_that_function_is_due(self):
        ast = _parsed_with_its_functions(_A_READER_AROUND_F)
        _looks_of(ast, _ReadingTheCodeOfFInOneWalk)
        _without_the_use_of_x(ast)
        self.assertIn('w', _looks_of(ast, _ReadingTheCodeOfFInOneWalk))

    @skipped_without_kept_looks
    def test_a_walk_reaches_a_unit_nested_two_units_deep_through_a_unit_it_does_not_look_at_where_the_code_around_places_it(self):
        ast = _parsed(_A_WALK_THROUGH_B)
        _looks_of(ast, _RecordingTheCallsInOneWalk)
        _statement_replaced(ast, 'a', 'use(1);', 'use(10);')
        _statement_replaced(ast, 'n', 'use(2);', 'use(20);')
        _VISITS.clear()
        _looks_of(ast, _RecordingTheCallsInOneWalk)
        self.assertEqual(_VISITS, ['use(10);', 'use(20);', 'use(b);', 'use(3);'])

    @skipped_without_kept_looks
    def test_a_look_reading_which_node_holds_its_unit_is_taken_again_once_an_edit_gives_its_root_another_holder(self):
        for label, (source, edit) in A_ROOT_GIVEN_ANOTHER_HOLDER.items():
            with self.subTest(label):
                ast = _parsed(source)
                _looks_of(ast, _AskingWhichNodeHoldsItsFunction)
                edit(ast)
                self.assertIn('JsFunctionExpression', _looks_of(ast, _AskingWhichNodeHoldsItsFunction))

    def test_a_look_reading_which_node_holds_its_unit_is_taken_in_the_sweep_where_an_earlier_look_gives_its_root_another_holder(self):
        pass_type = _TakingOffTheParenthesesAroundGOnceEChangesAndFoldingInGOnceTheyAreGone
        ast = _parsed_with_its_functions(
            'function e() { use(1); } function d() { use(3); } var y = (function g() { return 1; }); use(y, d, e);'
        )
        _looks_of(ast, pass_type)
        _statement_replaced(ast, 'e', 'use(1);', 'use(10);')
        self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))
        self.assertIn('var y = function g() { return 2; };', _printed(ast))

    def test_a_reader_is_taken_where_its_pass_renews_its_models_before_its_turn(self):
        pass_type = _RenewingAtTheLookAfterAnEditAndFoldingInRWhereXIsUnread
        ast = _parsed_with_its_functions(
            'var x; function e() { use(1); } function q() { use(x); use(7); }'
            ' function r() { use(5); } function d() { use(3); } use(e, q, r, d);'
        )
        _looks_of(ast, pass_type)
        _statement_replaced(ast, 'e', 'use(1);', 'use(10);')
        self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))
        self.assertEqual(_printed(_named(ast, 'r')), 'function r() { use(50); }')

    def test_a_reader_of_a_function_is_taken_where_an_earlier_look_of_the_sweep_renamed_a_function_declared_in_it(self):
        pass_type = _RenamingGOnceItReturnsTwoAndFoldingInROnceTheFunctionInXIsNamedH
        ast = _parsed_with_its_functions(
            'function x() { function g() { return 1; } return 0; } function r() { return 7; } use(x, r);'
        )
        _looks_of(ast, pass_type)
        _statement_replaced(ast, 'g', 'return 1;', 'return 2;')
        self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))
        self.assertEqual(_printed(_named(ast, 'r')), 'function r() { return 8; }')

    def test_a_reader_of_a_function_is_taken_where_an_earlier_look_of_the_sweep_edited_the_key_of_a_class_field_in_it(self):
        pass_type = _FoldingTheKeyOfAFieldHoldingSixAndFoldingInROnceTheKeyOfTheFieldInXIsFolded
        ast = _parsed_with_its_functions(
            'function x() { class C { [k + 1] = 5; } return C; } function r() { return 7; } use(x, r);'
        )
        _looks_of(ast, pass_type)
        value = _field_of_the_class_in(_named(ast, 'x')).value
        assert isinstance(value, JsNumericLiteral)
        set_value(value, 'value', 6.0)
        self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))
        self.assertEqual(_printed(_named(ast, 'r')), 'function r() { return 8; }')

    def test_a_walk_looks_at_the_unit_between_two_due_units_where_a_renewal_came_before_it(self):
        pass_type = _DroppingTheUseOfXInAOnceItUsesTenAndFoldingWhereXIsUnread
        ast = _parsed('var x; function a() { use(1); use(x); function b() { use(5); function n() { use(2); } use(n); } use(b); } use(a);')
        _looks_of(ast, pass_type)
        _statement_replaced(ast, 'a', 'use(1);', 'use(10);')
        _statement_replaced(ast, 'n', 'use(2);', 'use(20);')
        self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))
        self.assertIn('function b() { use(50);', _printed(ast))

    def test_a_walk_looks_at_a_statement_at_the_top_between_the_program_and_a_due_unit_where_a_renewal_came_before_it(self):
        pass_type = _DroppingTheUseOfXInAOnceItUsesTenAndFoldingWhereXIsUnread
        for the_program_is_due in (False, True):
            with self.subTest(the_program_is_due=the_program_is_due):
                ast = _parsed(
                    'var x; function a() { use(1); use(x); }'
                    ' function b() { use(5); function n() { use(2); } use(n); } use(a, b);'
                )
                _looks_of(ast, pass_type)
                _statement_replaced(ast, 'a', 'use(1);', 'use(10);')
                _statement_replaced(ast, 'n', 'use(2);', 'use(20);')
                if the_program_is_due:
                    set_child_list(ast, 'body', [*ast.body, _parsed('use(0);').body[0]])
                self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))
                self.assertIn('function b() { use(50);', _printed(ast))

    def test_in_a_walk_a_look_reading_the_code_of_a_function_nested_in_its_unit_is_taken_where_the_walk_passes_through_it(self):
        pass_type = _ReadingQFromRAndFoldingInRAfterBOnceBUsesFifty
        ast = _parsed_with_its_functions(
            'var x; function q() { use(1); } function r() { function y() { use(1); use(x); }'
            ' function b() { use(5); function n() { use(2); } use(n); } use(7); use(y, b); } use(q, r);'
        )
        _looks_of(ast, pass_type)
        _statement_replaced(ast, 'y', 'use(1);', 'use(10);')
        _statement_replaced(ast, 'n', 'use(2);', 'use(20);')
        self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))
        self.assertIn('use(70); use(y, b);', _printed(ast))

    def test_without_pins_a_look_reading_the_code_of_a_function_an_earlier_look_of_its_sweep_changed_is_not_refused(self):
        pass_type = _ReadingQFromRAndFoldingInRAfterBOnceBUsesFifty
        ast = _parsed_with_its_functions(
            'var x; function q() { use(1); } function r() { function y() { use(1); use(x); }'
            ' function b() { use(5); function n() { use(2); } use(n); } use(7); use(y, b); } use(q, r);'
        )
        with mock.patch.object(ModelCacheBase, 'holding', False):
            _looks_of(ast, pass_type)
            _statement_replaced(ast, 'y', 'use(1);', 'use(10);')
            _statement_replaced(ast, 'n', 'use(2);', 'use(20);')
            try:
                disagreement = _disagreement_with_a_run_sparing_none(ast, pass_type)
            except UnitReadRefused as refusal:
                self.fail(F'the look at r was refused: {refusal}')
        self.assertIsNone(disagreement)
        self.assertIn('use(70); use(y, b);', _printed(ast))

    def test_a_reader_of_a_function_is_taken_again_once_an_edit_gives_the_root_of_that_function_another_holder(self):
        pass_type = _FoldingInROnceGStandsOutsideParentheses
        ast = _parsed_with_its_function_expressions('function r() { return 7; } var y = (function g() { return 1; }); use(y, r);')
        _looks_of(ast, pass_type)
        parentheses = next(node for node in ast.walk() if isinstance(node, JsParenthesizedExpression))
        assert parentheses.expression is not None
        _replace_in_parent(parentheses, parentheses.expression)
        self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))
        self.assertEqual(_printed(_named(ast, 'r')), 'function r() { return 8; }')

    @backlog
    @skipped_without_kept_looks
    def test_a_renewal_in_a_sweep_reaches_a_unit_no_edit_made_due_in_that_sweep(self):
        pass_type = _DroppingTheUseOfXInAOnceItUsesTenAndFoldingWhereXIsUnread
        ast = _parsed('var x; function a() { use(1); use(x); } function c() { use(5); } use(a, c);')
        _looks_of(ast, pass_type)
        _statement_replaced(ast, 'a', 'use(1);', 'use(10);')
        self.assertIsNone(_disagreement_with_a_run_sparing_none(ast, pass_type))


class _RemovingFunctionsNoCallWasMetOf(_Recording):
    reach = Reach.NESTED

    def __init__(self):
        super().__init__()
        self._called: set[str] = set()

    def visit_JsCallExpression(self, node: JsCallExpression):
        if isinstance(node.callee, JsIdentifier):
            self._called.add(node.callee.name)
        return self.generic_visit(node)

    def look_at_program(self, program: Node) -> None:
        assert isinstance(program, JsScript)
        kept = [
            statement for statement in program.body
            if not isinstance(statement, JsFunctionDeclaration) or statement.id is None or statement.id.name in self._called
        ]
        if len(kept) != len(program.body):
            set_child_list(program, 'body', kept)
            self.mark_changed()


class _FoldingWhereTheFlagAboveIsSet(_Recording):

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if not isinstance(argument, JsIdentifier) or argument.name != 'flag':
            return None
        if 'var flag = 1' in _printed(scripts.tree_root(node)):
            return JsReturnStatement(argument=_number(1))
        return None


class _SettingTheFlag(Transformer):

    def visit_JsVariableDeclaration(self, node: JsVariableDeclaration):
        literal = next((item for item in node.walk() if isinstance(item, JsNumericLiteral) and item.value == 0), None)
        if literal is not None and _replace_in_parent(literal, _number(1)):
            self.mark_changed()
        return None


class TestTheCheckOfAUnitPass(TestBase):

    def _checked(self, ast: JsScript, *transformers: type[Transformer]) -> JsScript:
        with checks(on=False), mock.patch.object(JsPassRecords, 'check', True):
            return _driven(ast, *transformers)

    def test_fails_a_pass_whose_spared_unit_has_work_once_an_edit_elsewhere_gives_it_some(self):
        ast = _parsed('var flag = 0; function f() { return flag; } console.log(f());')
        with self.assertRaises(PassRecordDisagrees):
            self._checked(ast, _FoldingWhereTheFlagAboveIsSet, _SettingTheFlag)

    def test_fails_a_pass_that_decides_at_the_end_of_its_run_from_what_its_looks_counted(self):
        source = 'function used() { return 1; } function caller() { return used(); } var x = 1 + 1; console.log(caller());'
        with self.subTest('without the check'):
            ast = _parsed(source)
            _looks_of(ast, _RemovingFunctionsNoCallWasMetOf, _FoldingOnePlusOne)
            self.assertEqual(_printed(ast), _printed(_parsed('var x = 2; console.log(caller());')))
        with self.subTest('with the check'), self.assertRaises(PassRecordDisagrees):
            self._checked(_parsed(source), _RemovingFunctionsNoCallWasMetOf, _FoldingOnePlusOne)

    def test_fails_records_that_do_not_tell_the_run_again_what_a_spared_unit_told_it(self):
        ast = _parsed("function waits() { return 'later'; } var x = 1 + 1; console.log(waits(), x);")
        with mock.patch.object(passrecords._Looks, 'tell_again', lambda self: None):
            with self.assertRaises(PassRecordDisagrees):
                self._checked(ast, _FoldingOnTheSettledTree, _FoldingOnePlusOne)

    def test_keeps_a_fold_made_under_the_write_speculation_where_it_is_discharged_and_undoes_it_where_it_is_not(self):
        for others, printed in (
            ((), "function tamper(f) { [].constructor.prototype[k()] = f; } function waits() { return 'later'; }"),
            ((_DroppingTheTamperOnceAFoldIsMade,), "function tamper(f) {} function waits() { return 'now'; }"),
        ):
            with self.subTest(others=[other.__name__ for other in others]):
                ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
                with checks():
                    _driven(ast, _FoldingWhereWritesAreFollowed, *others)
                self.assertTrue(_printed(ast).startswith(printed))

    @skipped_without_kept_looks
    def test_fails_a_pass_whose_unit_spared_in_a_later_sweep_has_work_the_run_sparing_none_does(self):
        ast = _parsed('var flag = 0; function m() { return flag; } function s() { return 2; } console.log(m(), s());')
        _looks_of(ast, _CountingDownAndFoldingTheFlagWhereAOneIsReturned)
        set_value(_literal_in(ast, 's'), 'value', 2.0)
        with self.assertRaises(PassRecordDisagrees):
            self._checked(ast, _CountingDownAndFoldingTheFlagWhereAOneIsReturned)

    def test_passes_a_unit_pass_that_keeps_to_its_records(self):
        for transformers in (
            (_LookingAtEveryUnit, _RaisingTwoToTwenty),
            (_FoldingOnTheSettledTree, _FoldingOnePlusOne),
            (_FoldingWhereWritesAreFollowed, _DroppingTheTamper),
            (_TakingKeptAnswers,),
            (_CountingDown,),
        ):
            with self.subTest(transformers=[transformer.__name__ for transformer in transformers]):
                ast = _parsed(F'{_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING} var y = 1 + 1; f(2);')
                with checks():
                    _driven(ast, *transformers)
                    _replace_in_parent(ast.body[-1], _parsed('f(3);').body[0])
                    _driven(ast, *transformers)

    def test_passes_a_unit_pass_whose_looks_at_the_units_its_run_made_tell_the_run_what_looks_sparing_none_tell(self):
        ast = _parsed('function a() { return 1; } function b() { return 2; } console.log(a(), b());')
        _looks_of(ast, _MakingAFunctionThatWaits)
        body = _named(ast, 'a').body
        assert body is not None
        set_child(body.body[0], 'argument', make_string_literal('make'))
        self._checked(ast, _MakingAFunctionThatWaits)

    def test_fails_a_pass_whose_spared_unit_raises_once_an_edit_elsewhere_reaches_it(self):
        ast = _parsed('function plain() { return 1; } var x = 1 + 1; console.log(plain(), x);')
        with self.assertRaises(PassRecordDisagrees):
            self._checked(ast, _RaisingInPlainOnceTheSumIsFolded, _FoldingOnePlusOne)

    def test_leaves_the_program_a_run_without_it_leaves_where_a_run_sparing_none_discharges_the_write_speculation(self):
        passes = (_FoldingAtEveryReturnWhereWritesAreFollowed, _DroppingTheTamperOnceAFoldIsMade)
        unchecked = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
        _looks_of(unchecked, *passes)
        checked = self._checked(_parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING), *passes)
        self.assertIn("return 'now'", _printed(unchecked))
        self.assertEqual(_printed(checked), _printed(unchecked))


class TestAnObserverOfTheRun(TestBase):

    def test_leaves_the_program_a_run_without_it_leaves_where_it_asks_the_models_around_every_pass(self):
        source = 'let v = 1; if (v) a(), b(); function f() { while (v) c(), d(); } f();'
        observed = _parsed(source)
        deobfuscate(observed, observer=_AskingTheModelsAroundEveryPass())
        self.assertEqual(JsSynthesizer().convert(observed), deobfuscate_source(source))


class TestACallKeepingNoLooks(TestBase):

    def _looks_of_a_call_keeping_none(self, ast: JsScript, *transformers: type[Transformer]) -> list[str]:
        with mock.patch.object(JsPassRecords, 'keeping_looks', False):
            return _looks_of(ast, *transformers)

    def test_looks_at_every_unit_of_a_tree_the_call_before_left_unchanged(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtEveryUnit)
        self.assertEqual(self._looks_of_a_call_keeping_none(ast, _LookingAtEveryUnit), ['f', 'g', 'h', 'program'])

    def test_makes_the_edit_the_call_before_missed_in_a_unit_it_spared(self):
        ast = _parsed('var flag = 0; function f() { return flag; } console.log(f());')
        _looks_of(ast, _FoldingWhereTheFlagAboveIsSet, _SettingTheFlag)
        self._looks_of_a_call_keeping_none(ast, _FoldingWhereTheFlagAboveIsSet, _SettingTheFlag)
        self.assertEqual(_printed(ast), _printed(_parsed('var flag = 1; function f() { return 1; } console.log(f());')))

    def test_spares_in_its_later_runs_the_units_no_edit_reached(self):
        looks = self._looks_of_a_call_keeping_none(_parsed(_THREE_FUNCTIONS), _LookingAtEveryUnit, _RaisingTwoToTwenty)
        self.assertEqual(looks, ['f', 'g', 'h', 'program', 'g'])

    def test_runs_no_pass_again_that_looks_at_the_whole_program_over_a_tree_the_call_before_left_unchanged(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _RecordingTheWholeProgram)
        self.assertEqual(self._looks_of_a_call_keeping_none(ast, _RecordingTheWholeProgram), [])
