"""
What `refinery.lib.scripts.ps1.deobfuscation.emulator._Ps1Interpreter` computes for an expression,
held against what a real Windows PowerShell 5.1 host printed for the same expression. No host is run
from here: the measurements are the ones already taken and checked in as
`test.lib.scripts.ps1.test_oracle.TYPE_TRANSCRIPTS`, and this module reads them as data.

A recorded value is the .NET type the host stamped it with and the text it wrote, and the
interpreter's answer is held against both: its type, and the text a string conversion of it writes,
which for every type the recording holds is the text the host wrote. A `Single` is the one type the
interpreter holds no value of, which is why the types that leave the population are pinned by name
beside the population itself.

Two populations, because refusing to answer and answering wrongly are different things and the
deobfuscator only survives one of them. `_measured_rows` is what 5.1 computed a value for, and a
divergence there is a wrong constant folded into the emitted script. `_thrown_rows` is what 5.1
produced no value for, where the only safe answer is to refuse as well: any value at all folds a
constant into a script that has none there, whether 5.1 stepped over the erroring statement and left
`$t` unset or the error stopped the run outright.

Both ledgers hold the *values* rather than prose, and are compared whole. An entry states what 5.1
printed and what the interpreter answered instead, so a failure can be read without leaving this
file; and because the wrong answer is pinned too, a divergence that changes its shape fails as
loudly as one that appears or is fixed.
"""
from __future__ import annotations

import functools
import re
import unittest

from typing import NamedTuple

from test.lib.scripts.ps1.test_oracle import TYPE_TRANSCRIPTS

from refinery.lib.scripts.ps1.analysis.values import (
    NULL,
    Ps1Fact,
    coerced_text,
    elements_of,
    frozen,
    type_of,
)
from refinery.lib.scripts.ps1.deobfuscation.emulator import (
    InvokeExpression,
    _Ps1Interpreter,
    _Ps1InterpreterError,
)
from refinery.lib.scripts.ps1.model import Ps1AssignmentExpression, Ps1ExpressionStatement
from refinery.lib.scripts.ps1.parser import Ps1Parser

#: The two exceptions every caller of the interpreter catches — `Ps1FunctionEvaluator`,
#: `Ps1ForEachPipeline` and `evaluate_truthy` alike. Anything else escapes into the unit, so it is
#: neither an answer nor a refusal and is not counted as either.
_REFUSALS = (_Ps1InterpreterError, InvokeExpression)

_ROW = re.compile(r'\$t = (?P<expression>.+); Write-Output \(,\$t\); Write-Output \$t')


class _Witness(NamedTuple):
    """
    One value as the recording holds it: the .NET type the host stamped it with, empty for `$null`,
    and the text it wrote.
    """
    carried: str
    rendered: str


class _Divergence(NamedTuple):
    measured: _Witness
    computed: _Witness


class _Coverage(NamedTuple):
    measured: int
    answered: int


#: How many rows of each measured .NET type are held against the interpreter, and how many of those
#: it computes a value for at all. A census rather than a total, so that a type whose rows stop
#: being compared cannot hide behind another type's growth — and a row that turns from an answer
#: into a refusal moves a number here rather than quietly leaving the comparison below.
COVERAGE: dict[str, _Coverage] = {
    ''               : _Coverage(5, 4),
    'System.Boolean' : _Coverage(173, 157),
    'System.Byte'    : _Coverage(9, 9),
    'System.Char'    : _Coverage(8, 8),
    'System.Decimal' : _Coverage(57, 49),
    'System.Double'  : _Coverage(45, 37),
    'System.Int16'   : _Coverage(2, 2),
    'System.Int32'   : _Coverage(121, 108),
    'System.Int64'   : _Coverage(29, 28),
    'System.SByte'   : _Coverage(3, 3),
    'System.String'  : _Coverage(66, 54),
    'System.UInt16'  : _Coverage(2, 2),
    'System.UInt32'  : _Coverage(6, 5),
    'System.UInt64'  : _Coverage(2, 2),
}

#: The measured types the interpreter holds no value of, and how many rows each takes out of the
#: population.
TYPES_OUTSIDE_THE_POPULATION: dict[str, int] = {
    'System.Single' : 1,
}

#: How many measured rows write a collection rather than one value. Such a row's two witnesses
#: disagree by design — writing a collection unrolls it, so the container's type stands on the first
#: line and its elements' on the rest — and the population is the rows whose witnesses agree.
COLLECTION_ROWS: int = 18

#: How many measured rows 5.1 produced no value for, by stepping over the erroring statement or by
#: stopping the run. The population `ANSWERED_THROWS` is drawn from.
THROWING_ROWS: int = 51

#: Where the interpreter computes a value 5.1 did not. Each entry is a constant the deobfuscator
#: folds wrongly into the script it emits.
DIVERGENCES: dict[str, _Divergence] = {
    # `-match` is not Python's `re.IGNORECASE`, which folds the long s onto s where .NET does not.
    "'ſ' -match 's'": _Divergence(
        _Witness('System.Boolean', 'False'),
        _Witness('System.Boolean', 'True'),
    ),
    # The numeral is a negative zero, whose text the value domain declines to write because 5.1's
    # two spellings of it were never told apart; the value itself is the one the numeral spells.
    '-0.0': _Divergence(
        _Witness('System.Double', '0'),
        _Witness('System.Double', '<no text>'),
    ),
}

#: Where 5.1 produced no value and the interpreter answered anyway, with the value it answered. Each
#: entry is an expression the host has none for, folded into a constant the script could never hold.
ANSWERED_THROWS: dict[str, _Witness] = {
}


def _witness(line: str) -> _Witness:
    kind, carried, rendered = line.split('\t')
    assert kind == 'OUT', line
    return _Witness(carried, rendered)


def _witnessed(fact: Ps1Fact) -> _Witness:
    """
    A value the interpreter computed, as the recording would hold it.
    """
    if fact is NULL:
        return _Witness('', '<null>')
    found = type_of(fact)
    text = coerced_text(fact)
    return _Witness('' if found is None else str(found), '<no text>' if text is None else text)


def _rows() -> dict[str, tuple[str, ...]]:
    """
    Every measured row that assigns one expression to `$t` and writes it twice, keyed by the
    expression. The selection is textual so that it cannot depend on the interpreter it is used to
    test, and a row that stops being selected moves a pinned count rather than dropping out.
    """
    found = {}
    for row, transcript in TYPE_TRANSCRIPTS.items():
        match = _ROW.fullmatch(row)
        if match is not None:
            found[match.group('expression')] = transcript
    return found


def _valued_rows() -> dict[str, tuple[str, ...]]:
    """
    Every measured row whose expression produced a value: its first transcript line is that value on
    the output stream. A row whose expression errored leads with `ERROR` where 5.1 stepped over the
    statement and left `$t` unset, or with `THROW` where the error ended the run before `$t` was
    written twice — both are the absence of a value and belong to `_thrown_rows`.
    """
    return {
        expression: transcript
        for expression, transcript in _rows().items()
        if transcript[0].startswith('OUT\t')
    }


@functools.lru_cache(maxsize=1)
def _measured_rows() -> dict[str, _Witness]:
    """
    Every measured row that carries one value of a type the interpreter holds, as that value. A row
    whose two witnesses differ wrote a collection and is not a measurement of one value.
    """
    found = {}
    for expression, transcript in _valued_rows().items():
        if expression in _collection_rows():
            continue
        witness = _witness(transcript[0])
        if witness.carried not in TYPES_OUTSIDE_THE_POPULATION:
            found[expression] = witness
    return found


@functools.lru_cache(maxsize=1)
def _collection_rows() -> tuple[str, ...]:
    return tuple(
        expression
        for expression, transcript in _valued_rows().items()
        if len(transcript) != 2 or transcript[0] != transcript[1]
    )


@functools.lru_cache(maxsize=1)
def _types_outside_the_population() -> dict[str, int]:
    found: dict[str, int] = {}
    for expression, transcript in _valued_rows().items():
        if expression in _collection_rows():
            continue
        carried = _witness(transcript[0]).carried
        if carried in TYPES_OUTSIDE_THE_POPULATION:
            found[carried] = found.get(carried, 0) + 1
    return found


@functools.lru_cache(maxsize=1)
def _thrown_rows() -> tuple[str, ...]:
    """
    Every measured row whose expression produced no value: its first transcript line is the error the
    expression raised rather than a value on the output stream, whether 5.1 stepped over the statement
    or the error ended the run. The interpreter's only safe answer is to refuse each one alike.
    """
    return tuple(
        expression
        for expression, transcript in _rows().items()
        if not transcript[0].startswith('OUT\t')
    )


def _assigned(expression: str):
    """
    The expression as the interpreter meets it in a measured row: the right hand side of the
    assignment the row wrote it in, rather than the same text parsed on its own.
    """
    statement = Ps1Parser(F'$t = {expression}').parse().body[0]
    assert isinstance(statement, Ps1ExpressionStatement), expression
    assignment = statement.expression
    assert isinstance(assignment, Ps1AssignmentExpression), expression
    return assignment.value


class _Outcome(NamedTuple):
    answered: bool
    value: Ps1Fact


@functools.lru_cache(maxsize=None)
def _computed(expression: str) -> _Outcome:
    """
    What the interpreter makes of a measured expression, or that it declined to say. Only the two
    exceptions the interpreter's callers catch count as declining; any other one escapes, because a
    caller that does not catch it does not get a refusal from it either.
    """
    try:
        return _Outcome(True, frozen(_Ps1Interpreter()._eval(_assigned(expression))))
    except _REFUSALS:
        return _Outcome(False, NULL)


def _answers() -> dict[str, _Witness]:
    return {
        expression: _witnessed(outcome.value)
        for expression in _measured_rows()
        if (outcome := _computed(expression)).answered
    }


def _divergences() -> dict[str, _Divergence]:
    found = {}
    for expression, computed in _answers().items():
        measured = _measured_rows()[expression]
        if computed != measured:
            found[expression] = _Divergence(measured, computed)
    return found


def _answered_throws() -> dict[str, _Witness]:
    return {
        expression: _witnessed(outcome.value)
        for expression in _thrown_rows()
        if (outcome := _computed(expression)).answered
    }


class TestPs1InterpreterComputesWhatWindowsPowerShellComputed(unittest.TestCase):

    maxDiff = None

    def test_the_value_it_computes_is_the_measured_one_wherever_no_divergence_is_recorded(self):
        for expression, computed in _answers().items():
            if expression in DIVERGENCES:
                continue
            with self.subTest(expression):
                self.assertEqual(computed, _measured_rows()[expression])

    def test_the_expressions_it_computes_a_different_value_for_are_the_ones_recorded(self):
        self.assertEqual(_divergences(), DIVERGENCES)

    def test_the_rows_held_against_the_recording_are_the_ones_recorded(self):
        measured: dict[str, list[int]] = {}
        for expression, row in _measured_rows().items():
            counted = measured.setdefault(row.carried, [0, 0])
            counted[0] += 1
            counted[1] += _computed(expression).answered
        self.assertEqual(
            {carried: _Coverage(*counted) for carried, counted in measured.items()}, COVERAGE)

    def test_the_measured_types_it_holds_no_value_of_are_the_ones_recorded(self):
        self.assertEqual(_types_outside_the_population(), TYPES_OUTSIDE_THE_POPULATION)

    def test_where_it_answers_a_collection_row_it_answers_the_elements_the_host_wrote(self):
        """
        A collection row is out of the one-value population because its two witnesses disagree,
        but the second one — `Write-Output $t` — unrolls the collection into its elements, so an
        answer for one is still held against the host: elementwise, and as a collection at all,
        because a scalar folded in place of the array a script counts over is a wrong answer too.
        """
        for expression in _collection_rows():
            outcome = _computed(expression)
            if not outcome.answered:
                continue
            with self.subTest(expression):
                elements = elements_of(outcome.value)
                self.assertIsNotNone(elements)
                self.assertEqual(
                    [_witnessed(one) for one in elements or ()],
                    [_witness(line) for line in _rows()[expression][1:]],
                )

    def test_the_measured_rows_that_write_a_collection_are_as_many_as_recorded(self):
        self.assertEqual(len(_collection_rows()), COLLECTION_ROWS)


class TestPs1InterpreterRefusesWhatWindowsPowerShellRefused(unittest.TestCase):
    """
    An expression a 5.1 host errors on has no value, so an interpreter that produces one has folded a
    constant the script never held — 5.1 either steps over the statement and leaves `$t` unset or
    stops the run. Refusing to answer is the safe outcome and the only correct one here, which is why
    these rows are held apart from the ones that measure a value.
    """

    maxDiff = None

    def test_the_measured_throws_it_answers_anyway_are_the_ones_recorded(self):
        self.assertEqual(_answered_throws(), ANSWERED_THROWS)

    def test_the_measured_throws_are_as_many_as_recorded(self):
        self.assertEqual(len(_thrown_rows()), THROWING_ROWS)


class TestPs1InterpreterRaisesOnlyWhatItsCallersCatch(unittest.TestCase):
    """
    `Ps1FunctionEvaluator`, `Ps1ForEachPipeline` and `evaluate_truthy` each catch
    `_Ps1InterpreterError` and `InvokeExpression` and nothing else, so any other exception leaves
    the interpreter and takes the unit down with it.
    """

    def test_no_measured_expression_raises_anything_else(self):
        escaping = []
        for expression in (*_measured_rows(), *_thrown_rows()):
            try:
                _computed(expression)
            except Exception as error:
                escaping.append(F'{expression!r}: {type(error).__name__}')
        self.assertEqual(escaping, [])
