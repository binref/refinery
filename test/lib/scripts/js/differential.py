"""
SECURITY: `before_and_after` and every other helper here that reports what an engine makes of a
program runs Node on it. Give them only programs a test writes out by hand, never anything from the
sample corpus.
"""
from __future__ import annotations

import unittest

from enum import Enum, auto
from typing import Any, Callable, Mapping, NamedTuple, Sequence

from test import TestBase
from test.lib.scripts import a_program
from test.lib.scripts.js.node.oracle import (
    Behavior,
    JsEvaluation,
    behavior,
    completion_values,
    host_behavior,
    requires_node,
    window_behavior,
)
from test.lib.scripts.js.run import deobfuscate_source, folded
from test.lib.scripts.js.text import NL

from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.options import ExecutionModel


def evaluated_in_a_body(receiver: str, read: str, installs: str = '') -> str:
    body = a_program(F"""
        function f() {{ var v = {receiver}; return {read}; }}
        console.log(f());
    """)
    return F'{installs}\n{body}' if installs else body


def returned_from_a_body(body: str) -> str:
    return a_program(F"""
        function f() {{ {body} }}
        console.log(f());
    """)


def a_walk_of(receiver: str, installs: str = '') -> str:
    """
    The names are concatenated rather than joined, so a row that changes `Array.prototype` asks only
    whether the walk is answered, not whether a `join` is.
    """
    walk = F"var t = ''; for (var k in {receiver}) t += k; return t;"
    body = returned_from_a_body(walk)
    return F'{installs}\n{body}' if installs else body


def an_accessor_at(prototype: str, key: str) -> str:
    return (
        F"Object.defineProperty({prototype}, '{key}', "
        F"{{get: function () {{ return 'G'; }}}});"
    )


class Reading(Enum):
    """
    How an engine runs a program and what its deobfuscation is told about it. `MODULE` runs it as a
    CommonJS file and deobfuscates it for a module of either kind, `COMMONJS` tells the
    deobfuscation it is a CommonJS file, `ES_MODULE` runs it as an ES module, `SCRIPT` as a classic
    global script, and `WINDOW` as a classic script in a browser window.
    """
    MODULE = auto()
    COMMONJS = auto()
    ES_MODULE = auto()
    SCRIPT = auto()
    WINDOW = auto()

    def read(
        self,
        source: str,
        environment: HostEnvironment = HostEnvironment.universal,
    ) -> tuple[Behavior, Behavior]:
        return (self.behaves(source), self.deobfuscated(source, environment))

    def behaves(self, source: str) -> Behavior:
        if self is Reading.SCRIPT:
            return host_behavior(source)
        if self is Reading.WINDOW:
            return window_behavior(source)
        return behavior(source, module=self is Reading.ES_MODULE)

    def deobfuscated(
        self,
        source: str,
        environment: HostEnvironment = HostEnvironment.universal,
    ) -> Behavior:
        if self is Reading.SCRIPT:
            return host_behavior(folded(source, environment=environment))
        if self is Reading.WINDOW:
            return window_behavior(folded(source, environment=environment))
        if self is Reading.COMMONJS:
            return behavior(deobfuscate_source(source, execution=ExecutionModel.commonjs, environment=environment))
        deobfuscated = deobfuscate_source(source, execution=ExecutionModel.module, environment=environment)
        return behavior(deobfuscated, module=self is Reading.ES_MODULE)


def before_and_after(
    source: str,
    reading: Reading = Reading.MODULE,
    environment: HostEnvironment = HostEnvironment.universal,
) -> tuple[Behavior, Behavior]:
    """
    What Node makes of *source* and of its deobfuscation, each run as *reading* says.
    """
    return reading.read(source, environment)


def each_program_still_prints(
    test: unittest.TestCase,
    rows: Mapping[str, str],
    read: Callable[[str], tuple[Behavior, Behavior]] = Reading.MODULE.read,
):
    """
    Assert that each program of *rows* and its deobfuscation both print what the row holds, where
    *read* gives what Node makes of a program and of its deobfuscation.
    """
    test.assertEqual(
        {source: read(source) for source in rows},
        {source: ((prints, None), (prints, None)) for source, prints in rows.items()},
    )


#: The two models a test asks the deobfuscation under: the trusting one, then the suspecting one,
#: as the `strict` switch of `refinery.djs` names them.
BOTH_MODELS = (False, True)


def what_each_script_prints(rows: Mapping[str, tuple[str, Behavior]]) -> dict[str, Behavior]:
    """
    What each script of *rows*, a label mapped to a classic script and what it prints, prints where
    a host runs it.
    """
    return {label: host_behavior(source) for label, (source, _) in rows.items()}


def what_each_script_pins(rows: Mapping[str, tuple[str, Behavior]]) -> dict[str, Behavior]:
    return {label: pinned for label, (_, pinned) in rows.items()}


def what_each_deobfuscated_script_prints(
    rows: Mapping[str, tuple[str, Behavior]],
) -> dict[tuple[str, bool], Behavior]:
    """
    What the deobfuscation of each script of *rows* prints where a host runs it, under each of
    `BOTH_MODELS`.
    """
    return {
        (label, strict): host_behavior(folded(source, strict=strict))
        for label, (source, _) in rows.items()
        for strict in BOTH_MODELS
    }


def what_each_deobfuscated_script_pins(
    rows: Mapping[str, tuple[str, Behavior]],
) -> dict[tuple[str, bool], Behavior]:
    return {(label, strict): pinned for label, (_, pinned) in rows.items() for strict in BOTH_MODELS}


@requires_node
class NodeDecides(TestBase):
    """
    A test whose programs Node runs as CommonJS files, before and after one call of the
    deobfuscation, which is told that a program is a classic script unless the options of a check
    say otherwise.
    """

    def _check(self, source: str, **options: Any) -> str:
        deobfuscated = deobfuscate_source(source, **options)
        self.assertEqual(
            behavior(source),
            behavior(deobfuscated),
            F'deobfuscation changed observable behavior; result was:\n{deobfuscated}',
        )
        return deobfuscated

    def _check_against_a_misfold(self, source: str, misfolded: str):
        self.assertNotEqual(
            behavior(source),
            behavior(misfolded),
            'the program does not discriminate: it behaves as its misfolded form does',
        )
        self._check(source)

    def _prints(self, source: str, output: str):
        self.assertEqual(behavior(source), (output, None))
        deobfuscated = deobfuscate_source(source)
        self.assertEqual(
            behavior(deobfuscated),
            (output, None),
            F'deobfuscation changed observable behavior; result was:\n{deobfuscated}',
        )

    def _check_host(self, source: str, *, calls: tuple[str, ...], entrypoints: tuple[str, ...] = ()):
        deobfuscated = deobfuscate_source(source, entrypoints=entrypoints)
        self.assertEqual(
            host_behavior(source, calls=calls),
            host_behavior(deobfuscated, calls=calls),
            F'deobfuscation changed what a host observes; result was:\n{deobfuscated}',
        )


class Unpinned(Enum):
    """
    What a row pins for a program that prints one thing under one major version of Node that is not
    end-of-life and another under another one: nothing. The program and its deobfuscation are held
    to print the same under each version the suite runs on.
    """
    NODE_VERSIONS_DISAGREE = auto()


class Program(NamedTuple):
    text: str
    prints: Behavior | Unpinned
    reading: Reading = Reading.MODULE
    environment: HostEnvironment = HostEnvironment.universal

    def read(self) -> tuple[Behavior, Behavior]:
        return self.reading.read(self.text, self.environment)

    def behaves(self) -> Behavior:
        return self.reading.behaves(self.text)

    def deobfuscated(self) -> Behavior:
        return self.reading.deobfuscated(self.text, self.environment)

    @property
    def is_pinned(self) -> bool:
        return not isinstance(self.prints, Unpinned)

    def expected(self) -> Behavior:
        """
        What the program and its deobfuscation must print: what the row pins, or what the program
        prints under the Node the suite runs on where the versions of Node disagree on it.
        """
        if isinstance(prints := self.prints, Unpinned):
            return self.behaves()
        return prints

    def required(self) -> tuple[Behavior, Behavior]:
        expected = self.expected()
        return (expected, expected)


class FileProgram(NamedTuple):
    text: str
    as_commonjs: Behavior | Unpinned
    as_an_es_module: Behavior | Unpinned
    environment: HostEnvironment = HostEnvironment.universal

    def read_as(self, reading: Reading) -> Program:
        if reading is Reading.ES_MODULE:
            return Program(self.text, self.as_an_es_module, reading, self.environment)
        return Program(self.text, self.as_commonjs, reading, self.environment)


def as_classic_scripts(rows: Mapping[str, FileProgram]) -> dict[str, Program]:
    """
    *rows* read as classic global scripts that print what each row prints as a CommonJS file, which
    holds only for sloppy code reading no name the CommonJS wrapper binds and no top-level `this`.
    """
    return {
        label: Program(row.text, row.as_commonjs, Reading.SCRIPT, row.environment) for label, row in rows.items()
    }


def node_prints_what_each_row_pins(test: unittest.TestCase, rows: Mapping[str, FileProgram]):
    for label, row in rows.items():
        for reading in (Reading.COMMONJS, Reading.ES_MODULE):
            program = row.read_as(reading)
            if not program.is_pinned:
                continue
            with test.subTest(label=label, reading=reading.name):
                test.assertEqual(program.behaves(), program.prints)


def node_prints_what_each_program_pins(test: unittest.TestCase, rows: Mapping[str, Program]):
    for label, row in rows.items():
        if not row.is_pinned:
            continue
        with test.subTest(label=label):
            test.assertEqual(row.behaves(), row.prints)


def each_program_still_prints_what_it_pins(test: unittest.TestCase, rows: Mapping[str, Program]):
    for label, row in rows.items():
        with test.subTest(label=label):
            test.assertEqual(row.read(), row.required())


def each_reading_still_prints(
    test: unittest.TestCase,
    rows: Mapping[str, FileProgram],
    readings: tuple[Reading, ...],
):
    for label, row in rows.items():
        for reading in readings:
            program = row.read_as(reading)
            with test.subTest(label=label, reading=reading.name):
                test.assertEqual(program.read(), program.required())


def each_completion_value_still_holds(test: unittest.TestCase, programs: Sequence[str]):
    """
    Assert that the deobfuscation of each of *programs* that keeps the value a script completes
    with evaluates to what the program does, under each kind of `JsEvaluation`.
    """
    deobfuscated = [deobfuscate_source(program, preserve_script_return=True) for program in programs]
    for evaluation in JsEvaluation:
        before = completion_values(programs, evaluation)
        after = completion_values(deobfuscated, evaluation)
        for program, result, source_value, result_value in zip(programs, deobfuscated, before, after):
            with test.subTest(evaluation=evaluation.value, program=program):
                test.assertEqual(
                    result_value,
                    source_value,
                    F'deobfuscation changed what the program evaluates to; result was:\n{result}',
                )


def prints(*lines: str) -> Behavior:
    return (''.join(line + NL for line in lines), None)


def one_expected_failure_per_program(
    rows: Mapping[str, Program],
    marker: Callable[[Callable[..., Any]], Callable[..., Any]],
) -> Callable[[type], type]:
    """
    A class decorator installing two tests for each of *rows*, named after its label: one marked
    with *marker* that asserts the deobfuscation behaves as the row pins, and one that asserts the
    program itself does. A row that pins nothing gets only the first, which asserts that the
    deobfuscation behaves as the program does.
    """
    def install(entry: type) -> type:
        for label, row in rows.items():
            slug = label.replace(' ', '_').replace('-', '_')

            def test(self, row=row):
                self.assertEqual(row.deobfuscated(), row.expected())
            test.__name__ = F'test_{slug}_still_behaves_so'
            if hasattr(entry, test.__name__):
                raise AssertionError(F'{entry.__name__} already holds {test.__name__}')
            setattr(entry, test.__name__, marker(test))

            if not row.is_pinned:
                continue

            def anchored(self, row=row):
                self.assertEqual(row.behaves(), row.prints)
            anchored.__name__ = F'test_{slug}_prints_what_is_pinned'
            if hasattr(entry, anchored.__name__):
                raise AssertionError(F'{entry.__name__} already holds {anchored.__name__}')
            setattr(entry, anchored.__name__, anchored)
        return entry
    return install


def one_expected_failure_per_script(
    rows: Mapping[str, str],
    marker: Callable[[Callable[..., Any]], Callable[..., Any]],
    models: tuple[bool, ...],
) -> Callable[[type], type]:
    """
    A class decorator installing one test for each classic script of *rows*, named after its label
    and marked with *marker*, which asserts that its deobfuscation under each of *models*, the
    suspecting model where `True`, behaves as the script does where a host runs it.
    """
    def install(entry: type) -> type:
        for label, source in rows.items():
            def test(self, source=source):
                self.assertEqual(
                    {strict: host_behavior(folded(source, strict=strict)) for strict in models},
                    {strict: host_behavior(source) for strict in models},
                )
            test.__name__ = F"test_{label.replace(' ', '_').replace('-', '_')}"
            if hasattr(entry, test.__name__):
                raise AssertionError(F'{entry.__name__} already holds {test.__name__}')
            setattr(entry, test.__name__, marker(test))
        return entry
    return install


EVERY_MODULE_READING = (Reading.COMMONJS, Reading.MODULE, Reading.ES_MODULE)
