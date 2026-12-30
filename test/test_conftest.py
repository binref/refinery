from __future__ import annotations

import contextlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

import pytest

from pathlib import Path

from test import TestBase, conftest
from test.lib.scripts.js.node.oracle import behavior, requires_node


def a_configuration(cache: unittest.mock.Mock | None, **options: bool) -> unittest.mock.Mock:
    def getoption(name: str) -> bool:
        return options.get(name.lstrip('-').replace('-', '_'), False)
    config = unittest.mock.Mock(spec=['getoption'] if cache is None else ['getoption', 'cache'])
    config.getoption.side_effect = getoption
    if cache is not None:
        config.cache = cache
    return config


class TestTheFolderOfKeptNodeAnswers(unittest.TestCase):

    def test_the_answers_are_kept_in_the_folder_node_of_the_cache(self):
        cache = unittest.mock.Mock()
        cache.mkdir.return_value = Path('.pytest_cache', 'd', 'node')
        folder = conftest.node_answers_folder(a_configuration(cache))
        self.assertEqual(folder, Path('.pytest_cache', 'd', 'node'))
        cache.mkdir.assert_called_once_with('node')

    def test_a_cache_folder_that_cannot_be_made_keeps_no_answers(self):
        cache = unittest.mock.Mock()
        cache.mkdir.side_effect = PermissionError('read-only checkout')
        self.assertIsNone(conftest.node_answers_folder(a_configuration(cache)))

    def test_asking_node_about_every_program_keeps_no_answers_and_makes_no_folder(self):
        cache = unittest.mock.Mock()
        self.assertIsNone(conftest.node_answers_folder(a_configuration(cache, no_node_answers=True)))
        cache.mkdir.assert_not_called()

    def test_a_run_without_the_cache_provider_keeps_no_answers(self):
        self.assertIsNone(conftest.node_answers_folder(a_configuration(None)))


@requires_node
class TestASessionThatAsksNodeAboutOneProgram(TestBase):

    def test_node_prints_one(self):
        self.assertEqual(behavior('console.log(1);'), ('1\n', None))


@requires_node
class TestASessionKeepsWhatNodeAnsweredWhenItEnds(TestBase):

    def test_the_one_answer_of_a_session_is_in_the_store_of_its_cache_after_it(self):
        root = Path(__file__).resolve().parents[1]
        # The session id has to be built from the resolved path as well: when pytest is started
        # through a mapped drive, the unresolved test file path is not relative to the root.
        session = F'{Path(__file__).resolve().relative_to(root).as_posix()}::TestASessionThatAsksNodeAboutOneProgram'
        with tempfile.TemporaryDirectory() as cache:
            completed = subprocess.run(
                [sys.executable, '-m', 'pytest', '-q', '-o', F'cache_dir={cache}', session],
                cwd=root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout)
            with contextlib.closing(sqlite3.connect(Path(cache, 'd', 'node', 'answers.sqlite'))) as db:
                kept = db.execute('SELECT count(*) FROM answers').fetchone()
        self.assertEqual(kept, (1,))


class TestASessionOfOneExpensiveTest(unittest.TestCase):

    @pytest.mark.expensive
    def test_it_passes(self):
        self.assertTrue(True)


class TestASessionOfOneRegularTest(unittest.TestCase):

    def test_it_passes(self):
        self.assertTrue(True)


class TestWhichTestsARunOfEachExtentRuns(unittest.TestCase):

    @staticmethod
    def _output(session: str, *options: str) -> str:
        with tempfile.TemporaryDirectory() as cache:
            completed = subprocess.run(
                [sys.executable, '-m', 'pytest', '-q', '-rs', '--strict-markers', '-o', F'cache_dir={cache}', *options, session],
                cwd=Path(__file__).resolve().parents[1],
                capture_output=True,
                text=True,
            )
        return completed.stdout

    def _output_of_the_expensive_test(self, *options: str) -> str:
        return self._output(F'test/test_conftest.py::{TestASessionOfOneExpensiveTest.__name__}', *options)

    def _output_of_the_regular_test(self, *options: str) -> str:
        return self._output(F'test/test_conftest.py::{TestASessionOfOneRegularTest.__name__}', *options)

    def test_a_regular_run_skips_an_expensive_test_and_names_the_options_that_run_it(self):
        output = self._output_of_the_expensive_test()
        self.assertIn('1 skipped', output)
        self.assertNotIn('passed', output)
        self.assertIn('--exhaustive', output)
        self.assertIn('--expensive', output)

    def test_an_exhaustive_run_runs_an_expensive_and_a_regular_test(self):
        self.assertIn('1 passed', self._output_of_the_expensive_test('--exhaustive'))
        self.assertIn('1 passed', self._output_of_the_regular_test('--exhaustive'))

    def test_an_expensive_run_runs_an_expensive_test_and_leaves_a_regular_one_out(self):
        self.assertIn('1 passed', self._output_of_the_expensive_test('--expensive'))
        output = self._output_of_the_regular_test('--expensive')
        self.assertIn('1 deselected', output)
        self.assertNotIn('passed', output)

    def test_the_workers_of_a_parallel_run_are_given_the_extent(self):
        for option in ('--exhaustive', '--expensive'):
            with self.subTest(option):
                self.assertIn('1 passed', self._output_of_the_expensive_test(option, '-n', '1'))

    def test_an_expensive_run_repeats_the_regular_tests_that_run_the_javascript_deobfuscator(self):
        for session in (
            'test/units/scripting/test_djs.py::TestJsDeobfuscator',
            'test/lib/scripts/js/analysis/test_dominance.py::TestDominance',
        ):
            with self.subTest(session):
                self.assertEqual(
                    self._output(session, '--collect-only', '--expensive').splitlines()[:-1],
                    self._output(session, '--collect-only', '--exhaustive').splitlines()[:-1],
                )

    def test_an_expensive_run_leaves_out_what_every_run_checks_for_outdated_models(self):
        output = self._output('test/lib/scripts/js/analysis/test_held_model_reads.py', '--collect-only', '--expensive')
        self.assertIn('TestAnOutdatedModelIsRefusedWhereTheRunAsksForIt', output)
        self.assertNotIn('TestAModelIsReadOnlyForTheTreeItDescribes', output)
