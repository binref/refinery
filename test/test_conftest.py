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
from test.lib.scripts.guard import HeldModelRead
from test.lib.scripts.js.node.oracle import behavior, requires_node

from refinery.lib.scripts import set_child_list
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.parser import JsParser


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


class TestOutdatedModelsAreRefusedOnlyInAnExhaustiveRun(unittest.TestCase):

    @pytest.fixture(autouse=True)
    def _take_the_options_of_the_run(self, pytestconfig):
        self.refusing = pytestconfig.getoption('--exhaustive') or pytestconfig.getoption('--check-kept')

    def test_a_model_read_after_an_edit_is_refused_exactly_where_the_run_asks_for_it(self):
        script = JsParser('var a = 1;').parse()
        outdated = ModelCache(script).model
        set_child_list(script, 'body', [])
        try:
            outdated.root_scope
        except HeldModelRead:
            refused = True
        else:
            refused = False
        self.assertEqual(refused, self.refusing)


class TestASessionOfOneExhaustiveTest(unittest.TestCase):

    @pytest.mark.exhaustive
    def test_it_passes(self):
        self.assertTrue(True)


class TestExhaustiveTestsRunOnlyWhenAskedFor(unittest.TestCase):

    @staticmethod
    def _summary(*options: str) -> str:
        root = Path(__file__).resolve().parents[1]
        session = F'{Path(__file__).resolve().relative_to(root).as_posix()}::{TestASessionOfOneExhaustiveTest.__name__}'
        with tempfile.TemporaryDirectory() as cache:
            completed = subprocess.run(
                [sys.executable, '-m', 'pytest', '-q', '-rs', '--strict-markers', '-o', F'cache_dir={cache}', *options, session],
                cwd=root,
                capture_output=True,
                text=True,
            )
        return completed.stdout

    def test_a_run_without_the_option_skips_an_exhaustive_test_and_names_the_option(self):
        summary = self._summary()
        self.assertIn('1 skipped', summary)
        self.assertNotIn('passed', summary)
        self.assertIn('--exhaustive', summary)

    def test_a_run_with_the_option_runs_an_exhaustive_test(self):
        summary = self._summary('--exhaustive')
        self.assertIn('1 passed', summary)
        self.assertNotIn('skipped', summary)

    def test_the_workers_of_a_parallel_run_are_given_the_option(self):
        summary = self._summary('--exhaustive', '-n', '1')
        self.assertIn('1 passed', summary)
        self.assertNotIn('skipped', summary)
