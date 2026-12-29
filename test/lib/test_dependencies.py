import subprocess
import sys
import tempfile
import traceback

from refinery.lib.dependencies import MissingModule
from refinery.lib.exceptions import RefineryImportError

from .. import TestBase


class TestMissingModule(TestBase):

    def test_each_access_raises_an_error_with_a_traceback_of_its_own(self):
        missing = MissingModule('module', error=RefineryImportError('the module is not installed'))
        depths = []
        for _ in range(3):
            try:
                missing.attribute
            except RefineryImportError as error:
                depths.append(len(traceback.extract_tb(error.__traceback__)))
        self.assertEqual(depths, depths[:1] * 3)


class TestSharedDependencies(TestBase):

    def test_first_import_of_smda_prints_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            process = subprocess.run(
                [
                    sys.executable,
                    '-X',
                    F'pycache_prefix={directory}',
                    '-c',
                    'import refinery.lib.shared.smda',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        self.assertEqual((process.returncode, process.stdout), (0, B''))
