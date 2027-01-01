import os
import tempfile
import time

from .. import TestUnitBase


class TestRun(TestUnitBase):

    def test_run_simple_command(self):
        pl = self.load_pipeline('emit HGT DGBA [| chop 1 [| sep ]| run sort ]')
        self.assertListEqual((pl | str).split(), list('GHTABDG'))

    def test_stderr_output(self):
        command = 'python -u -c "import sys; sys.stderr.write(sys.stdin.read()[:3]); sys.stdout.write(__name__); sys.stdout.flush()"'
        pl = self.load_pipeline(F'emit binary refinery [| run -m {command} ]')
        self.assertEqual(pl | str, 'bin__main__ref__main__')

    def test_timeout_output(self):
        command = 'python -c "import sys, time; time.sleep(2); sys.stdout.write(sys.stdin.read())"'
        pl = self.load_pipeline(F'emit Binary Refinery [| run -t=8 {command} ]')
        self.assertEqual(pl | str, 'BinaryRefinery')
        pl = self.load_pipeline(F'emit Binary Refinery [| run -t=1 {command} ]')
        with self.assertRaises(Exception):
            _ = 0 | pl | 0

    def test_timeout_terminates_silent_process(self):
        command = 'python -c "import time; time.sleep(10)"'
        pl = self.load_pipeline(F'emit x | run -t=1 {command}')
        start = time.monotonic()
        with self.assertRaises(Exception) as context:
            _ = 0 | pl | 0
        self.assertLess(time.monotonic() - start, 6)
        self.assertIn('timeout reached, process had no output', str(context.exception))

    def test_timeout_stops_the_program_itself(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, 'log').replace('\\', '/')
            code = F"import time; [(open('{path}', 'a').write('.'), time.sleep(0.05)) for _ in range(200)]"
            with self.assertRaises(RuntimeError):
                B'' | self.load('python', '-c', code, timeout=2) | None
            size = os.path.getsize(path)
            time.sleep(0.5)
            self.assertEqual(os.path.getsize(path), size)

    def test_timeout_applies_to_a_program_that_does_not_read_its_input(self):
        unit = self.load('python', '-c', 'import time; time.sleep(10)', timeout=1)
        start = time.monotonic()
        with self.assertRaises(RuntimeError):
            bytes(0x100000) | unit | None
        self.assertLess(time.monotonic() - start, 4)

    def test_output_ends_when_the_program_ends_even_if_another_process_keeps_writing(self):
        child = (
            'import time; end = time.monotonic() + 15;'
            ' [print(time.monotonic()) for _ in iter(lambda: time.monotonic() < end, False)]'
        )
        code = (
            'import subprocess, sys, time;'
            F" subprocess.Popen([sys.executable, '-c', '{child}']); time.sleep(1)"
        )
        output = bytearray()
        start = time.monotonic()
        for chunk in B'' | self.load('python', '-c', code, stream=True, timeout=5):
            output.extend(chunk)
            if time.monotonic() < start + 7:
                time.sleep(0.05)
        self.assertLess(float(output.split()[-2]), start + 6)

    def test_streamed_output_is_emitted_once_with_a_timeout(self):
        unit = self.load('python', '-c', "print('refined', end='')", stream=True, timeout=8)
        self.assertEqual(B'' | unit | str, 'refined')

    def test_every_argument_reaches_the_program_unchanged(self):
        code = 'import sys; sys.stdout.buffer.write(sys.argv[1].encode())'
        for argument in (
            '',
            'a b',
            'a"b',
            'a\\',
            'a\\"b\\\\',
            '"quoted"',
            '%OS%',
            '100%',
            'a"&echo injected&".txt',
            'a\\"&echo injected&\\".txt',
            'a%CMDCMDLINE:~-1%&echo injected&',
        ):
            with self.subTest(argument=argument):
                self.assertEqual(B'' | self.load('python', '-c', code, argument) | str, argument)

    def test_shell_metacharacters_in_arguments(self):
        command = 'python -c "import sys; sys.stdout.buffer.write(sys.argv[1].encode())"'
        pl = self.load_pipeline(F'emit . [| run -x {command} intent=<- ]')
        self.assertEqual(pl | str, 'intent=<-')
