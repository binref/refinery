import contextlib
import os

from .. import TestUnitBase

from refinery.lib.loader import load_commandline, load_pipeline
from test import todo


class TestFormatter(TestUnitBase):

    def test_with_escape_sequence(self):
        data = B'refinery!'
        unit = self.load(R'{}\n')
        self.assertEqual(unit(data), B'refinery!\n')

    def test_utf8_metadata_value(self):
        message = U'рафинировочный завод'
        unit = load_commandline(F'put msg "s:{message}"')[self.load(R'{msg}')]
        result = unit(B'')
        self.assertEqual(result.decode(unit.codec), message)

    def test_linebreak_01(self):
        self.assertEqual(B'XX' | self.load('{{\\n:_}}{}', raw=True) | str, '{\\n:_}XX')

    def test_linebreak_02(self):
        self.assertEqual(B'XX' | self.load('A\\nB\\n{}', raw=True) | str, 'A\\nB\\nXX')

    def test_linebreak_03(self):
        self.assertEqual(B'XX' | self.load('A{\\n!n}B\\n{}', raw=True) | str, 'A\nB\\nXX')
        self.assertEqual(B'XX' | self.load('A{0A!h}B\\n{}', raw=True) | str, 'A\nB\\nXX')
        self.assertEqual(B'XX' | self.load('A{%0a!q}B\\n{}', raw=True) | str, 'A\nB\\nXX')
        self.assertEqual(B'XX' | self.load('{A\\nB\\n!n}{}', raw=True) | str, 'A\nB\nXX')

    def test_crc32(self):
        self.assertEqual(B'X' | self.load(r'{size} {crc32:hex:be}') | str, '1 3081909835')

    def test_escaped_formats(self):
        for u, g in [(True, 'Y\\nX'), (False, 'Y\nX')]:
            self.assertEqual(B'X' | self.load(r'Y\n{}', raw=u) | str, g)

    def test_formatting_something_that_is_also_a_handler(self):
        self.assertEqual(B'access.h' | self.load('{:px}') | str, 'h')

    def test_a_step_on_a_number_variable_never_reads_the_file_descriptor_of_that_number(self):
        reader, writer = os.pipe()
        try:
            os.write(writer, b'content of the pipe')
            os.close(writer)
            pipeline = load_pipeline(F'put n {reader} [| pf {{n:itob}} ]')
            self.assertEqual(pipeline(b''), bytes([reader]))
            self.assertEqual(os.read(reader, 19), b'content of the pipe')
        finally:
            with contextlib.suppress(OSError):
                os.close(reader)

    @todo
    def test_a_step_on_a_number_variable_of_64_bits_gets_the_number(self):
        pipeline = load_pipeline('put n 0xFFFFFFFFFFFFFFFF [| pf {n:itob} ]')
        self.assertEqual(pipeline(b''), b'\xFF' * 8)
