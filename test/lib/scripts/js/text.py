from __future__ import annotations

from test.lib.scripts import on_separate_lines

NL = chr(10)


def a_program_of_lines(*lines: str) -> str:
    return on_separate_lines(*lines) + NL


def with_words(count: int, program: str) -> str:
    words = '|'.join(F'w{index:04}' for index in range(count))
    return program.replace('"WORDS"', F'"{words}"')
