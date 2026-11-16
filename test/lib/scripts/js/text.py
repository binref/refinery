from __future__ import annotations

import inspect

NL = chr(10)


def a_program(text: str) -> str:
    return inspect.cleandoc(text) + NL


def on_separate_lines(*texts: str) -> str:
    return NL.join(texts)


def a_program_of_lines(*lines: str) -> str:
    return on_separate_lines(*lines) + NL


def with_words(count: int, program: str) -> str:
    words = '|'.join(F'w{index:04}' for index in range(count))
    return program.replace('"WORDS"', F'"{words}"')
