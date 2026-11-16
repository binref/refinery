from __future__ import annotations

import inspect

NL = chr(10)


def a_program(text: str) -> str:
    return inspect.cleandoc(text) + NL


def on_separate_lines(*texts: str) -> str:
    return NL.join(texts)
