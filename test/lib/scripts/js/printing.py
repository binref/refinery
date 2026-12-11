"""
Parse, print, search and edit hand-written programs, and tell which characters of a program its
print lost.
"""
from __future__ import annotations

from collections import Counter
from typing import Iterable, Iterator, NamedTuple

from refinery.lib.scripts import (
    Node,
    is_attached,
    is_well_formed,
    owning_field,
    owning_list,
    set_child,
    set_child_list,
    set_value,
)
from refinery.lib.scripts.js.lexer import JsLexer
from refinery.lib.scripts.js.model import (
    JsBlockStatement,
    JsErrorNode,
    JsFunctionDeclaration,
    JsIdentifier,
    JsParenthesizedExpression,
    JsScript,
    JsStaticBlock,
    JsVariableDeclarator,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.js.token import JsTokenKind


def well_formed(source: str) -> bool:
    return is_well_formed(JsParser(source).parse())


class _Spelled(NamedTuple):
    text: str
    is_comment: bool


def without_whitespace(text: str) -> str:
    return ''.join(character for character in text if not character.isspace())


def _spelled_in(text: str) -> Iterator[_Spelled]:
    cut = 0
    for token in JsLexer(text).tokenize():
        if token.kind is not JsTokenKind.COMMENT:
            continue
        for character in text[cut:token.offset]:
            if not character.isspace():
                yield _Spelled(character, False)
        yield _Spelled(token.value, True)
        cut = token.offset + len(token.value)
    for character in text[cut:]:
        if not character.isspace():
            yield _Spelled(character, False)


def dropped_source_characters(source: str, printed: str) -> str:
    """
    The characters of *source* that *printed* does not account for, whitespace aside, or the empty
    string where it accounts for all of them. Code has to stand in *printed* in the order *source*
    wrote it, while a comment may stand anywhere.
    """
    written = list(_spelled_in(printed))
    code = ''.join(part.text for part in written if not part.is_comment)
    comments = Counter(without_whitespace(part.text) for part in written if part.is_comment)
    missing: list[str] = []
    cursor = 0
    for part in _spelled_in(source):
        spelling = without_whitespace(part.text)
        if part.is_comment and comments[spelling] > 0:
            comments[spelling] -= 1
            continue
        position = cursor
        for character in spelling:
            position = code.find(character, position)
            if position < 0:
                break
            position += 1
        if position < 0:
            missing.append(part.text)
        else:
            cursor = position
    return ''.join(missing)


def each_well_formed(programs: Iterable[str]) -> dict[str, bool]:
    return {program: well_formed(program) for program in programs}


def printed(source: str) -> str:
    return JsSynthesizer().convert(JsParser(source).parse())


def unread_spans(tree: Node) -> list[str]:
    return [node.text for node in tree.walk_in_order() if isinstance(node, JsErrorNode)]


def strip_parentheses(root: Node) -> bool:
    changed = False
    for node in list(root.walk()):
        if not isinstance(node, JsParenthesizedExpression) or node.expression is None:
            continue
        inner = node.expression
        if (field := owning_field(node)) is not None:
            holder, name = field
            set_child(holder, name, inner)
        elif (entry := owning_list(node)) is not None:
            holder, name = entry
            set_child_list(holder, name, [
                inner if item is node else item for item in getattr(holder, name)
            ])
        else:
            continue
        changed = True
    return changed


def function_named(root: Node, name: str) -> JsFunctionDeclaration:
    for node in root.walk_in_order():
        if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name:
            return node
    raise AssertionError(F'no function named {name}')


def declarator_named(root: Node, name: str) -> JsVariableDeclarator:
    for node in root.walk_in_order():
        if isinstance(node, JsVariableDeclarator) and isinstance(node.id, JsIdentifier) and node.id.name == name:
            return node
    raise AssertionError(F'no declarator of {name}')


def body_replaced(holder: Node, source: str) -> None:
    """
    Replace the statements of the body of *holder*, a function or a static block that its program
    still holds, with those of *source*.
    """
    body = holder if isinstance(holder, JsStaticBlock) else getattr(holder, 'body', None)
    assert isinstance(body, (JsBlockStatement, JsStaticBlock))
    assert is_attached(body), F'the {type(holder).__name__} to edit is no longer part of its program'
    set_child_list(body, 'body', list(JsParser(source).parse().body))


def top_statement_replaced(ast: JsScript, index: int, source: str) -> None:
    """
    Replace the statement at *index* of the body of *ast* with the first statement of *source*.
    """
    statements = list(ast.body)
    statements[index] = JsParser(source).parse().body[0]
    set_child_list(ast, 'body', statements)


def value_set(node: Node, field: str, value: object) -> None:
    """
    Set the value field *field* of *node*, a node that its program still holds, to *value*.
    """
    assert is_attached(node), F'the {type(node).__name__} to edit is no longer part of its program'
    set_value(node, field, value)
