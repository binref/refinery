"""
PowerShell SecureString decryption transformer.
"""
from __future__ import annotations

from refinery.lib import securestring
from refinery.lib.scripts import Transformer
from refinery.lib.scripts.ps1.analysis.cache import model_cache
from refinery.lib.scripts.ps1.analysis.values import collect_byte_array, make_string_literal
from refinery.lib.scripts.ps1.ast import resolve_command_name
from refinery.lib.scripts.ps1.deobfuscation.substitution import substitute_list
from refinery.lib.scripts.ps1.model import (
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1IntegerLiteral,
    Ps1ParenExpression,
    Ps1Pipeline,
    Ps1PipelineElement,
    Ps1RangeExpression,
    Ps1StringLiteral,
)
from refinery.lib.scripts.ps1.token import parameter_name


def _collect_key_bytes(node) -> bytes | None:
    if isinstance(node, Ps1ParenExpression) and node.expression is not None:
        return _collect_key_bytes(node.expression)
    if isinstance(node, Ps1RangeExpression):
        if isinstance(node.start, Ps1IntegerLiteral) and isinstance(node.end, Ps1IntegerLiteral):
            a = node.start.value
            b = node.end.value
            r = range(min(a, b), max(a, b) + 1)
            if a > b:
                r = reversed(r)
            try:
                return bytes(r)
            except (ValueError, OverflowError):
                return None
    return collect_byte_array(node)


def _find_key_argument(cmd: Ps1CommandInvocation) -> bytes | None:
    for arg in cmd.arguments:
        if not isinstance(arg, Ps1CommandArgument):
            continue
        if arg.kind == Ps1CommandArgumentKind.NAMED:
            if parameter_name(arg.name).startswith('ke') and arg.value is not None:
                return _collect_key_bytes(arg.value)
    for i, arg in enumerate(cmd.arguments):
        if not isinstance(arg, Ps1CommandArgument):
            continue
        if arg.kind != Ps1CommandArgumentKind.SWITCH:
            continue
        if not parameter_name(arg.name).startswith('ke'):
            continue
        if i + 1 < len(cmd.arguments):
            next_arg = cmd.arguments[i + 1]
            if isinstance(next_arg, Ps1CommandArgument):
                if next_arg.kind == Ps1CommandArgumentKind.POSITIONAL and next_arg.value is not None:
                    return _collect_key_bytes(next_arg.value)
    return None


def _plaintext(exported: str, key: bytes) -> str | None:
    """
    The string `refinery.lib.securestring.decrypt` reads from `exported`, where a string literal
    can hold it: a lone surrogate is a code unit a SecureString may hold but the script text this
    deobfuscator writes cannot spell.
    """
    try:
        plaintext = securestring.decrypt(exported, key)
    except ValueError:
        return None
    if any(0xD800 <= ord(character) <= 0xDFFF for character in plaintext):
        return None
    return plaintext


class Ps1SecureStringDecryptor(Transformer):
    """
    Decrypts a SecureString that a script reads from text it holds, under a key it spells:

        '<exported>' | ConvertTo-SecureString -Key <key>

    becomes the call that builds the same SecureString from the text a reader can see:

        ConvertTo-SecureString '<plaintext>' -AsPlainText -Force

    The value stays a SecureString, which is what the script hands on: a credential refuses a
    String in its place. A call that may run something else under the cmdlet's name, such as a
    function the script defines, is left as it is.
    """

    def visit_Ps1Pipeline(self, node: Ps1Pipeline):
        self.generic_visit(node)
        if len(node.elements) < 2:
            return None
        k = 0
        while k < len(node.elements) - 1:
            lhs = node.elements[k]
            rhs = node.elements[k + 1]
            if not isinstance(lhs.expression, Ps1StringLiteral):
                k += 1
                continue
            cmd = rhs.expression
            if not isinstance(cmd, Ps1CommandInvocation):
                k += 1
                continue
            if resolve_command_name(cmd) != 'convertto-securestring':
                k += 1
                continue
            key = _find_key_argument(cmd)
            if key is None:
                k += 1
                continue
            plaintext = _plaintext(lhs.expression.value, key)
            if plaintext is None or not model_cache(self, node).world_reach.may_trust_invocation(cmd):
                k += 1
                continue
            call = Ps1CommandInvocation(
                name=cmd.name,
                invocation_operator=cmd.invocation_operator,
                arguments=[
                    Ps1CommandArgument(kind=Ps1CommandArgumentKind.POSITIONAL, value=make_string_literal(plaintext)),
                    Ps1CommandArgument(kind=Ps1CommandArgumentKind.SWITCH, name='-AsPlainText'),
                    Ps1CommandArgument(kind=Ps1CommandArgumentKind.SWITCH, name='-Force'),
                ],
            )
            elements = [*node.elements[:k], Ps1PipelineElement(expression=call), *node.elements[k + 2:]]
            if not substitute_list(node, 'elements', elements):
                k += 1
                continue
            self.mark_changed()
        return None
