"""
Rename obfuscated variable names to short sequential identifiers.
"""
from __future__ import annotations

from refinery.lib.scripts import Node, Transformer, set_value
from refinery.lib.scripts.ps1.analysis.cache import Ps1ModelCache, model_cache
from refinery.lib.scripts.ps1.ast import (
    assignment_target_variables,
    get_command_name,
    get_member_name,
    resolve_command_name,
)
from refinery.lib.scripts.ps1.data import KNOWN_CMDLETS
from refinery.lib.scripts.ps1.deobfuscation.constants import (
    _PS1_SKIP_VARIABLES,
)
from refinery.lib.scripts.ps1.model import (
    Ps1AssignmentExpression,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1ForEachLoop,
    Ps1HereString,
    Ps1InvokeMember,
    Ps1MemberAccess,
    Ps1ParameterDeclaration,
    Ps1PropertyMember,
    Ps1ScopeModifier,
    Ps1StringLiteral,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.token import parameter_name

#: The qualifiers under which a reference names a variable of the session state. A name is one name
#: under every one of them, so a rename renames it under each.
_VARIABLE_QUALIFIERS = frozenset({
    Ps1ScopeModifier.NONE,
    Ps1ScopeModifier.GLOBAL,
    Ps1ScopeModifier.LOCAL,
    Ps1ScopeModifier.PRIVATE,
    Ps1ScopeModifier.SCRIPT,
    Ps1ScopeModifier.USING,
    Ps1ScopeModifier.VARIABLE,
})


def _is_obfuscated_name(name: str) -> bool:
    return len(name) > 80


def _is_user_variable(var: Ps1Variable) -> bool:
    if var.scope not in _VARIABLE_QUALIFIERS:
        return False
    return var.name.lower() not in _PS1_SKIP_VARIABLES


class Ps1VariableRenaming(Transformer):
    """
    Renames the variables of a script to `$var1`, `$var2`, and so on, in the order they are first
    stored. It only activates when every user-defined variable in the script has an obfuscated name,
    which prevents false positives on legitimate scripts.

    A name is renamed wherever the script spells it: under any qualifier of a variable scope, and
    where a call names a parameter of a function the script defines. A name the script may also
    reach in a way the rename cannot follow keeps its spelling: one written in text, such as a
    string handed to `Set-Variable` or a key of a hashtable splatted into a call; one read as the
    name of a member, as `$PSBoundParameters.x` reads a parameter; a parameter a call names where
    this cannot read which command the call runs, or names by an abbreviation; the property of a
    class; and every name, where the script may read names nobody can see.
    """

    def visit(self, node: Node):
        references = [
            n for n in node.walk() if isinstance(n, Ps1Variable) and _is_user_variable(n)
        ]
        names = {var.name.lower() for var in references}
        if not names or not all(_is_obfuscated_name(name) for name in names):
            return None
        models = model_cache(self, node)
        unseen = models.names_may_be_read_unseen
        if unseen.every_name:
            return None
        kept = _names_spelled_as_text(node, names) | (unseen.names & names)
        kept.update(
            var.name.lower() for var in references
            if ':' in var.name or isinstance(var.parent, Ps1PropertyMember)
        )
        arguments, refused = _parameter_arguments(node, references, models)
        kept |= refused
        mapping = _numbered(node, names - kept)
        if not mapping:
            return None
        for var in references:
            new = mapping.get(var.name.lower())
            if new is not None:
                set_value(var, 'name', new)
                set_value(var, 'braced', False)
        for argument, key in arguments:
            new = mapping.get(key)
            if new is not None:
                set_value(argument, 'name', F'-{new}')
        self.mark_changed()
        return None


def _numbered(root: Node, names: set[str]) -> dict[str, str]:
    """
    The new name of each of *names*, numbered in the order the script first stores them, and then
    the names it only reads, in sorted order.
    """
    mapping: dict[str, str] = {}
    for n in root.walk_in_order():
        if isinstance(n, Ps1AssignmentExpression):
            stored = assignment_target_variables(n.target)
        elif isinstance(n, (Ps1ForEachLoop, Ps1ParameterDeclaration)):
            stored = [n.variable] if isinstance(n.variable, Ps1Variable) else []
        else:
            continue
        for var in stored:
            key = var.name.lower()
            if key in names and key not in mapping and _is_user_variable(var):
                mapping[key] = F'var{len(mapping) + 1}'
    for key in sorted(names):
        if key not in mapping:
            mapping[key] = F'var{len(mapping) + 1}'
    return mapping


def _names_spelled_as_text(root: Node, names: set[str]) -> set[str]:
    """
    The names among *names* that the script spells inside text or as the name of a member, where a
    command, a splatted hashtable, a string run as code or a property read may address the variable
    by its name. The names are obfuscated and long, so text holding one names it.
    """
    found: set[str] = set()
    for n in root.walk():
        if isinstance(n, (Ps1StringLiteral, Ps1HereString)):
            text = n.value
        elif isinstance(n, (Ps1MemberAccess, Ps1InvokeMember)) and isinstance(n.member, str):
            text = get_member_name(n.member)
        else:
            continue
        if not text:
            continue
        lowered = text.lower()
        found.update(name for name in names if name in lowered)
    return found


def _parameter_arguments(
    root: Node,
    references: list[Ps1Variable],
    models: Ps1ModelCache,
) -> tuple[list[tuple[Ps1CommandArgument, str]], set[str]]:
    """
    The arguments of calls that name a parameter by its full name, each with the key of that
    parameter, and the keys of the parameters a call may bind by a name the rename cannot follow:
    an abbreviation, or a name handed to a command this cannot read.
    """
    parameters = {
        var.name.lower() for var in references if isinstance(var.parent, Ps1ParameterDeclaration)
    }
    named: list[tuple[Ps1CommandArgument, str]] = []
    refused: set[str] = set()
    if not parameters:
        return named, refused
    for cmd in root.walk():
        if not isinstance(cmd, Ps1CommandInvocation):
            continue
        declared: set[str] | None = None
        for argument in cmd.arguments:
            if (
                not isinstance(argument, Ps1CommandArgument)
                or argument.kind is Ps1CommandArgumentKind.POSITIONAL
            ):
                continue
            written = parameter_name(argument.name)
            bound = {key for key in parameters if written and key.startswith(written)}
            if not bound:
                continue
            if declared is None:
                declared = _parameters_of_target(cmd, models)
            if declared is None:
                refused |= bound
                continue
            bound &= declared
            if not bound:
                continue
            if written in bound:
                named.append((argument, written))
            else:
                refused |= bound
    return named, refused


def _parameters_of_target(cmd: Ps1CommandInvocation, models: Ps1ModelCache) -> set[str] | None:
    """
    The keys of the parameters the functions *cmd* may run declare, the empty set where it runs a
    cmdlet, which binds no parameter of the script, and `None` where this cannot read what it runs.
    """
    name = get_command_name(cmd)
    if name is None:
        return None
    definitions = models.call_graph.definitions(name)
    if definitions:
        declared: set[str] = set()
        for definition in definitions:
            body = definition.body
            block = None if body is None else body.param_block
            if block is None:
                continue
            for parameter in block.parameters:
                if isinstance(parameter.variable, Ps1Variable):
                    declared.add(parameter.variable.name.lower())
        return declared
    if not models.world_reach.may_trust_invocation(cmd):
        return None
    if resolve_command_name(cmd) in KNOWN_CMDLETS:
        return set()
    return None
