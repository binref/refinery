"""
The single route by which a PowerShell cleanup pass puts one part of the tree in another's place.

`refinery.lib.scripts.ps1.deobfuscation.removal` owns the other half of the same question: what a
pass takes *out* of a statement list. Both routes exist so the rules about what a rewrite must not
throw away — a redirection that would be dropped, a call whose arguments the binder rejects, and
under the preserving model a read of an `$env:` name the script stores — live in one place rather
than at every site that could break them.

The entry points are named for the slot the node sits in — a direct field, one entry of a child
list, the whole of one — rather than for the passes that reach them, because the slot is the only
thing they differ in. `substituted` is named for none of them: a pass that decides by returning a
replacement from `visit_X` never touches a slot, because
`refinery.lib.scripts.Transformer.generic_visit` installs the answer for it, so what it asks for is
a verdict rather than an edit. `substitute_statement` lands its edit through
`refinery.lib.scripts.ps1.deobfuscation.removal.land`, the route every edit of a statement list
takes, so that a pass substituting inside a body has an owner to ask rather than a
`refinery.lib.scripts.BodyEdit` to build, and it refuses an empty replacement: whether a statement
may go is the other module's question, and answering it here would be a route around every guard
that module holds.

The two owners divide by what the pass is claiming, and the division is what makes the rule below
sound. A substitution claims the value is unchanged, so everything the original did still has to
happen. A removal claims the code does not run at all — `Ps1DeadCodeElimination` resolving a
constant `if` deletes the branch that was never taken, redirections and all — and that claim is
`refinery.lib.scripts.ps1.deobfuscation.removal.Ps1RemovalPlan`'s to check. One rule over both would
refuse the second for no reason.
"""
from __future__ import annotations

from collections.abc import Iterable

from refinery.lib.scripts import (
    Node,
    Statement,
    _replace_in_parent,
    set_child,
    set_child_list,
)
from refinery.lib.scripts.ps1.analysis.dataflow import Ps1VariableFlow
from refinery.lib.scripts.ps1.analysis.environment import takes_a_read_the_environment_owns
from refinery.lib.scripts.ps1.ast import binding_fails
from refinery.lib.scripts.ps1.deobfuscation.removal import (
    land,
    land_together,
    raisers_a_splice_moves,
    rescopes_a_handler,
)
from refinery.lib.scripts.ps1.model import Ps1CommandInvocation

#: What every entry point below accepts on either side of a substitution: a node, nothing, or a
#: list of either. A pass that splits one statement into several has a list on one side and a single
#: node on the other, and nothing about the rule changes between the two.
Part = Node | None | Iterable['Part']


def _nodes(part: Part) -> Iterable[Node]:
    """
    Every node `part` holds, however deeply it is wrapped.

    The unwrapping follows `Part` rather than the list and tuple two callers happen to pass:
    a shape this did not unwrap yields nothing, and nothing on the `removed` side of
    `may_substitute` is a redirection-free original — the one answer this module must never give by
    accident.
    """
    if isinstance(part, Node):
        yield part
    elif isinstance(part, Iterable) and not isinstance(part, (str, bytes)):
        for item in part:
            yield from _nodes(item)


def carried_redirections(*parts: Part) -> list:
    """
    Every redirection written anywhere in the subtrees at `parts`.

    The whole subtree is read and not the nodes themselves, because the carrier is rarely the node a
    pass is holding: `iex 'x' > C:\\o.txt` writes the redirection on the invocation, and a pass
    replacing the expression statement around it is handed a node whose own list is empty. The list
    is read by name rather than matched against the model types known to carry one, so a carrier
    added later is covered without being enumerated here — and the failure of the alternative is
    asymmetric, since a carrier this did not recognize reads as nothing being lost.
    """
    found = []
    for part in parts:
        for node in _nodes(part):
            for descendant in node.walk():
                found.extend(getattr(descendant, 'redirections', None) or ())
    return found


def may_substitute(removed: Part, installed: Part, moved: Part = ()) -> bool:
    """
    Whether `installed` may take the place of `removed` without losing what the original wrote.

    A replacement expression carries no redirections, so folding `f > C:\\log` into the value `f`
    returns puts that value on the console and leaves the file uncreated — PowerShell opens the
    target as it sets the redirection up, so even a command that writes nothing touches the file.
    Every spelling is refused, including merges like `f 2>&1` that neither move output nor open a
    file, because nothing here can know the replacement reproduces them. Survival is decided by node
    identity, not equality: a rebuilt redirection is refused though it wrote the same thing, the
    conservative direction.

    A call the binder rejects is the other thing a replacement cannot carry: it raises a
    `ParameterBindingException` before the command runs, so a fold that answers what the command
    would have returned answers for a call that never returned — `(Get-Variable x -Bogus).Value`
    is an error on 5.1 and not `$x`. Such a call is refused on the same terms as a redirection:
    unless the very invocation survives into the replacement, the substitution does not happen.
    See `refinery.lib.scripts.ps1.ast.binding_fails`.

    `moved` names nodes the caller lifts out of `removed` and re-installs elsewhere in the same edit
    — `Ps1ExpandableStringHoist` hoists an assignment carrying a redirection out of a string — so a
    redirection that leaves and returns is not counted lost. Nothing checks the claim; the caller
    owes it, the way `refinery.lib.scripts.ps1.deobfuscation.removal.Ps1RemovalPlans.propose_in`
    owes the list it names.
    """
    lost = carried_redirections(removed) + carried_binding_failures(removed)
    if not lost:
        return True
    kept = {
        id(node) for node in (
            carried_redirections(installed, moved) + carried_binding_failures(installed, moved))
    }
    return all(id(node) in kept for node in lost)


def carried_binding_failures(*parts: Part) -> list:
    """
    Every invocation anywhere in the subtrees at `parts` that the binder rejects.
    """
    return [
        descendant
        for part in parts
        for node in _nodes(part)
        for descendant in node.walk()
        if isinstance(descendant, Ps1CommandInvocation) and binding_fails(descendant)
    ]


def substituted(
    old: Node,
    new: Node | None,
    moved: Part = (),
    flow: Ps1VariableFlow | None = None,
    options: object | None = None,
) -> Node | None:
    """
    The replacement a `visit_X` method may return for `old`, or `None` to leave it standing.

    This is the route with no slot to edit: `refinery.lib.scripts.Transformer.generic_visit`
    installs whatever a `visit_X` returns, so by the time the node reaches a slot the pass has
    already decided, and a pass that keeps bookkeeping on the way cannot express the refusal as an
    early return. Asking here is the same rule the other entry points hold, answered one step
    earlier.

    A replacement may not take a read of an `$env:` name the script stores with it under the
    preserving model, which is `takes_a_read_the_environment_owns`'s question asked over the whole
    of `old`: what replaces the node answers something computed off it, and a read inside it is one
    of the things computed off. A pass hands that question here by naming its flow and its options;
    one that names neither keeps every read it takes or asks the question itself in its own terms,
    as one that carries parts of the original into the replacement does.
    """
    if new is None:
        return None
    if (
        not may_substitute(old, new, moved)
        or takes_a_read_the_environment_owns(old, flow, options)
    ):
        return None
    return new


def substitute(old: Node, new: Node, moved: Part = ()) -> bool:
    """
    Put `new` where `old` stands, reporting whether it landed. Refused when the swap would lose a
    redirection; see `may_substitute`, whose `moved` argument this forwards.

    `old` may sit in a direct field, in a child list, or in a tuple inside one, and the search is
    the same one a removal makes, so a pass that found its node by walking the tree does not have to
    know which of the three it is looking at. A slot that is not found is a refusal like any other.
    """
    return may_substitute(old, new, moved) and _replace_in_parent(old, new)


def substitute_field(parent: Node, attr: str, new: Node | None) -> bool:
    """
    Put `new` in the single-node field `parent.<attr>`, reporting whether it landed.

    A `None` clears the field, which is how a pass drops an optional sub-node: a loop's condition
    that has been proved constant, or the expression of a statement whose work has been folded into
    a neighbour. Clearing is where the rule earns its keep here — what leaves is everything the
    field held and what arrives is nothing at all.
    """
    old = getattr(parent, attr, None)
    if not may_substitute(old, new):
        return False
    set_child(parent, attr, new)
    return True


def substitute_list(parent: Node, attr: str, items: list) -> bool:
    """
    Replace the contents of the child list `parent.<attr>` with `items`, reporting whether they
    landed.

    The new contents are given whole rather than as a diff, so a reordering and a wholesale rewrite
    arrive here in the same shape, and what either of them takes out of the tree is read off the two
    lists rather than taken from the caller's account of it.
    """
    old = list(getattr(parent, attr, None) or [])
    if not may_substitute(old, items):
        return False
    set_child_list(parent, attr, items)
    return True


def substitute_statement(
    container: Node,
    statement: Statement,
    replacement: list[Statement],
    moved: Part = (),
) -> bool:
    """
    Put `replacement` where `statement` stands in `container.body`, reporting whether the body
    moved.

    `replacement` has to hold something. A pass that wants the statement gone opens a
    `refinery.lib.scripts.ps1.deobfuscation.removal.Ps1RemovalPlan` itself, because the guards that
    decide whether a statement may go belong to that class, and every one of them would be skipped
    by a caller that spelled its removal as a substitution with nothing on the other side.

    The rule is asked of the statement against the whole replacement list and not against any one
    entry of it, because a pass that splits one statement into several routinely puts the redirected
    part in a different entry than the value.

    Two more refusals are the ones a replacement filed with a removal plan meets: a `trap` carried
    into the list would guard statements it did not guard
    (`refinery.lib.scripts.ps1.deobfuscation.removal.rescopes_a_handler`), and a spliced line that
    may raise would carry the run on inside the splice where the list's `trap` set carried it past
    the whole statement (`refinery.lib.scripts.ps1.deobfuscation.removal.raisers_a_splice_moves`).
    No model is read for either, so a pass may substitute statement after statement at the cost of
    the lines it splices.
    """
    if not may_substitute_statement(container, statement, replacement, moved):
        return False
    return land(container, 'body', statement, replacement)


def substitute_statements(
    container: Node,
    substitutions: Iterable[tuple[Statement, list[Statement]]],
) -> list[tuple[Statement, list[Statement]]]:
    """
    `substitute_statement` for several statements of `container.body` at once, returning the ones
    that landed. Each is asked `may_substitute_statement` against the body as it stands, and the
    ones it grants land together as one edit of the body
    (`refinery.lib.scripts.ps1.deobfuscation.removal.land_together`): an edit of a body costs the
    whole body, so a pass that puts code in place of statement after statement of one long body
    would otherwise pay for it at every one. No grant can depend on another: the body's own `trap`
    set is what a grant reads of it, and a replacement carrying a `trap` is refused.
    """
    granted = [
        (statement, replacement) for statement, replacement in substitutions
        if may_substitute_statement(container, statement, replacement)
    ]
    if not granted or not land_together(container, 'body', granted):
        return []
    return granted


def may_substitute_statement(
    container: Node,
    statement: Statement,
    replacement: list[Statement],
    moved: Part = (),
) -> bool:
    """
    Whether `substitute_statement` would put `replacement` where `statement` stands, asked without
    editing anything: every refusal it meets is a question about the nodes alone. A pass whose
    substitution means what it says only together with other edits — `Ps1ExpandableStringHoist`
    rewrites a string and moves the assignments inside it out to the list — asks this before making
    any of them, since an edit made and then left without its splice loses what it moved.
    """
    if not replacement:
        raise ValueError('an empty replacement is a removal; open a Ps1RemovalPlan for it')
    if not may_substitute(statement, replacement, moved):
        return False
    return not (
        rescopes_a_handler(replacement)
        or raisers_a_splice_moves(getattr(container, 'body', None) or (), replacement)
    )
