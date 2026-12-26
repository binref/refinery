"""
What a program does with a name an obfuscator chose for a part it added: the parts of a string array
(`refinery.lib.scripts.js.deobfuscation.stringarray`), the guards and the traps that protect the
code (`refinery.lib.scripts.js.deobfuscation.antidbg`,
`refinery.lib.scripts.js.deobfuscation.debugtrap`). The program was written before the name was
chosen, so only code whose text says the name uses what it holds; a use the text does not spell,
such as an access to the global object under a key the program computes or by code that is handed the
object, means another name.
"""
from __future__ import annotations

import re

from typing import AbstractSet, Iterator

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.intrinsics import IntrinsicWrites
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    SemanticModel,
    call_of,
    call_whose_argument_may_be,
)
from refinery.lib.scripts.js.analysis.texts import read_code
from refinery.lib.scripts.js.keys import UNHELD, code_texts, key_text, keys_spelled_by
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsErrorNode,
    JsFunctionDeclaration,
    JsIdentifier,
    JsMemberExpression,
    JsVariableDeclarator,
)


def spells_the_name(reference: Node, name: str) -> bool:
    """
    Whether *reference*, a node the model takes for a use of a binding named *name*
    (`refinery.lib.scripts.js.analysis.model.ReferenceNode`), says that name in the text: it is the
    name, it is the property of that name of the global object, or it is that object where a call is
    passed the name beside it. A property under a key no text gives does not say it, and neither
    does the object where a call is passed nothing else. The names the program reads off the object
    in another way are the model's to tell
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.lands_where_the_program_reads`).
    """
    if isinstance(reference, JsFunctionDeclaration):
        return True
    if isinstance(reference, JsIdentifier) and reference.name == name:
        return True
    if isinstance(reference, JsMemberExpression):
        return key_text(reference) == name
    call = call_whose_argument_may_be(reference)
    return call is not None and any(name in keys_spelled_by(argument) for argument in call.arguments)


def spelled_outside(model: SemanticModel, binding: Binding, inside: AbstractSet[int]) -> list[Node]:
    """
    The uses of *binding*, and of each `var` Annex B copies it into, that say its name at a node
    that is none of *inside*. The uses no node shows are `used_where_no_node_shows` to tell.
    """
    return [
        node
        for named in (binding, *(copy.var for copy in binding.copies_made))
        for node in (
            *model.references(named),
            *model.dynamic_references(named),
            *named.indefinite_writes,
        )
        if id(node) not in inside and spells_the_name(node, named.name)
    ]


def used_where_no_node_shows(model: SemanticModel, binding: Binding) -> bool:
    """
    Whether something uses *binding*, or a `var` Annex B copies it into, where no node of the tree
    says so: an importer or a host that calls it by name, a read of the global object under its name
    (`read_off_the_global_object`), or code held as a text (`_said_in_a_text`).
    """
    return (
        any(named.exported for named in (binding, *(copy.var for copy in binding.copies_made)))
        or model.named_by_the_host(binding)
        or read_off_the_global_object(model, binding)
        or _said_in_a_text(model, binding)
    )


def read_off_the_global_object(model: SemanticModel, binding: Binding) -> bool:
    """
    Whether the program reads *binding*, or a `var` Annex B copies it into, off the global object
    under a key its text gives, as `'D' in globalThis` and `var {D: d} = globalThis` do.
    """
    return any(
        model.lands_where_the_program_reads(named.name, named.scope)
        for named in (binding, *(copy.var for copy in binding.copies_made))
    )


def _said_in_a_text(model: SemanticModel, binding: Binding) -> bool:
    """
    Whether code the tree holds as a text says the name of *binding*: a text the program runs, as
    `eval('D(0)')` does, which the model reads
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.trusted_text_sites`) or which the call
    running it spells, where the model takes every such call for one that may do anything; or source
    the parser could not read.
    """
    if binding.name in model.trusted_text_sites().named:
        return True
    return any(_says(text, binding.name) for site in model.opaque_reflection_sites() for text in _texts_at(site))


def _texts_at(site: Node) -> Iterator[str]:
    """
    The code *site*, a place at which the program may run code the model does not read, holds as a
    text: the source the parser could not read, or what a call that runs a text spells of it.
    """
    if isinstance(site, JsErrorNode):
        yield site.text
    elif (call := site if isinstance(site, JsCallExpression) else call_of(site)) is not None:
        for argument in call.arguments:
            yield from code_texts(argument, UNHELD)


def _says(text: str, name: str) -> bool:
    """
    Whether the code *text* says *name*, in code the parser does not read whole wherever the name
    stands as a word of its own.
    """
    if name not in text:
        return False
    if (reading := read_code(text)) is not None:
        return name in reading.names
    return re.search(F'(?<![\\w$]){re.escape(name)}(?![\\w$])', text) is not None


def reached_through_the_global_object(
    model: SemanticModel,
    writes: IntrinsicWrites,
    binding: Binding,
    trusted: bool,
) -> bool:
    """
    Whether code may reach *binding* through the global object: code the program hands the object,
    unless the name is *trusted* to be one an obfuscator chose, which such code would have to say,
    or a store of that name the text makes on the object, where the binding is a property of it
    (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.name_placed`).
    """
    if binding.reachable_through_a_handed_object and not trusted:
        return True
    return model.reaches_global_object(binding) and writes.name_placed(binding.name)


def is_written_only_by_itself(
    model: SemanticModel,
    writes: IntrinsicWrites,
    binding: Binding,
    holder: JsFunctionDeclaration | JsVariableDeclarator,
    trusted: bool,
) -> bool:
    """
    Whether every store into *binding* happens inside *holder*, the function it declares or the
    declarator giving it one. A function that overwrites itself, as some decoders of a string array
    do, stores inside; a store anywhere else means a call may reach some other function under the
    same name. A second declaration of the name is such a store: a later function declaration of it
    is the one the name holds, and a `var` of it with a value replaces the function where it runs.
    Where the name is *trusted* to be one an obfuscator chose, only a store whose text says it
    counts, where it stands (`spells_the_name`) or on the global object, as *writes* tells
    (`reached_through_the_global_object`).
    """
    if binding.exported or reached_through_the_global_object(model, writes, binding, trusted):
        return False
    if len(binding.declarations) != 1 or binding.declarations[0] is not holder.id:
        return False
    stores = [
        *binding.writes,
        *binding.indefinite_writes,
        *(ref for ref in model.dynamic_references(binding) if model.dynamic_reference_may_store(ref)),
    ]
    return all(
        store.is_descendant_of(holder) or trusted and not spells_the_name(store, binding.name)
        for store in stores
    )
