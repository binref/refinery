"""
How the analyses read a property key, and what a call that may install an accessor installs.

A key is read as `refinery.lib.scripts.js.model.static_string` reads an expression, and a number,
boolean or `null` key as the text it converts to, so `o['constr' + 'uctor']` reads `constructor`
and `a[0]` reads `0` to every reader. A reader asks one of three questions of a key:

- its text (`key_text`), for a reader that records the key itself and is unbounded where there is
  none;
- whether it may be one of a set of names (`key_may_be`), where a key without a text may be any;
- whether it is certainly one of them (`key_is`), where a key without a text is none of them and is
  recorded as such in the `KeyAssumptions` of the model asking. A fold that writes one of the names
  into such a key shows that model a fact its answers do not record
  (`refinery.lib.scripts.js.analysis.model.SemanticModel.literal_shows_a_name`), and a pass holding
  the models renews them where one does.

A reader that asks whether code may be built or run under a key asks which of the names it is
(`code_key`), where a key without a text is none of them as for `key_is`. Such an assumption is also
checked: a key that later reads one of the names reveals that rewrites may rest on a wrong answer,
and the deobfuscation call makes its run again with the key known (`KeyReveals`). A name that only
matters to the reader where the call under it is handed a text reveals nothing where it is not.

A reader asks its key question after its other conditions, so a reader whose answer is decided, or
whose other conditions fail, records nothing. The readers of `STRINGS_READ_ANYWHERE` look at every
string, not only at keys.

A reader of the code a call runs reads the texts of its arguments as it reads a key (`code_texts`):
an argument without a text names nothing, which the `KeyAssumptions` of the model asking records.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Iterable, Iterator, Mapping, NamedTuple, Sequence

from refinery.lib.scripts import Node, tree_root
from refinery.lib.scripts.js.model import (
    ACCESSOR_INSTALL_METHODS,
    RECEIVER_INSTALL_METHODS,
    JsArrayExpression,
    JsBigIntLiteral,
    JsBinaryExpression,
    JsBooleanLiteral,
    JsCallExpression,
    JsConditionalExpression,
    JsIdentifier,
    JsLogicalExpression,
    JsMemberExpression,
    JsMethodDefinition,
    JsNewExpression,
    JsNullLiteral,
    JsNumericLiteral,
    JsObjectExpression,
    JsParenthesizedExpression,
    JsProperty,
    JsPropertyDefinition,
    JsRegExpLiteral,
    JsSequenceExpression,
    JsSpreadElement,
    JsStringLiteral,
    JsTemplateLiteral,
    JsUnaryExpression,
    JsUpdateExpression,
    _primitive_literal_text,
    static_concatenation,
    static_string,
    strip_parens,
)

Keyed = JsMemberExpression | JsProperty | JsMethodDefinition | JsPropertyDefinition
"""
The nodes that name a property by a key: a member access, and a property of an object literal, an
object pattern or a class.
"""

STRINGS_READ_ANYWHERE = frozenset({'caller', 'constructor'})
"""
The names whose readers look at every string a program spells, keys among them: a string spelling
`constructor` lets a constructor escape
(`refinery.lib.scripts.js.analysis.model.SemanticModel.constructors_may_escape`), and one spelling
`caller` may read the function that called another
(`refinery.lib.scripts.js.analysis.model.SemanticModel.spells_caller`). A fold that spells one of
them anywhere is checked by value against those answers, so their readers record no key
(`string_spells`, `key_spells`, `concatenation_spells`).
"""

_PRIMITIVE_FORMS = (
    JsBigIntLiteral,
    JsBinaryExpression,
    JsBooleanLiteral,
    JsNullLiteral,
    JsNumericLiteral,
    JsStringLiteral,
    JsTemplateLiteral,
    JsUnaryExpression,
    JsUpdateExpression,
)
"""
The expressions that evaluate to a primitive whatever their operands are.
"""

_UNCALLABLE_FORMS = _PRIMITIVE_FORMS + (
    JsArrayExpression,
    JsObjectExpression,
    JsRegExpLiteral,
)
"""
The expressions that evaluate to a value no call can run.
"""


def evaluates_to_a_primitive(node: Node | None) -> bool:
    """
    Whether the expression *node* evaluates to a primitive whatever its operands are
    (`_PRIMITIVE_FORMS`).
    """
    return isinstance(strip_parens(node), _PRIMITIVE_FORMS)


def expression_key(node: Node | None) -> str | None:
    """
    The property key the expression *node* certainly converts to: the string `static_string` reads
    it as, or the text of a number, boolean or `null` literal; `None` for any other expression.
    """
    text = static_string(node)
    if text is None:
        text = _primitive_literal_text(node)
    return text


def _key_of(owner: Keyed) -> Node | None:
    return owner.property if isinstance(owner, JsMemberExpression) else owner.key


def key_text(owner: Keyed) -> str | None:
    """
    The key *owner* certainly names: the name of a dotted access or of a plain property, or the
    `expression_key` of any other key.
    """
    key = _key_of(owner)
    if not owner.computed and isinstance(key, JsIdentifier):
        return key.name
    return expression_key(key)


def key_text_or_node(owner: Keyed) -> str | Node | None:
    """
    The key *owner* names as its text (`key_text`), or as the expression computing it where it has
    none, for a reader that hands the key on to one who may know what the expression comes to.
    """
    text = key_text(owner)
    return _key_of(owner) if text is None else text


def keys_spelled_by(value: Node | None) -> list[str]:
    """
    The keys the text spells in *value*, an argument a call is passed beside an object: the string
    it is, or the key of each property of the object literal it is that has a text.
    """
    value = strip_parens(value)
    if isinstance(value, JsObjectExpression):
        texts = [key_text(prop) for prop in value.properties if isinstance(prop, JsProperty)]
    else:
        texts = [static_string(value)]
    return [text for text in texts if text is not None]


def key_may_be(owner: Keyed, names: frozenset[str]) -> bool:
    """
    Whether the key *owner* names may be one of *names*: a key without a `key_text` may be any.
    """
    text = key_text(owner)
    return text is None or text in names


KeyPlace = tuple[int, str]
"""
Where a key stands in the source a parser read: the offset of the expression naming it
(`refinery.lib.scripts.Node.offset`) with the kind of that expression.
"""


def key_place(key: Node) -> KeyPlace | None:
    """
    The place of the key expression *key* (`KeyPlace`), `None` where no parser read it.
    """
    if key.offset < 0:
        return None
    return key.offset, type(key).__name__


def text_place(argument: Node) -> KeyPlace | None:
    """
    The place of the argument *argument* of a call that runs code, as the place of the texts it
    reads as (`code_texts`): told apart from the place of a key expression standing at the same
    offset (`key_place`). `None` where no parser read it.
    """
    if argument.offset < 0:
        return None
    return argument.offset, F'text {type(argument).__name__}'


@dataclass(frozen=True, eq=False)
class KnownKeys:
    """
    What the rounds of a deobfuscation call before the one in progress revealed (`KeyReveals`): for
    the place of each key revealed (`key_place`), the names it read as, and for the place of each
    argument of a call that runs code revealed (`text_place`), the texts it read as. Every copy of a
    key keeps its place and every round finds it again, which the identity of a node does not. Keys
    sharing a place, as one in code parsed from a string and one of the file can, are known alike,
    which only makes an answer of `code_key` stricter. A record is compared by its identity, as the
    options a model is built under are (`refinery.lib.scripts.js.analysis.model.ModelOptions`).
    """
    places: Mapping[KeyPlace, frozenset[str]]

    def names_at(self, key: Node) -> frozenset[str]:
        """
        The names the key expression *key* was revealed as, by its place.
        """
        if (place := key_place(key)) is None:
            return frozenset()
        return self.places.get(place, frozenset())

    def texts_at(self, argument: Node) -> frozenset[str]:
        """
        The texts the argument *argument* of a call that runs code was revealed as, by its place.
        """
        if (place := text_place(argument)) is None:
            return frozenset()
        return self.places.get(place, frozenset())


NO_KNOWN_KEYS = KnownKeys(MappingProxyType({}))
"""
The `KnownKeys` of the first round of a call, and of every model built outside one.
"""


class ArgumentTexts(NamedTuple):
    """
    The texts the argument of a call that runs code may give: those it spells itself, through the
    forms that hand a value on (*spelled*), and those a name it may give may hold (*held*).
    """
    spelled: tuple[str, ...]
    held: tuple[str, ...] = ()


TextMatters = Callable[[int, ArgumentTexts], frozenset[str]]
"""
What a reader of the code a call runs reveals of the texts the argument at an index which it read
as no text may give (`KeyAssumptions.check_text`): every one of them where that code, read with
them, is read otherwise, and none where it is not. A text a name holds that the reader does not
read whole as the code its call runs is data, and is left out.
"""


CalleeNames = Callable[[Node], frozenset[str]]
"""
What a reader says the callee of a call may be among the names of functions that run a string of
code (`KeyAssumptions.check_callee`).
"""


def spelled_texts(argument: Node) -> ArgumentTexts:
    """
    The texts the argument *argument* of a call that runs code spells (`code_texts`), as a reader
    that records no assumption reads them.
    """
    return ArgumentTexts(code_texts(argument, UNHELD))


class KeyReveals:
    """
    What one round of a deobfuscation call revealed of the keys its answers assumed away under which
    code may be built or run (`code_key`), with what the rounds before it revealed (*known*), which
    the models of the round are built knowing. A key that reads one of the names it was assumed not
    to be is revealed by the update of the model finding it so (`KeyAssumptions.forget`) or by the
    look at every checked key at the end of the round (`KeyAssumptions.sweep`), and the cache
    serving the model hands it here (`take`). The names the models of the round declared where
    their answers read an argument as no text are kept here as well (*declared*), which every model
    the round is served shares (`KeyAssumptions.share`), so that one built from scratch in the
    middle of the round weighs a text as the models before it would have.
    """

    def __init__(self, known: KnownKeys = NO_KNOWN_KEYS):
        self.known = known
        self.declared: set[str] = set()
        self._revealed: dict[KeyPlace, frozenset[str]] = {}

    def take(self, revealed: Mapping[KeyPlace, frozenset[str]]) -> None:
        """
        Record that the key at each place of *revealed* reads one of the names it maps to, which an
        answer assumed it is not.
        """
        for place, names in revealed.items():
            self._revealed[place] = self._revealed.get(place, frozenset()) | names

    def saved(self) -> dict[KeyPlace, frozenset[str]]:
        """
        What the record holds now, which `restore` puts back.
        """
        return dict(self._revealed)

    def restore(self, saved: Mapping[KeyPlace, frozenset[str]]) -> None:
        """
        Hold again what *saved*, an answer of `saved`, holds.
        """
        self._revealed = dict(saved)

    @property
    def revealed(self) -> bool:
        """
        Whether the round revealed a key the rounds before it did not know.
        """
        known = self.known.places
        return any(not names <= known.get(place, frozenset()) for place, names in self._revealed.items())

    def learned(self) -> KnownKeys | None:
        """
        What the round after this one knows: the known keys with every key this round revealed, or
        `None` where it revealed nothing they lack.
        """
        if not self.revealed:
            return None
        places = dict(self.known.places)
        for place, names in self._revealed.items():
            places[place] = places.get(place, frozenset()) | names
        return KnownKeys(MappingProxyType(places))


class KeyAssumptions:
    """
    The keys the answers of one model assumed are none of the names their readers looked for: each
    key without a `key_text` that `key_is` or `code_key` answered no for, with those names, and each
    one `key_named` read as naming nothing, with any name. The model is built knowing *known*, and
    holds every key `code_key` assumed away that it finds reading one of the names (`forget`,
    `sweep`) until the cache serving it takes them for the round of the call it serves (`drained`).
    The arguments of calls that run code read as no text are checked alike (`check_text`), and so
    are the callees read as no function that runs a text (`check_callee`). A check is kept as long
    as the model is, since a rewrite may rest on an answer that was worked out again after it. A
    check that reveals a name only where a call is handed a text, and whose name was found, waits
    for the text: a later pass may decode it and another may rewrite it into code, so the model
    looks at the check again each time it is brought up to the tree (`look_at_what_waits`). The
    names the program declared where the arguments were read so are kept (*declared*, `share`).
    """

    def __init__(self, known: KnownKeys = NO_KNOWN_KEYS):
        self._names: dict[Node, frozenset[str] | None] = {}
        self._checked: dict[Node, dict[Node | None, tuple[Keyed, frozenset[str]]]] = {}
        self._texts: dict[Node, dict[tuple[Node, int], TextMatters]] = {}
        self._callees: dict[Node, dict[tuple[Node, bool], tuple[frozenset[str], CalleeNames]]] = {}
        self._waiting: dict[Node, None] = {}
        self._revealed: dict[KeyPlace, frozenset[str]] = {}
        self.declared: set[str] = set()
        self.known = known

    def share(self, declared: set[str]) -> None:
        """
        Keep the names declared where an argument was read as no text in *declared*, the record of
        the round the model serves (`KeyReveals.declared`), from now on, with those kept so far.
        """
        if declared is not self.declared:
            declared.update(self.declared)
            self.declared = declared

    def assume(self, key: Node, names: frozenset[str] | None) -> None:
        """
        Record that an answer assumed the key *key* is none of *names*, `None` standing for any.
        """
        if key not in self._names:
            self._names[key] = names
            return
        known = self._names[key]
        if known is not None:
            self._names[key] = None if names is None else known | names

    def check(
        self,
        key: Node,
        owner: Keyed,
        names: frozenset[str],
        handed_text: Node | None = None,
    ) -> None:
        """
        Record that an answer assumed the key *key* of *owner* is none of *names*, under which code
        may be built or run (`code_key`), as `assume` records it, and check it: an owner whose key
        reads one of them by the time the assumption is forgotten or swept reveals it, where
        *handed_text* is a call only if that call may then be handed a text (`_is_handed_text`).
        """
        self.assume(key, names)
        checks = self._checked.setdefault(key, {})
        if (held := checks.get(handed_text)) is not None:
            names = held[1] | names
        checks[handed_text] = (owner, names)

    def check_text(self, argument: Node, call: Node, index: int, matters: TextMatters) -> None:
        """
        Record that an answer read the argument *argument*, the one at *index* of *call*, a call
        that runs code, as code it has no text of, and check it: by the time the assumption is
        forgotten or swept, the texts *matters* reveals of those what stands there may give are
        revealed (`KnownKeys.texts_at`).
        """
        self._texts.setdefault(argument, {})[call, index] = matters

    def check_callee(
        self,
        callee: Node,
        call: Node,
        names: frozenset[str],
        spelled: CalleeNames,
        only_with_text: bool = False,
    ) -> None:
        """
        Record that an answer read the name *callee*, the callee of *call*, as none of *names*, the
        names of functions that run a string of code, and check it: by the time the assumption is
        forgotten or swept, those of the names what then stands as the callee of *call* may be are
        revealed under the place of *callee* (`KnownKeys.names_at`), as *spelled* reads them while
        the model is brought up to the tree, and as the model reads the values of names once it
        stands for the tree (`sweep`). Where *only_with_text* is set, they are revealed only if
        *call* may then be handed a text (`_is_handed_text`). The assumption is recorded as `assume`
        records it.
        """
        self.assume(callee, names)
        self._callees.setdefault(callee, {})[call, only_with_text] = (names, spelled)

    def take(self, assumptions: Iterable[tuple[Node, frozenset[str] | None]]) -> None:
        """
        Record every assumption among *assumptions*, each a key and the names it is none of
        (`assume`).
        """
        for key, names in assumptions:
            self.assume(key, names)

    def items(self) -> tuple[tuple[Node, frozenset[str] | None], ...]:
        """
        Every assumption recorded, as the key and the names it is none of (`assume`).
        """
        return tuple(self._names.items())

    def revealed_by(self, key: Node, text: str) -> bool:
        """
        Whether *text*, written at the key *key*, is a name an answer assumed it is not.
        """
        if key not in self._names:
            return False
        names = self._names[key]
        return names is None or text in names

    def forget(self, keys: Iterable[object], root: Node | None = None) -> None:
        """
        Drop what the answers assumed of each node among *keys*, whose answers are worked out again,
        and look at what was checked of it (`_look_at`), which stays checked: the rewrites that rest
        on the answers dropped stand. The model is being brought up to the tree at *root*, so only
        what the tree spells can be read (`spelled_texts`).
        """
        names = self._names
        for key in keys:
            if isinstance(key, Node):
                names.pop(key, None)
                if root is not None:
                    self._look_at(key, root, spelled_texts, None)

    def sweep(self, root: Node, texts_of: Callable[[Node], ArgumentTexts], names_of: CalleeNames) -> None:
        """
        Reveal every checked key whose owner stands in the tree at *root* and now reads one of the
        names it was assumed not to be (`check`), every checked argument whose value may now give
        texts that matter (`check_text`), as *texts_of* lists them for what stands there, and every
        checked callee that may now be one of the names it was assumed not to be
        (`check_callee`), as *names_of* lists them.
        """
        for node in {**self._checked, **self._texts, **self._callees}:
            self._look_at(node, root, texts_of, names_of)

    def look_at_what_waits(
        self,
        root: Node,
        texts_of: Callable[[Node], ArgumentTexts],
        names_of: CalleeNames,
    ) -> None:
        """
        Look as `sweep` does at every node with a check that waits for a text: one that reveals a
        name only where a call is handed a text (`check`, `check_callee`), from the first look that
        found its key or callee reading such a name. The model asks this each time it stands for
        the tree at *root*, so that a text one pass decodes there is seen before another pass
        rewrites it into code.
        """
        for node in tuple(self._waiting):
            self._look_at(node, root, texts_of, names_of)

    def _look_at(
        self,
        node: Node,
        root: Node,
        texts_of: Callable[[Node], ArgumentTexts],
        names_of: CalleeNames | None,
    ) -> None:
        """
        Reveal what was checked of *node* and no longer holds in the tree at *root*, as a key
        (`check`), as an argument (`check_text`) and as a callee (`check_callee`). The texts an
        argument may give are those *texts_of* lists, and what a callee may be is what *names_of*
        lists, or, where it is `None`, what the reader that checked the callee reads as spelled.
        """
        if (checked := self._checked.get(node)) is not None:
            for handed_text, (owner, names) in checked.items():
                self._reveal_where_read(node, owner, names, root, handed_text, texts_of)
        if (texts := self._texts.get(node)) is not None:
            for (call, index), matters in texts.items():
                self._reveal_text_where_read(node, call, index, matters, root, texts_of)
        if (callees := self._callees.get(node)) is not None:
            for (call, only_with_text), (names, spelled) in callees.items():
                self._reveal_callee_where_read(
                    node,
                    call,
                    names,
                    root,
                    names_of or spelled,
                    texts_of if only_with_text else None,
                )

    def _is_handed_text(self, call: Node, texts_of: Callable[[Node], ArgumentTexts]) -> bool:
        """
        Whether the first argument of *call* may give a text, as *texts_of* lists them, or gave one
        in an earlier round (`KnownKeys.texts_at`).
        """
        if not (arguments := getattr(call, 'arguments', ())):
            return False
        texts = texts_of(arguments[0])
        return bool(texts.spelled or texts.held or self.known.texts_at(arguments[0]))

    def drained(self) -> dict[KeyPlace, frozenset[str]]:
        """
        Every key revealed since this was last asked, by the place of the key the answers assumed
        away (`key_place`), with the names it read as; the record holds none afterwards.
        """
        revealed, self._revealed = self._revealed, {}
        return revealed

    def _reveal_where_read(
        self,
        key: Node,
        owner: Keyed,
        names: frozenset[str],
        root: Node,
        handed_text: Node | None,
        texts_of: Callable[[Node], ArgumentTexts],
    ) -> None:
        """
        Reveal the checked key *key* of *owner* where the key of *owner* now reads one of *names*,
        *owner* stands in the tree at *root*, and *handed_text*, where it is a call, may be handed a
        text (`_is_handed_text`); from then on such a check waits for a text
        (`look_at_what_waits`). A key no parser placed is not revealed: no later round finds it
        again, and the round is kept as it is.
        """
        text = key_text(owner)
        if text is None or text not in names or (place := key_place(key)) is None:
            return
        if tree_root(owner) is not root:
            return
        if handed_text is not None:
            self._waiting[key] = None
            if not self._is_handed_text(handed_text, texts_of):
                return
        self._revealed[place] = self._revealed.get(place, frozenset()) | {text}

    def _reveal_text_where_read(
        self,
        argument: Node,
        call: Node,
        index: int,
        matters: TextMatters,
        root: Node,
        texts_of: Callable[[Node], ArgumentTexts],
    ) -> None:
        """
        Reveal the texts *matters* reveals of those what stands at the checked argument *argument*
        now may give (*texts_of*), the argument at *index* of *call*, where *call* stands in the
        tree at *root* (`check_text`). An argument no parser placed is not revealed.
        """
        if (place := text_place(argument)) is None or tree_root(call) is not root:
            return
        arguments = getattr(call, 'arguments', ())
        if index >= len(arguments):
            return
        texts = texts_of(arguments[index])
        if (texts.spelled or texts.held) and (revealed := matters(index, texts)):
            self._revealed[place] = self._revealed.get(place, frozenset()) | revealed

    def _reveal_callee_where_read(
        self,
        callee: Node,
        call: Node,
        names: frozenset[str],
        root: Node,
        names_of: CalleeNames,
        texts_of: Callable[[Node], ArgumentTexts] | None,
    ) -> None:
        """
        Reveal those of *names* what stands as the callee of *call* now may be (*names_of*) under
        the place of the checked callee *callee*, where *call* stands in the tree at *root* and,
        unless *texts_of* is `None`, may be handed a text (`_is_handed_text`, `check_callee`); from
        then on such a check waits for a text (`look_at_what_waits`). A callee no parser placed is
        not revealed.
        """
        if (place := key_place(callee)) is None or (now := getattr(call, 'callee', None)) is None:
            return
        if not (found := names_of(now) & names) or tree_root(call) is not root:
            return
        if texts_of is not None:
            self._waiting[callee] = None
            if not self._is_handed_text(call, texts_of):
                return
        self._revealed[place] = self._revealed.get(place, frozenset()) | found

    def covers(self, other: KeyAssumptions) -> bool:
        """
        Whether this record holds every assumption *other* holds: each key *other* records, with
        every name *other* records for it.
        """
        return self.holds(other._names.items())

    def holds(self, assumptions: Iterable[tuple[Node, frozenset[str] | None]]) -> bool:
        """
        Whether this record holds every assumption among *assumptions*, each a key and the names it
        is none of: each key, with every one of those names.
        """
        mine = self._names
        for key, names in assumptions:
            if key not in mine:
                return False
            known = mine[key]
            if known is not None and (names is None or not names <= known):
                return False
        return True


class _Unrecorded(KeyAssumptions):
    """
    The assumptions of an answer no fold can make stale: they are not recorded.
    """

    def assume(self, key: Node, names: frozenset[str] | None) -> None:
        pass

    def check(
        self,
        key: Node,
        owner: Keyed,
        names: frozenset[str],
        handed_text: Node | None = None,
    ) -> None:
        pass

    def check_text(self, argument: Node, call: Node, index: int, matters: TextMatters) -> None:
        pass

    def check_callee(
        self,
        callee: Node,
        call: Node,
        names: frozenset[str],
        spelled: CalleeNames,
        only_with_text: bool = False,
    ) -> None:
        pass


SETTLED_TREE: KeyAssumptions = _Unrecorded()
"""
The `KeyAssumptions` of the readers of
`refinery.lib.scripts.js.analysis.conversions.ConversionInstalls`, whose answers are read only on a
tree the run settled.
"""

NO_IS_STRICTER: KeyAssumptions = _Unrecorded()
"""
The `KeyAssumptions` of a reader for which no, the answer `key_is` gives a key it cannot read, is
the stricter answer: a fold that spells one of the names there can only make the answer more
permissive, and a held answer may be stricter than a rebuilt one.
"""

UNHELD: KeyAssumptions = _Unrecorded()
"""
The `KeyAssumptions` of a question asked of the live tree outside any model, whose answer no model
holds: it is asked afresh wherever it is needed.
"""


def unheld_knowing(known: KnownKeys) -> KeyAssumptions:
    """
    The `KeyAssumptions` of a question asked as `UNHELD` is, by a reader that has to answer as the
    models built knowing *known* do (`code_key`).
    """
    return UNHELD if known is NO_KNOWN_KEYS else _Unrecorded(known)


def key_is(owner: Keyed, names: frozenset[str], assumptions: KeyAssumptions) -> bool:
    """
    Whether the key *owner* names is certainly one of *names*. A key without a `key_text` is none of
    them, and *assumptions* records that it was read so.
    """
    text = key_text(owner)
    if text is None:
        key = _key_of(owner)
        if key is not None:
            assumptions.assume(key, names)
        return False
    return text in names


def code_key(
    owner: Keyed,
    names: frozenset[str],
    assumptions: KeyAssumptions,
    handed_text: Node | None = None,
) -> str | None:
    """
    The name of *names*, each a key under which code may be built or run, that the key *owner*
    names certainly reads as, for a reader whose no is the answer that lets such code go unseen. A
    key without a `key_text` reads as the first of the names an earlier round of the call found it
    reads as (`KeyAssumptions.known`), and otherwise as none of them, which *assumptions* records
    and checks (`KeyAssumptions.check`). A reader to which the name matters only where a call is
    handed a text gives that call as *handed_text*.
    """
    text = key_text(owner)
    if text is not None:
        return text if text in names else None
    if (key := _key_of(owner)) is None:
        return None
    if known := assumptions.known.names_at(key) & names:
        return min(known)
    assumptions.check(key, owner, names, handed_text)
    return None


def key_named(owner: Keyed, assumptions: KeyAssumptions) -> str | None:
    """
    The `key_text` of *owner*, for a reader that reads a key without one as naming nothing it looks
    for: *assumptions* records that it was read so, for any name.
    """
    text = key_text(owner)
    if text is None and (key := _key_of(owner)) is not None:
        assumptions.assume(key, None)
    return text


def accessor_install_method(member: JsMemberExpression, assumptions: KeyAssumptions) -> str | None:
    """
    The accessor installer (`refinery.lib.scripts.js.model.ACCESSOR_INSTALL_METHODS`) the key of
    *member* certainly names, or `None` (`key_is`).
    """
    if not key_is(member, ACCESSOR_INSTALL_METHODS, assumptions):
        return None
    return key_text(member)


def code_texts(argument: Node | None, assumptions: KeyAssumptions) -> tuple[str, ...]:
    """
    The texts the argument *argument* of a call that runs code may be that the program spells: a
    string as `static_string` reads it, and the spelled texts of each value a conditional or a
    logical operator may give, as `c ? '' : 'run()'` and `s || 'run()'` may give `'run()'`. A value
    without a text gives none, and *assumptions* records that it was read as naming nothing, for any
    name: a fold that writes a text there shows the model holding the answer code it did not read.
    """
    choice = strip_parens(argument)
    if isinstance(choice, JsConditionalExpression):
        return (*code_texts(choice.consequent, assumptions), *code_texts(choice.alternate, assumptions))
    if isinstance(choice, JsLogicalExpression):
        return (*code_texts(choice.left, assumptions), *code_texts(choice.right, assumptions))
    if (text := static_string(choice)) is not None:
        return (text,)
    if choice is not None:
        assumptions.assume(choice, None)
    return ()


def _spelled_whole(argument: Node | None) -> bool:
    """
    Whether every value the argument *argument* of a call that runs code may give has a text
    (`code_texts`).
    """
    choice = strip_parens(argument)
    if isinstance(choice, JsConditionalExpression):
        return _spelled_whole(choice.consequent) and _spelled_whole(choice.alternate)
    if isinstance(choice, JsLogicalExpression):
        return _spelled_whole(choice.left) and _spelled_whole(choice.right)
    return static_string(choice) is not None


def spelled_code_texts(argument: Node | None) -> tuple[str, ...] | None:
    """
    The texts the argument *argument* of a call that runs code may be (`code_texts`) where every
    value it may give has one (`_spelled_whole`), and `None` where one has none: that value may be
    any text. No fold changes a text the program spells, so nothing about the answer is assumed.
    """
    if not _spelled_whole(argument):
        return None
    return code_texts(argument, UNHELD)


def call_code_texts(
    call: Node,
    index: int,
    assumptions: KeyAssumptions,
    matters: TextMatters,
) -> tuple[str, ...]:
    """
    The texts the argument at *index* of *call*, a call that runs code, may be (`code_texts`), with
    those an earlier round of the deobfuscation call found it reads as (`KnownKeys.texts_at`). Where
    a value it may give has no text, *assumptions* checks the argument
    (`KeyAssumptions.check_text`): texts a fold spells there, or that a value it gives may hold by
    the end of the round, reveal themselves where *matters* says the code the call runs is read
    differently with them, and the round after this one knows them.
    """
    arguments = getattr(call, 'arguments', ())
    if index >= len(arguments):
        return ()
    argument = arguments[index]
    texts = code_texts(argument, assumptions)
    if not _spelled_whole(argument):
        assumptions.check_text(argument, call, index, matters)
    known = assumptions.known.texts_at(argument)
    return (*texts, *sorted(known.difference(texts)))


def string_spells(node: Node | None, name: str) -> bool:
    """
    Whether *node* certainly evaluates to the string *name*, one of `STRINGS_READ_ANYWHERE`.
    """
    assert name in STRINGS_READ_ANYWHERE
    return static_string(node) == name


def key_spells(owner: Keyed, name: str) -> bool:
    """
    Whether the key *owner* names is certainly *name*, one of `STRINGS_READ_ANYWHERE`.
    """
    assert name in STRINGS_READ_ANYWHERE
    return key_text(owner) == name


def concatenation_spells(concatenations: list[JsBinaryExpression], name: str) -> bool:
    """
    Whether one of the `+` concatenations, each listed before those it holds, or a part of one,
    spells *name*, one of `STRINGS_READ_ANYWHERE`, from constants, as `static_string` reads it. They
    are read from the inside out, each once, and a string longer than *name* is kept only as long
    as it takes to stay longer, so a chain of concatenations costs its length rather than its
    square.
    """
    assert name in STRINGS_READ_ANYWHERE
    limit = len(name) + 1
    spelled: dict[Node, str | None] = {}

    def part(node: Node | None) -> str | None:
        node = strip_parens(node)
        if isinstance(node, JsBinaryExpression) and node.operator == '+':
            return spelled.get(node)
        return static_string(node)

    for concatenation in reversed(concatenations):
        value = static_concatenation(concatenation, part(concatenation.left), part(concatenation.right))
        if value is None:
            spelled[concatenation] = None
            continue
        value = spelled[concatenation] = value[:limit]
        if value == name:
            return True
    return False


def spelled_upward(node: Node, text: str, string: bool) -> Iterator[tuple[Node, str]]:
    """
    *node*, which reads as the key *text*, with *text*, and then each parenthesis around it and
    each `+` concatenation holding it, with the string that one reads as, climbing while the
    concatenation reads as a string. *string* says whether *node* evaluates to a string; a number,
    a boolean or `null` only makes a string with an operand that is one. Each string is built from
    the one below it and the other operand, so the climb costs its length.
    """
    cursor = node
    yield cursor, text
    while True:
        parent = cursor.parent
        while isinstance(parent, JsParenthesizedExpression):
            cursor, parent = parent, parent.parent
            yield cursor, text
        if not isinstance(parent, JsBinaryExpression) or parent.operator != '+':
            return
        if not string and static_string(parent.right if parent.left is cursor else parent.left) is None:
            return
        string = True
        if parent.left is cursor:
            spelled = static_concatenation(parent, text, static_string(parent.right))
        else:
            spelled = static_concatenation(parent, static_string(parent.left), text)
        if spelled is None:
            return
        cursor, text = parent, spelled
        yield cursor, text


class AccessorInstall(NamedTuple):
    """
    An install a call may make: *target* is the expression naming the object it installs on,
    `None` where the call names it nowhere, as a spread of its arguments does, and *key* the
    property it installs, `None` where the install is not bounded to one key.
    """
    target: Node | None
    key: str | None


def installers_read(call: JsCallExpression | JsNewExpression) -> list[tuple[JsMemberExpression, bool]]:
    """
    Every member access the callee of *call* may read the function it calls off, through the forms
    that hand a value on: parentheses, the last operand of a comma, either operand of `||`, `&&`
    and `??`, and either branch of a conditional, as `(0, o.f)(...)` calls `o.f`; each with
    whether the call keeps the object of the access as its receiver, which only parentheses do.
    """
    found: list[tuple[JsMemberExpression, bool]] = []
    pending: list[tuple[Node | None, bool]] = [(call.callee, True)]
    while pending:
        node, receiver = pending.pop()
        node = strip_parens(node)
        if isinstance(node, JsMemberExpression):
            found.append((node, receiver))
        elif isinstance(node, JsSequenceExpression):
            if node.expressions:
                pending.append((node.expressions[-1], False))
        elif isinstance(node, JsLogicalExpression):
            pending.extend(((node.left, False), (node.right, False)))
        elif isinstance(node, JsConditionalExpression):
            pending.extend(((node.consequent, False), (node.alternate, False)))
    return found


def call_reading_an_installer(member: JsMemberExpression) -> JsCallExpression | None:
    """
    The call whose callee may read the function it calls off *member* (`installers_read`), or
    `None` where no call does.
    """
    cursor: Node = member
    while (parent := cursor.parent) is not None:
        if isinstance(parent, JsSequenceExpression):
            if not parent.expressions or parent.expressions[-1] is not cursor:
                return None
        elif isinstance(parent, JsConditionalExpression):
            if parent.test is cursor:
                return None
        elif not isinstance(parent, (JsParenthesizedExpression, JsLogicalExpression)):
            break
        cursor = parent
    if isinstance(parent, JsCallExpression) and parent.callee is cursor:
        return parent
    return None


def accessor_installs(call: JsCallExpression) -> Iterator[AccessorInstall]:
    """
    Every install of an accessor or a data descriptor *call* may make, for each installer its
    callee may read (`installers_read`). A method key without a text may be any installer, so such
    a call may install on its receiver, where its second argument may be a function, and on its
    first argument, where the second or the third may be an object; neither install is bounded to
    a key. An installer the call names installs where ECMA-262 lets it: `__defineGetter__` and
    `__defineSetter__` throw for an uncallable function (B.2.2.2), and `defineProperty` and
    `defineProperties` for a descriptor that is no object. `defineProperty` and `defineProperties`
    install on their first argument whatever they are read off, and a receiver installer called
    without its receiver throws, as it converts `undefined` to an object (B.2.2.2). A spread at or
    before a position may put anything there, so a spread target names the object nowhere.
    """
    for callee, receiver in installers_read(call):
        yield from installs_read_off(call, callee, receiver)


def installs_read_off(call: JsCallExpression, callee: JsMemberExpression, receiver: bool) -> Iterator[AccessorInstall]:
    """
    The installs *call* may make where its callee reads the installer off *callee*, keeping its
    object as the receiver where *receiver* says so (`accessor_installs`).
    """
    if callee.object is None:
        return
    method = key_text(callee)
    if receiver and (method is None or method in RECEIVER_INSTALL_METHODS):
        if _may_be_callable(call_argument(call, 1)):
            yield AccessorInstall(callee.object, None if method is None else _argument_key(call, 0))
    if method is None:
        descriptors = (call_argument(call, 1), call_argument(call, 2))
        key = None
    elif method == 'defineProperty':
        descriptors = (call_argument(call, 2),)
        key = _argument_key(call, 1)
    elif method == 'defineProperties':
        descriptors = (call_argument(call, 1),)
        key = None
    else:
        return
    target = call_argument(call, 0)
    if target is None:
        return
    if any(_may_be_object(descriptor) for descriptor in descriptors):
        if isinstance(target, JsSpreadElement):
            yield AccessorInstall(None, None)
        else:
            yield AccessorInstall(target, key)


class SpelledStore(NamedTuple):
    """
    A store the text of a call spells: *target* is the expression naming the object the call stores
    on, and *keys* the properties it stores, each as its text or as the expression computing it
    (`key_text_or_node`), or `None` where it may store any.
    """
    target: Node
    keys: Sequence[str | Node | None]


_STORING_METHODS = ACCESSOR_INSTALL_METHODS | frozenset({'assign', 'set'})


def stores_spelled_by(call: JsCallExpression, assumptions: KeyAssumptions) -> Iterator[SpelledStore]:
    """
    Every store the text of *call* spells, for each method its callee may read (`installers_read`):
    what an installer it names installs (`accessor_installs`), and what `Object.assign` and
    `Reflect.set` store on the first object they are passed. *assumptions* records each method read
    as none of these because its key has no text.
    """
    for callee, receiver in installers_read(call):
        if callee.object is None or not key_is(callee, _STORING_METHODS, assumptions):
            continue
        method = key_text(callee)
        if method in RECEIVER_INSTALL_METHODS:
            if receiver:
                yield SpelledStore(callee.object, [_argument_spelled(call, 0)])
            continue
        target = call_argument(call, 0)
        if target is None or isinstance(target, JsSpreadElement):
            continue
        if method == 'defineProperty':
            yield SpelledStore(target, [_argument_spelled(call, 1)])
        elif method == 'defineProperties':
            yield SpelledStore(target, _properties_spelled(call_argument(call, 1)))
        elif isinstance(owner := strip_parens(callee.object), JsIdentifier):
            if (owner.name, method) == ('Object', 'assign'):
                yield SpelledStore(target, [key for source in call.arguments[1:] for key in _properties_spelled(source)])
            elif (owner.name, method) == ('Reflect', 'set'):
                yield SpelledStore(target, [_argument_spelled(call, 1)])


def call_argument(call: JsCallExpression, index: int) -> Node | None:
    """
    The argument *call* passes at *index*: the first spread at or before it, which may put anything
    there, or the argument written there, or `None` where none is.
    """
    for position, argument in enumerate(call.arguments):
        if isinstance(argument, JsSpreadElement) or position == index:
            return argument
    return None


def _argument_key(call: JsCallExpression, index: int) -> str | None:
    """
    The key the argument of *call* at *index* converts to, `None` where it may be any.
    """
    argument = call_argument(call, index)
    if isinstance(argument, JsSpreadElement):
        return None
    return expression_key(argument)


def _argument_spelled(call: JsCallExpression, index: int) -> str | Node | None:
    """
    The key the argument of *call* at *index* converts to, or that argument where the key has no
    text, `None` where a spread may put any there.
    """
    argument = call_argument(call, index)
    if isinstance(argument, JsSpreadElement):
        return None
    key = expression_key(argument)
    return argument if key is None else key


def _properties_spelled(source: Node | None) -> list[str | Node | None]:
    """
    The keys of the own properties of the object *source* evaluates to (`SpelledStore`): those of
    the object literal it is, and `None` for any other object and for one the literal spreads.
    """
    source = strip_parens(source)
    if not isinstance(source, JsObjectExpression):
        return [None]
    return [key_text_or_node(prop) if isinstance(prop, JsProperty) else None for prop in source.properties]


def _may_be_callable(argument: Node | None) -> bool:
    """
    Whether the argument *argument* may be a function.
    """
    if argument is None:
        return False
    return isinstance(argument, JsSpreadElement) or not isinstance(strip_parens(argument), _UNCALLABLE_FORMS)


def _may_be_object(argument: Node | None) -> bool:
    """
    Whether the argument *argument* may be an object.
    """
    if argument is None:
        return False
    return isinstance(argument, JsSpreadElement) or not evaluates_to_a_primitive(argument)
