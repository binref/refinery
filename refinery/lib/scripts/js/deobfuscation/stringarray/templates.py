"""
The accessor functions obfuscators read a string array with, written down as JavaScript, and the
normal form in which a function of a program is compared with one written down.

An obfuscator writes each accessor from a template and chooses the names of its variables, the names
of the properties it keeps things in, and its offset. A function is an accessor only where it equals
one of these templates in everything else: a function that merely resembles one, because it reads a
table at a shifted index or spells an alphabet, may do anything with the string it reads. The
comparison (`recognized_accessor`) is one of normal forms (`NormalForm`), so that it answers the
same whether or not the other passes have already folded the constants of the function, split its
declarations or turned its expressions into statements. The normal form other passes compare helpers
in (`refinery.lib.scripts.js.deobfuscation.templates.NormalForm`) keeps the names of properties and
the spelling of numbers, both of which an obfuscator chooses for each accessor.
"""
from __future__ import annotations

import enum
import functools
import itertools

from string import Template
from typing import Hashable, Iterable, Iterator, NamedTuple

from refinery.lib.scripts import (
    TREE_RECURSION_DEPTH,
    Expression,
    Node,
    RecursionDepth,
    _value_fields,
)
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.model import Binding, BindingKind, SemanticModel
from refinery.lib.scripts.js.deobfuscation.helpers import access_key, property_key, string_value
from refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic import EvaluationError, arithmetic
from refinery.lib.scripts.js.deobfuscation.stringarray.codec import (
    B64_ALPHABET,
    B64_STANDARD,
    HOST_BASE64,
    OWN_BASE64,
    OWN_BASE64_PADDED,
    Base64,
    Encoding,
)
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBlockStatement,
    JsBooleanLiteral,
    JsCallExpression,
    JsConditionalExpression,
    JsEmptyStatement,
    JsExpressionStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsIfStatement,
    JsLogicalExpression,
    JsMemberExpression,
    JsNumericLiteral,
    JsProperty,
    JsReturnStatement,
    JsSequenceExpression,
    JsStringLiteral,
    JsUnaryExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    strip_parens,
)
from refinery.lib.scripts.js.parser import JsParser

Holder = JsFunctionDeclaration | JsVariableDeclarator
"""
What declares a part of a string array: a function declaration, or a variable with its value.
"""


def function_held(node: Node | None) -> JsFunctionDeclaration | JsFunctionExpression | None:
    """
    The function *node* gives a name: the declaration it is, or the function expression it declares
    a variable with, or `None`.
    """
    if isinstance(node, JsFunctionDeclaration):
        return node
    if isinstance(node, JsVariableDeclarator) and isinstance(node.id, JsIdentifier):
        value = strip_parens(node.init)
        return value if isinstance(value, JsFunctionExpression) else None
    return None


class Cache(enum.Enum):
    """
    Where an accessor keeps the strings it has decoded, while the table turns as well.
    `Cache.OBJECT` and `Cache.ARGUMENTS` are asked under the position of a string followed by the
    text of the first element the table holds at that moment. The second is the `arguments` object
    of the first call, which holds the arguments of that call as well. `Cache.UNTIL_TURNED` is
    asked under the position alone, and is emptied where the text of the first element is another
    one than before. `Cache.POSITION` is asked under the position alone, or under the position
    followed by the RC4 key, and is never emptied.
    """
    NONE = 'none'
    OBJECT = 'object'
    ARGUMENTS = 'arguments'
    UNTIL_TURNED = 'until turned'
    POSITION = 'position'


class RecognizedAccessor(NamedTuple):
    """
    What the template a function equals says about it, and the expression the function subtracts
    from the index it is given.
    """
    encoding: Encoding
    base64: Base64
    cache: Cache
    offset: Node


class _Table(NamedTuple):
    """
    How a template reads its table: what it runs first to hold the table (*held*), and what names
    the table from then on (*table*).
    """
    held: str
    table: str


_IN_A_FUNCTION = _Table('var t = X();', 't')

_IN_A_VARIABLE = _Table('', 'X')

_PLAIN = tuple(Template(text) for text in (
    'function D(i, k) { i = i - OFFSET; $held var v = $table[i]; return v; }',
    'function D(i, k) { i = i - OFFSET; $held return $table[i]; }',
    'function D(a, b) { $held D = function (i, k) { i = i - OFFSET; var v = $table[i]; return v; }; return D(a, b); }',
    'function D(a, b) { $held D = function (i, k) { i = i - OFFSET; return $table[i]; }; return D(a, b); }',
))

_CACHING_IN_AN_OBJECT = Template('''
    function D(i, k) {
      i = i - OFFSET;
      $held
      var v = $table[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      var g = $table[0];
      var m = i + g;
      var h = D.kept[m];
      if (!h) { $watch v = $decoded; D.kept[m] = v; } else { v = h; }
      return v;
    }
''')

_CACHING_UNTIL_THE_TABLE_TURNS = Template('''
    function D(i, k) {
      i = i - OFFSET;
      $held
      var v = $table[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      var g = $table[0];
      if (D.first !== g) { D.kept = {}; D.first = g; }
      var h = D.kept[i];
      if (h === undefined) { $watch v = $decoded; D.kept[i] = v; } else { v = h; }
      return v;
    }
''')

_CACHING_IN_ITS_ARGUMENTS = Template('''
    function D(a, b) {
      $held
      D = function (i, k) {
        i = i - OFFSET;
        var v = $table[i];
        if (D.ready === undefined) { $decode a = arguments; D.ready = true; }
        var g = $table[0];
        var m = i + g;
        var h = a[m];
        if (!h) { $watch v = $decoded; a[m] = v; } else { v = h; }
        return v;
      };
      return D(a, b);
    }
''')

_CACHING_BY_POSITION = Template('''
    function D(i, k) {
      i = i - OFFSET;
      $held
      var v = $table[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      var h = D.kept[i];
      if (h === undefined) { $watch v = $decoded; D.kept[i] = v; } else { v = h; }
      return v;
    }
''')

_CACHING_BY_POSITION_AND_KEY = Template('''
    function D(i, k) {
      i = i - OFFSET;
      $held
      var v = $table[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      i += k;
      if (D.kept[i] === undefined) { $watch v = $decoded; D.kept[i] = v; } else { v = D.kept[i]; }
      return v;
    }
''')

_BASE64 = Template('''
    var f = function (s) {
      var o = '', r = '';
      $prepared
      for (
        var b = 0, u, e, p = 0;
        e = s.charAt(p++);
        ~e && (u = b % 4 ? u * 64 + e : e, b++ % 4) ? o += $character : 0
      ) {
        e = '$alphabet'.indexOf(e);
      }
      for (var d = 0, l = o.length; d < l; d++) {
        r += '%' + ('00' + o.charCodeAt(d).toString(16)).slice(-2);
      }
      return decodeURIComponent(r);
    };
''')

_RC4 = Template('''
    var c = function (s, k) {
      var x = $state, j = 0, q, r = ''$escaped;
      $readable
      var i;
      for (i = 0; i < 256; i++) { x[i] = i; }
      for (i = 0; i < 256; i++) {
        j = (j + x[i] + k.charCodeAt(i % k.length)) % 256;
        q = x[i]; x[i] = x[j]; x[j] = q;
      }
      i = 0;
      j = 0;
      for (var y = 0; y < s.length; y++) {
        i = (i + 1) % 256;
        j = (j + x[i]) % 256;
        q = x[i]; x[i] = x[j]; x[j] = q;
        r += String.fromCharCode(s.charCodeAt(y) ^ x[(x[i] + x[j]) % 256]);
      }
      return r;
    };
''')

_ATOB = Template('''
    function (z) {
      var s = String(z).replace(/=+$$/, '');
      $before
      for (
        var b = 0, u, e, p = 0$within;
        e = s.charAt(p++);
        ~e && (u = b % 4 ? u * 64 + e : e, b++ % 4) ? o += String.fromCharCode(255 & u >> (-2 * b & 6)) : 0
      ) {
        e = '$alphabet'.indexOf(e);
      }
      return o;
    }
''')

_OUTPUTS_OF_ATOB = (
    ("var o = '';", ''),
    ('', ", o = ''"),
)

_ESCAPED = "for (var d = 0, l = s.length; d < l; d++) { z += '%' + ('00' + s.charCodeAt(d).toString(16)).slice(-2); }"

_BASE64_THROUGH_ATOB = (
    F'D.decode = function (q) {{ var s = atob(q); var z = []; {_ESCAPED} return decodeURIComponent(z); }};'
)

_GLOBAL_OBJECTS = (
    'var g = function () { var r; try { r = globalThis; } catch (e) { r = window; } return r; }; var w = g();',
    'var g = function () { var r; try { r = globalThis; } catch (e) { r = window; } return r; }; var w = globalThis;',
    'var w; try { w = globalThis; } catch (e) { w = window; }',
    'var w = globalThis;',
    "var w = typeof window !== 'undefined' ? window : typeof process === 'object' && typeof require === 'function'"
    " && typeof global === 'object' ? global : this;",
)

_AN_ARRAY = '[]'

_AN_OBJECT_WITHOUT_A_PROTOTYPE = '{ __proto__: null }'

_CHARACTER = 'String.fromCharCode(255 & u >> (-2 * b & 6))'

_CHARACTER_CHECKS = (
    ('', _CHARACTER),
    (
        "var n = '' + f;",
        F'n.charCodeAt(p + 10) - 10 !== 0 ? {_CHARACTER} : b',
    ),
    (
        "var n = '' + f; var w = ('' + function () { return 0; }).indexOf('\\n') !== -1;",
        F'w || n.charCodeAt(p + 10) - 10 !== 0 ? {_CHARACTER} : b',
    ),
)

_WATCHING = Template(r'''
    var S = function (d) {
      this.decoder = d;
      this.states = [1, 0, 0];
      this.fresh = function () { return 'newState'; };
      this.head = '\\w+ *\\(\\) *{\\w+ *';
      this.tail = '[\'|"].+[\'|"];? *}';
    };
    S.prototype.check = function () {
      var g = new RegExp(this.head + this.tail);
      $tested
    };
    S.prototype.run = function (c) {
      if (!Boolean(~c)) { return c; }
      return this.next(this.decoder);
    };
    S.prototype.next = function (d) {
      for (var m = 0, n = this.states.length; m < n; m++) {
        this.states.push(Math.round(Math.random()));
        n = this.states.length;
      }
      return d(this.states[0]);
    };
    $started
''')

_STATE_TESTED = 'g.test(this.fresh.toString()) ? --this.states[1] : --this.states[0]'

_STATES_RUN = (
    F'var h = {_STATE_TESTED}; return this.run(h);',
    F'return this.run({_STATE_TESTED});',
)

_WATCH_STARTS = (
    'new S(D).check();',
    "if (('' + function () { return 0; }).indexOf('\\n') === -1) { new S(D).check(); }",
)

_WATCHES = tuple(
    _WATCHING.substitute(tested=tested, started=started) for tested in _STATES_RUN for started in _WATCH_STARTS
)

_A_STRING_OF_THE_WATCH = 'newState'


class _Features(NamedTuple):
    """
    What the code of an accessor shows of the template it may equal: how it reads its *table*, the
    *alphabet* it spells, whether it decodes RC4 (*enciphered*), whether it is *watched* for being
    formatted, and whether it names `arguments` (*in_arguments*).
    """
    table: _Table
    alphabet: str | None
    enciphered: bool
    watched: bool
    in_arguments: bool


class _Written(NamedTuple):
    """
    An accessor as an obfuscator writes it (*text*), and what that says about it.
    """
    text: str
    encoding: Encoding
    base64: Base64
    cache: Cache


def _written_accessors(features: _Features) -> Iterator[_Written]:
    """
    The templates of the accessors showing *features*.
    """
    if features.alphabet is None:
        yield from (_Written(text.substitute(features.table._asdict()), Encoding.NONE, OWN_BASE64, Cache.NONE) for text in _PLAIN)
        return
    if features.alphabet == B64_ALPHABET:
        yield from _accessors_reading_by_themselves(features)
    if features.table is _IN_A_VARIABLE and not features.in_arguments:
        yield from _accessors_reading_through_atob(features)


def _accessors_reading_by_themselves(features: _Features) -> Iterator[_Written]:
    """
    The templates of the accessors showing *features* that read their base64 and keep what they
    decoded under the text of the first element as well.
    """
    if features.in_arguments:
        shells = ((_CACHING_IN_ITS_ARGUMENTS, _AN_ARRAY, Cache.ARGUMENTS),)
    else:
        shells = (
            (_CACHING_IN_AN_OBJECT, _AN_ARRAY, Cache.OBJECT),
            (_CACHING_UNTIL_THE_TABLE_TURNS, _AN_ARRAY, Cache.UNTIL_TURNED),
            (_CACHING_UNTIL_THE_TABLE_TURNS, _AN_OBJECT_WITHOUT_A_PROTOTYPE, Cache.UNTIL_TURNED),
        )
    checks = _CHARACTER_CHECKS[::-1] if features.watched else _CHARACTER_CHECKS
    for (prepared, character), watch in itertools.product(checks, _WATCHES if features.watched else ('',)):
        base64 = _BASE64.substitute(prepared=prepared, character=character, alphabet=B64_ALPHABET)
        for shell, state, cache in shells:
            if features.enciphered:
                rc4 = _RC4.substitute(state=state, escaped='', readable='s = f(s);')
                yield _written(features, shell, F'{base64}{rc4}D.decode = c;', watch, OWN_BASE64, cache)
            elif state is _AN_ARRAY:
                yield _written(features, shell, F'{base64}D.decode = f;', watch, OWN_BASE64, cache)


def _accessors_reading_through_atob(features: _Features) -> Iterator[_Written]:
    """
    The templates of the older accessors showing *features*: they read base64 through a function
    named `atob`, which is that of the host where the alphabet is, and one they install there where
    the host has none, and otherwise one of their own.
    """
    assert features.alphabet is not None
    form = HOST_BASE64 if features.alphabet == B64_STANDARD else OWN_BASE64_PADDED
    decode = _BASE64_THROUGH_ATOB
    shells = [_CACHING_BY_POSITION]
    if features.enciphered:
        readable = F's = atob(s); {_ESCAPED} s = decodeURIComponent(z);'
        rc4 = _RC4.substitute(state=_AN_ARRAY, escaped=", z = ''", readable=readable)
        decode = F'{rc4}D.decode = c;'
        shells.append(_CACHING_BY_POSITION_AND_KEY)
    for before, within in _OUTPUTS_OF_ATOB:
        atob = _ATOB.substitute(before=before, within=within, alphabet=features.alphabet)
        if form is HOST_BASE64:
            sources = [F'(function () {{ {found} w.atob || (w.atob = {atob}); }}());' for found in _GLOBAL_OBJECTS]
        else:
            sources = [F'var atob = {atob};']
        for source, watch, shell in itertools.product(sources, _WATCHES if features.watched else ('',), shells):
            yield _written(features, shell, F'{source}{decode}', watch, form, Cache.POSITION)


def _written(
    features: _Features,
    shell: Template,
    decode: str,
    watch: str,
    base64: Base64,
    cache: Cache,
) -> _Written:
    """
    The accessor *shell* makes of the code installing its decoder (*decode*) and the code watching
    it for being formatted (*watch*), which an accessor decoding RC4 runs once.
    """
    text = shell.substitute(
        features.table._asdict(),
        decode=decode,
        watch=F'if (D.once === undefined) {{ {watch} D.once = true; }}' if features.enciphered else watch,
        decoded='D.decode(v, k)' if features.enciphered else 'D.decode(v)',
    )
    return _Written(text, Encoding.RC4 if features.enciphered else Encoding.B64, base64, cache)


@functools.lru_cache(maxsize=None)
def _form_written(template: str) -> Hashable:
    """
    The normal form of the accessor *template* spells.
    """
    root = JsParser(F'function X() {{}} {template}').parse()
    table, accessor = root.body
    assert isinstance(table, JsFunctionDeclaration)
    assert isinstance(accessor, JsFunctionDeclaration)
    return NormalForm(build_semantic_model(root), accessor, (accessor, table)).form


def recognized_accessor(model: SemanticModel, accessor: Holder, table: Holder) -> RecognizedAccessor | None:
    """
    What the template the function *accessor* declares equals says about it, or `None` where it
    equals none: a function reading its strings from what *table* holds, or returns where it is a
    function. A function nested too deep to be compared equals none, since every template nests a
    few levels deep.
    """
    if (function := function_held(accessor)) is None:
        return None
    alphabet = None
    enciphered = watched = in_arguments = False
    for node in function.walk():
        if isinstance(node, JsStringLiteral):
            if node.value in (B64_ALPHABET, B64_STANDARD):
                alphabet = node.value
            watched = watched or node.value == _A_STRING_OF_THE_WATCH
        elif isinstance(node, JsBinaryExpression):
            enciphered = enciphered or node.operator == '^'
        elif isinstance(node, JsIdentifier):
            in_arguments = in_arguments or node.name == 'arguments'
    try:
        normal = NormalForm(model, function, (accessor, table))
    except RecursionError:
        return None
    if normal.offset is None:
        return None
    held = _IN_A_FUNCTION if isinstance(table, JsFunctionDeclaration) else _IN_A_VARIABLE
    for written in _written_accessors(_Features(held, alphabet, enciphered, watched, in_arguments)):
        if _form_written(written.text) == normal.form:
            return RecognizedAccessor(written.encoding, written.base64, written.cache, normal.offset)
    return None


_LANGUAGE_KEYS = frozenset({
    '__proto__',
    'atob',
    'charAt',
    'charCodeAt',
    'fromCharCode',
    'indexOf',
    'length',
    'prototype',
    'push',
    'random',
    'replace',
    'round',
    'shift',
    'slice',
    'test',
    'toString',
})
"""
The names of the properties of the language the templates read. Every other property name of an
accessor is one the obfuscator chose.
"""


_SYMMETRIC = frozenset({'*', '&', '|', '^', '==', '!=', '===', '!=='})
"""
The operators whose operands may be written in either order where one of them is a constant.
"""


_RETURNS_THE_GLOBAL_OBJECT = frozenset({
    'return this',
    'return (function() {}.constructor("return this")( ));',
})
"""
The code obfuscators make a function of to find the global object.
"""


class NormalForm:
    """
    What *function*, which may name what the *holders* declare, comes to when the choices of an
    obfuscator and the work of other passes are taken out (`form`): two functions have the same form
    where one becomes the other by renaming variables and chosen properties, reading a property by a
    dot or in brackets, folding and unfolding numbers and booleans, writing `void 0` for `undefined`
    and a function made of text for the global object it returns, writing a constant string where a
    variable holding nothing else is read or a function where the one that holds it is read once,
    splitting declarations, declaring a variable by another keyword or where it is first stored to,
    writing a conditional or a sequence as statements, swapping the branches of a negated test,
    writing a constant operand first, and dropping braces and parentheses.

    Names are numbered, those of the *holders* first and any other in the order they appear, a
    variable by its binding. A variable *function* does not declare is one of the program, which no
    template names, and stays under its own name: what is stored in it outlives the call. Only where
    it stands for a name of the host does it become that name (`_name_of_the_host`). The first
    subtraction from a variable is the one an accessor shifts its index with, and what it subtracts
    stays out of the form (`offset`).
    """

    def __init__(
        self,
        model: SemanticModel,
        function: JsFunctionDeclaration | JsFunctionExpression,
        holders: Iterable[Holder] = (),
    ):
        self.offset: Node | None = None
        self._model = model
        self._compared = function
        self._variables: dict[Binding, int] = {}
        self._named: set[Binding] = set()
        self._keys: dict[str, int] = {}
        for holder in holders:
            if isinstance(holder.id, JsIdentifier) and (binding := model.binding_of(holder.id)) is not None:
                self._variables[binding] = len(self._variables)
        with RecursionDepth(TREE_RECURSION_DEPTH):
            self.form: Hashable = self._function(function)

    def _function(self, function: JsFunctionDeclaration | JsFunctionExpression) -> Hashable:
        return (
            'function',
            function.is_async,
            function.generator,
            tuple(self._expression(param) for param in function.params),
            self._statements((function.body,)),
        )

    def _statements(self, nodes: Iterable[Node | None]) -> tuple[Hashable, ...]:
        return tuple(form for node in nodes for form in self._statement(node))

    def _statement(self, node: Node | None) -> Iterator[Hashable]:
        """
        The forms of the statements *node* comes to, where it is a statement or an expression whose
        value nothing reads.
        """
        node = strip_parens(node)
        if node is None or isinstance(node, JsEmptyStatement):
            return
        if isinstance(node, JsBlockStatement):
            for statement in node.body:
                yield from self._statement(statement)
        elif isinstance(node, JsExpressionStatement):
            yield from self._statement(node.expression)
        elif isinstance(node, JsSequenceExpression):
            for expression in node.expressions:
                yield from self._statement(expression)
        elif isinstance(node, JsVariableDeclaration):
            for declarator in node.declarations:
                yield from self._declarator(declarator)
        elif isinstance(node, (JsIfStatement, JsConditionalExpression)):
            yield self._choice(node.test, node.consequent, node.alternate)
        elif isinstance(node, JsLogicalExpression) and node.operator == '&&':
            yield self._choice(node.left, node.right, None)
        elif isinstance(node, JsLogicalExpression) and node.operator == '||':
            yield self._choice(node.left, None, node.right)
        elif isinstance(node, JsForStatement):
            yield from self._statement(node.init)
            yield (
                'for',
                self._expression(node.test),
                self._expression(node.update),
                self._statements((node.body,)),
            )
        elif isinstance(node, JsReturnStatement):
            value = strip_parens(node.argument)
            if isinstance(value, JsSequenceExpression) and value.expressions:
                *before, value = value.expressions
                yield from self._statements(before)
            yield 'return', self._expression(value)
        elif isinstance(node, Expression):
            yield self._expression(node)
        else:
            yield self._fields(node)

    def _declarator(self, declarator: JsVariableDeclarator) -> Iterator[Hashable]:
        """
        The form of *declarator*, which is none where it declares a variable without a value or one
        whose value is written where it is read (`_written_where_read`). Such a declaration has to
        stand before the variable is named, and a `const` may not be stored to again; a function
        breaking either rule has a form of its own, since it does not run as it would with the
        declaration elsewhere or of another kind.
        """
        binding = self._model.binding_of(declarator.id) if isinstance(declarator.id, JsIdentifier) else None
        moved = binding is not None and self._written_where_read(binding) is not None
        if moved or declarator.init is None:
            if binding in self._named and (moved or binding is not None and binding.is_lexical):
                yield 'declared late', declarator.init is None
            return
        stored_again = binding is not None and binding.kind is BindingKind.CONST and bool(self._model.writes_of(binding))
        yield 'const' if stored_again else 'let', self._expression(declarator.id), self._expression(declarator.init)

    def _choice(self, test: Node | None, consequent: Node | None, alternate: Node | None) -> Hashable:
        """
        The form of a choice between *consequent* and *alternate*, which a negated *test* swaps.
        """
        test = strip_parens(test)
        while isinstance(test, JsUnaryExpression) and test.operator == '!':
            test, consequent, alternate = strip_parens(test.operand), alternate, consequent
        tested = self._expression(test)
        match tested:
            case 'binary', '!==' | '!=' as operator, left, right:
                tested = 'binary', operator.replace('!', '=', 1), left, right
                consequent, alternate = alternate, consequent
        return (
            'if',
            tested,
            self._statements((consequent,)),
            self._statements((alternate,)),
        )

    def _expression(self, node: Node | None) -> Hashable:
        node = strip_parens(node)
        if node is None:
            return None
        if isinstance(node, JsIdentifier):
            return self._variable(node)
        if isinstance(node, JsStringLiteral):
            return 'string', string_value(node)
        if isinstance(node, JsNumericLiteral):
            return 'number', float(node.value)
        if isinstance(node, JsBooleanLiteral):
            return 'boolean', node.value
        if isinstance(node, JsUnaryExpression):
            return self._unary(node.operator, self._expression(node.operand))
        if isinstance(node, JsBinaryExpression):
            return self._binary(node)
        if isinstance(node, JsMemberExpression):
            return 'member', node.optional, self._expression(node.object), self._property(node)
        if isinstance(node, JsProperty):
            key = property_key(node)
            named = self._expression(node.key) if key is None else self._key(key)
            return 'property', named, self._expression(node.value)
        if isinstance(node, JsFunctionExpression):
            return self._function(node)
        if isinstance(node, JsCallExpression) and self._makes_the_global_object(node):
            return 'global', 'globalThis'
        if (
            isinstance(node, JsAssignmentExpression)
            and node.operator == '='
            and isinstance(node.left, JsIdentifier)
            and (binding := self._model.resolve(node.left)) is not None
            and binding not in self._variables
        ):
            return 'let', self._expression(node.left), self._expression(node.right)
        return self._fields(node)

    def _makes_the_global_object(self, call: JsCallExpression) -> bool:
        """
        Whether *call* calls a function made of code that returns the global object
        (`_RETURNS_THE_GLOBAL_OBJECT`), as `Function('return this')()` does.
        """
        made = strip_parens(call.callee)
        if not isinstance(made, JsCallExpression) or call.arguments or len(made.arguments) != 1:
            return False
        if string_value(made.arguments[0]) not in _RETURNS_THE_GLOBAL_OBJECT:
            return False
        maker = strip_parens(made.callee)
        if isinstance(maker, JsMemberExpression):
            return access_key(maker) == 'constructor' and isinstance(strip_parens(maker.object), JsFunctionExpression)
        return isinstance(maker, JsIdentifier) and self._variable(maker) == ('global', 'Function')

    def _unary(self, operator: str, operand: Hashable) -> Hashable:
        match operator, operand:
            case '-', ('number', float(value)):
                return 'number', -value
            case '!', ('number', float(value)):
                return 'boolean', value == 0
            case '!', ('boolean', bool(value)):
                return 'boolean', not value
            case '!', (JsArrayExpression.__name__, (), *_):
                return 'boolean', False
            case 'void', ('number', _):
                return 'global', 'undefined'
        return 'unary', operator, operand

    def _binary(self, node: JsBinaryExpression) -> Hashable:
        left = self._expression(node.left)
        if (
            self.offset is None
            and node.operator == '-'
            and node.right is not None
            and isinstance(strip_parens(node.left), JsIdentifier)
        ):
            self.offset = node.right
            return 'shift', left
        right = self._expression(node.right)
        match left, right:
            case ('number', float(a)), ('number', float(b)):
                try:
                    return 'number', arithmetic(node.operator, a, b)
                except EvaluationError:
                    pass
            case (('number' | 'string' | 'boolean', _) | ('global', 'undefined'), _) if node.operator in _SYMMETRIC:
                left, right = right, left
        return 'binary', node.operator, left, right

    def _property(self, node: JsMemberExpression) -> Hashable:
        key = access_key(node)
        return self._expression(node.property) if key is None else self._key(key)

    def _key(self, key: str) -> Hashable:
        if key in _LANGUAGE_KEYS:
            return 'key', key
        return 'chosen key', self._keys.setdefault(key, len(self._keys))

    def _variable(self, node: JsIdentifier) -> Hashable:
        """
        The form of the name *node*. One no declaration binds is a name of the host, also where a
        direct `eval` might declare it, which
        `refinery.lib.scripts.js.deobfuscation.helpers.names_global_value` does not rule out: code
        the text does not show is trusted to leave alone what a string array uses.
        """
        binding = self._model.binding_of(node) or self._model.resolve(node)
        if binding is None:
            return 'global', node.name
        self._named.add(binding)
        if binding not in self._variables:
            if not binding.declared_within(self._compared):
                if (name := self._name_of_the_host(binding)) is not None:
                    return 'global', name
                return 'variable of the program', node.name
            if (value := self._written_where_read(binding)) is not None:
                return self._expression(value)
        return 'variable', self._variables.setdefault(binding, len(self._variables))

    def _name_of_the_host(self, binding: Binding) -> str | None:
        """
        The name of the host the variable *binding* of the program stands for, or `None`. A library
        wraps its code in a function that takes `Math` as the parameter `Math`, and that has a
        parameter `undefined` no call passes anything to. A program that gives the global `atob` a
        value brings the function of the host for a host that has none.
        """
        if binding.name == 'atob' and self._model.global_code_finds(binding):
            return 'atob'
        values, complete = self._model.values_through_calls(binding)
        if not values:
            unset = binding.name == 'undefined' and binding.kind in (BindingKind.PARAM, BindingKind.VAR)
            return 'undefined' if unset or self._model.parameter_never_passed(binding) else None
        names = {
            value.name if isinstance(value, JsIdentifier) and self._model.resolve(value) is None else None
            for value in map(strip_parens, values)
        }
        return names.pop() if complete and len(names) == 1 else None

    def _written_where_read(self, binding: Binding) -> Node | None:
        """
        The only value *binding* is given, where the function does the same with that value written
        wherever the variable is read: a string, or a function that is read once. `None` for any
        other.
        """
        value = strip_parens(self._model.singular_value(binding))
        if isinstance(value, JsFunctionExpression):
            return value if len(self._model.reads_of(binding)) == 1 else None
        return value if isinstance(value, Expression) and string_value(value) is not None else None

    def _fields(self, node: Node) -> Hashable:
        return type(node).__name__, *(self._field(getattr(node, name)) for name in _value_fields(type(node)))

    def _field(self, value: object) -> Hashable:
        if isinstance(value, Node):
            return self._expression(value)
        if isinstance(value, (list, tuple)):
            return tuple(self._field(item) for item in value)
        assert isinstance(value, Hashable)
        return value
