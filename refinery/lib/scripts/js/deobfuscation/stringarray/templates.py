"""
The accessor functions obfuscators read a string array with, written down as JavaScript.

An obfuscator writes each accessor from a template and chooses the names of its variables, the names
of the properties it keeps things in, and its offset. A function is an accessor only where it equals
one of these templates in everything else: a function that merely resembles one, because it reads a
table at a shifted index or spells an alphabet, may do anything with the string it reads. The
comparison (`recognized_accessor`) is one of normal forms (`_NormalForm`), so that it answers the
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
from refinery.lib.scripts.js.deobfuscation.stringarray.codec import B64_ALPHABET, Encoding
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBlockStatement,
    JsBooleanLiteral,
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


class Cache(enum.Enum):
    """
    Where an accessor keeps the strings it has decoded, while the table turns as well.
    `Cache.OBJECT` and `Cache.ARGUMENTS` are asked under the position of a string followed by the
    text of the first element the table holds at that moment. The second is the `arguments` object
    of the first call, which holds the arguments of that call as well. `Cache.UNTIL_TURNED` is
    asked under the position alone, and is emptied where the text of the first element is another
    one than before.
    """
    NONE = 'none'
    OBJECT = 'object'
    ARGUMENTS = 'arguments'
    UNTIL_TURNED = 'until turned'


class RecognizedAccessor(NamedTuple):
    """
    What the template a function equals says about it, and the expression the function subtracts
    from the index it is given.
    """
    encoding: Encoding
    cache: Cache
    offset: Node


_PLAIN = (
    'function D(i, k) { i = i - OFFSET; var t = X(); var v = t[i]; return v; }',
    'function D(i, k) { i = i - OFFSET; var t = X(); return t[i]; }',
    'function D(a, b) { var t = X(); D = function (i, k) { i = i - OFFSET; var v = t[i]; return v; }; return D(a, b); }',
    'function D(a, b) { var t = X(); D = function (i, k) { i = i - OFFSET; return t[i]; }; return D(a, b); }',
)

_CACHING_IN_AN_OBJECT = Template('''
    function D(i, k) {
      i = i - OFFSET;
      var t = X();
      var v = t[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      var g = t[0];
      var m = i + g;
      var h = D.kept[m];
      if (!h) { $watch v = $decoded; D.kept[m] = v; } else { v = h; }
      return v;
    }
''')

_CACHING_UNTIL_THE_TABLE_TURNS = Template('''
    function D(i, k) {
      i = i - OFFSET;
      var t = X();
      var v = t[i];
      if (D.ready === undefined) { $decode D.kept = {}; D.ready = true; }
      var g = t[0];
      if (D.first !== g) { D.kept = {}; D.first = g; }
      var h = D.kept[i];
      if (h === undefined) { $watch v = $decoded; D.kept[i] = v; } else { v = h; }
      return v;
    }
''')

_CACHING_IN_ITS_ARGUMENTS = Template('''
    function D(a, b) {
      var t = X();
      D = function (i, k) {
        i = i - OFFSET;
        var v = t[i];
        if (D.ready === undefined) { $decode a = arguments; D.ready = true; }
        var g = t[0];
        var m = i + g;
        var h = a[m];
        if (!h) { $watch v = $decoded; a[m] = v; } else { v = h; }
        return v;
      };
      return D(a, b);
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
      var x = $state, j = 0, q, r = '';
      s = f(s);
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


def _written_accessors(encoding: Encoding, watched: bool, in_arguments: bool) -> Iterator[tuple[str, Cache]]:
    """
    The templates of the accessors undoing *encoding*, *watched* for being formatted or not, each
    with where it keeps what it decoded, which is the `arguments` of its first call or not
    (*in_arguments*).
    """
    if encoding is Encoding.NONE:
        yield from ((text, Cache.NONE) for text in _PLAIN)
        return
    if in_arguments:
        shells = ((_CACHING_IN_ITS_ARGUMENTS, _AN_ARRAY, Cache.ARGUMENTS),)
    else:
        shells = (
            (_CACHING_IN_AN_OBJECT, _AN_ARRAY, Cache.OBJECT),
            (_CACHING_UNTIL_THE_TABLE_TURNS, _AN_ARRAY, Cache.UNTIL_TURNED),
            (_CACHING_UNTIL_THE_TABLE_TURNS, _AN_OBJECT_WITHOUT_A_PROTOTYPE, Cache.UNTIL_TURNED),
        )
    checks = _CHARACTER_CHECKS[::-1] if watched else _CHARACTER_CHECKS
    for (prepared, character), watch in itertools.product(checks, _WATCHES if watched else ('',)):
        base64 = _BASE64.substitute(prepared=prepared, character=character, alphabet=B64_ALPHABET)
        for shell, state, cache in shells:
            if encoding is Encoding.RC4:
                yield shell.substitute(
                    decode=F'{base64}{_RC4.substitute(state=state)}D.decode = c;',
                    watch=F'if (D.once === undefined) {{ {watch} D.once = true; }}',
                    decoded='D.decode(v, k)',
                ), cache
            elif state is _AN_ARRAY:
                yield shell.substitute(
                    decode=F'{base64}D.decode = f;',
                    watch=watch,
                    decoded='D.decode(v)',
                ), cache


@functools.lru_cache(maxsize=None)
def _form_written(template: str) -> Hashable:
    """
    The normal form of the accessor *template* spells.
    """
    root = JsParser(F'function X() {{}} {template}').parse()
    table, accessor = root.body
    assert isinstance(table, JsFunctionDeclaration)
    assert isinstance(accessor, JsFunctionDeclaration)
    return _NormalForm(build_semantic_model(root), accessor, table).form


def recognized_accessor(
    model: SemanticModel,
    accessor: JsFunctionDeclaration,
    table: JsFunctionDeclaration,
) -> RecognizedAccessor | None:
    """
    What the template *accessor* equals says about it, or `None` where it equals none: a function
    reading its strings from what *table* returns. A function nested too deep to be compared equals
    none, since every template nests a few levels deep.
    """
    spells_the_alphabet = enciphers = watched = in_arguments = False
    for node in accessor.walk():
        if isinstance(node, JsStringLiteral):
            spells_the_alphabet = spells_the_alphabet or node.value == B64_ALPHABET
            watched = watched or node.value == _A_STRING_OF_THE_WATCH
        elif isinstance(node, JsBinaryExpression):
            enciphers = enciphers or node.operator == '^'
        elif isinstance(node, JsIdentifier):
            in_arguments = in_arguments or node.name == 'arguments'
    if not spells_the_alphabet:
        encoding = Encoding.NONE
    elif enciphers:
        encoding = Encoding.RC4
    else:
        encoding = Encoding.B64
    try:
        normal = _NormalForm(model, accessor, table)
    except RecursionError:
        return None
    if normal.offset is None:
        return None
    for template, cache in _written_accessors(encoding, watched, in_arguments):
        if _form_written(template) == normal.form:
            return RecognizedAccessor(encoding, cache, normal.offset)
    return None


_LANGUAGE_KEYS = frozenset({
    '__proto__',
    'charAt',
    'charCodeAt',
    'fromCharCode',
    'indexOf',
    'length',
    'prototype',
    'push',
    'random',
    'round',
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


class _NormalForm:
    """
    What *accessor*, a function reading its strings from what *table* returns, comes to when the
    choices of an obfuscator and the work of other passes are taken out (`form`): two functions have
    the same form where one becomes the other by renaming variables and chosen properties, reading a
    property by a dot or in brackets, folding and unfolding numbers and booleans, writing `void 0`
    for `undefined`, writing a constant string where a variable holding nothing else is read or a
    function where the one that holds it is read once, splitting declarations, declaring a variable
    by another keyword or where it is first stored to, writing a conditional or a sequence as
    statements, swapping the branches of a negated test, writing a constant operand first, and
    dropping braces and parentheses.

    Names are numbered in the order they appear, a variable by its binding. A variable *accessor*
    does not declare is one of the program, which no template names, and stays under its own name:
    what is stored in it outlives the call. Only where it stands for a name of the host does it
    become that name (`_name_of_the_host`). The first subtraction from a variable is the one the
    accessor shifts its index with, and what it subtracts stays out of the form (`offset`).
    """

    def __init__(self, model: SemanticModel, accessor: JsFunctionDeclaration, table: JsFunctionDeclaration):
        self.offset: Node | None = None
        self._model = model
        self._accessor = accessor
        self._variables: dict[Binding, int] = {}
        self._named: set[Binding] = set()
        self._keys: dict[str, int] = {}
        for function in (accessor, table):
            if function.id is not None and (binding := model.binding_of(function.id)) is not None:
                self._variables[binding] = len(self._variables)
        with RecursionDepth(TREE_RECURSION_DEPTH):
            self.form: Hashable = self._function(accessor)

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
        if (
            isinstance(node, JsAssignmentExpression)
            and node.operator == '='
            and isinstance(node.left, JsIdentifier)
            and (binding := self._model.resolve(node.left)) is not None
            and binding not in self._variables
        ):
            return 'let', self._expression(node.left), self._expression(node.right)
        return self._fields(node)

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
            if not binding.declared_within(self._accessor):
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
        parameter `undefined` no call passes anything to.
        """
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
