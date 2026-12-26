from __future__ import annotations

import inspect

from typing import Callable, NamedTuple
from unittest import mock

from test import TestBase, lines_executed, skipped_without_pin
from test.lib.scripts.js import readguard, recordcheck
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import Node, _replace_in_parent, set_child, set_child_list, set_value
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.intrinsics import SpeculationRefuted
from refinery.lib.scripts.js.model import (
    JsArrowFunctionExpression,
    JsBlockStatement,
    JsCallExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsParenthesizedExpression,
    JsScript,
    JsVariableDeclarator,
    JsWithStatement,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.modelcache import KeptResultDisagrees, ModelCacheBase


def _parse(source: str) -> JsScript:
    return JsParser(inspect.cleandoc(source)).parse()


def _statement(source: str) -> Node:
    return JsParser(source).parse().body[0]


def _expression(source: str) -> Node:
    statement = JsParser(F'({source});').parse().body[0]
    assert isinstance(statement, JsExpressionStatement) and statement.expression is not None
    node = statement.expression
    while isinstance(node, JsParenthesizedExpression) and node.expression is not None:
        node = node.expression
    return node


def _function(root: Node, name: str) -> JsFunctionDeclaration | JsFunctionExpression:
    for node in root.walk():
        if isinstance(node, (JsFunctionDeclaration, JsFunctionExpression)) and node.id is not None and node.id.name == name:
            return node
    raise LookupError(name)


def _body(root: Node, name: str) -> JsBlockStatement:
    body = _function(root, name).body
    assert isinstance(body, JsBlockStatement)
    return body


def _prepend(holder: JsBlockStatement | JsScript, source: str) -> None:
    set_child_list(holder, 'body', [_statement(source), *holder.body])


def _append(holder: JsBlockStatement | JsScript, source: str) -> None:
    set_child_list(holder, 'body', [*holder.body, _statement(source)])


def _drop_first(holder: JsBlockStatement | JsScript) -> None:
    set_child_list(holder, 'body', list(holder.body[1:]))


def _replace_statement(root: JsScript, index: int, source: str) -> None:
    items: list[Node] = list(root.body)
    items[index] = _statement(source)
    set_child_list(root, 'body', items)


def _wrap_in_with(root: JsScript, index: int) -> None:
    items = list(root.body)
    wrapper = _statement('with (o) { }')
    assert isinstance(wrapper, JsWithStatement) and isinstance(wrapper.body, JsBlockStatement)
    held = items[index]
    items[index] = wrapper
    set_child_list(root, 'body', items)
    set_child_list(wrapper.body, 'body', [held])


def _unwrap_with(holder: JsBlockStatement | JsScript, index: int) -> None:
    items = list(holder.body)
    wrapper = items[index]
    assert isinstance(wrapper, JsWithStatement) and isinstance(wrapper.body, JsBlockStatement)
    held = list(wrapper.body.body)
    set_child_list(wrapper.body, 'body', [])
    items[index:index + 1] = held
    set_child_list(holder, 'body', items)


def _first(root: Node, kind: type, test: Callable[[Node], bool] = lambda node: True) -> Node:
    for node in root.walk():
        if isinstance(node, kind) and test(node):
            return node
    raise LookupError(kind)


def _rename_key(root: Node, old: str, new: str) -> None:
    def named(node: Node) -> bool:
        return isinstance(node, JsMemberExpression) and isinstance(node.property, JsIdentifier) and node.property.name == old

    member = _first(root, JsMemberExpression, named)
    assert isinstance(member, JsMemberExpression) and isinstance(member.property, JsIdentifier)
    set_value(member.property, 'name', new)


def _drop_the_body_of_an_arrow(root: Node) -> None:
    arrow = _first(root, JsArrowFunctionExpression)
    assert isinstance(arrow, JsArrowFunctionExpression) and arrow.body is not None
    _replace_in_parent(arrow.body, _expression('arguments'))


def _drop_the_parameters(root: Node, name: str) -> None:
    set_child_list(_function(root, name), 'params', [])


def _replace_the_first_key(root: Node) -> None:
    member = _first(root, JsMemberExpression)
    assert isinstance(member, JsMemberExpression) and member.property is not None
    _replace_in_parent(member.property, _expression('"Math"'))


class _Edit(NamedTuple):
    watched: str | None
    source: str
    edit: Callable[[JsScript], None]
    written: bool | None
    followable: bool


_EDITS_ELSEWHERE = {
    'a callee hands its parameter to a name that resolves again': _Edit(
        'Math',
        '''
        var g = function (o) { return o.PI; };
        function outer() {
            function patch(o) { g(o); }
            function use() { patch(Math); }
            use();
        }
        outer();
        ''',
        lambda root: _prepend(_body(root, 'outer'), 'var g = function (o) { o.floor = 1; };'),
        True,
        True,
    ),
    'a callee hands its parameter to a name whose shadow goes': _Edit(
        'Math',
        '''
        var g = function (o) { o.floor = 1; };
        function outer() {
            var g = function (o) { return o.PI; };
            function patch(o) { g(o); }
            function use() { patch(Math); }
            use();
        }
        outer();
        ''',
        lambda root: _drop_first(_body(root, 'outer')),
        True,
        True,
    ),
    'an alias of an alias gets its source assigned in another function': _Edit(
        'Math',
        '''
        var m = 0;
        var n = m;
        function g() { n.floor = function () { return 7; }; }
        function h() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'h'), 'm = Math;'),
        True,
        True,
    ),
    'the first link of an alias chain is declared with another built-in': _Edit(
        'JSON',
        '''
        var a = Math;
        var b = a;
        function k() { b.floor = function () { return 7; }; }
        ''',
        lambda root: _replace_statement(root, 0, 'var a = JSON;'),
        True,
        True,
    ),
    'the body of a callee two functions hand a built-in to starts to write': _Edit(
        'Math',
        '''
        function log(o) { return o.PI; }
        function one() { log(Math); }
        function two() { log(Math); }
        ''',
        lambda root: _prepend(_body(root, 'log'), 'o.floor = 1;'),
        True,
        True,
    ),
    'a callee one function hands a built-in to starts to write beside a function reading the built-in': _Edit(
        'Math',
        '''
        function log(o) { return o.PI; }
        function one() { log(Math); }
        function two() { return Math.floor(1.5); }
        ''',
        lambda root: _prepend(_body(root, 'log'), 'o.floor = function () { return 7; };'),
        True,
        True,
    ),
    'a function nested in a walked callee starts to use arguments': _Edit(
        'Math',
        '''
        function log(o) { var inner = () => 1; return o.PI; }
        function one() { log(Math); }
        ''',
        lambda root: _prepend(_body(root, 'log'), 'var all = () => arguments;'),
        True,
        True,
    ),
    'a callee of a callee starts to write': _Edit(
        'Math',
        '''
        function deep(p) { return p.PI; }
        function log(o) { return deep(o); }
        function one() { log(Math); }
        ''',
        lambda root: _prepend(_body(root, 'deep'), 'p.floor = 1;'),
        True,
        True,
    ),
    'a call of a function returning a built-in is written through elsewhere': _Edit(
        'Math',
        '''
        function get() { return Math; }
        function one() { return get().PI; }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'two'), 'get().floor = 1;'),
        True,
        True,
    ),
    'a function returning a built-in is stored where no call shows': _Edit(
        'Math',
        '''
        function get() { return Math; }
        function one() { return get().PI; }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'two'), 'box.g = get;'),
        True,
        True,
    ),
    'a value read elsewhere becomes a built-in object no name leads to': _Edit(
        None,
        '''
        var q = {};
        function f() { q.x = 1; }
        function h() { return 0; }
        ''',
        lambda root: _replace_statement(root, 0, 'var q = [].constructor;'),
        None,
        False,
    ),
    'a value two names away becomes a built-in object no name leads to': _Edit(
        None,
        '''
        var q = {};
        var r = q;
        function f() { r.x = 1; }
        function h() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'h'), 'q = "".constructor.prototype;'),
        None,
        False,
    ),
    'a value stops being a built-in object no name leads to': _Edit(
        None,
        '''
        var q = [].constructor;
        function f() { q.x = 1; }
        ''',
        lambda root: _replace_statement(root, 0, 'var q = {};'),
        None,
        True,
    ),
    'a name starts to hold the global object': _Edit(
        'Math',
        '''
        var G = {};
        function f() { G.Math = 1; }
        ''',
        lambda root: _replace_statement(root, 0, 'var G = globalThis;'),
        True,
        True,
    ),
    'a with is put around a function writing through this': _Edit(
        'Math',
        '''
        var o = {};
        function f() { this.Math = 1; }
        ''',
        lambda root: _wrap_in_with(root, 1),
        True,
        True,
    ),
    'a with around a function writing through this is taken away': _Edit(
        'Math',
        '''
        var o = {};
        with (o) { function f() { this.Math = 1; } }
        ''',
        lambda root: _unwrap_with(root, 1),
        True,
        True,
    ),
    'a with is put around a function writing through a spelling of the global object': _Edit(
        'Math',
        '''
        var o = {};
        function f() { window.Math = 1; }
        ''',
        lambda root: _wrap_in_with(root, 1),
        True,
        True,
    ),
    'the script declares a built-in name': _Edit(
        'Math',
        '''
        function f() { return Math.floor(1.5); }
        ''',
        lambda root: _append(root, 'var Math = 1;'),
        True,
        True,
    ),
    'the script stops declaring a built-in name': _Edit(
        'Math',
        '''
        function f() { return Math.floor(1.5); }
        var Math = 1;
        ''',
        lambda root: set_child_list(root, 'body', list(root.body[:1])),
        False,
        True,
    ),
    'an implicit global of a built-in name appears in a function': _Edit(
        'Math',
        '''
        function f() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'f'), 'Math = 1;'),
        True,
        True,
    ),
    'a local shadow of a callee goes': _Edit(
        'Math',
        '''
        function log(o) { o.floor = 1; }
        function one() { var log = function (o) { return o.PI; }; log(Math); }
        ''',
        lambda root: _drop_first(_body(root, 'one')),
        True,
        True,
    ),
    'the value of a callee held in a variable is assigned again elsewhere': _Edit(
        'Math',
        '''
        var log = function (o) { return o.PI; };
        function one() { log(Math); }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'two'), 'log = function (o) { o.floor = 1; };'),
        True,
        True,
    ),
    'a parameter of a walked callee gets an alias written through': _Edit(
        'Math',
        '''
        function log(o) { var c = 0; return o.PI; }
        function one() { log(Math); }
        ''',
        lambda root: set_child_list(
            _body(root, 'log'),
            'body',
            [_statement('var c = o;'), _statement('c.floor = 1;'), *_body(root, 'log').body[1:]],
        ),
        True,
        True,
    ),
    'an eval appears in a walked callee': _Edit(
        'Math',
        '''
        function log(o) { return o.PI; }
        function one() { log(Math); }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'log'), 'eval(s);'),
        True,
        True,
    ),
    'the program starts to read the caller of a function': _Edit(
        'Math',
        '''
        function get() { return Math; }
        function one() { return get().PI; }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'two'), 'two.caller;'),
        True,
        True,
    ),
    'the top level stops holding only functions': _Edit(
        'Math',
        '''
        function get() { return Math; }
        function one() { return get().PI; }
        function two() { return 0; }
        ''',
        lambda root: _append(root, 'one();'),
        False,
        True,
    ),
    'a key of a write becomes known': _Edit(
        'Math',
        '''
        var k = 'floor';
        function f() { Math[k] = 1; }
        function h() { Object[k] = 1; }
        ''',
        lambda root: _replace_statement(root, 2, 'function h() { Object["keys"] = 1; }'),
        True,
        False,
    ),
    'a table refused for a read under an inherited key loses that read in another function': _Edit(
        'Math',
        '''
        var t = { k: function () { return Math; } };
        function w() { t.valueOf; }
        function v() { return t.k().PI; }
        ''',
        lambda root: _drop_first(_body(root, 'w')),
        False,
        True,
    ),
    'a table refused for a read under an inherited key has the key renamed to an own key': _Edit(
        'Math',
        '''
        var t = { k: function () { return Math; } };
        function w() { return t.valueOf(); }
        ''',
        lambda root: _rename_key(root, 'valueOf', 'k'),
        False,
        True,
    ),
    'a table read only under its own key gains a read under an inherited key': _Edit(
        'Math',
        '''
        var t = { k: function () { return Math; } };
        function w() { return t.k().PI; }
        function v() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'v'), 't.valueOf().k().floor = 1;'),
        True,
        True,
    ),
    'a table gains a hand-over in another function': _Edit(
        'Math',
        '''
        var t = { k: function () { return Math; } };
        function w() { return t.k().PI; }
        function v() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'v'), 'box(t);'),
        True,
        True,
    ),
    'the call of a function a table holds is written through elsewhere': _Edit(
        'Math',
        '''
        var t = { k: function () { return Math; } };
        function w() { return t.k().PI; }
        function v() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'v'), 't.k().floor = 1;'),
        True,
        True,
    ),
    'one of two declarations of a name goes': _Edit(
        'Math',
        '''
        function w(o) { return o; }
        function w() { return Math; }
        function one() { return w().PI; }
        ''',
        lambda root: set_child_list(root, 'body', list(root.body[1:])),
        True,
        True,
    ),
    'a name declared by a function is assigned in another function': _Edit(
        'Math',
        '''
        function w() { return Math; }
        function one() { return w().PI; }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'two'), 'w = function () { return 1; };'),
        True,
        True,
    ),
    'an arrow nested in a walked callee starts to read arguments': _Edit(
        'Math',
        '''
        function log(o) { var inner = () => 1; return o.PI; }
        function one() { log(Math); }
        ''',
        _drop_the_body_of_an_arrow,
        True,
        True,
    ),
    'use strict leaves the function around a function writing through this': _Edit(
        'Math',
        '''
        function outer() { 'use strict'; function f() { this.Math = 1; } f(); }
        ''',
        lambda root: _drop_first(_body(root, 'outer')),
        True,
        True,
    ),
    'use strict leaves the script around a callee reading arguments.callee': _Edit(
        'Math',
        '''
        'use strict';
        function get() { arguments.callee; return Math; }
        function one() { return get().PI; }
        ''',
        lambda root: set_child_list(root, 'body', list(root.body[1:])),
        True,
        True,
    ),
    'a declared window that is only stored into loses its declaration': _Edit(
        'Math',
        '''
        var window;
        window = {};
        function f() { window.Math = 1; }
        ''',
        lambda root: set_child_list(root, 'body', list(root.body[1:])),
        True,
        True,
    ),
    'a shadow of window in the function around goes': _Edit(
        'Math',
        '''
        function outer(window) { function f() { window.Math = 1; } f(); }
        ''',
        lambda root: _drop_the_parameters(root, 'outer'),
        True,
        True,
    ),
    'the key of an escaping member read becomes a watched name': _Edit(
        'Math',
        '''
        function f(g, k) { h(g[k]); }
        function v() { return 0; }
        ''',
        _replace_the_first_key,
        True,
        True,
    ),
    'the var declaring a callee a host keeps goes': _Edit(
        'Math',
        '''
        var status = function (o) { return o.PI; };
        function one() { status(Math); }
        ''',
        lambda root: set_child_list(root, 'body', [_statement('status = function (o) { return o.PI; };'), root.body[1]]),
        True,
        True,
    ),
    'a callee is given to the host in another function': _Edit(
        'Math',
        '''
        function log(o) { return o.PI; }
        function one() { log(Math); }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'two'), 'window.log = function (o) { o.floor = 1; };'),
        True,
        True,
    ),
    'a callee is written through the arguments of the function declaring it': _Edit(
        'Math',
        '''
        function outer(log) { log = function (o) { return o.PI; }; function one() { log(Math); } function two() { return 0; } one(); }
        ''',
        lambda root: _prepend(_body(root, 'outer'), 'arguments[0] = function (o) { o.floor = 1; };'),
        True,
        True,
    ),
    'a built-in returned by a function returning its parameter is written through elsewhere': _Edit(
        'Math',
        '''
        function id(p) { return p; }
        function one() { return id(Math).PI; }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'two'), 'id(Math).floor = 1;'),
        True,
        True,
    ),
    'a built-in stored from a function returning its parameter is written through in a third function': _Edit(
        'Math',
        '''
        var z;
        function id(p) { return p; }
        function one() { z = id(Math); }
        function two() { return 0; }
        ''',
        lambda root: _prepend(_body(root, 'two'), 'z.floor = 1;'),
        True,
        True,
    ),
    'a function a built-in is handed to is assigned another function in a third function': _Edit(
        'Math',
        'function f(o) { return o.PI; } function U() { f(Math); } U(); function G() { return 0; }',
        lambda root: _prepend(_body(root, 'G'), 'f = function (o) { o.floor = 1; };'),
        True,
        True,
    ),
    'a function returning a built-in is handed to a call in another function': _Edit(
        'String',
        'function w() { return String; } w().fromCharCode(1); function G() { return 0; }',
        lambda root: _prepend(_body(root, 'G'), 'h(w);'),
        True,
        True,
    ),
}


_RETURNED = 'function f() { return Array; } f().isArray(1); function G(o, k, s) { return 0; }'

_CONSTRUCTED = 'function C() { return Array; } new C().isArray(1); function G(o, k, s) { return 0; }'

_EDITS_OF_A_FACT_ELSEWHERE = {
    'a with appears in another function': _Edit(
        'Array',
        _RETURNED,
        lambda root: _prepend(_body(root, 'G'), 'with (o) { }'),
        True,
        True,
    ),
    'the caller of a function is read in another function': _Edit(
        'Array',
        _RETURNED,
        lambda root: _prepend(_body(root, 'G'), 'G.caller;'),
        True,
        True,
    ),
    'Function is called in another function': _Edit(
        'Array',
        _RETURNED,
        lambda root: _prepend(_body(root, 'G'), 'Function(s);'),
        True,
        True,
    ),
    'a write on the global object under a key not known appears in another function': _Edit(
        'Array',
        _RETURNED,
        lambda root: _prepend(_body(root, 'G'), 'window[k] = 1;'),
        True,
        False,
    ),
    'the global object is handed to a call in another function': _Edit(
        'Array',
        _RETURNED,
        lambda root: _prepend(_body(root, 'G'), 'h(window);'),
        True,
        True,
    ),
    'a span of source never read in another function goes': _Edit(
        'Array',
        'function f() { return Array; } f().isArray(1); function G() { if (a) { b(; } return 0; }',
        lambda root: _drop_first(_body(root, 'G')),
        False,
        True,
    ),
    'a variable written through comes to hold the global object in another function': _Edit(
        'floor',
        'var w = 1; function U() { w.floor = 1; } function G() { return 0; }',
        lambda root: _prepend(_body(root, 'G'), 'w = window;'),
        True,
        True,
    ),
    'an eval appears in the function declaring a function that returns a built-in': _Edit(
        'Array',
        'function F(s) { var g = function () { return Array; }; g().isArray(1); return 0; } F(1);',
        lambda root: _prepend(_body(root, 'F'), 'eval(s);'),
        True,
        True,
    ),
    'the constructor of a value is read in another function': _Edit(
        'Array',
        _CONSTRUCTED,
        lambda root: _prepend(_body(root, 'G'), 'o.constructor;'),
        True,
        True,
    ),
    'a value is constructed through its constructor in another function': _Edit(
        'Array',
        _CONSTRUCTED,
        lambda root: _prepend(_body(root, 'G'), 'new o.constructor();'),
        True,
        False,
    ),
}


def _name_the_function_the_script_calls(root: JsScript) -> None:
    function = _first(root, JsFunctionExpression)
    _replace_statement(root, 0, 'var f = 0;')
    set_child(_first(root, JsVariableDeclarator), 'init', function)


def _call_the_function_the_script_names(root: JsScript) -> None:
    function = _first(root, JsFunctionExpression)
    _replace_statement(root, 0, '(0)();')
    set_child(_first(root, JsCallExpression), 'callee', function)


class _EditOfAStore(NamedTuple):
    source: str
    edit: Callable[[JsScript], None]
    stored: bool


_EDITS_ELSEWHERE_OF_A_STORE_ON_THE_GLOBAL_OBJECT = {
    'a function that extends the object it runs on is no longer called where it is written': _EditOfAStore(
        '(function () { Object.assign(this, {D: 1}); }());',
        _name_the_function_the_script_calls,
        False,
    ),
    'a function that extends the object it runs on comes to be called where it is written': _EditOfAStore(
        'var f = function () { Object.assign(this, {D: 1}); };',
        _call_the_function_the_script_names,
        True,
    ),
    'a function another one hands the global object starts to extend it': _EditOfAStore(
        'function use() { (function put(w) { return 0; }(globalThis)); }',
        lambda root: _prepend(_body(root, 'put'), 'extend(w, {D: 1});'),
        True,
    ),
    'a table a function extends the global object with gets another key': _EditOfAStore(
        'var t = {A: 1}; function use() { extend(globalThis, t); }',
        lambda root: _replace_statement(root, 0, 'var t = {D: 1};'),
        True,
    ),
    'a name one function gives the global object is extended in another': _EditOfAStore(
        'var w = 1; function use() { w = window; } function other() { return 0; }',
        lambda root: _prepend(_body(root, 'other'), 'extend(w, {D: 1});'),
        True,
    ),
}


class TestTheScanAfterAnEditElsewhere(KeptAnalysisTest):

    def test_each_edit_tells_the_names_stored_on_the_global_object_as_a_scan_built_from_scratch_does(self):
        for label, case in _EDITS_ELSEWHERE_OF_A_STORE_ON_THE_GLOBAL_OBJECT.items():
            with self.subTest(label):
                ast = _parse(case.source)
                cache = ModelCache(ast)
                before = cache.intrinsic_writes.name_placed('D')
                case.edit(ast)
                after = cache.intrinsic_writes.name_placed('D')
                self.assertEqual((before, after), (not case.stored, case.stored))

    def test_each_edit_of_a_fact_of_the_program_gives_the_scan_what_a_scan_built_from_scratch_says(self):
        for label, case in _EDITS_OF_A_FACT_ELSEWHERE.items():
            with self.subTest(label):
                ast = _parse(case.source)
                cache = ModelCache(ast)
                before = cache.intrinsic_writes
                self.assertNotEqual(case.watched in before.names, case.written)
                case.edit(ast)
                writes = cache.intrinsic_writes
                self.assertEqual((case.watched in writes.names, writes.followable), (case.written, case.followable))

    def test_each_edit_gives_the_scan_what_a_scan_built_from_scratch_says(self):
        for label, case in _EDITS_ELSEWHERE.items():
            with self.subTest(label):
                ast = _parse(case.source)
                cache = ModelCache(ast)
                cache.intrinsic_writes
                case.edit(ast)
                writes = cache.intrinsic_writes
                written = None if case.watched is None else case.watched in writes.names
                self.assertEqual((written, writes.followable), (case.written, case.followable))


class TestTheScanAfterAnEditOfACopyAnnexBMakes(KeptAnalysisTest):

    def test_a_with_unwrapped_in_a_block_function_copied_into_a_callee_leaves_the_scan_what_a_scan_built_from_scratch_says(self):
        ast = _parse('''
            var h = function (q) {};
            { function g(p) { h(String).k = 1; } }
            if (q) { function h(p) { with (o) { return h(p); } } }
            if (b) { eval(a); }
        ''')
        cache = ModelCache(ast)
        cache.intrinsic_writes
        _unwrap_with(_body(ast, 'h'), 0)
        self.assertIn('String', cache.intrinsic_writes.names)


class TestTheScanOfARunAfterAnEditElsewhere(TestBase):

    def test_a_caller_read_elsewhere_writes_a_built_in_returned_by_a_function_a_pass_asked_about(self):
        ast = _parse(_RETURNED)
        cache = ModelCache(ast)
        cache.model.reached_only_by_shown_calls(_function(ast, 'f'), own_keys=True)
        self.assertNotIn('Array', cache.intrinsic_writes.names)
        _prepend(_body(ast, 'G'), 'G.caller;')
        self.assertIn('Array', cache.intrinsic_writes.names)

    def test_an_eval_beside_a_callee_writes_the_built_ins_each_of_two_functions_hands_to_it(self):
        ast = _parse('''
            function F(s) {
                var g = (o) => o.PI;
                function U1() { g(Math); }
                function U2() { g(String); }
                U1();
                U2();
            }
            F(1);
        ''')
        cache = ModelCache(ast)
        self.assertFalse({'Math', 'String'} & cache.intrinsic_writes.names)
        _prepend(_body(ast, 'F'), 'eval(s);')
        self.assertLessEqual({'Math', 'String'}, cache.intrinsic_writes.names)


class TestTheScanUnderAPin(KeptAnalysisTest):

    @skipped_without_pin
    def test_a_scan_first_read_under_a_pin_after_an_edit_follows_the_edit_once_an_error_left_the_pin(self):
        ast = _parse('''
            function log(o) { return o.PI; }
            function one() { log(Math); }
            function two() { return 0; }
            function three() { return 1; }
        ''')
        cache = ModelCache(ast)
        cache.intrinsic_writes
        _prepend(_body(ast, 'two'), 'm = 1;')
        cache.binding_records
        with self.assertRaises(LookupError):
            with cache.pinned():
                cache.binding_records
                _prepend(_body(ast, 'log'), 'o.floor = 1;')
                cache.intrinsic_writes
                raise LookupError
        self.assertIn('Math', cache.intrinsic_writes.names)


class TestTheScanUnderASpeculation(KeptAnalysisTest):

    def test_a_second_cache_under_a_speculation_is_served_the_scan_as_its_speculation_presents_it(self):
        ast = _parse('''
            var p = [].constructor;
            function f() { p.x = 1; }
        ''')
        ModelCache(ast).intrinsic_writes
        cache = ModelCache(ast)
        with cache.speculating():
            self.assertTrue(cache.intrinsic_writes.followable)

    def test_the_keys_a_speculation_was_served_stay_what_they_were_when_the_scan_is_updated(self):
        ast = _parse('''
            var p = [].constructor;
            function f() { p.x = 1; }
            function g() { Object.prototype.a = 1; }
            function h() { return 0; }
        ''')
        cache = ModelCache(ast)
        served: list[dict] = []
        with self.assertRaises(SpeculationRefuted):
            with cache.speculating():
                served.append(cache.intrinsic_writes.keys)
                _prepend(_body(ast, 'h'), 'Object.prototype.b = 1;')
                cache.intrinsic_writes
        self.assertEqual(served, [{'Object': frozenset({'a'}), 'Array': frozenset({'x'})}])

    def test_a_run_reading_the_model_alone_still_assumes_inside_a_pin_it_enters_after_an_edit_the_scan_would_refute(self):
        ast = _parse('''
            var p = [].constructor;
            function f() { p.x = 1; }
            function g() { Object.prototype.a = 1; }
            function h() { return 0; }
        ''')
        cache = ModelCache(ast)
        assuming_in_the_pin: list[bool] = []
        with self.assertRaises(SpeculationRefuted):
            with cache.speculating():
                cache.intrinsic_writes
                _prepend(_body(ast, 'h'), 'Object.prototype.b = 1;')
                cache.model_without_the_scan
                with cache.pinned():
                    assuming_in_the_pin.append(cache.assuming)
        self.assertEqual(assuming_in_the_pin, [True])


def _computed_key(root: Node) -> Node:
    for node in root.walk():
        if isinstance(node, JsMemberExpression) and node.computed and node.property is not None:
            return node.property
    raise LookupError


class TestTheKeysTheScanAssumed(KeptAnalysisTest):

    def test_a_key_of_a_member_written_through_is_recorded_as_naming_no_watched_built_in_once_the_scan_is_read(self):
        ast = _parse('function f(k) { var o = {}; o[k].x = 1; }')
        cache = ModelCache(ast)
        cache.intrinsic_writes
        self.assertTrue(cache.model.assumed_keys.revealed_by(_computed_key(ast), 'Math'))

    def test_a_key_of_a_member_written_through_stays_recorded_as_naming_no_watched_built_in_after_an_edit_beside_it(self):
        ast = _parse('''
            function f(k) { var o = {}; o[k].x = 1; }
            function g() { return 0; }
        ''')
        cache = ModelCache(ast)
        cache.intrinsic_writes
        _prepend(_body(ast, 'f'), 'x = 1;')
        cache.intrinsic_writes
        self.assertTrue(cache.model.assumed_keys.revealed_by(_computed_key(ast), 'Math'))

    def test_the_check_refuses_a_kept_scan_whose_key_assumption_the_model_no_longer_records(self):
        ast = _parse('''
            function f(k) { var o = {}; o[k].x = 1; }
            function g() { return 0; }
        ''')
        cache = ModelCache(ast)
        cache.intrinsic_writes
        _prepend(_body(ast, 'g'), 'x = 1;')
        cache.model.assumed_keys.forget([_computed_key(ast)])
        with self.assertRaises(KeptResultDisagrees):
            cache.intrinsic_writes


class TestTheWorkOfTheScan(KeptAnalysisTest):

    @staticmethod
    def _work(source: Callable[[int], str], edit: Callable[[JsScript], None]) -> Callable[[int], int]:
        def work(count: int) -> int:
            ast = _parse(source(count))
            cache = ModelCache(ast)
            cache.intrinsic_writes
            edit(ast)
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), \
                    mock.patch.object(recordcheck, 'checking', [False]), \
                    mock.patch.object(readguard, 'checking', [False]):
                cache.binding_records
                return lines_executed(lambda: cache.intrinsic_writes)
        return work

    def test_an_edit_in_one_of_many_functions_costs_the_scan_work_not_growing_with_them(self):
        work = self._work(
            lambda count: ' '.join(F'function f{index}() {{ Math.floor(1.5); }}' for index in range(count)),
            lambda ast: _prepend(_body(ast, 'f0'), 'x = 1;'),
        )
        self.assertLess(work(400) - work(100), 300)

    def test_a_name_given_the_global_object_in_one_of_many_functions_costs_the_scan_work_not_growing_with_them(self):
        work = self._work(
            lambda count: ' '.join(F'function f{index}(a) {{ return use(a, x); }}' for index in range(count)),
            lambda ast: _prepend(_body(ast, 'f0'), 'var w = window;'),
        )
        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_in_one_of_many_callers_of_a_function_whose_calls_are_followed_costs_work_linear_in_them(self):
        work = self._work(
            lambda count: 'function id(p) { return p; } ' + ' '.join(
                F'function f{index}() {{ return id(Math).PI; }}' for index in range(count)
            ),
            lambda ast: _prepend(_body(ast, 'f0'), 'x = 1;'),
        )
        self.assertWorkGrowsLinearly(work, 100)

    def test_an_edit_in_one_of_many_functions_returning_a_table_entry_costs_the_scan_work_not_growing_with_them(self):
        work = self._work(
            lambda count: 'var t = {}; ' + ' '.join(
                F'function f{index}(k) {{ return t[k]; }}' for index in range(count)
            ),
            lambda ast: _prepend(_body(ast, 'f0'), 'x = 1;'),
        )
        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_in_a_function_testing_a_chain_of_conditions_costs_the_scan_work_linear_in_its_length(self):
        work = self._work(
            lambda count: 'function F() { if (' + ' || '.join(F'a === {index}' for index in range(count)) + ') { f(); } }',
            lambda ast: _prepend(_body(ast, 'F'), 'x = 1;'),
        )
        self.assertWorkGrowsLinearly(work, 100)

    def test_an_edit_in_a_function_chaining_assignments_costs_the_scan_work_linear_in_their_number(self):
        work = self._work(
            lambda count: 'function F() { ' + ' = '.join(F'a{index}' for index in range(count)) + ' = 0; }',
            lambda ast: _prepend(_body(ast, 'F'), 'x = 1;'),
        )
        self.assertWorkGrowsLinearly(work, 100)
