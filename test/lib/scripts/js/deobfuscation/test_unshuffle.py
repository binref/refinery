from __future__ import annotations

import inspect

from test import wontfix
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.run import deobfuscate_within

from refinery.lib.scripts.js.deobfuscation.namespaces import JsNamespaceFlattening
from refinery.lib.scripts.js.deobfuscation.unshuffle import JsArrayUnshuffle
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

A_CALL_OF_ANOTHER_FUNCTION_OF_THE_NAME_OF_A_ROTATION = (
    inspect.cleandoc(
        """
        function rot(arr, n) {
          for (var i = 0; i < n; i++) arr.push(arr.shift());
          return arr;
        }
        function f() {
          function rot(arr, n) {
            return arr;
          }
          return rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        }
        """
    ),
    inspect.cleandoc(
        """
        function rot(arr, n) {
          return arr;
        }
        function f() {
          function rot(arr, n) {
            for (var i = 0; i < n; i++) arr.push(arr.shift());
            return arr;
          }
          return rot;
        }
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        """
    ),
)


A_CALL_OF_A_ROTATION_THAT_DOES_NOT_ROTATE_WHEN_THE_CALL_RUNS = (
    inspect.cleandoc(
        """
        Array.prototype.shift = function() {
          return this.pop();
        };
        function rot(arr, n) {
          for (var i = 0; i < n; i++) arr.push(arr.shift());
          return arr;
        }
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        """
    ),
    inspect.cleandoc(
        """
        Array.prototype.push = function() {
          return 0;
        };
        function rot(arr, n) {
          for (var i = 0; i < n; i++) arr.push(arr.shift());
          return arr;
        }
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        """
    ),
    inspect.cleandoc(
        """
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        {
          function rot(arr, n) {
            for (var i = 0; i < n; i++) arr.push(arr.shift());
            return arr;
          }
        }
        """
    ),
    inspect.cleandoc(
        """
        if (Math.random() > 2) {
          function rot(arr, n) {
            for (var i = 0; i < n; i++) arr.push(arr.shift());
            return arr;
          }
        }
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        """
    ),
)


A_CALL_OF_A_ROTATION_BESIDE_CODE_THAT_WRITES_NO_METHOD_OF_ARRAYS = (
    (
        inspect.cleandoc(
            """
            Object.assign = Object.assign || function(t, s) {
              for (var k in s) t[k] = s[k];
              return t;
            };
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
            """
        ),
        inspect.cleandoc(
            """
            Object.assign = Object.assign || function(t, s) {
              for (var k in s) t[k] = s[k];
              return t;
            };
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
            """
        ),
    ),
    (
        inspect.cleandoc(
            """
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
            function read(scope) {
              with (scope) {
                return value;
              }
            }
            """
        ),
        inspect.cleandoc(
            """
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
            function read(scope) {
              with (scope) {
                return value;
              }
            }
            """
        ),
    ),
    (
        inspect.cleandoc(
            """
            function getGlobal() {
              var best;
              try {
                best = Object;
              } catch (e) {}
              return best || this;
            }
            var g = getGlobal();
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
            """
        ),
        inspect.cleandoc(
            """
            function getGlobal() {
              var best;
              try {
                best = Object;
              } catch (e) {}
              return best || this;
            }
            var g = getGlobal();
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
            """
        ),
    ),
)


A_CALL_OF_A_ROTATION_BESIDE_A_POLYFILL_OF_ANOTHER_BUILT_IN_OF_ARRAYS = (
    (
        inspect.cleandoc(
            """
            if (!Array.prototype.indexOf) {
              Array.prototype.indexOf = function(v) {
                for (var k = 0; k < this.length; k++) {
                  if (this[k] === v) {
                    return k;
                  }
                }
                return -1;
              };
            }
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
            """
        ),
        inspect.cleandoc(
            """
            if (!Array.prototype.indexOf) {
              Array.prototype.indexOf = function(v) {
                for (var k = 0; k < this.length; k++) {
                  if (this[k] === v) {
                    return k;
                  }
                }
                return -1;
              };
            }
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
            """
        ),
    ),
    (
        inspect.cleandoc(
            """
            Array.isArray = Array.isArray || function(a) {
              return Object.prototype.toString.call(a) === '[object Array]';
            };
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
            """
        ),
        inspect.cleandoc(
            """
            Array.isArray = Array.isArray || function(a) {
              return Object.prototype.toString.call(a) === '[object Array]';
            };
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
            """
        ),
    ),
)


A_CALL_OF_A_ROTATION_WHOSE_ARRAY_ANSWERS_ANOTHER_METHOD_WHEN_THE_CALL_RUNS = (
    inspect.cleandoc(
        """
        function patch(a) {
          Object.getPrototypeOf(a).push = function() {
            return 0;
          };
        }
        patch([]);
        function rot(arr, n) {
          for (var i = 0; i < n; i++) arr.push(arr.shift());
          return arr;
        }
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        """
    ),
    inspect.cleandoc(
        """
        delete Array.prototype.shift;
        function rot(arr, n) {
          for (var i = 0; i < n; i++) arr.push(arr.shift());
          return arr;
        }
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        """
    ),
)


A_CALL_OF_A_ROTATION_WHOSE_LAST_SLOT_A_SETTER_OF_A_PROTOTYPE_TAKES = (
    inspect.cleandoc(
        """
        Object.defineProperty(Object.prototype, '9', {
          set: function(v) {}
        });
        function rot(arr, n) {
          for (var i = 0; i < n; i++) arr.push(arr.shift());
          return arr;
        }
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        """
    ),
    inspect.cleandoc(
        """
        Array.prototype.__defineSetter__('9', function(v) {});
        function rot(arr, n) {
          for (var i = 0; i < n; i++) arr.push(arr.shift());
          return arr;
        }
        var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
        """
    ),
)


class TestArrayUnshuffle(TestJsDeobfuscator):

    def _unshuffle(self, source: str) -> str:
        return self._run_transformer(source, JsArrayUnshuffle)

    def test_direct_callee_in_rotation_names(self):
        source = inspect.cleandoc(
            """
            function rot(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            }
            var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
            """
        )
        result = self._unshuffle(source)
        self.assertEqual(
            inspect.cleandoc(
                """
                function rot(arr, n) {
                  for (var i = 0; i < n; i++) {
                    arr.push(arr.shift());
                  }
                  return arr;
                }
                var x = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
                """
            ),
            result,
        )

    def test_namespace_qualified_callee_with_empty_object(self):
        source = inspect.cleandoc(
            """
            var NS = {};
            NS.rot = function(arr, n) {
              for (var i = 0; i < n; i++) arr.push(arr.shift());
              return arr;
            };
            var x = NS.rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
            """
        )
        ast = JsParser(source).parse()
        JsNamespaceFlattening().visit(ast)
        JsArrayUnshuffle().visit(ast)
        result = JsSynthesizer().convert(ast)
        self.assertEqual(
            inspect.cleandoc(
                """
                function rot(arr, n) {
                  for (var i = 0; i < n; i++) {
                    arr.push(arr.shift());
                  }
                  return arr;
                }
                var x = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
                """
            ),
            result,
        )

    def test_namespace_qualified_callee_without_empty_object_rejected(self):
        source = inspect.cleandoc(
            """
            var utils = require("utils");
            var x = utils.process(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9);
            """
        )
        self.assertEqual(source, self._unshuffle(source))

    def test_a_call_of_another_function_of_the_name_of_a_rotation_is_left(self):
        for source in A_CALL_OF_ANOTHER_FUNCTION_OF_THE_NAME_OF_A_ROTATION:
            with self.subTest(source):
                self.assertEqual(self._unshuffle(source), JsSynthesizer().convert(JsParser(source).parse()))

    def test_a_call_of_a_rotation_that_does_not_rotate_when_the_call_runs_is_left(self):
        for source in A_CALL_OF_A_ROTATION_THAT_DOES_NOT_ROTATE_WHEN_THE_CALL_RUNS:
            with self.subTest(source):
                self.assertEqual(self._unshuffle(source), JsSynthesizer().convert(JsParser(source).parse()))

    def test_a_call_of_a_rotation_beside_code_that_writes_no_method_of_arrays_is_unrotated(self):
        for source, unrotated in A_CALL_OF_A_ROTATION_BESIDE_CODE_THAT_WRITES_NO_METHOD_OF_ARRAYS:
            with self.subTest(source):
                self.assertEqual(self._unshuffle(source), JsSynthesizer().convert(JsParser(unrotated).parse()))

    def test_a_call_of_a_rotation_beside_a_polyfill_of_another_built_in_of_arrays_is_unrotated(self):
        for source, unrotated in A_CALL_OF_A_ROTATION_BESIDE_A_POLYFILL_OF_ANOTHER_BUILT_IN_OF_ARRAYS:
            with self.subTest(source):
                self.assertEqual(self._unshuffle(source), JsSynthesizer().convert(JsParser(unrotated).parse()))

    def test_a_call_of_a_rotation_whose_array_answers_another_method_when_the_call_runs_is_left(self):
        for source in A_CALL_OF_A_ROTATION_WHOSE_ARRAY_ANSWERS_ANOTHER_METHOD_WHEN_THE_CALL_RUNS:
            with self.subTest(source):
                self.assertEqual(self._unshuffle(source), JsSynthesizer().convert(JsParser(source).parse()))

    @wontfix('a made-up shape: no obfuscator installs an accessor for an array index on a prototype')
    def test_a_call_of_a_rotation_whose_last_slot_a_setter_of_a_prototype_takes_is_left(self):
        for source in A_CALL_OF_A_ROTATION_WHOSE_LAST_SLOT_A_SETTER_OF_A_PROTOTYPE_TAKES:
            with self.subTest(source):
                self.assertEqual(self._unshuffle(source), JsSynthesizer().convert(JsParser(source).parse()))

    @wontfix('a made-up shape: the obfuscator declares its rotation once, at the top of the program')
    def test_a_call_of_a_rotation_declared_twice_in_one_scope_is_unrotated(self):
        rotation = 'function rot(arr, n) { for (var i = 0; i < n; i++) arr.push(arr.shift()); return arr; }'
        source = F'{rotation} var x = rot(["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"], 9); {rotation}'
        unrotated = F'{rotation} var x = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]; {rotation}'
        self.assertEqual(self._unshuffle(source), JsSynthesizer().convert(JsParser(unrotated).parse()))

    def test_a_call_handing_an_array_of_literals_to_an_unknown_function_is_left_by_python_without_asserts(self):
        source = 'use([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 3);'
        self.assertEqual(deobfuscate_within(source, 300, without_asserts=True), source)
