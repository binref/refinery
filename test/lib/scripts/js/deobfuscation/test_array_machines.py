from __future__ import annotations

import inspect

from typing import Callable

from test import TestBase, opportunity, skipped_without_pin, wontfix
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.deobfuscation.cff_programs import CATCH_PARAM_QUALIFY_CFF
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import behavior, requires_node
from test.lib.scripts.js.printing import body_replaced, declarator_named, function_named, top_statement_replaced
from test.lib.scripts.js.run import (
    deobfuscate_source,
    deobfuscate_within,
    folded,
    lines_of_a_later_run,
)
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import set_child_list
from refinery.lib.scripts.js.deobfuscation import admission, deobfuscate, interpreter
from refinery.lib.scripts.js.deobfuscation.cff import JsStateMachineUnflattening, statemachine
from refinery.lib.scripts.js.deobfuscation.evaluator import JsFunctionEvaluator
from refinery.lib.scripts.js.model import JsCallExpression, JsFunctionExpression, JsScript
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

PRELUDE = inspect.cleandoc(
    """
    function sum(array) {
      for (var total = 0, i = 0; i < array["length"]; i++) {
        total += array[i];
      }
      return total;
    }
    var seq = [4, 5, 6, 7];
    function slice(min, max) {
      return seq["slice"](min, max);
    }
    """
)

DECODER = inspect.cleandoc(
    """
    var names = "AlabelB";
    function dec(start, length) {
      return names["slice"](start, start + length);
    }
    """
)

LABELS = inspect.cleandoc(
    """
    var names = "labelother";
    function dec(start, length) {
      return names["slice"](start, start + length);
    }
    """
)

GRADE = inspect.cleandoc(
    """
    function grade(n) {
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            FIRST
              STORE = n > 10 ? 'big' : 'small';
              PAYLOAD
              states[0] += states[1] - 4;
              break L;
            SECOND
              return ret = true, scope.A.label + READ'!';
            case 17:
              return ret = true, 'wrong';
          }
        }
      }
      var ret;
      var res = M(START);
      if (ret) {
        return res;
      }
    }
    """
)


def graded(
    payload: str = '',
    read: str = '',
    *,
    start: str = '[...slice(0, 3)]',
    store: str = 'scope["A"]["label"]',
    first: str = 'case 15:',
    second: str = 'case 16:',
    before: str = '',
    prelude: str = PRELUDE,
    after: str = 'console.log(grade(3), grade(30));',
) -> str:
    machine = (
        GRADE
        .replace('FIRST', first)
        .replace('SECOND', second)
        .replace('STORE', store)
        .replace('PAYLOAD', payload)
        .replace('READ', read)
        .replace('START', start)
    )
    return '\n'.join(part for part in (before, prelude, machine, after) if part)


COPIED = inspect.cleandoc(
    """
    function grade(n) {
      function M(states, scope_1 = { A: {} }, runtime_1) {
        var runtime, scope;
        scope = scope_1, runtime = runtime_1;
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope.A.label = n > 10 ? 'big' : 'small';
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope.A.label + READ'!';
          }
        }
        return undefined;
      }
      var res, ret;
      var X = {};
      X.n = n;
      BETWEEN
      ret = undefined;
      res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
      return undefined;
    }
    console.log(grade(3), grade(30));
    """
)


def copied(read: str = '', between: str = '') -> str:
    return '\n'.join((PRELUDE, COPIED.replace('READ', read).replace('BETWEEN', between)))


GREET = inspect.cleandoc(
    """
    function M(states, scope = { A: {} }, runtime, arg) {
      while (sum(states) !== 9) {
        L: switch (sum(states)) {
          case 15:
            BEFORE
            scope.A.greet = function (...r) {
              return M([...slice(1, 4)], { A: scope.A, B: {} }, runtime, r);
            };
            console.log((1, scope.A.greet)('a'), (1, scope.A.greet)('b', '?'));
            states[1] += states[0] - 7;
            states[2] += states[1] - 5;
            break L;
          case 18:
            ARGUMENTS
            return 'hi ' + scope.B.name + scope.B.mark;
        }
      }
    }
    M([...slice(0, 3)]);
    """
)


def greeted(arguments: str, before: str = '') -> str:
    return '\n'.join((PRELUDE, GREET.replace('ARGUMENTS', arguments).replace('BEFORE', before)))


A_FUNCTION_WHOSE_BODY_IS_A_MACHINE = graded()

A_MACHINE_RAISING_ITS_FLAG_IN_A_STATEMENT_AHEAD_OF_THE_RETURN = graded().replace(
    'return ret = true,', 'ret = true; return'
)

THE_MACHINE_OF_THE_PROGRAM = PRELUDE + '\n' + inspect.cleandoc(
    """
    function M(states, scope = { A: {} }, runtime) {
      while (sum(states) !== 9) {
        L: switch (sum(states)) {
          case 15:
            scope.A.total = 0;
            for (scope.A.i = 0; scope.A.i < 3; scope.A.i++) {
              scope.A.total += scope.A.i;
            }
            states[1] += states[0] - 7;
            break L;
          case 12:
            return console.log('total', scope.A.total);
        }
      }
    }
    M([...slice(0, 3)]);
    """
)

A_FUNCTION_TAKEN_APART_INTO_THE_MACHINE_OF_THE_PROGRAM = PRELUDE + '\n' + inspect.cleandoc(
    """
    function M(states, scope = { A: {} }, runtime, arg) {
      while (sum(states) !== 9) {
        L: switch (sum(states)) {
          case 15:
            scope.A.double = function (...r) {
              return M([...slice(1, 4)], { A: scope.A, B: {} }, runtime, r);
            };
            console.log((1, scope.A.double)(4));
            states[1] += states[0] - 7;
            break L;
          case 12:
            console.log((1, scope.A.double)(5));
            states[2] += states[1] - 5;
            break L;
          case 18:
            [scope.B.x] = arg;
            scope.B.y = scope.B.x * 2;
            return scope.B.y + 1;
        }
      }
    }
    M([...slice(0, 3)]);
    """
)

KEYS_A_FUNCTION_DECODES_FROM_THE_STATE = graded(
    store='scope[dec(states[0] - 4, 1)][dec(states[0] - 3, 5)]',
    prelude=F'{PRELUDE}\n{DECODER}',
)

JUMPS_AHEAD_OF_THE_TRANSITION_NEVER_TAKEN = graded(
    'if (states[2] == 99) { states[0] += states[1] - 1; break L; }'
    ' if (!(states[1] == 5)) { states[0] += states[2] - 1; break L; }'
)

A_JUMP_AHEAD_OF_THE_TRANSITION_THAT_IS_TAKEN = graded(
    'if (states[1] == 5) { states[0] += states[1] - 4; break L; }'
    ' states[0] += states[2] - 4; break L;'
)

A_JUMP_TO_ITS_OWN_BLOCK_NEVER_TAKEN = graded('if (states[0] == 100) { break L; }')

CASE_TESTS_READING_THE_STATE = graded(
    first='case 777: case states[1] + 10:',
    second='case states[2] != 9 && states[0] + 11:',
)

A_CASE_TEST_READING_THE_SUM = graded(second='case sum(states) != 12 && states[0] + 11:')

A_HELPER_THAT_IS_NO_SUM = graded(
    first='case 13:',
    second='case 15:',
    prelude=PRELUDE.replace(
        inspect.cleandoc("""
            for (var total = 0, i = 0; i < array["length"]; i++) {
                total += array[i];
              }
              return total;
        """),
        'return array[0] * 2 + array[1];',
    ),
)

A_TABLE_ALSO_SEARCHED_BY_A_METHOD_THAT_ONLY_READS_IT = graded(
    after=inspect.cleandoc("""
        console.log(seq.indexOf(6), seq.join("-"));
        console.log(grade(3), grade(30));
    """)
)

A_TABLE_READ_BY_A_METHOD_UNDER_A_COMPUTED_KEY = graded(
    prelude=PRELUDE.replace('return seq["slice"](min, max);', 'return seq[method](min, max);').replace(
        'var seq', inspect.cleandoc("""
            var method = "slice";
            var seq
        """)
    ),
)

A_CLOSURE_DECODING_A_KEY_FROM_ITS_OWN_PARAMETER_NAMED_LIKE_THE_STATE = graded(
    'scope.A.pick = function (states) { return scope.A[dec(states[0] - 4, 5)]; };',
    '(1, scope.A.pick)([5]) + ',
    prelude=F'{PRELUDE}\n{LABELS}',
)

A_ZERO_CHANGING_SIGN_READ_BY_A_HELPER_THAT_TELLS_THE_SIGNS_APART = inspect.cleandoc(
    """
    function sum(a) {
      return a[2] !== 0 ? a[2] : 1 / a[0] > 0 ? 9 : 16;
    }
    function grade(n) {
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 9) {
          L: switch (sum(states)) {
            case 15:
              scope.A.label = n > 10 ? 'big' : 'small';
              if (n > 10) {
                states[2] = 0, states[0] = 0;
              } else {
                states[2] = 0, states[0] = -0;
              }
              break L;
            case 16:
              return ret = true, scope.A.label + '!';
          }
        }
      }
      var ret;
      var res = M([1, 0, 15]);
      if (ret) {
        return res;
      }
    }
    console.log(grade(3), grade(30));
    """
)

A_CASE_TEST_ASKING_A_HELPER_ABOUT_A_NEGATIVE_ZERO_THEN_A_ZERO = PRELUDE + '\n' + inspect.cleandoc(
    """
    function positive(x) {
      return 1 / x > 0;
    }
    var out = [];
    function M(states, scope = { A: {} }, runtime) {
      while (sum(states) !== 100) {
        L: switch (sum(states)) {
          case 15:
            out.push('a');
            states[2] = -0, states[0] += 2;
            break L;
          case positive(states[2]) && states[1] + 6:
            out.push('y');
            states[0] += 88;
            break L;
          case 11:
            out.push('z');
            states[2] = 0, states[1] += 1;
            break L;
          case 12:
            out.push('w');
            states[0] += 88;
            break L;
        }
      }
    }
    M([...slice(0, 3)]);
    console.log(out.join(''));
    """
)

THE_CODE_READS_THE_LENGTH_OF_THE_STATE = graded('console.log(states.length);')

THE_CODE_HANDS_THE_STATE_TO_A_FUNCTION = graded(
    'show(states);',
    after=inspect.cleandoc("""
        function show(a) { console.log(a[0]); }
        console.log(grade(3), grade(30));
    """),
)

A_CLOSURE_READS_THE_STATE_WHEN_IT_IS_CALLED = graded(
    'scope.A.peek = function () { return states[0]; };',
    '(1, scope.A.peek)() + ',
)

THE_CODE_STORES_INTO_THE_STATE_OUTSIDE_THE_TRANSITION = graded('console.log(states[2] = 6);')

THE_CODE_READS_AN_ELEMENT_THE_STATE_DOES_NOT_HAVE = graded('console.log(states[7]);')

THE_CODE_READS_THE_RUNTIME_PARAMETER = graded(read='typeof runtime + ')

THE_MACHINE_READS_ITS_ARGUMENTS = graded(read='arguments.length + ')

A_CLOSURE_DECODES_A_KEY_FROM_THE_STATE_WHEN_IT_IS_CALLED = graded(
    'scope.A.peek = function () { return scope.A[dec(states[0] - 4, 5)]; };',
    '(1, scope.A.peek)() + ',
    prelude=F'{PRELUDE}\n{LABELS}',
)

A_CATCH_PARAMETER_NAMED_LIKE_THE_STATE_READ_BY_A_DECODED_KEY = graded(
    'try { throw [5]; } catch (states) { scope.A.caught = scope.A[dec(states[0] - 4, 5)]; }',
    'scope.A.caught + ',
    prelude=F'{PRELUDE}\n{LABELS}',
)

A_WRAPPER_HANDING_THE_MACHINE_ANOTHER_RUNTIME = PRELUDE + '\n' + inspect.cleandoc(
    """
    function M(states, scope = { A: {} }, runtime, arg) {
      while (sum(states) !== 9) {
        L: switch (sum(states)) {
          case 15:
            scope.A.greet = function (...r) {
              return M([...slice(1, 4)], { A: scope.A, B: {} }, 0, r);
            };
            console.log((1, scope.A.greet)('a'), (1, scope.A.greet)('b', '?'));
            states[1] += states[0] - 7;
            states[2] += states[1] - 5;
            break L;
          case 18:
            [scope.B.name, scope.B.mark = '!'] = arg;
            return 'hi ' + scope.B.name + scope.B.mark;
        }
      }
    }
    M([...slice(0, 3)]);
    """
)

A_HELPER_THAT_COUNTS_ITS_CALLS = graded(
    before='var calls = 0;',
    prelude=PRELUDE.replace('function sum(array) {', inspect.cleandoc("""
        function sum(array) {
          calls++;
    """)),
    after='console.log(grade(3), grade(30), calls);',
)

THE_CODE_REPLACES_THE_HELPER = graded(
    'sum = function (array) { return array[0] + array[1] + array[2]; };'
)

THE_TABLE_IS_STORED_TO_AFTER_A_CALL = graded(
    after=inspect.cleandoc("""
        console.log(grade(3));
        seq[0] = 4;
        console.log(grade(30));
    """)
)

THE_TABLE_IS_CHANGED_THROUGH_ANOTHER_NAME = graded(
    after=inspect.cleandoc("""
        var other = seq;
        console.log(grade(3));
        other.push(9);
        console.log(grade(30), seq.length);
    """)
)

THE_TABLE_IS_HANDED_TO_A_FUNCTION_THAT_SORTS_IT = graded(
    after=inspect.cleandoc("""
        function order(a) { a.sort(); }
        console.log(grade(3));
        order(seq);
        console.log(grade(30));
    """)
)

THE_ARRAY_METHOD_THE_TABLE_IS_READ_WITH_IS_REPLACED = graded(
    before=inspect.cleandoc("""
        var original = Array.prototype.slice;
        Array.prototype.slice = function (a, b) { console.log("slice"); return original.call(this, a, b); };
    """),
)

THE_STRING_METHOD_THE_KEYS_ARE_DECODED_WITH_IS_REPLACED = graded(
    store='scope[dec(states[0] - 4, 1)][dec(states[0] - 3, 5)]',
    before=inspect.cleandoc("""
        var cut = String.prototype.slice;
        String.prototype.slice = function (a, b) { console.log("cut"); return cut.call(this, a, b); };
    """),
    prelude=F'{PRELUDE}\n{DECODER}',
)

THE_ARRAY_ITERATOR_IS_REPLACED_AND_THE_START_STATE_SPREADS_A_LITERAL = graded(
    start='[...[4, 5, 6]]',
    before='Array.prototype[Symbol.iterator] = function* () { yield 5; yield 5; yield 6; };',
)

THE_ARRAY_ITERATOR_IS_DEFINED_ANEW_AND_THE_START_STATE_SPREADS_A_LITERAL = graded(
    start='[...[4, 5, 6]]',
    before=(
        'Object.defineProperty(Array.prototype, Symbol.iterator, '
        '{ value: function* () { yield 5; yield 5; yield 6; } });'
    ),
)

A_JUMP_WHOSE_CONDITION_READS_MORE_THAN_THE_STATE = graded(
    'if (n > 100) { states[0] += states[1] - 4; break L; }'
)

A_START_STATE_THAT_READS_A_PARAMETER = graded(start='[n - n + 4, ...slice(1, 3)]')

A_JUMP_WHOSE_CONDITION_COMPARES_TWO_NEW_ARRAYS = graded(
    'if ([] === []) { states[0] += states[1] - 3; break L; }'
)

A_MACHINE_INSIDE_A_FUNCTION_OF_A_MACHINE_WITH_THE_SAME_NAMES = PRELUDE + '\n' + LABELS + '\n' + inspect.cleandoc(
    """
    function grade(n) {
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope.A.label = n > 10 ? 'big' : 'small';
              scope.A.inner = function () {
                function M(states, scope = { B: {} }, runtime) {
                  while (sum(states) !== 0) {
                    L: switch (sum(states)) {
                      case 16:
                        scope.B[dec(states[0] - 5, 5)] = states.length;
                        return done = true, scope.B.label;
                    }
                  }
                }
                var done;
                var result = M([5, 5, 6]);
                if (done) {
                  return result;
                }
              };
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope.A.label + (1, scope.A.inner)() + '!';
          }
        }
      }
      var ret;
      var res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
    }
    console.log(grade(3), grade(30));
    """
)

A_MACHINE_WHOSE_PARAMETERS_ARE_COPIED_CALLED_FURTHER_DOWN = copied()

A_MACHINE_CALLED_FURTHER_DOWN_WITH_A_RETURN_BEHIND_ITS_LOOP = PRELUDE + '\n' + inspect.cleandoc(
    """
    function grade(n) {
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope.A.label = n > 10 ? 'big' : 'small';
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope.A.label + '!';
          }
        }
        return undefined;
      }
      var res, ret;
      ret = undefined;
      res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
      return undefined;
    }
    console.log(grade(3), grade(30));
    """
)

THE_MACHINE_CALLED_BEFORE_ITS_DECLARATION = PRELUDE + '\n' + inspect.cleandoc(
    """
    function grade(n) {
      console.log(M([...slice(0, 3)]));
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope.A.label = n > 10 ? 'big' : 'small';
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope.A.label + '!';
          }
        }
        return undefined;
      }
      var res, ret;
      ret = undefined;
      res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
      return undefined;
    }
    console.log(grade(3), grade(30));
    """
)

THE_MACHINE_CALLED_AGAIN_BETWEEN_ITS_DECLARATION_AND_ITS_CALL = copied(
    between='console.log(M([...slice(0, 3)]));'
)

THE_MACHINE_NAMED_BETWEEN_ITS_DECLARATION_AND_ITS_CALL = copied(between='console.log(typeof M);')

A_COPIED_PARAMETER_READ_AGAIN = copied(read='(scope_1 === scope) + ')

A_FUNCTION_TAKEN_APART_WHOSE_PARAMETER_HAS_A_DEFAULT = greeted(
    "[scope.B.name, scope.B.mark = '!'] = arg;"
)

A_DEFAULT_READING_THE_PARAMETER_BEFORE_IT = greeted('[scope.B.name, scope.B.mark = scope.B.name] = arg;')

A_DEFAULT_READING_A_VARIABLE_OF_THE_FUNCTION_AROUND = greeted(
    '[scope.B.name, scope.B.mark = scope.A.suffix] = arg;',
    before="scope.A.suffix = '!';",
)

A_DEFAULT_READING_THE_PARAMETER_AFTER_IT = greeted('[scope.B.name = scope.B.mark, scope.B.mark] = arg;')

A_DEFAULT_READING_A_NAME_THE_BODY_DECLARES = greeted(
    "[scope.B.name, scope.B.mark = later] = arg; var later = '!';"
)

A_FUNCTION_TAKEN_APART_WHOSE_PARAMETER_IS_STORED_UNDER_A_DECODED_KEY = PRELUDE + '\n' + inspect.cleandoc(
    """
    var names = "AlabelBx";
    function dec(start, length) {
      return names["slice"](start, start + length);
    }
    function M(states, scope = { A: {} }, runtime, arg) {
      while (sum(states) !== 9) {
        L: switch (sum(states)) {
          case 15:
            scope.A.double = function (...r) {
              return M([...slice(1, 4)], { A: scope.A, B: {} }, runtime, r);
            };
            console.log((1, scope.A.double)(Math.random() < 2 ? 4 : 0), (1, scope.A.double)(Math.random() < 2 ? 5 : 0));
            states[1] += states[0] - 7;
            states[2] += states[1] - 5;
            break L;
          case 18:
            [scope[dec(states[0] + 1, 1)][dec(states[0] + 2, 1)]] = arg;
            return scope.B.x * 2 + 1;
        }
      }
    }
    M([...slice(0, 3)]);
    """
)

A_CLASS_READING_ITS_INSTANCE_UNDER_A_KEY_FROM_A_TABLE_OF_THE_MACHINE = PRELUDE + '\n' + DECODER + '\n' + inspect.cleandoc(
    """
    function grade(n) {
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope.A.keys = ['value'];
              scope.A.Box = class {
                constructor(v) {
                  this[scope.A.keys[0]] = v;
                }
                read() {
                  const { [scope.A.keys[0]]: value } = this;
                  return value;
                }
              };
              scope[dec(states[0] - 4, 1)][dec(states[0] - 3, 5)] = new scope.A.Box(n > 10 ? 'big' : 'small').read();
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope.A.label + '!';
          }
        }
      }
      var ret;
      var res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
    }
    console.log(grade(3), grade(30));
    """
)

A_HELPER_THAT_CHANGES_THE_STATE_IT_IS_HANDED = graded(
    prelude=PRELUDE.replace('function sum(array) {', inspect.cleandoc("""
        function sum(array) {
          array.push(1);
    """)),
)

A_HELPER_HANDED_THE_STATE_TWICE = graded(
    prelude=PRELUDE + '\nfunction same(a, b) { return a === b ? 1 : 2; }',
).replace('states[0] += states[1] - 4;', 'states[0] += same(states, states);')

A_HELPER_THAT_ANSWERS_A_BUFFER = graded(
    store='scope.A[key(bytes(states))]',
    prelude=PRELUDE + '\n' + inspect.cleandoc(
        """
        function bytes(states) {
          return Buffer.from([states[0] + 93]);
        }
        function key(b) {
          return Array.isArray(b) ? 'label' : 'a';
        }
        """
    ),
)

A_KEY_DECODED_FROM_THE_STATE_NAMING_A_GLOBAL_THE_CODE_READS = PRELUDE + '\n' + inspect.cleandoc(
    """
    var names = "BBx";
    function dec(start, length) {
      return names["slice"](start, start + length);
    }
    var B = 'outer';
    function grade(n) {
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope[dec(states[0] - 4, 1)] = n > 10 ? 'big' : 'small';
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope[dec(states[0] - 4, 1)] + B + '!';
          }
        }
      }
      var ret;
      var res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
    }
    console.log(grade(3), grade(30));
    """
)

A_KEY_DECODED_FROM_THE_STATE_THAT_EVERY_OBJECT_INHERITS = graded(
    'console.log(typeof scope[dec(states[0] + 3, 11)]);',
    prelude=PRELUDE + '\n' + DECODER.replace('"AlabelB"', '"AlabelBconstructor"'),
)

A_SLOT_THAT_EVERY_OBJECT_INHERITS = graded('console.log(typeof scope.constructor);')

A_CLASS_FIELD_READS_THE_STATE_WHEN_AN_INSTANCE_IS_MADE = graded(
    'scope.A.C = class { v = states[0]; };',
    'new scope.A.C().v + ',
)

A_CLASS_FIELD_DECODES_A_KEY_FROM_THE_STATE_WHEN_AN_INSTANCE_IS_MADE = graded(
    'scope.A.C = class { v = scope.A[dec(states[0] - 4, 5)]; };',
    'new scope.A.C().v + ',
    prelude=F'{PRELUDE}\n{LABELS}',
)

A_DECLARED_FUNCTION_READS_THE_STATE_WHEN_IT_IS_CALLED = graded(
    'function peek() { return states[0]; } scope.A.peek = peek;',
    '(1, scope.A.peek)() + ',
)

A_CASE_RUNS_CODE_THAT_CHANGES_THE_STATE = graded('eval("states[0] += 1");', start='[4, 5, 6]')

A_DEFAULT_THAT_IS_A_FUNCTION_WITHOUT_A_NAME = greeted(
    '[scope.B.name, scope.B.mark = function () {}] = arg;'
    " scope.B.mark = '<' + scope.B.mark.name + '>';"
)

A_DEFAULT_THAT_RUNS_CODE_READING_AN_ELEMENT = greeted(
    "[scope.B.name, scope.B.mark = eval('scope.B.name')] = arg;"
).replace('{ A: scope.A, B: {} }', '{ B: {} }')

A_MACHINE_INSIDE_A_FUNCTION_OF_A_MACHINE_WITH_A_WRAPPER_OF_THE_SAME_NAMES = PRELUDE + '\n' + inspect.cleandoc(
    """
    function grade(n) {
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope.A.label = n > 10 ? 'big' : 'small';
              scope.A.inner = function () {
                function M(states, scope = { B: {} }, runtime, arg) {
                  while (sum(states) !== 0) {
                    L: switch (sum(states)) {
                      case 16:
                        scope.B.f = function (...r) {
                          return M([6, 6, 6], { C: {} }, runtime, r);
                        };
                        console.log(states.length);
                        return done = true, (1, scope.B.f)();
                      case 18:
                        return 'inner';
                    }
                  }
                }
                var done;
                var result = M([5, 5, 6]);
                if (done) {
                  return result;
                }
              };
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope.A.label + (1, scope.A.inner)() + '!';
            case 18:
              return 'outer';
          }
        }
      }
      var ret;
      var res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
    }
    console.log(grade(3), grade(30));
    """
)

THE_ITERATOR_OF_EVERY_ARRAY_IS_STOPPED_AND_THE_START_STATE_SPREADS_A_LITERAL = graded(
    start='[...[4, 5, 6]]',
    before='Object.getPrototypeOf([][Symbol.iterator]()).next = () => ({ done: true });',
)

GRADE_RECOVERED = inspect.cleandoc(
    """
    function grade(n) {
      var A = {};
      A["label"] = n > 10 ? 'big' : 'small';
      return A.label + '!';
    }
    """
)

GRADE_RECOVERED_STATEMENTS = GRADE_RECOVERED.replace('A["label"]', 'A.label').partition('\n')[2]

RECOVERED = {
    A_FUNCTION_WHOSE_BODY_IS_A_MACHINE: GRADE_RECOVERED,
    A_MACHINE_RAISING_ITS_FLAG_IN_A_STATEMENT_AHEAD_OF_THE_RETURN: GRADE_RECOVERED,
    THE_MACHINE_OF_THE_PROGRAM: inspect.cleandoc(
        """
        var A = {};
        A.total = 0;
        for (A.i = 0; A.i < 3; A.i++) {
          A.total += A.i;
        }
        console.log('total', A.total);
        """
    ),
    A_FUNCTION_TAKEN_APART_INTO_THE_MACHINE_OF_THE_PROGRAM: inspect.cleandoc(
        """
        var A = {};
        A.double = function(x_1) {
          var B = {};
          B.x = x_1;
          B.y = B.x * 2;
          return B.y + 1;
        };
        console.log((1, A.double)(4));
        console.log((1, A.double)(5));
        """
    ),
    KEYS_A_FUNCTION_DECODES_FROM_THE_STATE: GRADE_RECOVERED.replace('A["label"]', "A['label']"),
    JUMPS_AHEAD_OF_THE_TRANSITION_NEVER_TAKEN: GRADE_RECOVERED,
    A_JUMP_AHEAD_OF_THE_TRANSITION_THAT_IS_TAKEN: GRADE_RECOVERED,
    A_JUMP_TO_ITS_OWN_BLOCK_NEVER_TAKEN: GRADE_RECOVERED,
    CASE_TESTS_READING_THE_STATE: GRADE_RECOVERED,
    A_CASE_TEST_READING_THE_SUM: GRADE_RECOVERED,
    A_HELPER_THAT_IS_NO_SUM: GRADE_RECOVERED,
    A_TABLE_ALSO_SEARCHED_BY_A_METHOD_THAT_ONLY_READS_IT: GRADE_RECOVERED,
    A_CLOSURE_DECODING_A_KEY_FROM_ITS_OWN_PARAMETER_NAMED_LIKE_THE_STATE: inspect.cleandoc(
        """
        function grade(n) {
          var A = {};
          A["label"] = n > 10 ? 'big' : 'small';
          A.pick = function(states) {
            return A[dec(states[0] - 4, 5)];
          };
          return A.label + (1, A.pick)([5]) + '!';
        }
        """
    ),
    A_ZERO_CHANGING_SIGN_READ_BY_A_HELPER_THAT_TELLS_THE_SIGNS_APART: inspect.cleandoc(
        """
        function grade(n) {
          var A = {};
          A.label = n > 10 ? 'big' : 'small';
          if (!(n > 10)) {
            return A.label + '!';
          }
        }
        """
    ),
    A_CASE_TEST_ASKING_A_HELPER_ABOUT_A_NEGATIVE_ZERO_THEN_A_ZERO: inspect.cleandoc(
        """
        var out = [];
        out.push('a');
        out.push('z');
        out.push('y');
        console.log(out.join(''));
        """
    ),
    A_MACHINE_CALLED_FURTHER_DOWN_WITH_A_RETURN_BEHIND_ITS_LOOP: GRADE_RECOVERED_STATEMENTS,
    A_FUNCTION_TAKEN_APART_WHOSE_PARAMETER_HAS_A_DEFAULT: inspect.cleandoc(
        """
        A.greet = function(name_1, mark_1 = '!') {
          var B = {};
          B.name = name_1;
          B.mark = mark_1;
          return 'hi ' + B.name + B.mark;
        };
        """
    ),
    A_DEFAULT_READING_THE_PARAMETER_BEFORE_IT: inspect.cleandoc(
        """
        A.greet = function(name_1, mark_1 = name_1) {
          var B = {};
          B.name = name_1;
          B.mark = mark_1;
          return 'hi ' + B.name + B.mark;
        };
        """
    ),
    A_DEFAULT_READING_A_VARIABLE_OF_THE_FUNCTION_AROUND: inspect.cleandoc(
        """
        A.suffix = '!';
        A.greet = function(name_1, mark_1 = A.suffix) {
        """
    ),
    A_DEFAULT_READING_THE_PARAMETER_AFTER_IT: inspect.cleandoc(
        """
        A.greet = function(...r) {
          var B = {};
          [B.name = B.mark, B.mark] = r;
          return 'hi ' + B.name + B.mark;
        };
        """
    ),
    A_FUNCTION_TAKEN_APART_WHOSE_PARAMETER_IS_STORED_UNDER_A_DECODED_KEY: inspect.cleandoc(
        """
        A.double = function(x_1) {
          var B = {};
          B['x'] = x_1;
          return B.x * 2 + 1;
        };
        """
    ),
}

KEPT = {
    A_CASE_RUNS_CODE_THAT_CHANGES_THE_STATE: 'the code runs eval',
}

DECIDED_BY_THE_FILE = {
    THE_CODE_READS_THE_LENGTH_OF_THE_STATE: 'the state is read as a whole',
    THE_CODE_HANDS_THE_STATE_TO_A_FUNCTION: 'the state is handed out',
    A_CLOSURE_READS_THE_STATE_WHEN_IT_IS_CALLED: 'the state is read after the run',
    THE_CODE_STORES_INTO_THE_STATE_OUTSIDE_THE_TRANSITION: 'the state is stored to by the payload',
    THE_CODE_READS_AN_ELEMENT_THE_STATE_DOES_NOT_HAVE: 'the state is read out of its range',
    THE_CODE_READS_THE_RUNTIME_PARAMETER: 'the scaffolding is read',
    THE_MACHINE_READS_ITS_ARGUMENTS: 'the scaffolding is read',
    A_WRAPPER_HANDING_THE_MACHINE_ANOTHER_RUNTIME: 'the scaffolding is read',
    A_CLOSURE_DECODES_A_KEY_FROM_THE_STATE_WHEN_IT_IS_CALLED: 'the state is read after the run',
    A_CATCH_PARAMETER_NAMED_LIKE_THE_STATE_READ_BY_A_DECODED_KEY: 'a key reads no state of the run',
    A_HELPER_THAT_COUNTS_ITS_CALLS: 'a helper has an effect',
    THE_CODE_REPLACES_THE_HELPER: 'a helper is replaced',
    THE_TABLE_IS_STORED_TO_AFTER_A_CALL: 'the table changes',
    THE_TABLE_IS_CHANGED_THROUGH_ANOTHER_NAME: 'the table changes',
    THE_TABLE_IS_HANDED_TO_A_FUNCTION_THAT_SORTS_IT: 'the table changes',
    THE_ARRAY_METHOD_THE_TABLE_IS_READ_WITH_IS_REPLACED: 'a built-in a helper calls is replaced',
    THE_STRING_METHOD_THE_KEYS_ARE_DECODED_WITH_IS_REPLACED: 'a built-in a helper calls is replaced',
    THE_ARRAY_ITERATOR_IS_REPLACED_AND_THE_START_STATE_SPREADS_A_LITERAL: 'arrays iterate otherwise',
    THE_ARRAY_ITERATOR_IS_DEFINED_ANEW_AND_THE_START_STATE_SPREADS_A_LITERAL: 'arrays iterate otherwise',
    A_JUMP_WHOSE_CONDITION_READS_MORE_THAN_THE_STATE: 'the next block is not decided by the state',
    A_START_STATE_THAT_READS_A_PARAMETER: 'the next block is not decided by the state',
    THE_MACHINE_CALLED_BEFORE_ITS_DECLARATION: 'the machine runs elsewhere',
    THE_MACHINE_CALLED_AGAIN_BETWEEN_ITS_DECLARATION_AND_ITS_CALL: 'the machine runs elsewhere',
    THE_MACHINE_NAMED_BETWEEN_ITS_DECLARATION_AND_ITS_CALL: 'the machine is read elsewhere',
    A_COPIED_PARAMETER_READ_AGAIN: 'the scaffolding is read',
    A_DEFAULT_READING_A_NAME_THE_BODY_DECLARES: 'a default moved into the parameters would throw',
    A_HELPER_THAT_CHANGES_THE_STATE_IT_IS_HANDED: 'a helper changes the state',
    A_HELPER_HANDED_THE_STATE_TWICE: 'a helper may compare two arrays that are one',
    A_HELPER_THAT_ANSWERS_A_BUFFER: 'a helper answers a Buffer, which is no array',
    A_KEY_DECODED_FROM_THE_STATE_THAT_EVERY_OBJECT_INHERITS: 'a slot every object inherits',
    A_SLOT_THAT_EVERY_OBJECT_INHERITS: 'a slot every object inherits',
    A_CLASS_FIELD_READS_THE_STATE_WHEN_AN_INSTANCE_IS_MADE: 'the state is read after the run',
    A_CLASS_FIELD_DECODES_A_KEY_FROM_THE_STATE_WHEN_AN_INSTANCE_IS_MADE: 'the state is read after the run',
    A_DECLARED_FUNCTION_READS_THE_STATE_WHEN_IT_IS_CALLED: 'the state is read after the run',
}


A_MACHINE_WHOSE_HELPER_CONVERTS_A_FUNCTION_HANDED_ON = inspect.cleandoc(
    """
    function g() { return 1; }
    var keep = [g];
    function sum(array) {
      for (var total = 0, i = 0, f = g; i < array["length"]; i++) {
        total += array[i];
        f = '' + f;
      }
      return total;
    }
    var seq = [4, 5, 6, 7];
    function slice(min, max) {
      return seq["slice"](min, max);
    }
    function grade(n) {
      function M(states, scope = { A: {} }, runtime) {
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope["A"]["label"] = n > 10 ? 'big' : 'small';
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope.A.label + '!';
            case 17:
              return ret = true, 'wrong';
          }
        }
      }
      var ret;
      var res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
    }
    console.log(grade(3), grade(30));
    console.log(keep.length);
    """
)


class TestArrayMachines(TestJsDeobfuscator):

    reads_the_normal_form = True

    def _recovered(self, source: str) -> str:
        return self._run_transformers(source, JsFunctionEvaluator, JsStateMachineUnflattening)

    def test_each_machine_the_recovery_reads_is_written_as_code(self):
        for source, code in RECOVERED.items():
            with self.subTest(source):
                recovered = self._recovered(source)
                self.assertIn(code, recovered)
                self.assertNotIn('switch (sum(states))', recovered)

    def test_a_table_read_by_a_method_under_a_key_another_pass_decides_is_recovered(self):
        self.assertEqual(
            self._deobfuscate(A_TABLE_READ_BY_A_METHOD_UNDER_A_COMPUTED_KEY),
            "console.log('small!', 'big!');",
        )

    def test_a_machine_whose_copied_parameters_other_passes_fold_is_recovered(self):
        self.assertEqual(
            self._deobfuscate(A_MACHINE_WHOSE_PARAMETERS_ARE_COPIED_CALLED_FURTHER_DOWN),
            "console.log('small!', 'big!');",
        )

    def test_a_jump_whose_condition_another_pass_decides_is_recovered(self):
        self.assertEqual(
            self._deobfuscate(A_JUMP_WHOSE_CONDITION_COMPARES_TWO_NEW_ARRAYS),
            "console.log('small!', 'big!');",
        )

    def test_each_machine_whose_run_the_recovery_cannot_decide_is_kept(self):
        for source, reason in KEPT.items():
            with self.subTest(reason=reason, source=source):
                self.assertIn('switch (sum(states))', self._deobfuscate(source))

    @opportunity
    def test_each_machine_whose_run_the_file_decides_is_recovered(self):
        for source, reason in DECIDED_BY_THE_FILE.items():
            with self.subTest(reason=reason, source=source):
                self.assertNotIn('switch (sum(states))', self._deobfuscate(source))

    def test_a_machine_inside_a_function_of_a_recovered_machine_keeps_its_own_names_or_is_recovered_too(self):
        deobfuscated = self._deobfuscate(A_MACHINE_INSIDE_A_FUNCTION_OF_A_MACHINE_WITH_THE_SAME_NAMES)
        inner_machine_as_written = (
            deobfuscated.count('switch (sum(states))') == 1
            and 'scope.B[dec(states[0] - 5, 5)] = states.length;' in deobfuscated
        )
        self.assertTrue(inner_machine_as_written or deobfuscated == "console.log('small3!', 'big3!');", deobfuscated)

    @opportunity
    def test_a_machine_inside_a_function_of_a_recovered_machine_is_recovered_too(self):
        self.assertEqual(
            self._deobfuscate(A_MACHINE_INSIDE_A_FUNCTION_OF_A_MACHINE_WITH_THE_SAME_NAMES),
            "console.log('small3!', 'big3!');",
        )

    def test_a_wrapper_of_a_machine_inside_a_function_of_a_recovered_machine_calls_its_own_machine_or_is_recovered_too(self):
        deobfuscated = self._deobfuscate(A_MACHINE_INSIDE_A_FUNCTION_OF_A_MACHINE_WITH_A_WRAPPER_OF_THE_SAME_NAMES)
        inner_machine_as_written = (
            deobfuscated.count('switch (sum(states))') == 1
            and 'return M([6, 6, 6], { C: {} }, runtime, r);' in deobfuscated
        )
        inner_machine_recovered = 'switch (sum(states))' not in deobfuscated and "'outer'" not in deobfuscated
        self.assertTrue(inner_machine_as_written or inner_machine_recovered, deobfuscated)

    @opportunity
    def test_a_wrapper_of_a_machine_inside_a_function_of_a_recovered_machine_is_recovered_too(self):
        self.assertNotIn(
            'switch (sum(states))',
            self._deobfuscate(A_MACHINE_INSIDE_A_FUNCTION_OF_A_MACHINE_WITH_A_WRAPPER_OF_THE_SAME_NAMES),
        )

    def test_a_slot_named_by_a_key_decoded_from_the_state_does_not_capture_a_global_of_its_name(self):
        self.assertEqual(
            self._deobfuscate(A_KEY_DECODED_FROM_THE_STATE_NAMING_A_GLOBAL_THE_CODE_READS),
            "console.log('smallouter!', 'bigouter!');",
        )

    def test_a_default_that_is_a_function_without_a_name_stays_in_the_argument_store(self):
        """
        Moved into the parameter list, the default would be named after its parameter; assigned to a
        member of the store, its name stays empty.
        """
        self.assertIn(
            '[B.name, B.mark = function() {}] = r;',
            self._recovered(A_DEFAULT_THAT_IS_A_FUNCTION_WITHOUT_A_NAME),
        )

    def test_a_default_that_runs_code_stays_in_the_argument_store_where_eval_is_trusted(self):
        ast = self._parse(A_DEFAULT_THAT_RUNS_CODE_READING_AN_ELEMENT)
        for transformer in (JsFunctionEvaluator, JsStateMachineUnflattening):
            instance = transformer()
            instance.options = DeobfuscationOptions(trust_eval=True)
            instance.visit(ast)
        recovered = JsSynthesizer().convert(ast)
        self.assertNotIn('switch (sum(states))', recovered)
        self.assertIn("[B.name, B.mark = eval('scope.B.name')] = r;", recovered)

    @opportunity
    def test_a_machine_whose_class_reads_its_instance_under_a_key_from_a_table_of_the_machine_is_recovered(self):
        self.assertNotIn(
            'switch (sum(states))',
            self._deobfuscate(A_CLASS_READING_ITS_INSTANCE_UNDER_A_KEY_FROM_A_TABLE_OF_THE_MACHINE),
        )

    def test_a_machine_of_a_thousand_blocks_and_a_state_of_a_hundred_numbers_is_recovered_in_time(self):
        blocks = 1000
        cases = '\n'.join(
            F'case {block}: out.push({block}); states[0] += states[{1 + block % 99}] + 1; break L;'
            for block in range(1, blocks + 1)
        )
        state = ', '.join(['1'] + ['0'] * 99)
        source = inspect.cleandoc(
            """
            function sum(array) {
              for (var total = 0, i = 0; i < array["length"]; i++) {
                total += array[i];
              }
              return total;
            }
            function run(out) {
              function M(states, scope = { A: {} }, runtime) {
                while (sum(states) !== END) {
                  L: switch (sum(states)) {
            CASES
                  }
                }
              }
              M([STATE]);
              return out;
            }
            console.log(run([]).length);
            """
        ).replace('END', str(blocks + 1)).replace('CASES', cases).replace('STATE', state)
        result = deobfuscate_within(source, 60)
        self.assertIsNotNone(result)
        self.assertNotIn('switch (sum(states))', result or '')

    def test_a_machine_whose_helper_converts_a_function_that_is_handed_on_is_recovered(self):
        self.assertEqual(
            folded(A_MACHINE_WHOSE_HELPER_CONVERTS_A_FUNCTION_HANDED_ON, strict=False),
            inspect.cleandoc("""
                function g() {
                  return 1;
                }
                var keep = [g];
                console.log('small!', 'big!');
                console.log(keep.length);
                """),
        )


@requires_node
class TestNodePrintsTheSameForEachArrayMachine(TestJsDeobfuscator):

    reads_the_normal_form = True

    def _machines(self):
        yield from RECOVERED
        yield from KEPT
        yield from DECIDED_BY_THE_FILE
        yield A_TABLE_READ_BY_A_METHOD_UNDER_A_COMPUTED_KEY
        yield A_MACHINE_WHOSE_PARAMETERS_ARE_COPIED_CALLED_FURTHER_DOWN
        yield A_JUMP_WHOSE_CONDITION_COMPARES_TWO_NEW_ARRAYS
        yield A_CLASS_READING_ITS_INSTANCE_UNDER_A_KEY_FROM_A_TABLE_OF_THE_MACHINE
        yield A_MACHINE_INSIDE_A_FUNCTION_OF_A_MACHINE_WITH_THE_SAME_NAMES
        yield A_MACHINE_INSIDE_A_FUNCTION_OF_A_MACHINE_WITH_A_WRAPPER_OF_THE_SAME_NAMES
        yield A_KEY_DECODED_FROM_THE_STATE_NAMING_A_GLOBAL_THE_CODE_READS

    def test_each_machine_recovered_after_the_evaluator_prints_what_it_printed(self):
        for source in RECOVERED:
            with self.subTest(source):
                recovered = self._run_transformers(source, JsFunctionEvaluator, JsStateMachineUnflattening)
                self.assertEqual(behavior(source), behavior(recovered))

    def test_each_machine_deobfuscated_prints_what_it_printed(self):
        for source in self._machines():
            with self.subTest(source):
                self.assertEqual(behavior(source), behavior(self._deobfuscate(source)))

    @wontfix(
        'no program replaces what the iterator of every array does; the recovery trusts the array '
        'iterator as the interpreter does'
    )
    def test_a_machine_whose_start_state_spreads_through_a_stopped_array_iterator_prints_what_it_printed(self):
        source = THE_ITERATOR_OF_EVERY_ARRAY_IS_STOPPED_AND_THE_START_STATE_SPREADS_A_LITERAL
        self.assertEqual(behavior(source), behavior(self._deobfuscate(source)))


A_MACHINE_RETURNING_THROUGH_A_FLAG = a_program(
    """
    function sum(array) {
      for (var total = 0, i = 0; i < array["length"]; i++) {
        total += array[i];
      }
      return total;
    }
    var seq = [4, 5, 6, 7];
    function slice(min, max) {
      return seq["slice"](min, max);
    }
    function grade(n) {
      function M(states, scope_1 = { A: {} }, runtime_1) {
        var runtime, scope;
        scope = scope_1, runtime = runtime_1;
        while (sum(states) !== 0) {
          L: switch (sum(states)) {
            case 15:
              scope.A.label = n > 10 ? 'big' : 'small';
              states[0] += states[1] - 4;
              break L;
            case 16:
              return ret = true, scope.A.label + '!';
          }
        }
        return undefined;
      }
      var res, ret;
      var X = {};
      X.n = n;
      ret = undefined;
      res = M([...slice(0, 3)]);
      if (ret) {
        return res;
      }
      return undefined;
    }
    console.log(grade(3), grade(30));
    """
)

_RESET = ('  ret = undefined;\n', '')
_CALL = '  res = M([...slice(0, 3)]);\n  if (ret) {\n    return res;\n  }\n'
_DECLARED = '  var res, ret;\n'
_A_RUN_LEAVES_WITHOUT_THE_FLAG = (
    'states[0] += states[1] - 4;',
    'states[0] += n > 50 ? -15 : states[1] - 4;',
)
_A_RUN_EXITS_WITHOUT_RETURNING = (
    "      scope.A.label = n > 10 ? 'big' : 'small';\n",
    "      scope.A.label = n > 10 ? 'big' : 'small';\n"
    '          if (n > 50) { states[0] += states[1] - 20; break L; }\n',
)
_FELL_THROUGH = (
    '  return undefined;\n}\nconsole.log(grade(3), grade(30));',
    "  return 'fell';\n}\nconsole.log(grade(3), grade(30), grade(60));",
)


def flagged(*edits: tuple[str, str]) -> str:
    text = A_MACHINE_RETURNING_THROUGH_A_FLAG
    for old, new in edits:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


A_FLAG_THE_FUNCTION_RETURNS_THROUGH: dict[str, Program] = {
    'the flag reset before the call': Program(
        flagged(),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'no store resetting the flag': Program(
        flagged(_RESET),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'no store resetting the flag of a call in a loop': Program(
        flagged((_RESET[0] + _CALL, '  for (var k = 0; k < 1; k++) {\n' + _CALL + '  }\n')),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'the flag set before the call': Program(
        flagged((_RESET[0], '  ret = true;\n')),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'the flag a parameter': Program(
        flagged(('function grade(n) {', 'function grade(n, ret) {'), (_DECLARED, '  var res;\n'), _RESET),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'the flag a property': Program(
        flagged(('return ret = true,', 'return X.ret = true,'), _RESET, ('  if (ret) {', '  if (X.ret) {')),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'the flag a variable of an outer function': Program(
        flagged(('function grade(n) {', inspect.cleandoc("""
            var ret;
            function grade(n) {
        """)), (_DECLARED, '  var res;\n'), _RESET),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'the flag declared with a value': Program(
        flagged((_DECLARED, '  var res, ret = true;\n'), _RESET),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'the flag read after the call': Program(
        flagged(_RESET, ('  return undefined;\n}\nconsole', '  return ret;\n}\nconsole')),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'the flag declared after the call': Program(
        flagged((_DECLARED, '  var res;\n'), _RESET, ('    return res;\n  }\n', '    return res;\n  }\n  var ret;\n')),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'no store resetting the flag of a call in a block': Program(
        flagged((_RESET[0] + _CALL, '  {\n' + _CALL + '  }\n')),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'a run leaving without the flag': Program(
        flagged(_A_RUN_LEAVES_WITHOUT_THE_FLAG, _RESET, _FELL_THROUGH),
        prints('small! big! fell'),
        Reading.COMMONJS,
    ),
    'a run leaving without the flag, a function of its name declared': Program(
        flagged(_A_RUN_LEAVES_WITHOUT_THE_FLAG, (_DECLARED, _DECLARED + '  function ret() {}\n'), _RESET, _FELL_THROUGH),
        prints('small! big! undefined'),
        Reading.COMMONJS,
    ),
    'a run leaving without the flag, a function of its name in a block': Program(
        flagged(
            _A_RUN_LEAVES_WITHOUT_THE_FLAG,
            (_DECLARED, _DECLARED + '  { function ret() {} }\n'),
            _RESET,
            _FELL_THROUGH,
        ),
        prints('small! big! undefined'),
        Reading.COMMONJS,
    ),
    'a run leaving without the flag a closure set before the call': Program(
        flagged(
            _A_RUN_LEAVES_WITHOUT_THE_FLAG,
            (_DECLARED, _DECLARED + '  (function () { ret = 1; })();\n'),
            _RESET,
            _FELL_THROUGH,
        ),
        prints('small! big! undefined'),
        Reading.COMMONJS,
    ),
    'a run leaving without the flag, also a parameter': Program(
        flagged(('function grade(n) {', 'function grade(n, ret) {'), _A_RUN_LEAVES_WITHOUT_THE_FLAG, _RESET, _FELL_THROUGH),
        prints('small! big! fell'),
        Reading.COMMONJS,
    ),
    'a function of the name of the flag declared': Program(
        flagged((_DECLARED, _DECLARED + '  function ret() {}\n'), _RESET),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'a function of the name of the flag in a block': Program(
        flagged((_DECLARED, _DECLARED + '  { function ret() {} }\n'), _RESET),
        prints('small! big!'),
        Reading.COMMONJS,
    ),
    'the machine reads the flag': Program(
        flagged(
            ("scope.A.label = n > 10 ? 'big' : 'small';", "scope.A.label = (typeof ret) + (n > 10 ? 'big' : 'small');"),
            (_DECLARED, _DECLARED + '  { function ret() {} }\n'),
            _RESET,
        ),
        prints('functionsmall! functionbig!'),
        Reading.COMMONJS,
    ),
    'a run exiting without returning': Program(
        flagged(_A_RUN_EXITS_WITHOUT_RETURNING, _RESET, _FELL_THROUGH),
        prints('small! big! fell'),
        Reading.COMMONJS,
    ),
    'a run exiting without returning, a function of the name of the flag declared': Program(
        flagged(_A_RUN_EXITS_WITHOUT_RETURNING, (_DECLARED, _DECLARED + '  function ret() {}\n'), _RESET, _FELL_THROUGH),
        prints('small! big! undefined'),
        Reading.COMMONJS,
    ),
    'a run exiting without returning, the flag a parameter with a default': Program(
        flagged(
            ('function grade(n) {', 'function grade(n, ret = 0) {'),
            _A_RUN_EXITS_WITHOUT_RETURNING,
            _RESET,
            (_FELL_THROUGH[0], _FELL_THROUGH[1].replace('grade(60));', 'grade(60), grade(60, 1));')),
        ),
        prints('small! big! fell undefined'),
        Reading.COMMONJS,
    ),
    'a run exiting without returning, a function of the name of the flag in a block': Program(
        flagged(
            _A_RUN_EXITS_WITHOUT_RETURNING,
            (_DECLARED, _DECLARED + '  { function ret() {} }\n'),
            _RESET,
            _FELL_THROUGH,
        ),
        prints('small! big! undefined'),
        Reading.COMMONJS,
    ),
    'a run exiting without returning, the flag declared in a loop right before the call': Program(
        flagged(
            _A_RUN_EXITS_WITHOUT_RETURNING,
            (
                _RESET[0] + _CALL,
                '  for (var round = 0; round < 2; round++) {\n'
                '    var ret;\n'
                '    res = M([...slice(0, 3)]);\n'
                '    if (ret) {\n'
                '      return res;\n'
                '    }\n'
                '    n = n + 0;\n'
                '  }\n',
            ),
            _FELL_THROUGH,
        ),
        prints('small! big! fell'),
        Reading.COMMONJS,
    ),
    'a run exiting without returning, the flag reset before the call': Program(
        flagged(_A_RUN_EXITS_WITHOUT_RETURNING, _FELL_THROUGH),
        prints('small! big! fell'),
        Reading.COMMONJS,
    ),
}

RECOVERED_WITHOUT_A_RESET: dict[str, str] = {
    'no store resetting the flag': "console.log('small!', 'big!');",
    'the flag a property': "console.log('small!', 'big!');",
    'the flag declared after the call': "console.log('small!', 'big!');",
}


@requires_node
class TestNodePrintsTheSameForEachMachineReturningThroughAFlag(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, A_FLAG_THE_FUNCTION_RETURNS_THROUGH)

    def test_each_program_still_prints_it_after_the_deobfuscation(self):
        each_program_still_prints_what_it_pins(self, A_FLAG_THE_FUNCTION_RETURNS_THROUGH)


class TestAMachineReturningThroughAFlagNoStoreResets(TestBase):

    def test_each_machine_recovered_reads_as_pinned(self):
        self.assertEqual(
            {
                label: deobfuscate_source(A_FLAG_THE_FUNCTION_RETURNS_THROUGH[label].text, execution=ExecutionModel.commonjs)
                for label in RECOVERED_WITHOUT_A_RESET
            },
            RECOVERED_WITHOUT_A_RESET,
        )


def _summing_without_counting_its_calls(ast: JsScript) -> None:
    body_replaced(
        function_named(ast, 'sum'),
        'for (var total = 0, i = 0; i < array["length"]; i++) { total += array[i]; } return total;',
    )


def _handing_the_machine_one_array(ast: JsScript) -> None:
    call = declarator_named(ast, 'res').init
    assert isinstance(call, JsCallExpression)
    set_child_list(call, 'arguments', call.arguments[:1])


_SMALL = 'var small = function () { var y = f(); return y; };'


def _making_small_return_zero(ast: JsScript) -> Callable[[], None]:
    small = declarator_named(ast, 'small').init
    assert isinstance(small, JsFunctionExpression)
    return lambda: body_replaced(small, 'var y = g(); return 0;')


def _plain(size: int) -> str:
    return ' '.join(F'use(a{k} + b{k}, !c{k}, typeof d{k});' for k in range(size))


class TestALaterRunOfTheMachineRecoveryAfterAnEdit(TestBase):

    def _assertLeavesWhatARunFromScratchLeaves(self, source: str, edit: Callable[[JsScript], None]):
        ast = JsParser(source).parse()
        deobfuscate(ast)
        edit(ast)
        edited = JsSynthesizer().convert(ast)
        deobfuscate(ast)
        self.assertNotEqual(JsSynthesizer().convert(ast), edited)
        self.assertEqual(JsSynthesizer().convert(ast), deobfuscate_source(edited))

    def test_a_machine_is_recovered_once_a_function_elsewhere_stops_its_helper_counting_its_calls(self):
        self._assertLeavesWhatARunFromScratchLeaves(A_HELPER_THAT_COUNTS_ITS_CALLS, _summing_without_counting_its_calls)

    def test_a_machine_is_recovered_once_an_edit_of_the_function_around_it_hands_it_one_array(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            graded(start='[...slice(0, 3)], 0'),
            _handing_the_machine_one_array,
        )

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_plain(size)} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsStateMachineUnflattening,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_plain(size)} }}; big(); use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1 + 1);'),
                JsStateMachineUnflattening,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_the_function_around_it_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_plain(size)} {_SMALL} return small(); }}; console.log(big());',
                _making_small_return_zero,
                JsStateMachineUnflattening,
                statemachine,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_elsewhere_costs_the_pass_itself_nothing_for_machines_it_declined_however_many(self):
        def work(count: int) -> int:
            return lines_of_a_later_run(
                F'{_declined_machines(count)} {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsStateMachineUnflattening,
                statemachine,
                admission,
                interpreter,
            )

        self.assertWorkDoesNotGrow(work, 3)


def _declined_machines(count: int) -> str:
    machine = graded(prelude='', after='')
    machines = '\n'.join(machine.replace('function grade(n)', F'function grade{k}(n)') for k in range(count))
    calls = ', '.join(F'grade{k}(3)' for k in range(count))
    counting = PRELUDE.replace('function sum(array) {', 'function sum(array) { calls++;')
    return '\n'.join(('var calls = 0;', counting, machines, F'console.log({calls}, calls);'))


class TestALaterRunOfTheMachineRecoveryAgreesWithARunFromScratch(KeptAnalysisTest):

    def _assertLeavesWhatARunFromScratchLeaves(self, source: str, edit: Callable[[JsScript], None]):
        ast = JsParser(source).parse()
        deobfuscate(ast)
        self.assertIn('switch (sum(states))', JsSynthesizer().convert(ast))
        edit(ast)
        edited = JsSynthesizer().convert(ast)
        deobfuscate(ast)
        self.assertNotEqual(JsSynthesizer().convert(ast), edited)
        self.assertEqual(JsSynthesizer().convert(ast), deobfuscate_source(edited))

    def test_a_machine_is_recovered_once_an_edit_stops_its_helper_counting_its_calls(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            A_HELPER_THAT_COUNTS_ITS_CALLS,
            lambda ast: body_replaced(
                function_named(ast, 'sum'),
                'for (var total = 0, i = 0; i < array["length"]; i++) { total += array[i]; } return total;',
            ),
        )

    def test_a_machine_is_recovered_once_an_edit_elsewhere_stops_writing_the_table_its_helper_reads(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            graded(before='function g() { seq[0] = 9; } use(g);'),
            lambda ast: body_replaced(function_named(ast, 'g'), 'use(0);'),
        )


def _graded_as(name: str, start: str) -> str:
    return graded(start=start, prelude='', after='').replace('function grade(n)', F'function {name}(n)')


class TestAMachineOfTheOtherDesignRecoveredBetweenTwoArrayMachines(KeptAnalysisTest):

    def test_a_function_whose_machine_is_recovered_after_an_array_machine_was_declined_is_folded_where_it_is_called(self):
        source = '\n'.join((
            PRELUDE,
            _graded_as('grade1', '[4, 5, 6]').replace('var ret;', 'let ret;'),
            CATCH_PARAM_QUALIFY_CFF,
            _graded_as('grade3', '[1, 1, 1]'),
            'console.log(grade1(3), outer(), grade3(30), slice(0, 2));',
        ))
        self.assertEqual(
            deobfuscate_source(source).splitlines()[-1],
            'console.log(grade1(3), 10, grade3(30), [4, 5]);',
        )
