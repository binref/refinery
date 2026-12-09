from __future__ import annotations

import inspect
import threading

from unittest import mock

from test import opportunity, wontfix
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator, cff_programs
from test.lib.scripts.js.deobfuscation.cff_programs import ENTRY_POINTS
from test.lib.scripts.js.node.oracle import behavior, requires_node
from test.lib.scripts.js.run import deobfuscate_within

from refinery.lib.scripts import TREE_RECURSION_DEPTH
from refinery.lib.scripts.js.deobfuscation.cff import JsStateMachineUnflattening, statemachine
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.tools import RecursionDepth


class TestGeneratorCFFUnflattening(TestJsDeobfuscator):

    reads_the_normal_form = True

    def _assert_declined(self, source: str):
        self.assertEqual(self._run_transformers(source), self._run_transformer(source, JsStateMachineUnflattening))

    def test_generator_cff_fizzbuzz(self):
        result = self._deobfuscate(cff_programs.FIZZBUZZ_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function fizzbuzz(n) {
                  var QOwuVkJ, z947WD2;
                  QOwuVkJ = [];
                  for (z947WD2 = 1; z947WD2 <= n; z947WD2++) {
                    if (z947WD2 % 15 === 0) {
                      QOwuVkJ.push('FizzBuzz');
                    } else {
                      if (z947WD2 % 3 === 0) {
                        QOwuVkJ.push('Fizz');
                      } else {
                        if (z947WD2 % 5 === 0) {
                          QOwuVkJ.push('Buzz');
                        } else {
                          QOwuVkJ.push(z947WD2);
                        }
                      }
                    }
                  }
                  return QOwuVkJ;
                }
                console.log(fizzbuzz(20000));
                """
            ),
            result,
        )

    def test_generator_cff_with_statement_dissolved(self):
        result = self._run_transformer(cff_programs.WITH_DISSOLUTION_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              x = globalThis;
              return x;
            }
            """
        ))

    def test_generator_cff_shared_wrapper_routing(self):
        result = self._deobfuscate(cff_programs.SHARED_WRAPPER_CFF)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              var wrapper = function(...rest) {
                return rest[0] + rest[1];
              };
              return wrapper(1, 2);
            }
            """
        ))

    def test_generator_cff_guarded_predicate(self):
        result = self._deobfuscate(cff_programs.GUARDED_PREDICATE_CFF)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              var wrapper = function(...rest) {
                return "resolved";
              };
              return wrapper(1, 2);
            }
            """
        ))

    def test_generator_cff_nested_wrapper_arg_rebind(self):
        result = self._run_transformer(cff_programs.NESTED_WRAPPER_ARG_REBIND_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var run;
              run = function(...args_1) {
                return function(seed) {
                  var args;
                  args = seed * 2;
                  return args + 1;
                }(args_1[0]);
              };
              return run;
            }
            """
        ))

    def test_generator_cff_redirect_var_removed(self):
        result = self._run_transformer(cff_programs.REDIRECT_VAR_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              y = 42;
              return y;
            }
            """
        ))

    def test_generator_cff_flag_raised_in_a_statement_ahead_of_the_return(self):
        source = cff_programs.REDIRECT_VAR_CFF.replace('return x = true, y;', 'x = true; return y;')
        result = self._run_transformer(source, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              y = 42;
              return y;
            }
            """
        ))

    def test_generator_cff_computed_redirect_resolved(self):
        result = self._run_transformer(cff_programs.COMPUTED_REDIRECT_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              data = void 0;
              return val;
            }
            """
        ))

    def test_generator_cff_loop_body_not_duplicated(self):
        result = self._deobfuscate(cff_programs.LOOPING_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  var i;
                  i = 0;
                  while (i < 3) {
                    console.log(i);
                    i = i + 1;
                  }
                  return "done";
                }
                """
            ),
            result,
        )

    def test_generator_cff_machine_with_more_blocks_than_the_limit_is_declined(self):
        source = cff_programs.LOOPING_CFF
        with mock.patch.object(statemachine, '_MAX_BLOCKS', 3):
            self._assert_declined(source)
        with mock.patch.object(statemachine, '_MAX_BLOCKS', 4):
            self.assertNotIn('function*', self._run_transformer(source, JsStateMachineUnflattening))

    def test_generator_cff_continue_in_loop(self):
        result = self._deobfuscate(cff_programs.CONTINUE_IN_LOOP_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  var i;
                  i = 0;
                  while (i < 5) {
                    if (i % 2 === 0) {
                      i = i + 1;
                    } else {
                      console.log(i);
                      i = i + 1;
                    }
                  }
                  return "result";
                }
                """
            ),
            result,
        )

    def test_generator_cff_header_payload_before_condition(self):
        result = self._deobfuscate(cff_programs.HEADER_PAYLOAD_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  var i;
                  i = 0;
                  while (true) {
                    i = i + 1;
                    if (!(i < 4)) {
                      break;
                    }
                    console.log(i);
                  }
                  return "result";
                }
                """
            ),
            result,
        )

    def test_generator_cff_computed_member_scope(self):
        result = self._deobfuscate(cff_programs.COMPUTED_MEMBER_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  var counter;
                  counter = 0;
                  while (true) {
                    counter = counter + 1;
                    if (!(counter < 3)) {
                      break;
                    }
                  }
                  console.log(counter);
                  return counter;
                }
                """
            ),
            result,
        )

    def test_generator_cff_sequence_state_assignments(self):
        result = self._deobfuscate(cff_programs.SEQUENCE_STATE_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  var i, items;
                  items = [];
                  i = 0;
                  while (true) {
                    items.push(i);
                    i = i + 1;
                    if (!(i < 4)) {
                      break;
                    }
                  }
                  console.log(items);
                  return items;
                }
                """
            ),
            result,
        )

    def test_generator_cff_nested_conditional_join(self):
        result = self._deobfuscate(cff_programs.NESTED_CONDITIONAL_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  console.log("gamma");
                  return "end";
                }
                """
            ),
            result,
        )

    def test_generator_cff_computed_routing_member(self):
        result = self._deobfuscate(cff_programs.COMPUTED_ROUTING_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  var count;
                  count = 0;
                  while (true) {
                    count = count + 1;
                    console.log("tick");
                    if (!(count < 3)) {
                      break;
                    }
                  }
                  console.log("done");
                  return count;
                }
                """
            ),
            result,
        )

    def test_generator_cff_bookkeeping_suppressed(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  console.log("start");
                  console.log("end");
                  return "result";
                }
                """
            ),
            self._deobfuscate(cff_programs.BOOKKEEPING_LEAK_CFF),
        )

    def test_generator_cff_shared_intermediate_node(self):
        result = self._deobfuscate(cff_programs.SHARED_INTERMEDIATE_CFF)
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  console.log("path-a");
                  console.log("shared");
                  return "done";
                }
                """
            ),
            result,
        )

    def test_generator_cff_bare_scope_condition_stripped(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  console.log("go");
                  return "ok";
                }
                """
            ),
            self._deobfuscate(cff_programs.BARE_SCOPE_CONDITION_CFF),
        )

    def test_generator_cff_mixed_sequence_branch_preserved(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  var x;
                  if (x) {
                    console.log("mixed");
                  } else {
                    console.log("other");
                  }
                  console.log("end");
                  return "result";
                }
                """
            ),
            self._run_transformer(cff_programs.MIXED_SEQUENCE_BRANCH_CFF, JsStateMachineUnflattening),
        )

    @opportunity
    def test_generator_cff_branch_on_a_member_never_written_takes_the_else_arm(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  console.log("other");
                  console.log("end");
                  return "result";
                }
                """
            ),
            self._deobfuscate(cff_programs.MIXED_SEQUENCE_BRANCH_CFF),
        )

    @requires_node
    def test_generator_cff_mixed_sequence_branch_behaviour_preserved(self):
        source = cff_programs.MIXED_SEQUENCE_BRANCH_CFF
        invoke = '\nconsole.log(JSON.stringify(wrapper()));'
        self.assertEqual(
            behavior(source + invoke),
            behavior(self._deobfuscate(source) + invoke),
        )

    def test_generator_cff_free_names_stay_bare(self):
        result = self._run_transformer(cff_programs.FREE_NAMES_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              x = 1;
              return x + y;
            }
            """
        ))

    def test_generator_cff_labeled_continue_preserved(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper() {
                  LBL: for (var i = 0; i < 3; i++) {
                    if (i === 1) {
                      continue LBL;
                    }
                  }
                  return i;
                }
                """
            ),
            self._deobfuscate(cff_programs.LABELED_CONTINUE_CFF),
        )

    def test_generator_cff_free_forms_stay_free(self):
        result = self._run_transformer(cff_programs.FREE_FORMS_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              freeCall();
              freeObj.method();
              freeVar = 5;
              return freeVal;
            }
            """
        ))

    def test_generator_cff_namespace_local_deep_write_recovered(self):
        result = self._run_transformer(cff_programs.NAMESPACE_LOCAL_DEEP_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              var NS = {};
              NS.local = 7;
              return NS.local + 1;
            }
            """
        ))

    def test_generator_cff_namespace_local_bare_write_recovered(self):
        result = self._run_transformer(cff_programs.NAMESPACE_LOCAL_BARE_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              var NS = {};
              NS.member = 7;
              return NS.member + 1;
            }
            """
        ))

    def test_generator_cff_namespace_local_destructuring_recovered(self):
        result = self._run_transformer(cff_programs.NAMESPACE_LOCAL_DESTRUCTURING_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              var NS = {};
              [NS.p, NS.q] = [3, 4];
              return NS.p + NS.q;
            }
            """
        ))

    def test_generator_cff_sibling_namespace_home_canonical(self):
        result = self._run_transformer(cff_programs.SIBLING_NAMESPACE_HOME_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var NS = {};
              NS.make = function(...rest) {
                var Sub = {};
                Sub.slot = rest;
                return Sub.slot[0];
              };
              return NS.make;
            }
            """
        ))

    def test_generator_cff_member_written_under_two_namespaces_is_left_alone_or_read_from_the_redirect_target(self):
        self.assertIn(
            self._deobfuscate(cff_programs.AMBIGUOUS_NAMESPACE_HOME_CFF),
            (
                inspect.cleandoc(
                    """
                    function outer() {
                      function* gen(a, b, scope = { NS: {} }, args) {
                        while (a + b !== 100) {
                          with (scope.RV || scope) {
                            switch (a + b) {
                              case 10:
                                scope.Alt = {};
                                scope.NS.v = 11;
                                scope.Alt.v = 22;
                                scope.RV = scope.Alt;
                                a = 40;
                                b = 0;
                                break;
                              case 40:
                                done = true;
                                return v;
                            }
                          }
                        }
                      }
                      var done;
                      var result = gen(5, 5).next().value;
                      if (done) {
                        return result;
                      }
                    }
                    """
                ),
                inspect.cleandoc(
                    """
                    function outer() {
                      return 22;
                    }
                    """
                ),
            ),
        )

    @opportunity
    def test_generator_cff_member_written_under_two_namespaces_is_read_from_the_redirect_target(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  return 22;
                }
                """
            ),
            self._deobfuscate(cff_programs.AMBIGUOUS_NAMESPACE_HOME_CFF),
        )

    def test_generator_cff_catch_param_does_not_leak_qualification(self):
        result = self._run_transformer(cff_programs.CATCH_PARAM_QUALIFY_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var NS = {};
              NS.x = 5;
              try {
                throw 9;
              } catch (x) {
                NS.x = x;
              }
              return NS.x + 1;
            }
            """
        ))

    def test_generator_cff_arrow_param_not_qualified(self):
        result = self._run_transformer(cff_programs.ARROW_PARAM_QUALIFY_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var NS = {};
              NS.x = 100;
              return (x => x + 1)(5);
            }
            """
        ))

    def test_generator_cff_object_shorthand_qualified(self):
        result = self._run_transformer(cff_programs.OBJECT_SHORTHAND_QUALIFY_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var NS = {};
              NS.x = 7;
              return { x: NS.x };
            }
            """
        ))

    def test_generator_cff_compound_assignment_home(self):
        result = self._run_transformer(cff_programs.COMPOUND_ASSIGNMENT_HOME_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer(seed) {
              var NS = {};
              NS.c ||= 3;
              return NS.c + 1;
            }
            """
        ))

    def test_generator_cff_plain_param_wrapper_preserved(self):
        result = self._run_transformer(cff_programs.PLAIN_PARAM_WRAPPER_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var w = function(args_1) {
                return args_1[0] + args_1[1];
              };
              return w;
            }
            """
        ))

    def test_generator_cff_wrapper_rest_free_reference(self):
        result = self._run_transformer(cff_programs.WRAPPER_REST_FREE_REFERENCE_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            var sink;
            function outer() {
              var w = function(...args_1) {
                sink = data;
                return args_1[0];
              };
              return w;
            }
            var data = 999;
            """
        ))

    def test_generator_cff_wrapper_shorthand_arg_rebound(self):
        result = self._run_transformer(cff_programs.WRAPPER_SHORTHAND_ARG_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var w = function(...rest) {
                return { args: rest };
              };
              return w;
            }
            """
        ))

    def test_generator_cff_state_value_reaches_only_the_slots_that_read_the_name(self):
        result = self._run_transformer(
            cff_programs.STATE_NAME_IN_PROPERTY_SLOTS_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var o = { i: 1 };
              return [o.i, 40, { i: 40 }.i, { i: 2 }.i];
            }
            """
        ))

    def test_generator_cff_per_call_namespace_is_a_local_of_the_wrapper(self):
        result = self._run_transformer(cff_programs.PER_CALL_NAMESPACE_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var NS = {};
              NS.keep = function(p_1, q_1) {
                var Loc = {};
                Loc.p = p_1;
                Loc.q = q_1;
                return function() {
                  return Loc.p + Loc.q;
                };
              };
              return NS.keep;
            }
            """
        ))

    def test_generator_cff_per_call_scope_variable_is_a_local_of_the_wrapper(self):
        result = self._run_transformer(cff_programs.PER_CALL_SCOPE_VARIABLE_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var hold = function(...rest) {
                var t;
                t = rest[0];
                return function() {
                  return t;
                };
              };
              return hold;
            }
            """
        ))

    def test_generator_cff_argument_store_with_a_rest_slot_becomes_a_rest_parameter(self):
        result = self._run_transformer(
            cff_programs.ARGUMENT_STORE_WITH_REST_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var NS = {};
              NS.count = function(first_1, ...others_1) {
                var Loc = {};
                Loc.first = first_1;
                Loc.others = others_1;
                return Loc.first + ":" + Loc.others.length;
              };
              return NS.count;
            }
            """
        ))

    def test_generator_cff_default_reading_the_element_before_it_reads_that_parameter(self):
        result = self._run_transformer(
            cff_programs.ARGUMENT_STORE_WITH_A_DEFAULT_READING_THE_ELEMENT_BEFORE_IT_CFF,
            JsStateMachineUnflattening,
        )
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer(n) {
              var F = {};
              F.helper = function(x_1, y_1 = x_1) {
                var L = {};
                L.x = x_1;
                L.y = y_1;
                return L.x + L.y;
              };
              F.result = F.helper(n) + F.helper(n, 1);
              return F.result;
            }
            console.log(outer(3));
            """
        ))

    def test_generator_cff_argument_stored_to_a_variable_a_nested_wrapper_hands_on_is_recovered(self):
        result = self._run_transformer(
            cff_programs.ARGUMENT_STORED_TO_A_VARIABLE_A_NESTED_WRAPPER_HANDS_ON_CFF,
            JsStateMachineUnflattening,
        )
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var hold = function(p_1) {
                var p;
                p = p_1;
                return function(...rest) {
                  return p;
                };
              };
              return hold;
            }
            """
        ))

    def test_generator_cff_nested_argument_pattern_becomes_a_nested_parameter(self):
        result = self._run_transformer(cff_programs.NESTED_ARGUMENT_PATTERN_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer(n) {
              var F = {};
              F.helper = function([x_1, y_1 = false], o_1) {
                var L = {};
                L.x = x_1;
                L.y = y_1;
                L.o = o_1;
                return L.o + L.x + L.y;
              };
              F.result = F.helper([n], 'x') + F.helper([n, 1], 'y');
              return F.result;
            }
            console.log(outer(3));
            """
        ))

    def test_generator_cff_default_reading_a_slot_of_a_nested_pattern_reads_its_parameter(self):
        result = self._run_transformer(
            cff_programs.NESTED_ARGUMENT_PATTERN_WITH_A_REST_AND_A_DEFAULT_READING_INTO_IT_CFF,
            JsStateMachineUnflattening,
        )
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer(n) {
              var F = {};
              F.helper = function([x_1, ...r_1], o_1 = x_1) {
                var L = {};
                L.x = x_1;
                L.r = r_1;
                L.o = o_1;
                return L.o + L.x + L.r.length;
              };
              F.result = F.helper([n, 2, 1]) + ':' + F.helper([n], 'o');
              return F.result;
            }
            console.log(outer(3));
            """
        ))

    def test_generator_cff_nested_argument_pattern_after_another_statement_stays_a_store(self):
        result = self._run_transformer(
            cff_programs.NESTED_ARGUMENT_PATTERN_AFTER_ANOTHER_STATEMENT_CFF,
            JsStateMachineUnflattening,
        )
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer(n) {
              var F = {};
              F.helper = function(...rest) {
                var L = {};
                console.log('before');
                [[L.x], L.o] = rest;
                return L.o + L.x;
              };
              F.result = F.helper([n], 'x');
              return F.result;
            }
            console.log(outer(3));
            """
        ))

    @opportunity
    def test_generator_cff_nested_argument_pattern_after_a_store_to_the_namespace_becomes_a_parameter(self):
        result = self._run_transformer(
            cff_programs.NESTED_ARGUMENT_PATTERN_AFTER_A_STORE_TO_THE_NAMESPACE_CFF,
            JsStateMachineUnflattening,
        )
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer(n) {
              var F = {};
              F.helper = function([x_1], o_1) {
                var L = {};
                L.k = 1;
                L.x = x_1;
                L.o = o_1;
                return L.o + L.x + L.k;
              };
              F.result = F.helper([n], 'x');
              return F.result;
            }
            console.log(outer(3));
            """
        ))

    def test_generator_cff_scope_members_below_a_rebinding_of_the_scope_name_stay(self):
        result = self._run_transformer(cff_programs.SCOPE_NAME_REBOUND_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer() {
              var fill, list;
              list = [];
              fill = function(scope) {
                scope.push(1);
                return scope.length;
              };
              return fill(list);
            }
            """
        ))

    def test_generator_cff_state_read_by_the_field_of_a_class_is_declined(self):
        source = cff_programs.STATE_READ_BY_THE_FIELD_OF_A_CLASS_CFF
        self._assert_declined(source)

    def test_generator_cff_recovery_declines_what_it_cannot_express(self):
        for source in (
            cff_programs.UNREADABLE_WRAPPER_SCOPE_CFF,
            cff_programs.STATE_READ_BY_A_CLOSURE_CFF,
            cff_programs.MAIN_RUN_WRITES_ITS_ARGUMENTS_CFF,
            cff_programs.ACCESSOR_SCOPE_DEFAULT_CFF,
            cff_programs.NAMESPACE_INITIALIZER_WITH_AN_EFFECT_CFF,
            cff_programs.WRAPPER_HANDING_ON_ANOTHER_ARGUMENT_CFF,
            cff_programs.GUARD_WITH_MORE_TO_DO_CFF,
            cff_programs.UNGUARDED_RETURN_CFF,
            cff_programs.GENERATOR_RETURN_WITHOUT_THE_FLAG_CFF,
            cff_programs.RESULT_READ_AFTER_THE_GUARD_CFF,
            cff_programs.FUNCTION_BETWEEN_GENERATOR_AND_CALL_CFF,
        ):
            with self.subTest(source):
                self._assert_declined(source)

    def test_generator_cff_main_slot_is_declared_beside_a_wrapper_slot_of_its_name(self):
        result = self._run_transformer(
            cff_programs.MAIN_SLOT_NAMED_LIKE_A_WRAPPER_SLOT_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function outer(n) {
              var t;
              t = n;
              var hold = function(...rest) {
                var t;
                t = rest[0];
                return function() {
                  return t;
                };
              };
              return [hold, function() {
                return t;
              }];
            }
            """
        ))

    def test_generator_cff_parameter_default_does_not_see_the_body_it_belongs_to(self):
        result = self._run_transformer(cff_programs.DEFAULT_READING_A_SLOT_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              var v;
              v = 3;
              return function(f = () => v) {
                var scope;
                return f();
              };
            }
            """
        ))

    def test_generator_cff_payload_declaring_the_argument_holder_reads_its_declaration(self):
        result = self._run_transformer(
            cff_programs.PAYLOAD_DECLARING_THE_ARGUMENT_HOLDER_CFF, JsStateMachineUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            function wrapper() {
              var args = [7];
              return args[0];
            }
            """
        ))

    def test_generator_cff_namespace_holding_more_than_data_is_declined(self):
        for source in (cff_programs.NAMESPACE_WITH_A_SETTER_CFF, cff_programs.NAMESPACE_WITH_A_PROTOTYPE_CFF):
            with self.subTest(source):
                self._assert_declined(source)

    def test_generator_cff_case_test_making_false_does_not_match_a_zero(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  return "default";
                }
                """
            ),
            self._run_transformer(
                cff_programs.FALSE_BESIDE_A_ZERO_DISCRIMINANT_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_first_matching_case_in_source_order_runs(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  return "the first match";
                }
                """
            ),
            self._run_transformer(
                cff_programs.PREDICATE_CASE_BEFORE_A_LITERAL_CASE_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_routing_slot_holds_what_its_namespace_literal_gives_it(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  return "the literal value";
                }
                """
            ),
            self._run_transformer(
                cff_programs.ROUTING_SLOT_GIVEN_BY_THE_NAMESPACE_LITERAL_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_routing_slots_stored_by_destructuring_route_and_are_dropped(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  return "routed by p";
                }
                """
            ),
            self._run_transformer(
                cff_programs.ROUTING_SLOTS_STORED_BY_DESTRUCTURING_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_routing_store_stays_for_a_read_under_a_computed_key(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(name) {
                  var NS = {};
                  NS.k = 25;
                  return NS[name];
                }
                """
            ),
            self._run_transformer(
                cff_programs.ROUTING_SLOT_READ_UNDER_A_COMPUTED_KEY_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_routing_the_obfuscator_does_not_write_is_declined(self):
        for source in (
            cff_programs.MATCHED_CASE_THE_RECOVERY_CANNOT_READ_CFF,
            cff_programs.ROUTING_READ_OF_A_NAME_NO_SLOT_HOLDS_YET_CFF,
            cff_programs.CASE_TEST_THE_MACHINE_CANNOT_READ_CFF,
            cff_programs.ROUTING_SLOT_STORED_IN_A_LOOP_CFF,
            cff_programs.ROUTING_CHANGED_AFTER_THE_WRAPPER_RAN_CFF,
            cff_programs.WRAPPER_CALLED_BEFORE_THE_ROUTING_STORE_CFF,
            cff_programs.ROUTING_SLOT_WRITTEN_BARE_UNDER_THE_REDIRECT_CFF,
            cff_programs.ROUTING_SLOT_WRITTEN_BY_A_STORED_FUNCTION_CFF,
            cff_programs.ROUTING_SLOT_WRITTEN_UNDER_A_COMPUTED_KEY_CFF,
            cff_programs.NAMESPACE_REPLACED_BEHIND_THE_ROUTING_STORE_CFF,
            cff_programs.NAMESPACE_REPLACED_AFTER_THE_ROUTING_STORE_CFF,
            cff_programs.NAMESPACE_PROTOTYPE_REPLACED_CFF,
            cff_programs.ROUTING_STORE_THROUGH_AN_INHERITED_SETTER_CFF,
            cff_programs.BLOCK_REACHED_WITH_TWO_STATES_CFF,
            cff_programs.NEGATIVE_ZERO_STATE_CFF,
        ):
            with self.subTest(source):
                self._assert_declined(source)

    def test_generator_cff_write_through_a_rest_parameter_named_like_the_scope_routes(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(key) {
                  var NS = {};
                  NS.fill = function(...scope) {
                    scope[key] = 7;
                    return scope.length;
                  };
                  return NS.fill(1, 2);
                }
                console.log(outer(5));
                """
            ),
            self._run_transformer(
                cff_programs.ROUTING_OBJECT_NAME_A_REST_PARAMETER_REBINDS_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_write_of_a_parameter_named_like_a_routing_slot_routes(self):
        self.assertIn(
            self._run_transformer(
                cff_programs.ROUTING_SLOT_NAME_A_PARAMETER_REBINDS_CFF, JsStateMachineUnflattening
            ),
            (
                inspect.cleandoc(
                    """
                    function outer() {
                      var NS = {};
                      [NS.k] = [25];
                      NS.twice = function(k) {
                        k = k * 2;
                        return k;
                      };
                      return NS.twice(4);
                    }
                    console.log(outer());
                    """
                ),
                inspect.cleandoc(
                    """
                    function outer() {
                      var NS = {};
                      NS.twice = function(k) {
                        k = k * 2;
                        return k;
                      };
                      return NS.twice(4);
                    }
                    console.log(outer());
                    """
                ),
            ),
        )

    @opportunity
    def test_generator_cff_write_of_a_parameter_named_like_a_routing_slot_routes_and_the_slot_is_dropped(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  var NS = {};
                  NS.twice = function(k) {
                    k = k * 2;
                    return k;
                  };
                  return NS.twice(4);
                }
                console.log(outer());
                """
            ),
            self._run_transformer(
                cff_programs.ROUTING_SLOT_NAME_A_PARAMETER_REBINDS_CFF, JsStateMachineUnflattening
            ),
        )

    @wontfix(
        'the namespaces of a machine stand for the scopes of the function it flattened, which no '
        'program can hand to a function as a value; the machine hands them only to itself'
    )
    def test_generator_cff_routing_slot_written_through_a_namespace_handed_to_a_function_stays(self):
        for name in ('NS', 'o'):
            source = inspect.cleandoc(
                F"""
                function outer(key) {{
                  function* gen(a, b, scope = {{NS: {{}}}}, args) {{
                    while (a + b !== 100) {{
                      with (scope.RV || scope) {{
                        switch (a + b) {{
                          case 10:
                            [scope.NS.k] = [25];
                            scope.NS.fill = function ({name}) {{ {name}[key] = 0; }};
                            a = 20, b = 15;
                            break;
                          case scope.NS.k + 10:
                            scope.NS.fill(scope.NS);
                            a = 30, b = 10;
                            break;
                          case scope.NS.k + 40:
                            return done = true, "routed by the slot the function wrote";
                          default:
                            return done = true, "default";
                        }}
                      }}
                    }}
                  }}
                  var done;
                  var result = gen(5, 5)["next"]()["value"];
                  if (done) {{ return result; }}
                }}
                console.log(outer("k"));
                """
            )
            with self.subTest(name):
                self._assert_declined(source)

    @wontfix(
        'the obfuscator moves the whole body of a function into its machine, so no code of that '
        'function outside the machine reads the name of a function a block of the machine declares'
    )
    @requires_node
    def test_generator_cff_block_function_named_like_a_global_read_beside_the_machine_prints_the_same(self):
        source = inspect.cleandoc(
            """
            var h = 'global';
            function outer() {
              function* m(a, b, scope = {}) {
                while (a + b !== 0) {
                  switch (a + b) {
                    case 10:
                      if (a > 0) {
                        function h() { return 'inner'; }
                      }
                      a = 0, b = 0;
                      break;
                  }
                }
              }
              var R = m(5, 5).next().value;
              console.log(typeof h);
            }
            outer();
            """
        )
        recovered = self._run_transformer(source, JsStateMachineUnflattening)
        self.assertEqual(behavior(source), behavior(recovered))

    def test_generator_cff_recovery_declines_a_body_the_obfuscator_does_not_write(self):
        for source in (
            cff_programs.BODY_RUNNING_ON_INTO_THE_NEXT_CASE_CFF,
            cff_programs.BODY_ENDING_IN_A_SWITCH_THAT_RUNS_ON_CFF,
            cff_programs.STATE_READ_BETWEEN_TRANSITION_STORES_CFF,
            cff_programs.STATE_STORED_BEFORE_THE_PAYLOAD_READS_IT_CFF,
            cff_programs.BRANCH_STORING_A_STATE_IT_CANNOT_READ_CFF,
            cff_programs.BRANCH_READING_A_STATE_IT_STORED_CFF,
            cff_programs.CONDITION_STORING_A_STATE_VARIABLE_CFF,
            cff_programs.CLASS_NAMED_LIKE_A_STATE_VARIABLE_CFF,
            cff_programs.BREAK_OUT_OF_A_PAYLOAD_CFF,
            cff_programs.BREAK_ON_ONE_WAY_ONLY_CFF,
            cff_programs.HELPER_DECLARED_BEHIND_THE_RETURN_CFF,
            cff_programs.FUNCTION_DECLARED_BEHIND_THE_TRANSITION_CFF,
            cff_programs.LABELED_FUNCTION_DECLARED_BEHIND_THE_TRANSITION_CFF,
            cff_programs.VAR_DECLARED_IN_A_BODY_NO_RUN_REACHES_CFF,
        ):
            with self.subTest(source):
                self._assert_declined(source)

    def test_generator_cff_bare_name_every_object_inherits_is_declined(self):
        for source in (
            cff_programs.PAYLOAD_NAME_THE_SCOPE_OBJECT_INHERITS_CFF,
            cff_programs.GLOBAL_CALLED_BY_A_NAME_THE_SCOPE_OBJECT_INHERITS_CFF,
        ):
            with self.subTest(source):
                self._assert_declined(source)

    def test_generator_cff_last_body_needs_no_break(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  console.log("first");
                  return "last";
                }
                """
            ),
            self._run_transformer(cff_programs.LAST_BODY_WITHOUT_A_BREAK_CFF, JsStateMachineUnflattening),
        )

    def test_generator_cff_body_that_leaves_the_state_as_it_is_is_declined(self):
        source = inspect.cleandoc(
            """
            function outer() {
              function* gen(a, b, scope = {}, args) {
                while (a + b !== 100) {
                  with (scope) {
                    switch (a + b) {
                      case 10:
                        console.log("again");
                        break;
                      case 20:
                        return done = true, "never";
                    }
                  }
                }
              }
              var done;
              var result = gen(5, 5)["next"]()["value"];
              if (done) { return result; }
            }
            """
        )
        self._assert_declined(source)

    def test_generator_cff_recovery_declines_what_its_new_home_would_change(self):
        for source in (
            cff_programs.FLAG_AND_RESULT_OF_AN_OUTER_FUNCTION_CFF,
            cff_programs.GENERATOR_CALLED_BEFORE_ITS_DECLARATION_CFF,
            cff_programs.RESULT_STORED_ON_AN_OBJECT_CFF,
            cff_programs.RETURNED_CALL_IN_A_BLOCK_CFF,
            cff_programs.CALL_IN_A_LOOP_CFF,
            cff_programs.COPIED_SLOT_CHANGED_BY_THE_CREATOR_CFF,
            cff_programs.HANDED_ON_NAMESPACE_REBOUND_CFF,
            cff_programs.HANDED_ON_NAMESPACE_BOUND_BY_A_PARAMETER_CFF,
            cff_programs.FLAG_RAISED_BY_A_WRAPPER_CFF,
            cff_programs.RECEIVER_AND_ARGUMENTS_OF_THE_GENERATOR_CFF,
            cff_programs.YIELD_IN_A_CASE_CFF,
            cff_programs.SLOT_NAMED_LIKE_A_PARAMETER_CFF,
            cff_programs.SLOT_UNDER_A_STRING_KEY_CFF,
            cff_programs.STRICT_BLOCK_FUNCTION_CFF,
        ):
            with self.subTest(source):
                self._assert_declined(source)

    def test_generator_cff_wrapper_making_itself_again_is_declined_in_time(self):
        source = cff_programs.WRAPPER_MAKING_ITSELF_AGAIN_CFF
        outcome: list[str] = []

        def recover():
            outcome.append(self._run_transformer(source, JsStateMachineUnflattening))

        worker = threading.Thread(target=recover, daemon=True)
        worker.start()
        worker.join(60)
        self.assertEqual(outcome, [self._run_transformers(source)])

    def test_generator_cff_recovery_survives_a_deep_expression_beside_the_call(self):
        chain = ' + '.join(['q'] * 2000)
        source = inspect.cleandoc(
            F"""
            function wrapper(q) {{
              var s = {chain};
              function* gen(a, b, scope = {{}}, args) {{
                while (a + b !== 100) {{
                  with (scope) {{
                    switch (a + b) {{
                      case 10:
                        return done = true, s;
                        break;
                    }}
                  }}
                }}
              }}
              var done;
              var result = gen(5, 5)["next"]()["value"];
              if (done) {{ return result; }}
            }}
            """
        )
        with RecursionDepth(TREE_RECURSION_DEPTH):
            result = self._run_transformer(source, JsStateMachineUnflattening)
        self.assertNotIn('function*', result)

    def test_generator_cff_machine_starting_at_its_end_state_is_left_as_it_is(self):
        source = cff_programs.ENTRY_STATE_AT_THE_END_CFF
        self._assert_declined(source)

    def test_generator_cff_namespace_used_whole_keeps_its_routing_store(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  var NS = {};
                  [NS.k] = [25];
                  return JSON.stringify(NS);
                }
                """
            ),
            self._run_transformer(cff_programs.NAMESPACE_READ_AS_A_WHOLE_CFF, JsStateMachineUnflattening),
        )

    def test_generator_cff_destructuring_into_a_rest_element_stays_whole(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  var NS = {};
                  [NS.p, ...NS.r] = [1, 2];
                  return NS.r;
                }
                """
            ),
            self._run_transformer(
                cff_programs.DESTRUCTURING_INTO_A_REST_ELEMENT_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_state_variables_add_up_the_way_the_switch_adds_them(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  return "the sum rounded at every step";
                }
                """
            ),
            self._run_transformer(cff_programs.FRACTIONAL_STATES_CFF, JsStateMachineUnflattening),
        )

    def test_generator_cff_routing_beside_a_patch_of_another_object_key_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                Object.assign = Object.assign || function(target) {
                  return target;
                };
                function outer() {
                  return "routed by p";
                }
                """
            ),
            self._run_transformer(
                cff_programs.ROUTING_BESIDE_AN_OBJECT_POLYFILL_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_wrapper_made_in_a_wrapper_parameter_reads_the_run_around_it(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  var NS = { q: 9 };
                  NS.w1 = function(x = NS.w2 = function(...r) {
                    return "q is nine";
                  }, ...rest) {
                    return "w1 ran";
                  };
                  return [NS.w1(), NS.w2()];
                }
                """
            ),
            self._run_transformer(
                cff_programs.WRAPPER_MADE_IN_A_WRAPPER_PARAMETER_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_namespace_method_named_proto_holds_data(self):
        self.assertNotIn(
            'function*',
            self._run_transformer(
                cff_programs.NAMESPACE_WITH_A_PROTO_METHOD_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_condition_of_branches_to_one_block_is_still_evaluated(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(list) {
                  list.shift();
                  return list.length;
                }
                """
            ),
            self._run_transformer(
                cff_programs.CONDITION_OF_BRANCHES_TO_ONE_BLOCK_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_name_a_recovered_function_declares_for_itself_does_not_stop_the_next_machine(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function both() {
                  var F;
                  F = function() {
                    var X = 1;
                    return X;
                  };
                  var X;
                  X = 2;
                  return X;
                }
                console.log(both());
                """
            ),
            self._run_transformer(
                cff_programs.RECOVERED_FUNCTION_DECLARING_A_NAME_A_SIBLING_DECLARES_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_condition_of_branches_to_one_block_in_a_loop_runs_each_turn(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(list) {
                  var i;
                  i = 0;
                  while (i < 3) {
                    list.shift();
                    i = i + 1;
                  }
                  return list.length;
                }
                """
            ),
            self._run_transformer(
                cff_programs.CONDITION_OF_BRANCHES_TO_ONE_BLOCK_IN_A_LOOP_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_declined_recovery_leaves_every_node_under_its_parent(self):
        source = inspect.cleandoc(
            """
            function outer() {
              function* gen(a, b, scope = {}, args) {
                while (a + b !== 100) {
                  with (scope) {
                    switch (a + b) {
                      case 10:
                        console.log("head"), a = 20, b = 15;
                        break;
                      case 35:
                        return done = true, function () { return a; };
                    }
                  }
                }
              }
              var done;
              var result = gen(5, 5)["next"]()["value"];
              if (done) { return result; }
            }
            """
        )
        ast = self._parse(source)
        JsStateMachineUnflattening().visit(ast)
        detached = [
            child for node in ast.walk() for child in node.children() if child.parent is not node
        ]
        self.assertIn('function*', JsSynthesizer().convert(ast))
        self.assertEqual([], detached)

    def test_generator_cff_jump_behind_the_transition_never_runs(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  console.log('one');
                  return n + 1;
                }
                """
            ),
            self._run_transformer(cff_programs.JUMP_BEHIND_THE_TRANSITION_CFF, JsStateMachineUnflattening),
        )

    def test_generator_cff_jump_behind_a_two_way_transition_never_runs(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  if (n > 0) {
                    return 'positive';
                  }
                  return 'other';
                }
                """
            ),
            self._run_transformer(
                cff_programs.JUMP_BEHIND_A_TWO_WAY_TRANSITION_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_jump_behind_a_labeled_break_never_runs(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  console.log('one');
                  return n * 2;
                }
                """
            ),
            self._run_transformer(cff_programs.JUMP_BEHIND_A_LABELED_BREAK_CFF, JsStateMachineUnflattening),
        )

    def test_generator_cff_branch_returning_early_runs_on_into_the_code_after_the_if(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  if (n > 0) {
                    if (n > 100) {
                      return 'huge';
                    }
                  }
                  console.log('tail', n);
                  return 'end ' + n;
                }
                """
            ),
            self._run_transformer(
                cff_programs.BRANCH_RETURNING_EARLY_AND_RUNNING_ON_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_if_and_else_that_both_return_are_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  console.log('head');
                  if (n > 0) {
                    return 'yes';
                  }
                  return 'no';
                }
                """
            ),
            self._run_transformer(
                cff_programs.IF_AND_ELSE_THAT_BOTH_RETURN_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_early_return_in_an_if_and_else_that_meet_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n, m) {
                  if (n > 0) {
                    if (m > 0) {
                      return 'early';
                    }
                    console.log('then');
                  } else {
                    console.log('else');
                  }
                  console.log('after');
                  return n + m;
                }
                """
            ),
            self._run_transformer(
                cff_programs.EARLY_RETURN_IN_AN_IF_AND_ELSE_THAT_MEET_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_branch_reaching_the_end_beside_one_that_runs_on_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  if (n > 0) {
                    console.log('then');
                  } else {
                    console.log('else');
                    console.log('after');
                  }
                  console.log('done');
                }
                """
            ),
            self._run_transformer(
                cff_programs.BRANCH_REACHING_THE_END_BESIDE_ONE_THAT_RUNS_ON_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_branch_bypassing_the_first_place_both_reach_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n, m) {
                  if (n > 0) {
                    if (m > 0) {
                      console.log('meet');
                    }
                  } else {
                    console.log('else');
                    console.log('meet');
                  }
                  return 'last';
                }
                """
            ),
            self._run_transformer(
                cff_programs.BRANCH_BYPASSING_THE_FIRST_PLACE_BOTH_REACH_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_return_through_a_block_the_other_branch_reaches_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n, m) {
                  if (n > 0) {
                    console.log('T');
                    return 'K ' + n;
                  }
                  console.log('F');
                  if (m > 0) {
                    return 'K ' + n;
                  }
                  console.log('H');
                }
                """
            ),
            self._run_transformer(
                cff_programs.RETURN_THROUGH_A_BLOCK_THE_OTHER_BRANCH_REACHES_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_return_behind_the_first_place_both_reach_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n, m, k) {
                  if (n > 0) {
                    if (m > 0) {
                      console.log('meet');
                    } else {
                      if (k > 0) {
                        console.log('K');
                        if (k > 5) {
                          return 'sixty';
                        }
                        return 'seventy';
                      }
                      return 'eighty';
                    }
                    console.log('K');
                    if (k > 5) {
                      return 'sixty';
                    }
                    return 'seventy';
                  }
                  console.log('F');
                  console.log('meet');
                  console.log('K');
                  if (k > 5) {
                    return 'sixty';
                  }
                  return 'seventy';
                }
                """
            ),
            self._run_transformer(
                cff_programs.RETURN_BEHIND_THE_FIRST_PLACE_BOTH_REACH_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_loop_left_by_a_break_from_its_body_keeps_the_break(self):
        self.assertIn(
            self._run_transformer(
                cff_programs.LOOP_LEFT_BY_A_BREAK_FROM_ITS_BODY_CFF, JsStateMachineUnflattening
            ),
            (
                inspect.cleandoc(
                    """
                    function wrapper(n, stop) {
                      var i;
                      i = 0;
                      while (true) {
                        if (!(i < n)) {
                          break;
                        }
                        if (i === stop) {
                          break;
                        }
                        console.log(i);
                        i = i + 1;
                      }
                      return i;
                    }
                    """
                ),
                inspect.cleandoc(
                    """
                    function wrapper(n, stop) {
                      var i;
                      i = 0;
                      while (i < n) {
                        if (i === stop) {
                          break;
                        }
                        console.log(i);
                        i = i + 1;
                      }
                      return i;
                    }
                    """
                ),
            ),
        )

    @opportunity
    def test_generator_cff_loop_left_by_a_break_from_its_body_tests_its_condition_and_keeps_the_break(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper(n, stop) {
                  var i;
                  i = 0;
                  while (i < n) {
                    if (i === stop) {
                      break;
                    }
                    console.log(i);
                    i = i + 1;
                  }
                  return i;
                }
                """
            ),
            self._run_transformer(
                cff_programs.LOOP_LEFT_BY_A_BREAK_FROM_ITS_BODY_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_loop_without_a_test_left_from_its_body_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function wrapper(n, stop) {
                  var i;
                  i = 0;
                  while (true) {
                    console.log(i);
                    if (i === stop) {
                      break;
                    }
                    i = i + 1;
                  }
                  console.log('after', i);
                  return i;
                }
                """
            ),
            self._run_transformer(
                cff_programs.LOOP_WITHOUT_A_TEST_LEFT_FROM_ITS_BODY_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_branches_parting_and_meeting_again_are_written_with_copies(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(x) {
                  var out = [];
                  out.push(101);
                  if (x[0]) {
                    out.push(102);
                    if (x[1]) {
                      out.push(104);
                    }
                  } else {
                    out.push(103);
                    if (x[2]) {
                      out.push(104);
                    }
                  }
                  out.push(201);
                  if (x[4]) {
                    out.push(202);
                    if (x[5]) {
                      out.push(204);
                    }
                  } else {
                    out.push(203);
                    if (x[6]) {
                      out.push(204);
                    }
                  }
                  return out;
                  return out;
                }
                """
            ),
            self._run_transformer(
                cff_programs.BRANCHES_PARTING_AND_MEETING_AGAIN_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_ladder_of_three_levels_is_written_with_copies(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(x) {
                  var out = [];
                  out.push(101);
                  if (x[0]) {
                    out.push(201);
                    if (x[2]) {
                      out.push(301);
                      if (x[4]) {
                        out.push(0);
                      } else {
                        out.push(0);
                      }
                    } else {
                      out.push(302);
                      if (x[5]) {
                        out.push(0);
                      } else {
                        out.push(0);
                      }
                    }
                  } else {
                    out.push(202);
                    if (x[3]) {
                      out.push(301);
                      if (x[4]) {
                        out.push(0);
                      } else {
                        out.push(0);
                      }
                    } else {
                      out.push(302);
                      if (x[5]) {
                        out.push(0);
                      } else {
                        out.push(0);
                      }
                    }
                  }
                  return out;
                }
                """
            ),
            self._run_transformer(cff_programs.LADDER_OF_THREE_LEVELS_CFF, JsStateMachineUnflattening),
        )

    def test_generator_cff_ladder_of_blocks_that_only_leave_is_written_with_copies(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(x) {
                  var out = [];
                  out.push(101);
                  if (x[0]) {
                    out.push(201);
                    if (x[2]) {
                      out.push(301);
                      if (x[4]) {
                        return out;
                      }
                      return out;
                    }
                    out.push(302);
                    if (x[5]) {
                      return out;
                    }
                    return out;
                  }
                  out.push(202);
                  if (x[3]) {
                    out.push(301);
                    if (x[4]) {
                      return out;
                    }
                    return out;
                  }
                  out.push(302);
                  if (x[5]) {
                    return out;
                  }
                  return out;
                  return out;
                }
                """
            ),
            self._run_transformer(
                cff_programs.LADDER_OF_BLOCKS_THAT_ONLY_LEAVE_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_ladder_with_a_loop_ahead_of_every_block_copies_the_loops(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(x, k) {
                  var out = [];
                  while (true) {
                    out.push(151);
                    if (!(k[101]-- > 0)) {
                      break;
                    }
                  }
                  out.push(101);
                  if (x[0]) {
                    while (true) {
                      out.push(251);
                      if (!(k[201]-- > 0)) {
                        break;
                      }
                    }
                    out.push(201);
                    if (x[2]) {
                      while (true) {
                        out.push(351);
                        if (!(k[301]-- > 0)) {
                          break;
                        }
                      }
                      out.push(301);
                      if (x[4]) {
                        return out;
                      }
                      return out;
                    }
                    while (true) {
                      out.push(352);
                      if (!(k[302]-- > 0)) {
                        break;
                      }
                    }
                    out.push(302);
                    if (x[5]) {
                      return out;
                    }
                    return out;
                  }
                  while (true) {
                    out.push(252);
                    if (!(k[202]-- > 0)) {
                      break;
                    }
                  }
                  out.push(202);
                  if (x[3]) {
                    while (true) {
                      out.push(351);
                      if (!(k[301]-- > 0)) {
                        break;
                      }
                    }
                    out.push(301);
                    if (x[4]) {
                      return out;
                    }
                    return out;
                  }
                  while (true) {
                    out.push(352);
                    if (!(k[302]-- > 0)) {
                      break;
                    }
                  }
                  out.push(302);
                  if (x[5]) {
                    return out;
                  }
                  return out;
                  return out;
                }
                """
            ),
            self._run_transformer(
                cff_programs.LADDER_WITH_A_LOOP_AHEAD_OF_EVERY_BLOCK_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_structure_the_recovery_cannot_write_is_declined(self):
        for source in (
            cff_programs.LOOP_LEFT_TO_TWO_BLOCKS_CFF,
            cff_programs.LADDER_OF_FOUR_LEVELS_CFF,
        ):
            with self.subTest(source):
                self._assert_declined(source)

    def test_generator_cff_recovered_code_holds_every_node_in_one_place(self):
        for source in (
            cff_programs.BRANCH_RETURNING_EARLY_AND_RUNNING_ON_CFF,
            cff_programs.EARLY_RETURN_IN_AN_IF_AND_ELSE_THAT_MEET_CFF,
            cff_programs.BRANCH_BYPASSING_THE_FIRST_PLACE_BOTH_REACH_CFF,
            cff_programs.RETURN_THROUGH_A_BLOCK_THE_OTHER_BRANCH_REACHES_CFF,
            cff_programs.RETURN_BEHIND_THE_FIRST_PLACE_BOTH_REACH_CFF,
            cff_programs.BRANCHES_PARTING_AND_MEETING_AGAIN_CFF,
            cff_programs.LADDER_OF_THREE_LEVELS_CFF,
            cff_programs.LADDER_OF_BLOCKS_THAT_ONLY_LEAVE_CFF,
            cff_programs.LADDER_WITH_A_LOOP_AHEAD_OF_EVERY_BLOCK_CFF,
        ):
            with self.subTest(source):
                ast = self._parse(source)
                JsStateMachineUnflattening().visit(ast)
                held = [(node, child) for node in ast.walk() for child in node.children()]
                self.assertNotIn('function*', JsSynthesizer().convert(ast))
                self.assertEqual(len(held), len({id(child) for _, child in held}))
                self.assertEqual([], [child for node, child in held if child.parent is not node])

    def test_generator_cff_machine_of_nearly_a_thousand_early_returns_is_recovered(self):
        cases = []
        for index in range(990):
            state, early = 10 * (index + 1), 100000 + index
            after = 10 * (index + 2) if index < 989 else 0
            cases.append(
                F'case {state}: if (x > {index}) {{ a = {early}, b = 0; break; }}'
                F' else {{ a = {after}, b = 0; break; }}'
            )
            cases.append(F'case {early}: return done = true, {index};')
        source = self._machine(cases, 10)
        with RecursionDepth(TREE_RECURSION_DEPTH):
            result = self._run_transformer(source, JsStateMachineUnflattening)
        self.assertNotIn('function*', result)

    def test_generator_cff_ladder_of_twenty_levels_is_declined_in_time(self):
        cases = []
        for level in range(1, 21):
            for side in (1, 2):
                state = 100 * level + side
                cases.append(
                    F'case {state}: out.push({state}); if (x[{2 * level + side}])'
                    F' {{ a = {100 * level + 101}, b = 0; break; }}'
                    F' else {{ a = {100 * level + 102}, b = 0; break; }}'
                )
        cases.append('case 2101: return done = true, out;')
        cases.append('case 2102: return done = true, out;')
        result = deobfuscate_within(self._machine(cases, 101), 60)
        self.assertIsNotNone(result)
        self.assertIn('function*', result or '')

    @staticmethod
    def _machine(cases: list[str], start: int) -> str:
        machine = inspect.cleandoc(
            """
            function outer(x) {
              var out = [];
              function* gen(a, b, scope = {}) {
                while (a + b !== 0) { with (scope) { switch (a + b) {
            CASES
                } } }
              }
              var done;
              var result = gen(START, 0)["next"]()["value"];
              if (done) { return result; }
            }
            """
        )
        return machine.replace('CASES', '\n'.join(cases)).replace('START', str(start))

    def test_generator_cff_end_of_the_machine_in_a_branch_of_a_loop_leaves_the_loop(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(x, k) {
                  var out = [];
                  out.push('pre');
                  while (true) {
                    out.push('H');
                    if (x.shift()) {
                      out.push('T');
                      if (k.shift()) {
                        break;
                      }
                    } else {
                      out.push('F');
                    }
                  }
                  return out;
                }
                """
            ),
            self._run_transformer(
                cff_programs.END_OF_THE_MACHINE_IN_A_BRANCH_OF_A_LOOP_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_loop_in_a_loop_is_written_once(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  var i, j, out = [];
                  i = 0;
                  while (i < n) {
                    j = 0;
                    while (j < i) {
                      out.push(i + ':' + j);
                      j++;
                    }
                    i++;
                  }
                  out.push('done');
                  return out;
                }
                """
            ),
            self._run_transformer(cff_programs.LOOP_IN_A_LOOP_CFF, JsStateMachineUnflattening),
        )

    def test_generator_cff_wrapper_made_in_a_block_placed_twice_is_declined(self):
        source = cff_programs.WRAPPER_MADE_IN_A_BLOCK_PLACED_TWICE_CFF
        self._assert_declined(source)

    def test_generator_cff_return_in_a_loop_of_the_payload_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(items) {
                  for (const item of items) {
                    if (item > 5) {
                      return item;
                    }
                  }
                  return -1;
                }
                """
            ),
            self._run_transformer(
                cff_programs.RETURN_IN_A_LOOP_OF_THE_PAYLOAD_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_return_in_a_try_with_a_finally_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  try {
                    if (n > 0) {
                      return 'early';
                    }
                  } finally {
                    console.log('finally');
                  }
                  return 'late';
                }
                """
            ),
            self._run_transformer(
                cff_programs.RETURN_IN_A_TRY_WITH_A_FINALLY_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_return_in_a_switch_and_a_labeled_block_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  switch (n) {
                    case 1:
                      return 'one';
                  }
                  block: {
                    if (n === 2) {
                      return 'two';
                    }
                    break block;
                  }
                  return 'many';
                }
                """
            ),
            self._run_transformer(
                cff_programs.RETURN_IN_A_SWITCH_AND_A_LABELED_BLOCK_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_wrapper_returning_without_the_flag_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(n) {
                  var helper;
                  helper = function(x_1) {
                    var L = {};
                    L.x = x_1;
                    return L.x * 10;
                  };
                  return helper(n) + helper(n + 1);
                }
                """
            ),
            self._run_transformer(
                cff_programs.WRAPPER_RETURNING_WITHOUT_THE_FLAG_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_body_ending_in_a_switch_that_returns_leaves_the_machine(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer(k) {
                  console.log('start', k);
                  switch (k) {
                    case 1:
                      return 'one';
                    case 2:
                      return 'two';
                    default:
                      return 'many';
                  }
                }
                """
            ),
            self._run_transformer(
                cff_programs.BODY_ENDING_IN_A_SWITCH_THAT_RETURNS_CFF, JsStateMachineUnflattening
            ),
        )

    def test_generator_cff_return_the_guard_cannot_tell_apart_is_declined(self):
        for source in (
            cff_programs.RETURN_WITHOUT_THE_FLAG_IN_THE_MAIN_RUN_CFF,
            cff_programs.RETURN_STORING_FALSE_TO_THE_FLAG_CFF,
            cff_programs.FLAGGED_RETURN_A_FINALLY_OVERRIDES_CFF,
            cff_programs.FLAGGED_RETURN_WHOSE_VALUE_THROWS_IN_A_TRY_CFF,
            cff_programs.FLAG_DECLARED_BY_A_LET_CFF,
            cff_programs.SLOT_NAMED_LIKE_THE_FLAG_CFF,
            cff_programs.FLAG_NAME_BOUND_IN_A_BLOCK_CFF,
            cff_programs.FLAG_NAME_BOUND_BY_A_LOOP_CFF,
            cff_programs.FLAG_NAME_DECLARED_BY_THE_GENERATOR_CFF,
            cff_programs.FLAGGED_RETURN_IN_A_WITH_OF_THE_PAYLOAD_CFF,
        ):
            with self.subTest(source):
                self._assert_declined(source)


@requires_node
class TestNodePrintsTheSameForEachRecoveredFixture(TestJsDeobfuscator):

    reads_the_normal_form = True

    def _fixtures(self):
        for name, value in vars(cff_programs).items():
            if isinstance(value, str) and 'function*' in value:
                yield name, value

    def _program(self, name: str) -> str:
        return F'{getattr(cff_programs, name)}\n{ENTRY_POINTS[name]}'

    def _programs(self):
        for name, _ in self._fixtures():
            yield name, self._program(name)

    def test_every_fixture_has_an_entry_point(self):
        self.assertEqual({name for name, _ in self._fixtures()}, set(ENTRY_POINTS))

    def test_each_fixture_recovered_alone_prints_what_it_printed(self):
        for name, program in self._programs():
            with self.subTest(name):
                recovered = self._run_transformer(program, JsStateMachineUnflattening)
                self.assertEqual(behavior(program), behavior(recovered))

    def test_each_fixture_deobfuscated_prints_what_it_printed(self):
        for name, program in self._programs():
            with self.subTest(name):
                self.assertEqual(behavior(program), behavior(self._deobfuscate(program)))
