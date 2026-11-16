"""
Generator state machines an obfuscator flattens functions into, each a hand-written program Node
runs with the entry point `ENTRY_POINTS` holds under its name.
"""
from __future__ import annotations

import inspect

FIZZBUZZ_CFF = inspect.cleandoc(
    """
        function fizzbuzz(n) {
          function* ECU0cy7(eFGm4GL, QmFNlk, AT7hsy7, sYhBnK = {
            ["GrHow6O"]: {}
          }) {
            while (eFGm4GL + QmFNlk + AT7hsy7 !== -182) {
              with (sYhBnK["Pia5Vq"] || sYhBnK) {
                switch (eFGm4GL + QmFNlk + AT7hsy7) {
                  case sYhBnK["GrHow6O"]["_TkmcFL"] + -375:
                  case 210:
                  case 17:
                    [sYhBnK["GrHow6O"]["HwIYcaT"], sYhBnK["GrHow6O"]["_TkmcFL"]] = [95, -148];
                    sYhBnK["Pia5Vq"] = sYhBnK["GrHow6O"], eFGm4GL += AT7hsy7 - 200, QmFNlk += AT7hsy7 - -792, AT7hsy7 += QmFNlk - 183;
                    break;
                  case -125:
                  case QmFNlk - 131:
                    [sYhBnK["GrHow6O"]["HwIYcaT"], sYhBnK["GrHow6O"]["_TkmcFL"]] = [99, 225];
                    GrHow6O["QOwuVkJ"] = [];
                    for (GrHow6O["z947WD2"] = 1; GrHow6O["z947WD2"] <= n; GrHow6O["z947WD2"]++) {
                      if (GrHow6O["z947WD2"] % 15 === QmFNlk + -66) {
                        GrHow6O["QOwuVkJ"]["push"]('FizzBuzz');
                      } else {
                        if (GrHow6O["z947WD2"] % (QmFNlk + -63) === 0) {
                          GrHow6O["QOwuVkJ"]["push"]('Fizz');
                        } else {
                          if (GrHow6O["z947WD2"] % (QmFNlk + -61) === eFGm4GL + 46) {
                            GrHow6O["QOwuVkJ"]["push"]('Buzz');
                          } else {
                            GrHow6O["QOwuVkJ"]["push"](GrHow6O["z947WD2"]);
                          }
                        }
                      }
                    }
                    return DL1uIO3 = true, GrHow6O["QOwuVkJ"];
                    eFGm4GL += AT7hsy7 - 326, QmFNlk += AT7hsy7 - -101, AT7hsy7 += QmFNlk - -196;
                    break;
                  case -142:
                  case sYhBnK["GrHow6O"]["_TkmcFL"] + 12:
                    sYhBnK["Pia5Vq"] = sYhBnK["GrHow6O"], eFGm4GL += QmFNlk - 193, QmFNlk += eFGm4GL - 563;
                    break;
                  case 29:
                  case 222:
                    sYhBnK["Pia5Vq"] = sYhBnK["GrHow6O"], eFGm4GL += AT7hsy7 - 205, QmFNlk += AT7hsy7 - -618, AT7hsy7 += QmFNlk - 183;
                    break;
                  default:
                  case -31:
                    [sYhBnK["GrHow6O"]["HwIYcaT"], sYhBnK["GrHow6O"]["_TkmcFL"]] = [142, -215];
                    sYhBnK["Pia5Vq"] = sYhBnK["GrHow6O"], eFGm4GL += AT7hsy7 - 210, QmFNlk += AT7hsy7 - -530, AT7hsy7 += QmFNlk - 445;
                    break;
                  case eFGm4GL - 67:
                    sYhBnK["Pia5Vq"] = sYhBnK["YS6RFB"], eFGm4GL += QmFNlk - 370, QmFNlk += AT7hsy7 - -149, AT7hsy7 += QmFNlk - -79;
                    break;
                }
              }
            }
          }
          var DL1uIO3;
          var WLHepXQ = ECU0cy7(-46, 66, -85)["next"]()["value"];
          if (DL1uIO3) {
            return WLHepXQ;
          }
        }
        console["log"](fizzbuzz(20000));
        """
)

WITH_DISSOLUTION_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    x = globalThis;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, x;
                    break;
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

SHARED_WRAPPER_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case -10:
                    scope.R = {};
                    scope.R.k = -10;
                    a = 20, b = 10;
                    break;
                  case scope.R.k + 40:
                    var wrapper = function(...rest) {
                      return gen(25, 10, scope, rest)["next"]()["value"];
                    };
                    a = 80, b = -30;
                    break;
                  case 50:
                    return x = true, wrapper(1, 2);
                    break;
                  case scope.R.k + 45:
                    return x = true, args[0] + args[1];
                    break;
                }
              }
            }
          }
          var x;
          var result = gen(5, -15)["next"]()["value"];
          if (x) { return result; }
        }
"""
)

GUARDED_PREDICATE_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, c, scope = {}, args) {
            while (a + b + c !== 200) {
              with (scope) {
                switch (a + b + c) {
                  case 10:
                    scope.R = {};
                    scope.R.k = 50;
                    a = 20, b = 30, c = -10;
                    break;
                  case a != 30 && a + 20:
                    var wrapper = function(...rest) {
                      return gen(10, 20, 20, scope, rest)["next"]()["value"];
                    };
                    a = 60, b = 30, c = 10;
                    break;
                  case 100:
                    return x = true, wrapper(1, 2);
                    break;
                  case scope.R.k + 0:
                    return x = true, "resolved";
                    break;
                }
              }
            }
          }
          var x;
          var result = gen(5, 10, -5)["next"]()["value"];
          if (x) { return result; }
        }
"""
)

NESTED_WRAPPER_ARG_REBIND_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.run = function(...a) {
                      return gen(25, 25, scope, a)["next"]()["value"];
                    };
                    return done = true, scope.run;
                    break;
                  case 50:
                    return done = true, function(seed) {
                      var args;
                      args = seed * 2;
                      return args + 1;
                    }(args[0]);
                    break;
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

REDIRECT_VAR_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    y = 42;
                    a = 30, b = 20;
                    break;
                  case 50:
                    return x = true, y;
                    break;
                }
              }
            }
          }
          var x;
          var result = gen(5, 5)["next"]()["value"];
          if (x) { return result; }
        }
"""
)

COMPUTED_REDIRECT_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, c, scope = {NS: {}}, args) {
            while (a + b + c !== 200) {
              with (scope["RV"] || scope) {
                switch (a + b + c) {
                  case 30:
                    scope["RV"] = scope["NS"];
                    a = 40, b = 50, c = 10;
                    break;
                  case 100:
                    data = args;
                    a = 20, b = 30, c = 100;
                    break;
                  case 150:
                    return DR = true, val;
                    break;
                }
              }
            }
          }
          var DR;
          var result = gen(10, 10, 10)["next"]()["value"];
          if (DR) { return result; }
        }
"""
)

LOOPING_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.i = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    if (scope.i < 3) {
                      a = 20, b = 10;
                    } else {
                      a = 50, b = 0;
                    }
                    break;
                  case 30:
                    console.log(scope.i);
                    scope.i = scope.i + 1;
                    a = 20, b = 0;
                    break;
                  case 50:
                    return x = true, "done";
                    break;
                }
              }
            }
          }
          var x;
          var result = gen(5, 5)["next"]()["value"];
          if (x) { return result; }
        }
"""
)

CONTINUE_IN_LOOP_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.i = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    if (scope.i < 5) {
                      a = 30, b = 0;
                    } else {
                      a = 50, b = 0;
                    }
                    break;
                  case 30:
                    if (scope.i % 2 === 0) {
                      scope.i = scope.i + 1;
                      a = 20, b = 0;
                    } else {
                      a = 30, b = 10;
                    }
                    break;
                  case 40:
                    console.log(scope.i);
                    scope.i = scope.i + 1;
                    a = 20, b = 0;
                    break;
                  case 50:
                    return done = true, "result";
                    break;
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

HEADER_PAYLOAD_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.i = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    scope.i = scope.i + 1;
                    if (scope.i < 4) {
                      a = 20, b = 10;
                    } else {
                      a = 50, b = 0;
                    }
                    break;
                  case 30:
                    console.log(scope.i);
                    a = 20, b = 0;
                    break;
                  case 50:
                    return done = true, "result";
                    break;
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

COMPUTED_MEMBER_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope["counter"] = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    scope["counter"] = scope["counter"] + 1;
                    if (scope["counter"] < 3) {
                      a = 20, b = 0;
                    } else {
                      a = 50, b = 0;
                    }
                    break;
                  case 50:
                    console.log(scope["counter"]);
                    return done = true, scope["counter"];
                    break;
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

SEQUENCE_STATE_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.items = [], scope.i = 0, a = 20, b = 0;
                    break;
                  case 20:
                    scope.items.push(scope.i), scope.i = scope.i + 1, a = 30, b = 0;
                    break;
                  case 30:
                    if (scope.i < 4) {
                      a = 20, b = 0;
                    } else {
                      a = 50, b = 0;
                    }
                    break;
                  case 50:
                    console.log(scope.items);
                    return done = true, scope.items;
                    break;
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

NESTED_CONDITIONAL_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.x = 7;
                    a = 20, b = 0;
                    break;
                  case 20:
                    if (scope.x > 5) {
                      a = 30, b = 0;
                    } else {
                      a = 40, b = 0;
                    }
                    break;
                  case 30:
                    if (scope.x > 10) {
                      a = 50, b = 0;
                    } else {
                      a = 60, b = 0;
                    }
                    break;
                  case 40:
                    console.log("alpha");
                    a = 50, b = 0;
                    break;
                  case 50:
                    console.log("beta");
                    return done = true, "end";
                    break;
                  case 60:
                    console.log("gamma");
                    return done = true, "end";
                    break;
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

COMPUTED_ROUTING_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope["count"] = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    scope["count"] = scope["count"] + 1;
                    console.log("tick");
                    if (scope["count"] < 3) {
                      a = 20, b = 0;
                    } else {
                      a = 30, b = 0;
                    }
                    break;
                  case 30:
                    console.log("done");
                    return done = true, scope["count"];
                    break;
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

BOOKKEEPING_LEAK_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.pred = 1;
                    console.log("start");
                    a = 20, b = 0;
                    break;
                  case 20:
                    console.log("end");
                    return done = true, "result";
                    break;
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

SHARED_INTERMEDIATE_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.x = 0;
                    if (scope.x === 0) {
                      a = 20, b = 0;
                    } else {
                      a = 30, b = 0;
                    }
                    break;
                  case 20:
                    console.log("path-a");
                    a = 40, b = 0;
                    break;
                  case 30:
                    console.log("path-b");
                    a = 40, b = 0;
                    break;
                  case 40:
                    console.log("shared");
                    return done = true, "done";
                    break;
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

BARE_SCOPE_CONDITION_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.ready = 1;
                    a = 20, b = 0;
                    break;
                  case 20:
                    if (scope.ready) {
                      console.log("go");
                      a = 50, b = 0;
                    } else {
                      console.log("wait");
                      a = 50, b = 0;
                    }
                    break;
                  case 50:
                    return done = true, "ok";
                    break;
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

MIXED_SEQUENCE_BRANCH_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (scope.x) {
                      console.log("mixed"), a = 40, b = 0;
                    } else {
                      console.log("other"), a = 40, b = 0;
                    }
                    break;
                  case 40:
                    console.log("end");
                    return done = true, "result";
                    break;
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

FREE_NAMES_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    x = 1;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, x + y;
                    break;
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

LABELED_CONTINUE_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    a = 40, b = 0;
                    break;
                  case 40:
                    LBL: for (var i = 0; i < 3; i++) {
                      if (i === 1) continue LBL;
                    }
                    return done = true, i;
                    break;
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

FREE_FORMS_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    freeCall();
                    freeObj.method();
                    freeVar = 5;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, freeVal;
                    break;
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

NAMESPACE_LOCAL_DEEP_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    scope.NS.local = 7;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, local + 1;
                    break;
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

NAMESPACE_LOCAL_BARE_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    NS.member = 7;
                    scope.RV = scope.NS;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, member + 1;
                    break;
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

NAMESPACE_LOCAL_DESTRUCTURING_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    [scope.NS.p, scope.NS.q] = [3, 4];
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, p + q;
                    break;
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

SIBLING_NAMESPACE_HOME_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    NS.make = function(...rest) {
                      return gen(20, 30, {NS: {}, Sub: {}}, rest)["next"]()["value"];
                    };
                    return done = true, NS.make;
                    break;
                  case 50:
                    Sub.slot = args;
                    scope.RV = scope.Sub;
                    a = 70, b = 0;
                    break;
                  case 70:
                    return done = true, slot[0];
                    break;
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

AMBIGUOUS_NAMESPACE_HOME_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.Alt = {};
                    scope.NS.v = 11;
                    scope.Alt.v = 22;
                    scope.RV = scope.Alt;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, v;
                    break;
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

CATCH_PARAM_QUALIFY_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.NS.x = 5;
                    scope.RV = scope.NS;
                    a = 40, b = 0;
                    break;
                  case 40:
                    try {
                      throw 9;
                    } catch (x) {
                      scope.NS.x = x;
                    }
                    return done = true, x + 1;
                    break;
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

ARROW_PARAM_QUALIFY_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.NS.x = 100;
                    scope.RV = scope.NS;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, ((x) => x + 1)(5);
                    break;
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

OBJECT_SHORTHAND_QUALIFY_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.NS.x = 7;
                    scope.RV = scope.NS;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, {x};
                    break;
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

COMPOUND_ASSIGNMENT_HOME_CFF = inspect.cleandoc(
    """
        function outer(seed) {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    scope.NS.c ||= 3;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, c + 1;
                    break;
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

PLAIN_PARAM_WRAPPER_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var w = function(a) {
                      return gen(40, 0, scope, a)["next"]()["value"];
                    };
                    return done = true, w;
                    break;
                  case 40:
                    return done = true, args[0] + args[1];
                    break;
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

WRAPPER_REST_FREE_REFERENCE_CFF = inspect.cleandoc(
    """
        var sink;
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var w = function(...data) {
                      return gen(40, 0, scope, data)["next"]()["value"];
                    };
                    return done = true, w;
                    break;
                  case 40:
                    sink = data;
                    return done = true, args[0];
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        var data = 999;
"""
)

WRAPPER_SHORTHAND_ARG_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var w = function(...rest) {
                      return gen(40, 0, scope, rest)["next"]()["value"];
                    };
                    return done = true, w;
                    break;
                  case 40:
                    return done = true, {args};
                    break;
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

STATE_NAME_IN_PROPERTY_SLOTS_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(i, b, scope = {NS: {}}, args) {
            while (i + b !== 100) {
              with (scope.RV || scope) {
                switch (i + b) {
                  case 10:
                    scope.RV = scope.NS;
                    i = 40, b = 0;
                    break;
                  case 40:
                    var o = { i: 1 };
                    return done = true, [o.i, i, { i }.i, { i: 2 }.i];
                    break;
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

PER_CALL_NAMESPACE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    NS.keep = function(...rest) {
                      return gen(20, 30, {NS: scope.NS, Loc: {}}, rest)["next"]()["value"];
                    };
                    return done = true, NS.keep;
                    break;
                  case 50:
                    [Loc.p, Loc.q] = args;
                    scope.RV = scope.Loc;
                    a = 70, b = 0;
                    break;
                  case 70:
                    return done = true, function () { return p + q; };
                    break;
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

PER_CALL_SCOPE_VARIABLE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var hold = function(...rest) {
                      return gen(20, 30, {}, rest)["next"]()["value"];
                    };
                    return done = true, hold;
                    break;
                  case 50:
                    scope.t = args[0];
                    return done = true, function () { return t; };
                    break;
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

ARGUMENT_STORE_WITH_REST_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    NS.count = function(...rest) {
                      return gen(20, 30, {NS: scope.NS, Loc: {}}, rest)["next"]()["value"];
                    };
                    return done = true, NS.count;
                    break;
                  case 50:
                    [Loc.first, ...Loc.others] = args;
                    scope.RV = scope.Loc;
                    a = 70, b = 0;
                    break;
                  case 70:
                    return done = true, first + ":" + others.length;
                    break;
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

ARGUMENT_STORE_WITH_A_DEFAULT_READING_THE_ELEMENT_BEFORE_IT_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = { F: {} }, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    F.helper = function(...rest) {
                      return gen(40, 10, { F: scope.F, L: {} }, rest)["next"]()["value"];
                    };
                    F.result = F.helper(n) + F.helper(n, 1);
                    a = 20, b = 0;
                    break;
                  case 20:
                    return done = true, F.result;
                  case 50:
                    [L.x, L.y = L.x] = args;
                    a = 60, b = 0;
                    break;
                  case 60:
                    return L.x + L.y;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(outer(3));
        """
)

ARGUMENT_STORED_TO_A_VARIABLE_A_NESTED_WRAPPER_HANDS_ON_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var hold = function (...rest) {
                      return gen(20, 30, {}, rest)["next"]()["value"];
                    };
                    return done = true, hold;
                  case 50:
                    [scope.p] = args;
                    return done = true, function (...rest) {
                      return gen(60, 10, { p: scope.p }, rest)["next"]()["value"];
                    };
                  case 70:
                    return done = true, p;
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

NESTED_ARGUMENT_PATTERN_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = { F: {} }, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    F.helper = function(...rest) {
                      return gen(40, 10, { F: scope.F, L: {} }, rest)["next"]()["value"];
                    };
                    F.result = F.helper([n], 'x') + F.helper([n, 1], 'y');
                    a = 20, b = 0;
                    break;
                  case 20:
                    return done = true, F.result;
                  case 50:
                    [[L.x, L.y = false], L.o] = args;
                    a = 60, b = 0;
                    break;
                  case 60:
                    return L.o + L.x + L.y;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(outer(3));
        """
)

NESTED_ARGUMENT_PATTERN_WITH_A_REST_AND_A_DEFAULT_READING_INTO_IT_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = { F: {} }, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    F.helper = function(...rest) {
                      return gen(40, 10, { F: scope.F, L: {} }, rest)["next"]()["value"];
                    };
                    F.result = F.helper([n, 2, 1]) + ':' + F.helper([n], 'o');
                    a = 20, b = 0;
                    break;
                  case 20:
                    return done = true, F.result;
                  case 50:
                    [[L.x, ...L.r], L.o = L.x] = args;
                    a = 60, b = 0;
                    break;
                  case 60:
                    return L.o + L.x + L.r.length;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(outer(3));
        """
)

NESTED_ARGUMENT_PATTERN_AFTER_ANOTHER_STATEMENT_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = { F: {} }, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    F.helper = function(...rest) {
                      return gen(40, 10, { F: scope.F, L: {} }, rest)["next"]()["value"];
                    };
                    F.result = F.helper([n], 'x');
                    a = 20, b = 0;
                    break;
                  case 20:
                    return done = true, F.result;
                  case 50:
                    console.log('before');
                    [[L.x], L.o] = args;
                    a = 60, b = 0;
                    break;
                  case 60:
                    return L.o + L.x;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(outer(3));
        """
)

NESTED_ARGUMENT_PATTERN_AFTER_A_STORE_TO_THE_NAMESPACE_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = { F: {} }, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    F.helper = function(...rest) {
                      return gen(40, 10, { F: scope.F, L: {} }, rest)["next"]()["value"];
                    };
                    F.result = F.helper([n], 'x');
                    a = 20, b = 0;
                    break;
                  case 20:
                    return done = true, F.result;
                  case 50:
                    L.k = 1;
                    [[L.x], L.o] = args;
                    a = 60, b = 0;
                    break;
                  case 60:
                    return L.o + L.x + L.k;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(outer(3));
        """
)

SCOPE_NAME_REBOUND_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.list = [];
                    scope.fill = function (scope) {
                      scope.push(1);
                      return scope.length;
                    };
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, fill(list);
                    break;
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

UNREADABLE_WRAPPER_SCOPE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var w = function(...rest) {
                      return gen(40, 0, make(), rest)["next"]()["value"];
                    };
                    return done = true, w;
                    break;
                  case 40:
                    return done = true, args[0] + typeof k;
                    break;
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

STATE_READ_BY_A_CLOSURE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.peek = function () { return a; };
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, peek();
                    break;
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

STATE_READ_BY_THE_FIELD_OF_A_CLASS_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.Box = class { v = a; };
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, new Box().v;
                    break;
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

MAIN_RUN_WRITES_ITS_ARGUMENTS_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    args = [7];
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, args[0];
                    break;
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

ACCESSOR_SCOPE_DEFAULT_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {get NS() { return {}; }}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    NS.x = 1;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, NS.x;
                    break;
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

NAMESPACE_INITIALIZER_WITH_AN_EFFECT_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var w = function(...rest) {
                      return gen(40, 0, {Loc: {a: note()}}, rest)["next"]()["value"];
                    };
                    return done = true, w;
                    break;
                  case 40:
                    return done = true, args[0];
                    break;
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

WRAPPER_HANDING_ON_ANOTHER_ARGUMENT_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var w = function(...rest) {
                      return gen(40, 0, scope, [9])["next"]()["value"];
                    };
                    return done = true, w;
                    break;
                  case 40:
                    return done = true, args[0];
                    break;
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

GUARD_WITH_MORE_TO_DO_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    return done = true, 1;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { console.log("guard"); return result; }
          return 2;
        }
        """
)

UNGUARDED_RETURN_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    return done = true, 1;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          console.log("after", result);
          return 2;
        }
        """
)

GENERATOR_RETURN_WITHOUT_THE_FLAG_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    return 1;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 2;
        }
        """
)

RESULT_READ_AFTER_THE_GUARD_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log("ran");
                    a = 90, b = 10;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return result === undefined ? "none" : result;
        }
        """
)

FUNCTION_BETWEEN_GENERATOR_AND_CALL_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    return done = true, helper();
                    break;
                }
              }
            }
          }
          function helper() { return 3; }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        """
)

MAIN_SLOT_NAMED_LIKE_A_WRAPPER_SLOT_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.t = n;
                    var hold = function(...rest) {
                      return gen(20, 30, {}, rest)["next"]()["value"];
                    };
                    return done = true, [hold, function () { return t; }];
                    break;
                  case 50:
                    scope.t = args[0];
                    return done = true, function () { return t; };
                    break;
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

DEFAULT_READING_A_SLOT_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              switch (a + b) {
                case 10:
                  scope.v = 3;
                  a = 40, b = 0;
                  break;
                case 40:
                  return done = true, function (f = () => scope.v) { var scope; return f(); };
                  break;
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        """
)

VAR_IN_A_BLOCK_WITH_A_LET_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    scope.NS.local = 7;
                    a = 40, b = 0;
                    break;
                  case 40:
                    { let t = 0; var local = 3; }
                    return done = true, local + 1;
                    break;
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

BLOCK_FUNCTION_WITH_A_HOME_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    NS.f = 0;
                    NS.r = 0;
                    scope.RV = scope.NS;
                    a = 40, b = 0;
                    break;
                  case 40:
                    if (a > 0) {
                      function f() { return "fn"; }
                      r = f();
                    }
                    return done = true, r;
                    break;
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

FUNCTION_DECLARATION_WITH_A_HOME_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    scope.NS.member = 7;
                    function member() { return 1; }
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, typeof member;
                    break;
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

PAYLOAD_DECLARING_THE_ARGUMENT_HOLDER_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var args = [7];
                    return done = true, args[0];
                    break;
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

FLAG_AND_RESULT_OF_AN_OUTER_FUNCTION_CFF = inspect.cleandoc(
    """
        function outer() {
          var result, done;
          function inner() {
            function* gen(a, b, scope = {}, args) {
              while (a + b !== 100) {
                with (scope) {
                  switch (a + b) {
                    case 10:
                      return done = true, 5;
                      break;
                  }
                }
              }
            }
            done = void 0;
            result = gen(5, 5)["next"]()["value"];
            if (done) { return result; }
          }
          inner();
          return [result, done];
        }
        """
)

GENERATOR_CALLED_BEFORE_ITS_DECLARATION_CFF = inspect.cleandoc(
    """
        function wrapper() {
          var other = function () { return gen(40, 0)["next"]()["value"]; };
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    return done = true, other;
                    break;
                  case 40:
                    return done = true, 7;
                    break;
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

RESULT_STORED_ON_AN_OBJECT_CFF = inspect.cleandoc(
    """
        function wrapper(box) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    return done = true, 42;
                    break;
                }
              }
            }
          }
          var done;
          box.result = gen(5, 5)["next"]()["value"];
        }
        """
)

RETURNED_CALL_IN_A_BLOCK_CFF = inspect.cleandoc(
    """
        function wrapper(c) {
          if (c) {
            function* gen(a, b, scope = {}, args) {
              while (a + b !== 100) {
                with (scope) {
                  switch (a + b) {
                    case 10:
                      console.log("ran");
                      a = 90, b = 10;
                      break;
                  }
                }
              }
            }
            return gen(5, 5)["next"]()["value"];
          }
          return "after";
        }
        """
)

CALL_IN_A_LOOP_CFF = inspect.cleandoc(
    """
        function wrapper() {
          var seen = [];
          for (var i = 0; i < 3; i++) {
            function* gen(a, b, scope = {}, args) {
              while (a + b !== 100) {
                with (scope) {
                  switch (a + b) {
                    case 10:
                      scope.t = (scope.t || 0) + 1;
                      seen.push(scope.t);
                      a = 90, b = 10;
                      break;
                  }
                }
              }
            }
            gen(5, 5)["next"]()["value"];
          }
          return seen.join(",");
        }
        """
)

WRAPPER_MAKING_ITSELF_AGAIN_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.w = function(...r) { return gen(20, 30, scope, r)["next"]()["value"]; };
                    return done = true, scope.w;
                    break;
                  case 50:
                    scope.w = function(...r) { return gen(20, 30, scope, r)["next"]()["value"]; };
                    return done = true, 1;
                    break;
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

COPIED_SLOT_CHANGED_BY_THE_CREATOR_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.t = 1;
                    scope.w = function(...rest) {
                      return gen(20, 30, {t: scope.t}, rest)["next"]()["value"];
                    };
                    scope.f = w();
                    scope.t = 2;
                    return done = true, f;
                    break;
                  case 50:
                    return done = true, function () { return t; };
                    break;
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

HANDED_ON_NAMESPACE_REBOUND_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    NS.keep = function(...rest) {
                      return gen(20, 30, {NS: scope.NS, Loc: {}}, rest)["next"]()["value"];
                    };
                    return done = true, [NS.keep, function () { return typeof NS; }];
                    break;
                  case 50:
                    NS = 5;
                    return done = true, 1;
                    break;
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

ARGUMENT_STORE_IN_A_LOOP_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    NS.count = function(...rest) {
                      return gen(20, 30, {NS: scope.NS, Loc: {}}, rest)["next"]()["value"];
                    };
                    return done = true, NS.count;
                    break;
                  case 50:
                    Loc.n = 0;
                    a = 55, b = 0;
                    break;
                  case 55:
                    [Loc.first, ...Loc.others] = args;
                    a = 60, b = 0;
                    break;
                  case 60:
                    Loc.others.push(0);
                    Loc.n = Loc.n + 1;
                    if (Loc.n < 3) {
                      a = 55, b = 0;
                    } else {
                      a = 70, b = 0;
                    }
                    break;
                  case 70:
                    return done = true, Loc.first + ":" + Loc.others.length;
                    break;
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

FLAG_RAISED_BY_A_WRAPPER_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.w = function(...rest) {
                      return gen(40, 0, {}, rest)["next"]()["value"];
                    };
                    scope.v = w();
                    a = 90, b = 10;
                    break;
                  case 40:
                    return done = true, 42;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return "after";
        }
        """
)

RECEIVER_AND_ARGUMENTS_OF_THE_GENERATOR_CFF = inspect.cleandoc(
    """
        var host = { method: function () {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    return done = true, [this === host, arguments.length];
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        } };
        """
)

YIELD_IN_A_CASE_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.x = yield 1;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, x;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return "fell";
        }
        """
)

SLOT_NAMED_LIKE_A_PARAMETER_CFF = inspect.cleandoc(
    """
        function wrapper(t) {
          var get = function () { return t; };
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.t = 5;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, [get, t];
                    break;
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

SLOT_UNDER_A_STRING_KEY_CFF = inspect.cleandoc(
    """
        function wrapper() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope["a-b"] = 2;
                    a = 40, b = 0;
                    break;
                  case 40:
                    return done = true, scope["a-b"] + 1;
                    break;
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

STRICT_BLOCK_FUNCTION_CFF = inspect.cleandoc(
    """
        'use strict';
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              switch (a + b) {
                case 10:
                  scope.peek = function () { { function a() {} } return a; };
                  a = 40, b = 0;
                  break;
                case 40:
                  return done = true, scope.peek();
                  break;
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        """
)

ROUTING_CHANGED_AFTER_THE_WRAPPER_RAN_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case -10:
                    scope.R = {};
                    scope.R.k = -10;
                    a = 20, b = 10;
                    break;
                  case 30:
                    var wrapper = function(...rest) {
                      return gen(25, 10, scope, rest)["next"]()["value"];
                    };
                    a = 40, b = 10;
                    break;
                  case 50:
                    scope.v = wrapper(1, 2);
                    scope.R.k = 100;
                    a = 30, b = 30;
                    break;
                  case 60:
                    return done = true, v;
                  case scope.R.k + 45:
                    return done = true, "predicate";
                  default:
                    return done = true, "default";
                }
              }
            }
          }
          var done;
          var result = gen(5, -15)["next"]()["value"];
          if (done) { return result; }
        }
        """
)

CASE_TEST_THE_MACHINE_CANNOT_READ_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.u = Math.random() < 2 ? 35 : 0;
                    a = 20, b = 15;
                    break;
                  case scope.u:
                    return done = true, "predicate";
                  default:
                    return done = true, "default";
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

BODY_RUNNING_ON_INTO_THE_NEXT_CASE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log("first");
                    a = 20, b = 10;
                  case 20:
                    console.log("runs on");
                    a = 50, b = 50;
                    break;
                  case 30:
                    return done = true, "second";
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

STATE_READ_BETWEEN_TRANSITION_STORES_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    a = 20, console.log(a), b = 15;
                    break;
                  case 35:
                    return done = true, "end";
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

STATE_STORED_BEFORE_THE_PAYLOAD_READS_IT_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    a = 20;
                    console.log(a);
                    b = 15;
                    break;
                  case 35:
                    return done = true, "end";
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

BRANCH_STORING_A_STATE_IT_CANNOT_READ_CFF = inspect.cleandoc(
    """
        function outer(flag) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (flag) {
                      a = Math.random() < 2 ? 30 : 0;
                      b += 5;
                    } else {
                      b += 20;
                    }
                    break;
                  case 15:
                    return done = true, "the entry value of a";
                  case 40:
                    return done = true, "the stored value of a";
                  case 30:
                    return done = true, "the other branch";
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

BRANCH_READING_A_STATE_IT_STORED_CFF = inspect.cleandoc(
    """
        function outer(flag) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (flag) {
                      a = 20;
                      console.log(a);
                      b += 5;
                    } else {
                      b += 20;
                    }
                    break;
                  case 30:
                    return done = true, "end";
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

LAST_BODY_WITHOUT_A_BREAK_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 30:
                    return done = true, "last";
                  case 10:
                    console.log("first");
                    a = 20, b = 10;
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

NAMESPACE_WITH_A_SETTER_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {set k(value) { console.log("set", value); }}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    scope.NS.k = 25;
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, "the stored value";
                  default:
                    return done = true, "the setter kept nothing";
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

NAMESPACE_WITH_A_PROTOTYPE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {__proto__: {k: 25}}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case scope.NS.k + 10:
                    return done = true, "the inherited value";
                  case 10:
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  default:
                    return done = true, "default";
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

FALSE_BESIDE_A_ZERO_DISCRIMINANT_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    a = 5, b = -5;
                    break;
                  case a != 5 && a - 10:
                    return done = true, "the guarded case";
                  default:
                    return done = true, "default";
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

PREDICATE_CASE_BEFORE_A_LITERAL_CASE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    a = 20, b = 15;
                    break;
                  case a + 15:
                    return done = true, "the first match";
                  case 35:
                    return done = true, "the literal match";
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

ROUTING_SLOT_GIVEN_BY_THE_NAMESPACE_LITERAL_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {k: 25}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, "the literal value";
                  default:
                    return done = true, "default";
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

ROUTING_SLOTS_STORED_BY_DESTRUCTURING_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case scope.NS.p + 20:
                    return done = true, "routed by p";
                  case 10:
                    [scope.NS.p, scope.NS.q] = [15, -40];
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  case scope.NS.q + 75:
                    return done = true, "routed by q";
                  default:
                    return done = true, "default";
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

ROUTING_SLOT_READ_UNDER_A_COMPUTED_KEY_CFF = inspect.cleandoc(
    """
        function outer(name) {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.NS.k = 25;
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, scope.NS[name];
                  default:
                    return done = true, "default";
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

MATCHED_CASE_THE_RECOVERY_CANNOT_READ_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    a = 20, b = 15;
                    break;
                  case 35:
                    console.log("runs on");
                  case 36:
                    return done = true, "after running on";
                  default:
                    return done = true, "default";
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

ROUTING_READ_OF_A_NAME_NO_SLOT_HOLDS_YET_CFF = inspect.cleandoc(
    """
        function outer() {
          var k = 5;
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  case k + 30:
                    scope.NS.k = 1;
                    return done = true, "the outer k";
                  default:
                    return done = true, "default";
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

ROUTING_SLOT_STORED_IN_A_LOOP_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.i = 3;
                    scope.j = 3;
                    for (var t = 0; t < 2; t++) {
                      scope.j = scope.i;
                      scope.i = 7;
                    }
                    a = 20, b = 15;
                    break;
                  case scope.j + 28:
                    return done = true, "the value of the last iteration";
                  default:
                    return done = true, "default";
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

WRAPPER_CALLED_BEFORE_THE_ROUTING_STORE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    scope.NS.early = function(...rest) {
                      return gen(20, 15, {NS: scope.NS}, rest)["next"]()["value"];
                    };
                    scope.v = early();
                    a = 20, b = 10;
                    break;
                  case 30:
                    scope.NS.k = 25;
                    a = 40, b = 10;
                    break;
                  case scope.NS.k + 10:
                    return done = true, "the stored value";
                  case 50:
                    return done = true, v;
                  default:
                    return done = true, "not stored yet";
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

ROUTING_SLOT_WRITTEN_BARE_UNDER_THE_REDIRECT_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.NS.k = 25;
                    scope.RV = scope.NS;
                    a = 20, b = 10;
                    break;
                  case 30:
                    k = 7;
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, "the entry value";
                  default:
                    return done = true, "the bare store";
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

BLOCK_REACHED_WITH_TWO_STATES_CFF = inspect.cleandoc(
    """
        function outer(flag) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (flag) {
                      a = 1, b = 2;
                    } else {
                      a = 2, b = 1;
                    }
                    break;
                  case 3:
                    a += b;
                    break;
                  case 5:
                    return done = true, "five";
                  case 4:
                    return done = true, "four";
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

ROUTING_OBJECT_NAME_A_REST_PARAMETER_REBINDS_CFF = inspect.cleandoc(
    """
        function outer(key) {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    [scope.NS.k] = [25];
                    scope.NS.fill = function (...scope) { scope[key] = 7; return scope.length; };
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, scope.NS.fill(1, 2);
                  default:
                    return done = true, "default";
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(outer(5));
        """
)

ROUTING_SLOT_NAME_A_PARAMETER_REBINDS_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    [scope.NS.k] = [25];
                    scope.NS.twice = function (k) { k = k * 2; return k; };
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, scope.NS.twice(4);
                  default:
                    return done = true, "default";
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(outer());
        """
)

NAMESPACE_REPLACED_AFTER_THE_ROUTING_STORE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    [scope.NS.k] = [25];
                    scope.RV = scope.NS;
                    a = 20, b = 10;
                    break;
                  case 30:
                    scope.NS = {k: 7};
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, "the value of the routing store";
                  default:
                    return done = true, "the value of the new namespace";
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

NAMESPACE_REPLACED_BEHIND_THE_ROUTING_STORE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    [scope.NS.k] = [25];
                    scope.NS = {};
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, "the value of the routing store";
                  default:
                    return done = true, "no value";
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

ROUTING_SLOT_WRITTEN_BY_A_STORED_FUNCTION_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.NS.bump = function () { scope.NS.k = 99; };
                    [scope.NS.k] = [25];
                    a = 20, b = 10;
                    break;
                  case 30:
                    scope.NS.bump();
                    a = 40, b = 10;
                    break;
                  case scope.NS.k + 25:
                    return done = true, "the value of the routing store";
                  default:
                    return done = true, "the value the function stored";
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

ROUTING_SLOT_WRITTEN_UNDER_A_COMPUTED_KEY_CFF = inspect.cleandoc(
    """
        function outer(key) {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    [scope.NS.k] = [25];
                    scope.NS[key] = 7;
                    a = 20, b = 15;
                    break;
                  case scope.NS.k + 10:
                    return done = true, "the value of the routing store";
                  default:
                    return done = true, "the value stored under the key";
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

NAMESPACE_PROTOTYPE_REPLACED_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case scope.NS.k + 20:
                    return done = true, "the value of the prototype";
                  case 10:
                    scope.NS.__proto__ = {k: 15};
                    a = 20, b = 15;
                    break;
                  default:
                    return done = true, "no value";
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

ROUTING_STORE_THROUGH_AN_INHERITED_SETTER_CFF = inspect.cleandoc(
    """
        Object.defineProperty(Object.prototype, "p", {
          set: function (value) {},
          get: function () { return 99; },
          configurable: true,
        });
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    [scope.NS.p] = [15];
                    a = 20, b = 15;
                    break;
                  case scope.NS.p + 20:
                    return done = true, "the value of the store";
                  default:
                    return done = true, "the value of the getter";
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

NEGATIVE_ZERO_STATE_CFF = inspect.cleandoc(
    """
        function outer(flag) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (flag) {
                      a = -0, b = 7;
                    } else {
                      a = 0, b = 7;
                    }
                    break;
                  case 7:
                    return done = true, 1 / a;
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

CONDITION_STORING_A_STATE_VARIABLE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if ((a = 7) > 3) {
                      b += 1;
                    } else {
                      b += 2;
                    }
                    break;
                  case 11:
                    return done = true, "a is still 5";
                  case 13:
                    return done = true, "a became 7";
                  default:
                    return done = true, "default";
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

CLASS_NAMED_LIKE_A_STATE_VARIABLE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    class a {}
                    a = 20, b = 15;
                    break;
                  case 35:
                    return done = true, "the state variable changed";
                  case 20:
                    return done = true, "the class took the store";
                  default:
                    return done = true, "default";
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

BREAK_OUT_OF_A_PAYLOAD_CFF = inspect.cleandoc(
    """
        function outer() {
          var count = 0;
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log("ten");
                    if (count++ === 0) break;
                    a = 20, b = 15;
                    break;
                  case 35:
                    return done = true, count;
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

HANDED_ON_NAMESPACE_BOUND_BY_A_PARAMETER_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {MAIN: {}}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    [scope.MAIN.p] = [5];
                    scope.MAIN.mk = function (MAIN) {
                      return function (...r) {
                        return gen(40, 0, {MAIN: MAIN}, r)["next"]()["value"];
                      };
                    };
                    a = 20, b = 30;
                    break;
                  case scope.MAIN.p + 35:
                    return done = true, "p is five";
                  case 40:
                    return done = true, "p is not five";
                  case 50:
                    return done = true, scope.MAIN.mk({p: 100})();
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

ENTRY_STATE_AT_THE_END_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 100:
                    return done = true, "the loop ran";
                  default:
                    return done = true, "default";
                }
              }
            }
          }
          var done;
          var result = gen(50, 50)["next"]()["value"];
          if (done) { return result; }
          return "the loop never ran";
        }
        """
)

NAMESPACE_READ_AS_A_WHOLE_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case scope.NS.k + 10:
                    return done = true, JSON.stringify(scope.NS);
                  case 10:
                    [scope.NS.k] = [25];
                    a = 20, b = 15;
                    break;
                  default:
                    return done = true, "default";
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

DESTRUCTURING_INTO_A_REST_ELEMENT_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    [scope.NS.p, ...scope.NS.r] = [1, 2];
                    a = 20, b = 15;
                    break;
                  case 35:
                    return done = true, scope.NS.r;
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

FRACTIONAL_STATES_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, c, scope = {}, args) {
            while (a + b + c !== 100) {
              with (scope) {
                switch (a + b + c) {
                  case 0.6:
                    return done = true, "the sum rounded once";
                  case 0.6000000000000001:
                    return done = true, "the sum rounded at every step";
                }
              }
            }
          }
          var done;
          var result = gen(0.1, 0.2, 0.3)["next"]()["value"];
          if (done) { return result; }
        }
        """
)

ROUTING_BESIDE_AN_OBJECT_POLYFILL_CFF = inspect.cleandoc(
    """
        Object.assign = Object.assign || function (target) { return target; };
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case scope.NS.p + 20:
                    return done = true, "routed by p";
                  case 10:
                    [scope.NS.p] = [15];
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  default:
                    return done = true, "default";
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

WRAPPER_MADE_IN_A_WRAPPER_PARAMETER_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {q: 9}}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.NS.w1 = function (x = scope.NS.w2 = function (...r) {
                      return gen(30, 0, {NS: scope.NS}, r)["next"]()["value"];
                    }, ...rest) {
                      return gen(20, 0, {NS: {q: 3}}, rest)["next"]()["value"];
                    };
                    a = 40, b = 10;
                    break;
                  case 20:
                    return done = true, "w1 ran";
                  case scope.NS.q + 21:
                    return done = true, "q is nine";
                  case 30:
                    return done = true, "q is not nine";
                  case 50:
                    return done = true, [scope.NS.w1(), scope.NS.w2()];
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

NAMESPACE_WITH_A_PROTO_METHOD_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {__proto__() { return "an own method"; }}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  case 35:
                    return done = true, scope.NS.__proto__();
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

CONDITION_OF_BRANCHES_TO_ONE_BLOCK_CFF = inspect.cleandoc(
    """
        function outer(list) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (list.shift()) {
                      a = 20, b = 15;
                    } else {
                      a = 20, b = 15;
                    }
                    break;
                  case 35:
                    return done = true, list.length;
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

HELPER_DECLARED_BEHIND_THE_RETURN_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log("start");
                    a = 20, b = 15;
                    break;
                  case 35:
                    return done = true, helper(n);
                    function helper(k) { return k * 2; }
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

VAR_DECLARED_IN_A_BODY_NO_RUN_REACHES_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    y = 3;
                    return done = true, typeof globalThis.y;
                  case 99:
                    var y;
                    a = 1;
                    break;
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

CONDITION_OF_BRANCHES_TO_ONE_BLOCK_IN_A_LOOP_CFF = inspect.cleandoc(
    """
        function outer(list) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.i = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    if (scope.i < 3) {
                      a = 20, b = 10;
                    } else {
                      a = 50, b = 0;
                    }
                    break;
                  case 30:
                    if (list.shift()) {
                      a = 20, b = 20;
                    } else {
                      a = 20, b = 20;
                    }
                    break;
                  case 40:
                    scope.i = scope.i + 1;
                    a = 20, b = 0;
                    break;
                  case 50:
                    return done = true, list.length;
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

PAYLOAD_NAME_THE_SCOPE_OBJECT_INHERITS_CFF = inspect.cleandoc(
    """
        function outer() {
          var toString = function () { return "outer"; };
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    return done = true, toString();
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

GLOBAL_CALLED_BY_A_NAME_THE_SCOPE_OBJECT_INHERITS_CFF = inspect.cleandoc(
    """
        function outer() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case 10:
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  case 35:
                    return done = true, toString();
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

PROTOTYPE_KEPT_IN_A_SLOT_BEFORE_A_SIBLING_READS_IT_CFF = inspect.cleandoc(
    """
        function writer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.P = Object.prototype;
                    scope.P.p = -10;
                    return done = true, "written";
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        function reader() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case scope.NS.p + 20:
                    return done = true, "the inherited value";
                  case 10:
                    [scope.NS.q] = [15];
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  case scope.NS.q + 20:
                    return done = true, "the routed value";
                  default:
                    return done = true, "default";
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(writer(), reader());
        """
)

PROTOTYPE_WRITTEN_THROUGH_A_NAME_FROM_OUTSIDE_BEFORE_A_SIBLING_READS_IT_CFF = inspect.cleandoc(
    """
        var P = Object.prototype;
        function writer() {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    P.p = -10;
                    return done = true, "written";
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        function reader() {
          function* gen(a, b, scope = {NS: {}}, args) {
            while (a + b !== 100) {
              with (scope.RV || scope) {
                switch (a + b) {
                  case scope.NS.p + 20:
                    return done = true, "the inherited value";
                  case 10:
                    [scope.NS.q] = [15];
                    scope.RV = scope.NS;
                    a = 20, b = 15;
                    break;
                  case scope.NS.q + 20:
                    return done = true, "the routed value";
                  default:
                    return done = true, "default";
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
        }
        console.log(writer(), reader());
        """
)

RECOVERED_FUNCTION_DECLARING_A_NAME_A_SIBLING_DECLARES_CFF = inspect.cleandoc(
    """
        function both() {
          function* first(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.F = function () { var X = 1; return X; };
                    a = 50, b = 50;
                    break;
                }
              }
            }
          }
          var done1;
          var result1 = first(5, 5)["next"]()["value"];
          if (done1) { return result1; }
          function* second(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.X = 2;
                    return done2 = true, scope.X;
                }
              }
            }
          }
          var done2;
          var result2 = second(5, 5)["next"]()["value"];
          if (done2) { return result2; }
        }
        console.log(both());
        """
)

JUMP_BEHIND_THE_TRANSITION_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log('one');
                    a = 15, b = 5;
                    break;
                    if (a > 1000) { console.log('dead'); a = 25, b = 5; break; }
                  case 20:
                    return done = true, n + 1;
                    a = 0, b = 0;
                    break;
                  case 30:
                    return done = true, 'wrong';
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

FUNCTION_DECLARED_BEHIND_THE_TRANSITION_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    a = 15, b = 5;
                    break;
                    function late() { return 'late'; }
                  case 20:
                    return done = true, typeof late;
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

LABELED_FUNCTION_DECLARED_BEHIND_THE_TRANSITION_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    a = 15, b = 5;
                    break;
                    L: function late() { return 'late'; }
                  case 20:
                    return done = true, typeof late;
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

JUMP_BEHIND_A_TWO_WAY_TRANSITION_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                    if (a < -1000) { console.log('dead'); a = 0, b = 0; break; }
                  case 20:
                    return done = true, 'positive';
                  case 30:
                    return done = true, 'other';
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

JUMP_BEHIND_A_LABELED_BREAK_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                L: switch (a + b) {
                  case 10:
                    console.log('one');
                    a = 15, b = 5;
                    break L;
                    if (b > 1000) { a = 25, b = 5; break L; }
                  case 20:
                    return done = true, n * 2;
                  case 30:
                    return done = true, 'wrong';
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

BREAK_ON_ONE_WAY_ONLY_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; }
                    console.log('on');
                    a = 25, b = 5;
                    break;
                  case 20:
                    return done = true, 'positive';
                  case 30:
                    return done = true, 'other';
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

BRANCH_RETURNING_EARLY_AND_RUNNING_ON_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 35, b = 5; break; }
                  case 20:
                    if (n > 100) { a = 25, b = 5; break; } else { a = 35, b = 5; break; }
                  case 30:
                    return done = true, 'huge';
                  case 40:
                    console.log('tail', n);
                    a = 45, b = 5;
                    break;
                  case 50:
                    return done = true, 'end ' + n;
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

IF_AND_ELSE_THAT_BOTH_RETURN_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log('head');
                    if (n > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    return done = true, 'yes';
                  case 30:
                    return done = true, 'no';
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

EARLY_RETURN_IN_AN_IF_AND_ELSE_THAT_MEET_CFF = inspect.cleandoc(
    """
        function outer(n, m) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 45, b = 5; break; }
                  case 20:
                    if (m > 0) { a = 25, b = 5; break; } else { a = 35, b = 5; break; }
                  case 30:
                    return done = true, 'early';
                  case 40:
                    console.log('then');
                    a = 55, b = 5;
                    break;
                  case 50:
                    console.log('else');
                    a = 55, b = 5;
                    break;
                  case 60:
                    console.log('after');
                    return done = true, n + m;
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

BRANCH_REACHING_THE_END_BESIDE_ONE_THAT_RUNS_ON_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    console.log('then');
                    a = 0, b = 0;
                    break;
                  case 30:
                    console.log('else');
                    a = 35, b = 5;
                    break;
                  case 40:
                    console.log('after');
                    a = 0, b = 0;
                    break;
                }
              }
            }
          }
          gen(5, 5)["next"]()["value"];
          console.log('done');
        }
        """
)

BRANCH_BYPASSING_THE_FIRST_PLACE_BOTH_REACH_CFF = inspect.cleandoc(
    """
        function outer(n, m) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    if (m > 0) { a = 35, b = 5; break; } else { a = 45, b = 5; break; }
                  case 30:
                    console.log('else');
                    a = 35, b = 5;
                    break;
                  case 40:
                    console.log('meet');
                    a = 45, b = 5;
                    break;
                  case 50:
                    return done = true, 'last';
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

RETURN_THROUGH_A_BLOCK_THE_OTHER_BRANCH_REACHES_CFF = inspect.cleandoc(
    """
        function outer(n, m) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    console.log('T');
                    a = 35, b = 5;
                    break;
                  case 30:
                    console.log('F');
                    if (m > 0) { a = 35, b = 5; break; } else { a = 45, b = 5; break; }
                  case 40:
                    return done = true, 'K ' + n;
                  case 50:
                    console.log('H');
                    a = 0, b = 0;
                    break;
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

RETURN_BEHIND_THE_FIRST_PLACE_BOTH_REACH_CFF = inspect.cleandoc(
    """
        function outer(n, m, k) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    if (m > 0) { a = 35, b = 5; break; } else { a = 20, b = 5; break; }
                  case 25:
                    if (k > 0) { a = 45, b = 5; break; } else { a = 75, b = 5; break; }
                  case 30:
                    console.log('F');
                    a = 35, b = 5;
                    break;
                  case 40:
                    console.log('meet');
                    a = 45, b = 5;
                    break;
                  case 50:
                    console.log('K');
                    if (k > 5) { a = 55, b = 5; break; } else { a = 65, b = 5; break; }
                  case 60:
                    return done = true, 'sixty';
                  case 70:
                    return done = true, 'seventy';
                  case 80:
                    return done = true, 'eighty';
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

LOOP_LEFT_BY_A_BREAK_FROM_ITS_BODY_CFF = inspect.cleandoc(
    """
        function wrapper(n, stop) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.i = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    if (scope.i < n) {
                      a = 30, b = 0;
                    } else {
                      a = 50, b = 0;
                    }
                    break;
                  case 30:
                    if (scope.i === stop) {
                      a = 50, b = 0;
                    } else {
                      a = 40, b = 0;
                    }
                    break;
                  case 40:
                    console.log(scope.i);
                    scope.i = scope.i + 1;
                    a = 20, b = 0;
                    break;
                  case 50:
                    return x = true, scope.i;
                }
              }
            }
          }
          var x;
          var result = gen(5, 5)["next"]()["value"];
          if (x) { return result; }
        }
        """
)

LOOP_WITHOUT_A_TEST_LEFT_FROM_ITS_BODY_CFF = inspect.cleandoc(
    """
        function wrapper(n, stop) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.i = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    console.log(scope.i);
                    a = 30, b = 0;
                    break;
                  case 30:
                    if (scope.i === stop) {
                      a = 50, b = 0;
                    } else {
                      a = 40, b = 0;
                    }
                    break;
                  case 40:
                    scope.i = scope.i + 1;
                    a = 20, b = 0;
                    break;
                  case 50:
                    console.log('after', scope.i);
                    return x = true, scope.i;
                }
              }
            }
          }
          var x;
          var result = gen(5, 5)["next"]()["value"];
          if (x) { return result; }
        }
        """
)

BRANCHES_PARTING_AND_MEETING_AGAIN_CFF = inspect.cleandoc(
    """
        function outer(x) {
          var out = [];
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) { with (scope) { switch (a + b) {
        case 101: out.push(101); if (x[0]) { a = 102, b = 0; break; } else { a = 103, b = 0; break; }
        case 102: out.push(102); if (x[1]) { a = 104, b = 0; break; } else { a = 201, b = 0; break; }
        case 103: out.push(103); if (x[2]) { a = 104, b = 0; break; } else { a = 201, b = 0; break; }
        case 104: out.push(104); a = 201, b = 0; break;
        case 201: out.push(201); if (x[4]) { a = 202, b = 0; break; } else { a = 203, b = 0; break; }
        case 202: out.push(202); if (x[5]) { a = 204, b = 0; break; } else { a = 301, b = 0; break; }
        case 203: out.push(203); if (x[6]) { a = 204, b = 0; break; } else { a = 301, b = 0; break; }
        case 204: out.push(204); a = 301, b = 0; break;
        case 301: return done = true, out;
            } } }
          }
          var done;
          var result = gen(101, 0)["next"]()["value"];
          if (done) { return result; }
          return out;
        }
        """
)

LADDER_OF_THREE_LEVELS_CFF = inspect.cleandoc(
    """
        function outer(x) {
          var out = [];
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) { with (scope) { switch (a + b) {
        case 101: out.push(101); if (x[0]) { a = 201, b = 0; break; } else { a = 202, b = 0; break; }
        case 102: out.push(102); if (x[1]) { a = 201, b = 0; break; } else { a = 202, b = 0; break; }
        case 201: out.push(201); if (x[2]) { a = 301, b = 0; break; } else { a = 302, b = 0; break; }
        case 202: out.push(202); if (x[3]) { a = 301, b = 0; break; } else { a = 302, b = 0; break; }
        case 301: out.push(301); if (x[4]) { a = 401, b = 0; break; } else { a = 402, b = 0; break; }
        case 302: out.push(302); if (x[5]) { a = 401, b = 0; break; } else { a = 402, b = 0; break; }
        case 401: out.push(0); a = 0, b = 0; break;
        case 402: out.push(0); a = 0, b = 0; break;
            } } }
          }
          var done;
          var result = gen(101, 0)["next"]()["value"];
          if (done) { return result; }
          return out;
        }
        """
)

LADDER_OF_BLOCKS_THAT_ONLY_LEAVE_CFF = inspect.cleandoc(
    """
        function outer(x) {
          var out = [];
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) { with (scope) { switch (a + b) {
        case 101: out.push(101); if (x[0]) { a = 201, b = 0; break; } else { a = 202, b = 0; break; }
        case 102: out.push(102); if (x[1]) { a = 201, b = 0; break; } else { a = 202, b = 0; break; }
        case 201: out.push(201); if (x[2]) { a = 301, b = 0; break; } else { a = 302, b = 0; break; }
        case 202: out.push(202); if (x[3]) { a = 301, b = 0; break; } else { a = 302, b = 0; break; }
        case 301: out.push(301); if (x[4]) { a = 401, b = 0; break; } else { a = 402, b = 0; break; }
        case 302: out.push(302); if (x[5]) { a = 401, b = 0; break; } else { a = 402, b = 0; break; }
        case 401: return done = true, out;
        case 402: return done = true, out;
            } } }
          }
          var done;
          var result = gen(101, 0)["next"]()["value"];
          if (done) { return result; }
          return out;
        }
        """
)

LADDER_WITH_A_LOOP_AHEAD_OF_EVERY_BLOCK_CFF = inspect.cleandoc(
    """
        function outer(x, k) {
          var out = [];
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) { with (scope) { switch (a + b) {
        case 151: out.push(151); if (k[101]-- > 0) { a = 151, b = 0; break; } else { a = 101, b = 0; break; }
        case 101: out.push(101); if (x[0]) { a = 251, b = 0; break; } else { a = 252, b = 0; break; }
        case 152: out.push(152); if (k[102]-- > 0) { a = 152, b = 0; break; } else { a = 102, b = 0; break; }
        case 102: out.push(102); if (x[1]) { a = 251, b = 0; break; } else { a = 252, b = 0; break; }
        case 251: out.push(251); if (k[201]-- > 0) { a = 251, b = 0; break; } else { a = 201, b = 0; break; }
        case 201: out.push(201); if (x[2]) { a = 351, b = 0; break; } else { a = 352, b = 0; break; }
        case 252: out.push(252); if (k[202]-- > 0) { a = 252, b = 0; break; } else { a = 202, b = 0; break; }
        case 202: out.push(202); if (x[3]) { a = 351, b = 0; break; } else { a = 352, b = 0; break; }
        case 351: out.push(351); if (k[301]-- > 0) { a = 351, b = 0; break; } else { a = 301, b = 0; break; }
        case 301: out.push(301); if (x[4]) { a = 451, b = 0; break; } else { a = 452, b = 0; break; }
        case 352: out.push(352); if (k[302]-- > 0) { a = 352, b = 0; break; } else { a = 302, b = 0; break; }
        case 302: out.push(302); if (x[5]) { a = 451, b = 0; break; } else { a = 452, b = 0; break; }
        case 451: return done = true, out;
        case 452: return done = true, out;
            } } }
          }
          var done;
          var result = gen(151, 0)["next"]()["value"];
          if (done) { return result; }
          return out;
        }
        """
)

LOOP_LEFT_TO_TWO_BLOCKS_CFF = inspect.cleandoc(
    """
        function wrapper(n, stop) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 100) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.i = 0;
                    a = 20, b = 0;
                    break;
                  case 20:
                    if (scope.i < n) {
                      a = 30, b = 0;
                    } else {
                      a = 50, b = 0;
                    }
                    break;
                  case 30:
                    if (scope.i === stop) {
                      a = 60, b = 0;
                    } else {
                      a = 40, b = 0;
                    }
                    break;
                  case 40:
                    console.log(scope.i);
                    scope.i = scope.i + 1;
                    a = 20, b = 0;
                    break;
                  case 50:
                    console.log('after', scope.i);
                    return x = true, scope.i;
                  case 60:
                    return x = true, -1;
                }
              }
            }
          }
          var x;
          var result = gen(5, 5)["next"]()["value"];
          if (x) { return result; }
        }
        """
)

LADDER_OF_FOUR_LEVELS_CFF = inspect.cleandoc(
    """
        function outer(x) {
          var out = [];
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) { with (scope) { switch (a + b) {
        case 101: out.push(101); if (x[0]) { a = 201, b = 0; break; } else { a = 202, b = 0; break; }
        case 102: out.push(102); if (x[1]) { a = 201, b = 0; break; } else { a = 202, b = 0; break; }
        case 201: out.push(201); if (x[2]) { a = 301, b = 0; break; } else { a = 302, b = 0; break; }
        case 202: out.push(202); if (x[3]) { a = 301, b = 0; break; } else { a = 302, b = 0; break; }
        case 301: out.push(301); if (x[4]) { a = 401, b = 0; break; } else { a = 402, b = 0; break; }
        case 302: out.push(302); if (x[5]) { a = 401, b = 0; break; } else { a = 402, b = 0; break; }
        case 401: out.push(401); if (x[6]) { a = 501, b = 0; break; } else { a = 502, b = 0; break; }
        case 402: out.push(402); if (x[7]) { a = 501, b = 0; break; } else { a = 502, b = 0; break; }
        case 501: out.push(0); a = 0, b = 0; break;
        case 502: out.push(0); a = 0, b = 0; break;
            } } }
          }
          var done;
          var result = gen(101, 0)["next"]()["value"];
          if (done) { return result; }
          return out;
        }
        """
)

RETURN_IN_A_LOOP_OF_THE_PAYLOAD_CFF = inspect.cleandoc(
    """
        function outer(items) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    for (const item of items) {
                      if (item > 5) {
                        return done = true, item;
                      }
                    }
                    a = 15, b = 5;
                    break;
                  case 20:
                    return done = true, -1;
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

RETURN_IN_A_TRY_WITH_A_FINALLY_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    try {
                      if (n > 0) {
                        return done = true, 'early';
                      }
                    } finally {
                      console.log('finally');
                    }
                    a = 15, b = 5;
                    break;
                  case 20:
                    return done = true, 'late';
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

RETURN_IN_A_SWITCH_AND_A_LABELED_BLOCK_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    switch (n) {
                      case 1:
                        return done = true, 'one';
                    }
                    block: {
                      if (n === 2) {
                        return done = true, 'two';
                      }
                      break block;
                    }
                    a = 15, b = 5;
                    break;
                  case 20:
                    return done = true, 'many';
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

WRAPPER_RETURNING_WITHOUT_THE_FLAG_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    scope.helper = function(...rest) {
                      return gen(40, 10, { L: {} }, rest)["next"]()["value"];
                    };
                    a = 15, b = 5;
                    break;
                  case 20:
                    return done = true, helper(n) + helper(n + 1);
                  case 50:
                    [L.x] = args;
                    a = 50, b = 10;
                    break;
                  case 60:
                    return L.x * 10;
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

BODY_ENDING_IN_A_SWITCH_THAT_RETURNS_CFF = inspect.cleandoc(
    """
        function outer(k) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log('start', k);
                    a = 20, b = 0;
                    break;
                  case 20:
                    switch (k) {
                      case 1: return done = true, 'one';
                      case 2: return done = true, 'two';
                      default: return done = true, 'many';
                    }
                }
              }
            }
          }
          var done;
          var result = gen(10, 0)["next"]()["value"];
          if (done) { return result; }
        }
        """
)

RETURN_WITHOUT_THE_FLAG_IN_THE_MAIN_RUN_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    return 'plain';
                  case 30:
                    return done = true, 'flagged';
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'after';
        }
        """
)

BODY_ENDING_IN_A_SWITCH_THAT_RUNS_ON_CFF = inspect.cleandoc(
    """
        function outer(k) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log('start', k);
                    a = 20, b = 0;
                    break;
                  case 20:
                    switch (k) {
                      case 1: return done = true, 'one';
                      case 2: return done = true, 'two';
                    }
                  case 30:
                    console.log('fell into the next case', k);
                    return done = true, 'fell';
                }
              }
            }
          }
          var done;
          var result = gen(10, 0)["next"]()["value"];
          if (done) { return result; }
        }
        """
)

FLAGGED_RETURN_A_FINALLY_OVERRIDES_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    for (;;) {
                      try { return done = true, 'returned'; } finally { break; }
                    }
                    console.log('after the loop');
                    a = 0, b = 0;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'trailing';
        }
        """
)

RETURN_STORING_FALSE_TO_THE_FLAG_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (n > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    return done = false, 'unflagged';
                  case 30:
                    return done = true, 'flagged';
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'after';
        }
        """
)

FLAG_DECLARED_BY_A_LET_CFF = inspect.cleandoc(
    """
        function outer(p) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (p > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    return done = true, 'flagged';
                  case 30:
                    return done = true, 'other';
                }
              }
            }
          }
          done = void 0;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          let done;
        }
        """
)

SLOT_NAMED_LIKE_THE_FLAG_CFF = inspect.cleandoc(
    """
        function outer(p) {
          function* gen(a, b, scope = { done: 0 }) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (p > 0) { a = 15, b = 5; break; } else { a = 25, b = 5; break; }
                  case 20:
                    return done = true, 'flagged';
                  case 30:
                    return done = true, 'other';
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'after';
        }
        """
)

FLAG_NAME_BOUND_IN_A_BLOCK_CFF = inspect.cleandoc(
    """
        function outer(p) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    if (p > 0) { let done; return done = true, 'shadowed'; }
                    a = 15, b = 5;
                    break;
                  case 20:
                    return done = true, 'flagged';
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'after';
        }
        """
)

FLAG_NAME_BOUND_BY_A_LOOP_CFF = inspect.cleandoc(
    """
        function outer(p) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    for (let done = 0; done < 1; done++) { if (p > 0) { return done = true, 'shadowed'; } }
                    a = 15, b = 5;
                    break;
                  case 20:
                    return done = true, 'flagged';
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'after';
        }
        """
)

FLAGGED_RETURN_WHOSE_VALUE_THROWS_IN_A_TRY_CFF = inspect.cleandoc(
    """
        function outer(text) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    try { return done = true, JSON.parse(text); } catch (e) { console.log('bad input'); }
                    a = 0, b = 0;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'default';
        }
        """
)

FLAG_NAME_DECLARED_BY_THE_GENERATOR_CFF = inspect.cleandoc(
    """
        function outer(n) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    var done;
                    console.log('one');
                    a = 15, b = 5;
                    break;
                  case 20:
                    if (n > 0) { return done = true, 'pos'; }
                    a = 0, b = 0;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'fell through';
        }
        """
)

FLAGGED_RETURN_IN_A_WITH_OF_THE_PAYLOAD_CFF = inspect.cleandoc(
    """
        function outer(o) {
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    console.log('one');
                    a = 15, b = 5;
                    break;
                  case 20:
                    with (o) { return done = true, 'v'; }
                    a = 0, b = 0;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return 'fell through';
        }
        """
)

END_OF_THE_MACHINE_IN_A_BRANCH_OF_A_LOOP_CFF = inspect.cleandoc(
    """
        function outer(x, k) {
          var out = [];
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    out.push('pre');
                    a = 20, b = 0;
                    break;
                  case 20:
                    out.push('H');
                    if (x.shift()) { a = 30, b = 0; break; } else { a = 40, b = 0; break; }
                  case 30:
                    out.push('T');
                    if (k.shift()) { a = 0, b = 0; break; } else { a = 20, b = 0; break; }
                  case 40:
                    out.push('F');
                    a = 20, b = 0;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(10, 0)["next"]()["value"];
          if (done) { return result; }
          return out;
        }
        """
)

LOOP_IN_A_LOOP_CFF = inspect.cleandoc(
    """
        function outer(n) {
          var i, j, out = [];
          function* gen(a, b, scope = {}) {
            while (a + b !== 0) {
              with (scope) {
                switch (a + b) {
                  case 10:
                    i = 0;
                    a = 15, b = 5;
                    break;
                  case 20:
                    if (i < n) { a = 55, b = 5; break; } else { a = 65, b = 5; break; }
                  case 60:
                    j = 0;
                    a = 25, b = 5;
                    break;
                  case 30:
                    if (j < i) { a = 35, b = 5; break; } else { a = 45, b = 5; break; }
                  case 40:
                    out.push(i + ':' + j);
                    j++;
                    a = 25, b = 5;
                    break;
                  case 50:
                    i++;
                    a = 15, b = 5;
                    break;
                  case 70:
                    out.push('done');
                    a = 0, b = 0;
                    break;
                }
              }
            }
          }
          var done;
          var result = gen(5, 5)["next"]()["value"];
          if (done) { return result; }
          return out;
        }
        """
)

WRAPPER_MADE_IN_A_BLOCK_PLACED_TWICE_CFF = inspect.cleandoc(
    """
        function outer(x) {
          var out = [];
          function* gen(a, b, scope = {}, args) {
            while (a + b !== 0) { with (scope) { switch (a + b) {
        case 101: out.push(101); if (x[0]) { a = 201, b = 0; break; } else { a = 202, b = 0; break; }
        case 201: out.push(201); if (x[1]) { a = 301, b = 0; break; } else { a = 302, b = 0; break; }
        case 202: out.push(202); if (x[2]) { a = 301, b = 0; break; } else { a = 302, b = 0; break; }
        case 301: out.push(function (...rest) { return gen(901, 0, {}, rest)["next"]()["value"]; }); return done = true, out;
        case 302: return done = true, out;
        case 901: return done = true, args.length;
            } } }
          }
          var done;
          var result = gen(101, 0)["next"]()["value"];
          if (done) { return result; }
        }
        """
)

ENTRY_POINTS = {
    'FIZZBUZZ_CFF': '',
    'WITH_DISSOLUTION_CFF': 'console.log(wrapper() === globalThis);',
    'SHARED_WRAPPER_CFF': 'console.log(wrapper());',
    'GUARDED_PREDICATE_CFF': 'console.log(wrapper());',
    'NESTED_WRAPPER_ARG_REBIND_CFF': 'console.log(outer()(7), outer()(1, 2));',
    'REDIRECT_VAR_CFF': 'console.log(wrapper(), y);',
    'COMPUTED_REDIRECT_CFF': 'var args = "a", val = "v"; console.log(wrapper(), data);',
    'LOOPING_CFF': 'console.log(wrapper());',
    'CONTINUE_IN_LOOP_CFF': 'console.log(wrapper());',
    'HEADER_PAYLOAD_CFF': 'console.log(wrapper());',
    'COMPUTED_MEMBER_CFF': 'console.log(wrapper());',
    'SEQUENCE_STATE_CFF': 'console.log(wrapper());',
    'NESTED_CONDITIONAL_CFF': 'console.log(wrapper());',
    'COMPUTED_ROUTING_CFF': 'console.log(wrapper());',
    'BOOKKEEPING_LEAK_CFF': 'console.log(wrapper());',
    'SHARED_INTERMEDIATE_CFF': 'console.log(wrapper());',
    'BARE_SCOPE_CONDITION_CFF': 'console.log(wrapper());',
    'MIXED_SEQUENCE_BRANCH_CFF': 'var x = 1; console.log(wrapper());',
    'FREE_NAMES_CFF': 'var y = 2; console.log(wrapper(), x);',
    'LABELED_CONTINUE_CFF': 'var i = 7; console.log(wrapper(), i);',
    'FREE_FORMS_CFF': (
        'var freeObj = { method: function () { console.log("m"); } };'
        ' function freeCall() { console.log("c"); }'
        ' var freeVal = "v";'
        ' console.log(wrapper(), freeVar);'
    ),
    'NAMESPACE_LOCAL_DEEP_CFF': 'var local = 1; console.log(wrapper());',
    'NAMESPACE_LOCAL_BARE_CFF': 'var member = 1; console.log(wrapper());',
    'NAMESPACE_LOCAL_DESTRUCTURING_CFF': 'var p = 1, q = 1; console.log(wrapper());',
    'SIBLING_NAMESPACE_HOME_CFF': 'var make = outer(); console.log(make(7), make(8, 9));',
    'AMBIGUOUS_NAMESPACE_HOME_CFF': 'var v = 1; console.log(outer());',
    'CATCH_PARAM_QUALIFY_CFF': 'var x = 1; console.log(outer());',
    'ARROW_PARAM_QUALIFY_CFF': 'var x = 1; console.log(outer());',
    'OBJECT_SHORTHAND_QUALIFY_CFF': 'var x = 1; console.log(JSON.stringify(outer()));',
    'COMPOUND_ASSIGNMENT_HOME_CFF': 'var c = 1; console.log(outer(0));',
    'PLAIN_PARAM_WRAPPER_CFF': 'console.log(outer()([1, 2]));',
    'WRAPPER_REST_FREE_REFERENCE_CFF': 'console.log(outer()(5), sink);',
    'WRAPPER_SHORTHAND_ARG_CFF': 'console.log(JSON.stringify(outer()(5, 6)));',
    'STATE_NAME_IN_PROPERTY_SLOTS_CFF': 'var i = 1; console.log(JSON.stringify(outer()));',
    'PER_CALL_NAMESPACE_CFF': (
        'var keep = outer(); var one = keep(1, 2), two = keep(3, 4); console.log(one(), two());'
    ),
    'PER_CALL_SCOPE_VARIABLE_CFF': (
        'var hold = outer(); var one = hold(1), two = hold(2); console.log(one(), two(), typeof t);'
    ),
    'ARGUMENT_STORE_WITH_REST_CFF': 'var count = outer(); console.log(count(1, 2, 3), count(4));',
    'SCOPE_NAME_REBOUND_CFF': 'console.log(outer());',
    'UNREADABLE_WRAPPER_SCOPE_CFF': 'function make() { return { k: 1 }; } console.log(outer()(5));',
    'STATE_READ_BY_A_CLOSURE_CFF': 'console.log(outer());',
    'STATE_READ_BY_THE_FIELD_OF_A_CLASS_CFF': 'console.log(outer());',
    'MAIN_RUN_WRITES_ITS_ARGUMENTS_CFF': 'var args = "global"; console.log(outer(), args);',
    'ACCESSOR_SCOPE_DEFAULT_CFF': 'console.log(outer());',
    'NAMESPACE_INITIALIZER_WITH_AN_EFFECT_CFF': (
        'function note() { console.log("noted"); return 1; } console.log(outer()(5));'
    ),
    'WRAPPER_HANDING_ON_ANOTHER_ARGUMENT_CFF': 'console.log(outer()(5));',
    'GUARD_WITH_MORE_TO_DO_CFF': 'console.log(wrapper());',
    'UNGUARDED_RETURN_CFF': 'console.log(wrapper());',
    'GENERATOR_RETURN_WITHOUT_THE_FLAG_CFF': 'console.log(wrapper());',
    'RESULT_READ_AFTER_THE_GUARD_CFF': 'console.log(wrapper());',
    'FUNCTION_BETWEEN_GENERATOR_AND_CALL_CFF': 'console.log(wrapper());',
    'MAIN_SLOT_NAMED_LIKE_A_WRAPPER_SLOT_CFF': (
        'var one = outer(1), two = outer(2);'
        ' console.log(one[1](), two[1](), one[0](3)(), typeof t);'
    ),
    'DEFAULT_READING_A_SLOT_CFF': 'console.log(wrapper()());',
    'VAR_IN_A_BLOCK_WITH_A_LET_CFF': 'console.log(wrapper());',
    'BLOCK_FUNCTION_WITH_A_HOME_CFF': 'console.log(JSON.stringify(wrapper()));',
    'FUNCTION_DECLARATION_WITH_A_HOME_CFF': 'console.log(wrapper());',
    'PAYLOAD_DECLARING_THE_ARGUMENT_HOLDER_CFF': 'console.log(wrapper());',
    'FLAG_AND_RESULT_OF_AN_OUTER_FUNCTION_CFF': 'console.log(JSON.stringify(outer()));',
    'GENERATOR_CALLED_BEFORE_ITS_DECLARATION_CFF': 'console.log(wrapper()());',
    'RESULT_STORED_ON_AN_OBJECT_CFF': 'var box = {}; wrapper(box); console.log(box.result);',
    'RETURNED_CALL_IN_A_BLOCK_CFF': 'console.log(wrapper(true));',
    'CALL_IN_A_LOOP_CFF': 'console.log(wrapper());',
    'WRAPPER_MAKING_ITSELF_AGAIN_CFF': 'console.log(outer()());',
    'COPIED_SLOT_CHANGED_BY_THE_CREATOR_CFF': 'console.log(outer()());',
    'HANDED_ON_NAMESPACE_REBOUND_CFF': 'var r = outer(); r[0](); console.log(r[1]());',
    'ARGUMENT_STORE_IN_A_LOOP_CFF': 'var count = outer(); console.log(count(1, 2, 3), count(4));',
    'FLAG_RAISED_BY_A_WRAPPER_CFF': 'console.log(wrapper());',
    'RECEIVER_AND_ARGUMENTS_OF_THE_GENERATOR_CFF': (
        'console.log(JSON.stringify(host.method(1, 2, 3)));'
    ),
    'YIELD_IN_A_CASE_CFF': 'console.log(wrapper());',
    'SLOT_NAMED_LIKE_A_PARAMETER_CFF': 'var r = wrapper("param"); console.log(r[0](), r[1]);',
    'SLOT_UNDER_A_STRING_KEY_CFF': 'console.log(wrapper());',
    'STRICT_BLOCK_FUNCTION_CFF': 'console.log(outer());',
    'ROUTING_CHANGED_AFTER_THE_WRAPPER_RAN_CFF': 'console.log(outer());',
    'CASE_TEST_THE_MACHINE_CANNOT_READ_CFF': 'console.log(outer());',
    'BODY_RUNNING_ON_INTO_THE_NEXT_CASE_CFF': 'console.log(outer());',
    'STATE_READ_BETWEEN_TRANSITION_STORES_CFF': 'console.log(outer());',
    'STATE_STORED_BEFORE_THE_PAYLOAD_READS_IT_CFF': 'console.log(outer());',
    'BRANCH_STORING_A_STATE_IT_CANNOT_READ_CFF': 'console.log(outer(true), outer(false));',
    'BRANCH_READING_A_STATE_IT_STORED_CFF': 'console.log(outer(true), outer(false));',
    'LAST_BODY_WITHOUT_A_BREAK_CFF': 'console.log(outer());',
    'NAMESPACE_WITH_A_SETTER_CFF': 'console.log(outer());',
    'NAMESPACE_WITH_A_PROTOTYPE_CFF': 'console.log(outer());',
    'FALSE_BESIDE_A_ZERO_DISCRIMINANT_CFF': 'console.log(outer());',
    'PREDICATE_CASE_BEFORE_A_LITERAL_CASE_CFF': 'console.log(outer());',
    'ROUTING_SLOT_GIVEN_BY_THE_NAMESPACE_LITERAL_CFF': 'console.log(outer());',
    'ROUTING_SLOTS_STORED_BY_DESTRUCTURING_CFF': 'console.log(outer());',
    'ROUTING_SLOT_READ_UNDER_A_COMPUTED_KEY_CFF': 'console.log(outer("k"), outer("get"));',
    'MATCHED_CASE_THE_RECOVERY_CANNOT_READ_CFF': 'console.log(outer());',
    'ROUTING_READ_OF_A_NAME_NO_SLOT_HOLDS_YET_CFF': 'console.log(outer());',
    'ROUTING_SLOT_STORED_IN_A_LOOP_CFF': 'console.log(outer());',
    'WRAPPER_CALLED_BEFORE_THE_ROUTING_STORE_CFF': 'console.log(outer());',
    'ROUTING_SLOT_WRITTEN_BARE_UNDER_THE_REDIRECT_CFF': 'console.log(outer());',
    'BLOCK_REACHED_WITH_TWO_STATES_CFF': 'console.log(outer(true), outer(false));',
    'NAMESPACE_REPLACED_AFTER_THE_ROUTING_STORE_CFF': 'console.log(outer());',
    'NAMESPACE_REPLACED_BEHIND_THE_ROUTING_STORE_CFF': 'console.log(outer());',
    'ROUTING_SLOT_WRITTEN_BY_A_STORED_FUNCTION_CFF': 'console.log(outer());',
    'ROUTING_SLOT_WRITTEN_UNDER_A_COMPUTED_KEY_CFF': 'console.log(outer("k"), outer("x"));',
    'NAMESPACE_PROTOTYPE_REPLACED_CFF': 'console.log(outer());',
    'ROUTING_STORE_THROUGH_AN_INHERITED_SETTER_CFF': 'console.log(outer());',
    'NEGATIVE_ZERO_STATE_CFF': 'console.log(outer(true), outer(false));',
    'CONDITION_STORING_A_STATE_VARIABLE_CFF': 'console.log(outer());',
    'CLASS_NAMED_LIKE_A_STATE_VARIABLE_CFF': 'console.log(outer());',
    'BREAK_OUT_OF_A_PAYLOAD_CFF': 'console.log(outer());',
    'HANDED_ON_NAMESPACE_BOUND_BY_A_PARAMETER_CFF': 'console.log(outer());',
    'ENTRY_STATE_AT_THE_END_CFF': 'console.log(outer());',
    'NAMESPACE_READ_AS_A_WHOLE_CFF': 'console.log(outer());',
    'DESTRUCTURING_INTO_A_REST_ELEMENT_CFF': 'console.log(outer());',
    'FRACTIONAL_STATES_CFF': 'console.log(outer());',
    'ROUTING_BESIDE_AN_OBJECT_POLYFILL_CFF': 'console.log(outer());',
    'WRAPPER_MADE_IN_A_WRAPPER_PARAMETER_CFF': 'console.log(outer());',
    'NAMESPACE_WITH_A_PROTO_METHOD_CFF': 'console.log(outer());',
    'CONDITION_OF_BRANCHES_TO_ONE_BLOCK_CFF': 'console.log(outer([1, 2, 3]));',
    'HELPER_DECLARED_BEHIND_THE_RETURN_CFF': 'console.log(outer(4));',
    'VAR_DECLARED_IN_A_BODY_NO_RUN_REACHES_CFF': 'console.log(outer());',
    'CONDITION_OF_BRANCHES_TO_ONE_BLOCK_IN_A_LOOP_CFF': 'console.log(outer([1, 0, 1, 1]));',
    'PAYLOAD_NAME_THE_SCOPE_OBJECT_INHERITS_CFF': 'console.log(outer());',
    'GLOBAL_CALLED_BY_A_NAME_THE_SCOPE_OBJECT_INHERITS_CFF': 'console.log(outer());',
    'PROTOTYPE_KEPT_IN_A_SLOT_BEFORE_A_SIBLING_READS_IT_CFF': '',
    'PROTOTYPE_WRITTEN_THROUGH_A_NAME_FROM_OUTSIDE_BEFORE_A_SIBLING_READS_IT_CFF': '',
    'RECOVERED_FUNCTION_DECLARING_A_NAME_A_SIBLING_DECLARES_CFF': '',
    'JUMP_BEHIND_THE_TRANSITION_CFF': 'console.log(outer(1));',
    'FUNCTION_DECLARED_BEHIND_THE_TRANSITION_CFF': 'console.log(outer(1));',
    'JUMP_BEHIND_A_TWO_WAY_TRANSITION_CFF': 'console.log(outer(1), outer(-1));',
    'JUMP_BEHIND_A_LABELED_BREAK_CFF': 'console.log(outer(4));',
    'BREAK_ON_ONE_WAY_ONLY_CFF': 'console.log(outer(1), outer(-1));',
    'BRANCH_RETURNING_EARLY_AND_RUNNING_ON_CFF': 'console.log(outer(-1), outer(7), outer(500));',
    'IF_AND_ELSE_THAT_BOTH_RETURN_CFF': 'console.log(outer(1), outer(-1));',
    'EARLY_RETURN_IN_AN_IF_AND_ELSE_THAT_MEET_CFF': (
        'console.log(outer(1, 1), outer(1, -1), outer(-1, 1));'
    ),
    'BRANCH_REACHING_THE_END_BESIDE_ONE_THAT_RUNS_ON_CFF': 'outer(1); outer(-1);',
    'BRANCH_BYPASSING_THE_FIRST_PLACE_BOTH_REACH_CFF': (
        'console.log(outer(1, 1), outer(1, -1), outer(-1, 1));'
    ),
    'RETURN_THROUGH_A_BLOCK_THE_OTHER_BRANCH_REACHES_CFF': (
        'console.log(outer(1, 1), outer(-1, 1), outer(-1, -1));'
    ),
    'RETURN_BEHIND_THE_FIRST_PLACE_BOTH_REACH_CFF': (
        'console.log(outer(1, 1, 1), outer(-1, 1, 1), outer(1, -1, 9), outer(1, -1, -1));'
    ),
    'LOOP_LEFT_BY_A_BREAK_FROM_ITS_BODY_CFF': 'console.log(wrapper(5, 2), wrapper(5, 9));',
    'LOOP_WITHOUT_A_TEST_LEFT_FROM_ITS_BODY_CFF': 'console.log(wrapper(5, 2));',
    'BRANCHES_PARTING_AND_MEETING_AGAIN_CFF': (
        'for (let m = 0; m < 128; m++) {'
        ' const x = Array.from({ length: 7 }, (_, i) => (m >> i) & 1);'
        ' console.log(m, outer(x).join(","));'
        ' }'
    ),
    'LADDER_OF_THREE_LEVELS_CFF': (
        'for (let m = 0; m < 64; m++) {'
        ' const x = Array.from({ length: 6 }, (_, i) => (m >> i) & 1);'
        ' console.log(m, outer(x).join(","));'
        ' }'
    ),
    'LADDER_OF_BLOCKS_THAT_ONLY_LEAVE_CFF': (
        'for (let m = 0; m < 64; m++) {'
        ' const x = Array.from({ length: 6 }, (_, i) => (m >> i) & 1);'
        ' console.log(m, outer(x).join(","));'
        ' }'
    ),
    'LADDER_WITH_A_LOOP_AHEAD_OF_EVERY_BLOCK_CFF': (
        'for (let m = 0; m < 64; m++) {'
        ' const x = Array.from({ length: 6 }, (_, i) => (m >> i) & 1);'
        ' const k = { 101: 2, 102: 1, 201: 0, 202: 3, 301: 1, 302: 2 };'
        ' console.log(m, outer(x, k).join(","));'
        ' }'
    ),
    'LOOP_LEFT_TO_TWO_BLOCKS_CFF': 'console.log(wrapper(5, 2), wrapper(5, 9));',
    'LADDER_OF_FOUR_LEVELS_CFF': (
        'for (let m = 0; m < 256; m++) {'
        ' const x = Array.from({ length: 8 }, (_, i) => (m >> i) & 1);'
        ' console.log(m, outer(x).join(","));'
        ' }'
    ),
    'RETURN_IN_A_LOOP_OF_THE_PAYLOAD_CFF': 'console.log(outer([1, 7, 9]), outer([1]));',
    'RETURN_IN_A_TRY_WITH_A_FINALLY_CFF': 'console.log(outer(1), outer(0));',
    'RETURN_IN_A_SWITCH_AND_A_LABELED_BLOCK_CFF': 'console.log(outer(1), outer(2), outer(3));',
    'WRAPPER_RETURNING_WITHOUT_THE_FLAG_CFF': 'console.log(outer(1));',
    'BODY_ENDING_IN_A_SWITCH_THAT_RETURNS_CFF': 'console.log(outer(1), outer(2), outer(3));',
    'RETURN_WITHOUT_THE_FLAG_IN_THE_MAIN_RUN_CFF': 'console.log(outer(1), outer(-1));',
    'BODY_ENDING_IN_A_SWITCH_THAT_RUNS_ON_CFF': 'console.log(outer(1), outer(2), outer(3));',
    'FLAGGED_RETURN_A_FINALLY_OVERRIDES_CFF': 'console.log(outer(1));',
    'RETURN_STORING_FALSE_TO_THE_FLAG_CFF': 'console.log(outer(1), outer(-1));',
    'FLAG_DECLARED_BY_A_LET_CFF': (
        'try { console.log(outer(1)); } catch (e) { console.log(e.name); }'
    ),
    'SLOT_NAMED_LIKE_THE_FLAG_CFF': 'console.log(outer(1), outer(-1));',
    'FLAG_NAME_BOUND_IN_A_BLOCK_CFF': 'console.log(outer(1), outer(-1));',
    'FLAG_NAME_BOUND_BY_A_LOOP_CFF': 'console.log(outer(1), outer(-1));',
    'FLAGGED_RETURN_WHOSE_VALUE_THROWS_IN_A_TRY_CFF': "console.log(outer('1'), outer('{'));",
    'LABELED_FUNCTION_DECLARED_BEHIND_THE_TRANSITION_CFF': 'console.log(outer(1));',
    'FLAG_NAME_DECLARED_BY_THE_GENERATOR_CFF': 'console.log(outer(1), outer(-1));',
    'FLAGGED_RETURN_IN_A_WITH_OF_THE_PAYLOAD_CFF': 'console.log(outer({ done: 0 }));',
    'END_OF_THE_MACHINE_IN_A_BRANCH_OF_A_LOOP_CFF': (
        'console.log(outer([1, 1], [0, 1]).join(), outer([0, 1], [1]).join());'
    ),
    'LOOP_IN_A_LOOP_CFF': 'console.log(outer(3).join(), outer(0).join());',
    'ARGUMENT_STORE_WITH_A_DEFAULT_READING_THE_ELEMENT_BEFORE_IT_CFF': '',
    'ARGUMENT_STORED_TO_A_VARIABLE_A_NESTED_WRAPPER_HANDS_ON_CFF': 'console.log(outer()(1)());',
    'WRAPPER_MADE_IN_A_BLOCK_PLACED_TWICE_CFF': (
        'console.log(outer([1, 1, 0]).length, outer([0, 0, 1])[2](7, 8, 9));'
    ),
    'NESTED_ARGUMENT_PATTERN_CFF': '',
    'NESTED_ARGUMENT_PATTERN_WITH_A_REST_AND_A_DEFAULT_READING_INTO_IT_CFF': '',
    'NESTED_ARGUMENT_PATTERN_AFTER_ANOTHER_STATEMENT_CFF': '',
    'NESTED_ARGUMENT_PATTERN_AFTER_A_STORE_TO_THE_NAMESPACE_CFF': '',
    'ROUTING_OBJECT_NAME_A_REST_PARAMETER_REBINDS_CFF': '',
    'ROUTING_SLOT_NAME_A_PARAMETER_REBINDS_CFF': '',
}
