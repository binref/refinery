from __future__ import annotations

from test.lib.scripts.js.deobfuscation.base91_programs import SLICED, decoder, slicing
from test.lib.scripts.js.differential import FileProgram, prints
from test.lib.scripts.js.text import a_program

A_DIRECT_EVAL_IN_A_DEFAULT_DECLARING_A_NAME = {
    'a var the eval declares, read by the body': FileProgram(
        a_program("""
            var v = 1;
            function f(x = eval('var v = 2')) { return v; }
            console.log(f());
            """),
        prints('2'),
        prints('1'),
    ),
    'a var the eval declares, read by a later default': FileProgram(
        a_program("""
            var v = 1;
            function f(a = eval('var v = 2'), b = v) { return b; }
            console.log(f());
            """),
        prints('2'),
        prints('1'),
    ),
}

A_DIRECT_EVAL_IN_A_BODY_DECLARING_A_NAME = {
    'a var the eval declares, read by the body': FileProgram(
        a_program("""
            var v = 1;
            function f(c) { eval(c); return v; }
            console.log(f("var v = 2"));
            """),
        prints('2'),
        prints('1'),
    ),
    'a var the eval declares, read by a function the body declares': FileProgram(
        a_program("""
            var v = 1;
            function f(c) { eval(c); function g() { return v; } return g(); }
            console.log(f("var v = 2"));
            """),
        prints('2'),
        prints('1'),
    ),
    'a var an eval below and declares, read by the body': FileProgram(
        a_program("""
            var x = 1;
            function f(c) { c && eval("var x = 2"); return x; }
            console.log(f(false), f(true));
            """),
        prints('1 2'),
        prints('1 1'),
    ),
    'a var an eval in an arm of a conditional declares, read by the body': FileProgram(
        a_program("""
            var x = 1;
            function f(c) { c ? eval("var x = 2") : 0; return x; }
            console.log(f(false), f(true));
            """),
        prints('1 2'),
        prints('1 1'),
    ),
}

A_VARIABLE_AN_UNREADABLE_EVAL_ASSIGNS_READ_BY_A_FUNCTION = {
    'the eval at the top of the file': FileProgram(
        a_program("""
            var s = "abc";
            function f(n) { return s.slice(n); }
            eval(Math.random() < 2 ? "s = 'xyz'" : "");
            console.log(f(Math.random() > 2 ? 0 : 1));
            """),
        prints('yz'),
        prints('yz'),
    ),
    'the eval in another function': FileProgram(
        a_program("""
            var s = "abc";
            function f(n) { return s.slice(n); }
            function g() { eval(Math.random() < 2 ? "s = 'xyz'" : ""); }
            g();
            console.log(f(Math.random() > 2 ? 0 : 1));
            """),
        prints('yz'),
        prints('yz'),
    ),
    'the long string of a slicing accessor': FileProgram(
        SLICED
        + decoder('S_decode') + '\n'
        + slicing('S', 'S_decode') + '\n'
        + 'eval(Math.random() < 2 ? "strs = " + JSON.stringify("XXlrCD^") : "");\n'
        + 'console.log(S(2, 5));\n',
        prints('Fizz'),
        prints('Fizz'),
    ),
}

A_NAMESPACE_AN_UNREADABLE_EVAL_CHANGES = {
    'a key the eval deletes': FileProgram(
        a_program("""
            var X = {};
            X.k = 1;
            eval(process.argv[2] || 'delete X.k');
            console.log('k' in X);
            """),
        prints('false'),
        prints('false'),
    ),
}
