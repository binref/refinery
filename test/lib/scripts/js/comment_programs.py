"""
Programs holding a comment, each with the text the printer writes for it and the text it writes once
the comment is gone, shared by the tests of the comment carriers and of the parser's recovery.
"""
from __future__ import annotations

import inspect

A_COMMENT_LEADING_A_STATEMENT = {
    '/* a */ x = 1;': (
        inspect.cleandoc("""
            /* a */
            x = 1;
        """),
        'x = 1;',
    ),
    inspect.cleandoc("""
        // a
        x = 1;
    """): (
        inspect.cleandoc("""
            // a
            x = 1;
        """),
        'x = 1;',
    ),
    'x = 1; /* a */ y = 2;': (
        inspect.cleandoc("""
            x = 1;
            /* a */
            y = 2;
        """),
        inspect.cleandoc("""
            x = 1;
            y = 2;
        """),
    ),
    inspect.cleandoc("""
        x = 1; // a
        y = 2;
    """): (
        inspect.cleandoc("""
            x = 1;
            // a
            y = 2;
        """),
        inspect.cleandoc("""
            x = 1;
            y = 2;
        """),
    ),
    'function f() { /* a */ return 1; }': (
        inspect.cleandoc("""
            function f() {
              /* a */
              return 1;
            }
        """),
        inspect.cleandoc("""
            function f() {
              return 1;
            }
        """),
    ),
    '{ /* a */ x = 1; }': (
        inspect.cleandoc("""
            {
              /* a */
              x = 1;
            }
        """),
        inspect.cleandoc("""
            {
              x = 1;
            }
        """),
    ),
    'class C { /* a */ m() {} }': (
        inspect.cleandoc("""
            class C {
              /* a */
              m() {}
            }
        """),
        inspect.cleandoc("""
            class C {
              m() {}
            }
        """),
    ),
    'class C { m() {} /* a */ n() {} }': (
        inspect.cleandoc("""
            class C {
              m() {}
              /* a */
              n() {}
            }
        """),
        inspect.cleandoc("""
            class C {
              m() {}
              n() {}
            }
        """),
    ),
    'switch (x) { /* a */ case 1: y; }': (
        inspect.cleandoc("""
            switch (x) {
              /* a */
              case 1:
                y;
            }
        """),
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
            }
        """),
    ),
    'switch (x) { case 1: y; /* a */ case 2: z; }': (
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
              /* a */
              case 2:
                z;
            }
        """),
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
              case 2:
                z;
            }
        """),
    ),
    'switch (x) { case 1: /* a */ y; }': (
        inspect.cleandoc("""
            switch (x) {
              case 1:
                /* a */
                y;
            }
        """),
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
            }
        """),
    ),
    'switch (x) { case 1: y; /* a */ default: z; }': (
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
              /* a */
              default:
                z;
            }
        """),
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
              default:
                z;
            }
        """),
    ),
    'l: /* a */ x = 1;': (
        'l: /* a */ x = 1;',
        'l: x = 1;',
    ),
    inspect.cleandoc("""
        l: // a
        x = 1;
    """): (
        inspect.cleandoc("""
            l: // a
            x = 1;
        """),
        'l: x = 1;',
    ),
}

A_COMMENT_LEADING_A_CLAUSE_BODY = {
    'if (a) /* c */ x = 1;': (
        inspect.cleandoc("""
            if (a) {
              /* c */
              x = 1;
            }
        """),
        inspect.cleandoc("""
            if (a) {
              x = 1;
            }
        """),
    ),
    'if (a) { x; } else /* c */ y;': (
        inspect.cleandoc("""
            if (a) {
              x;
            } else {
              /* c */
              y;
            }
        """),
        inspect.cleandoc("""
            if (a) {
              x;
            } else {
              y;
            }
        """),
    ),
    'if (a) /* c */ { x; }': (
        inspect.cleandoc("""
            if (a) /* c */ {
              x;
            }
        """),
        inspect.cleandoc("""
            if (a) {
              x;
            }
        """),
    ),
    inspect.cleandoc("""
        if (a) // c
        { x; }
    """): (
        inspect.cleandoc("""
            if (a) // c
            {
              x;
            }
        """),
        inspect.cleandoc("""
            if (a) {
              x;
            }
        """),
    ),
    'if (a) { x; } else /* c */ { y; }': (
        inspect.cleandoc("""
            if (a) {
              x;
            } else /* c */ {
              y;
            }
        """),
        inspect.cleandoc("""
            if (a) {
              x;
            } else {
              y;
            }
        """),
    ),
    'for (;;) /* c */ x;': (
        inspect.cleandoc("""
            for (; ; ) {
              /* c */
              x;
            }
        """),
        inspect.cleandoc("""
            for (; ; ) {
              x;
            }
        """),
    ),
    'while (a) /* c */ x;': (
        inspect.cleandoc("""
            while (a) {
              /* c */
              x;
            }
        """),
        inspect.cleandoc("""
            while (a) {
              x;
            }
        """),
    ),
    'do /* c */ x; while (a);': (
        inspect.cleandoc("""
            do {
              /* c */
              x;
            } while (a);
        """),
        inspect.cleandoc("""
            do {
              x;
            } while (a);
        """),
    ),
    'with (o) /* c */ x;': (
        inspect.cleandoc("""
            with (o) {
              /* c */
              x;
            }
        """),
        inspect.cleandoc("""
            with (o) {
              x;
            }
        """),
    ),
    'for (;;) /* c */ ;': (
        inspect.cleandoc("""
            for (; ; ) {
              /* c */
              ;
            }
        """),
        inspect.cleandoc("""
            for (; ; ) {
              ;
            }
        """),
    ),
    'for (;;) /* c */ { x; }': (
        inspect.cleandoc("""
            for (; ; ) /* c */ {
              x;
            }
        """),
        inspect.cleandoc("""
            for (; ; ) {
              x;
            }
        """),
    ),
}

A_COMMENT_BEHIND_THE_LAST_ITEM = {
    'x = 1; /* a */': (
        inspect.cleandoc("""
            x = 1;
            /* a */
        """),
        'x = 1;',
    ),
    inspect.cleandoc("""
        x = 1;
        // a
    """): (
        inspect.cleandoc("""
            x = 1;
            // a
        """),
        'x = 1;',
    ),
    'x = 1; <!-- a': (
        inspect.cleandoc("""
            x = 1;
            <!-- a
        """),
        'x = 1;',
    ),
    inspect.cleandoc("""
        x = 1;
        --> a
    """): (
        inspect.cleandoc("""
            x = 1;
            --> a
        """),
        'x = 1;',
    ),
    '/* a */': (
        '/* a */',
        '',
    ),
    '// a': (
        '// a',
        '',
    ),
    '/* a */ /* b */': (
        inspect.cleandoc("""
            /* a */
            /* b */
        """),
        '',
    ),
    'function f() { x; /* a */ }': (
        inspect.cleandoc("""
            function f() {
              x;
              /* a */
            }
        """),
        inspect.cleandoc("""
            function f() {
              x;
            }
        """),
    ),
    'function f() { /* a */ }': (
        inspect.cleandoc("""
            function f() {
              /* a */
            }
        """),
        'function f() {}',
    ),
    inspect.cleandoc("""
        function f() { x; // a
        }
    """): (
        inspect.cleandoc("""
            function f() {
              x;
              // a
            }
        """),
        inspect.cleandoc("""
            function f() {
              x;
            }
        """),
    ),
    'class C { m() {} /* a */ }': (
        inspect.cleandoc("""
            class C {
              m() {}
              /* a */
            }
        """),
        inspect.cleandoc("""
            class C {
              m() {}
            }
        """),
    ),
    'class C { /* a */ }': (
        inspect.cleandoc("""
            class C {
              /* a */
            }
        """),
        'class C {}',
    ),
    'switch (x) { case 1: y; /* a */ }': (
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
              /* a */
            }
        """),
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
            }
        """),
    ),
    'switch (x) { /* a */ }': (
        inspect.cleandoc("""
            switch (x) {
              /* a */
            }
        """),
        'switch (x) {}',
    ),
    'class C { static { x; /* a */ } }': (
        inspect.cleandoc("""
            class C {
              static {
                x;
                /* a */
              }
            }
        """),
        inspect.cleandoc("""
            class C {
              static {
                x;
              }
            }
        """),
    ),
    'class C { static { /* a */ } }': (
        inspect.cleandoc("""
            class C {
              static {
                /* a */
              }
            }
        """),
        inspect.cleandoc("""
            class C {
              static {}
            }
        """),
    ),
    '{ x; /* a */ } y;': (
        inspect.cleandoc("""
            {
              x;
              /* a */
            }
            y;
        """),
        inspect.cleandoc("""
            {
              x;
            }
            y;
        """),
    ),
    '{ /* a */ } y;': (
        inspect.cleandoc("""
            {
              /* a */
            }
            y;
        """),
        inspect.cleandoc("""
            {}
            y;
        """),
    ),
    'if (a) { x; /* a */ }': (
        inspect.cleandoc("""
            if (a) {
              x;
              /* a */
            }
        """),
        inspect.cleandoc("""
            if (a) {
              x;
            }
        """),
    ),
    'x = () => { y; /* a */ };': (
        inspect.cleandoc("""
            x = () => {
              y;
              /* a */
            };
        """),
        inspect.cleandoc("""
            x = () => {
              y;
            };
        """),
    ),
    'x = { m() { y; /* a */ } };': (
        inspect.cleandoc("""
            x = { m() {
              y;
              /* a */
            } };
        """),
        inspect.cleandoc("""
            x = { m() {
              y;
            } };
        """),
    ),
}

#: A comment standing where no carrier does is carried by the next statement, which may be the first
#: one of a block opening behind it, or by the end of the file, and comes back there.
A_COMMENT_NO_CARRIER_STANDS_AT = {
    'try /* c */ { x; } catch (e) /* d */ { y; } finally /* e */ { z; }': (
        inspect.cleandoc("""
            try {
              /* c */
              x;
            } catch (e) {
              /* d */
              y;
            } finally {
              /* e */
              z;
            }
        """),
        inspect.cleandoc("""
            try {
              x;
            } catch (e) {
              y;
            } finally {
              z;
            }
        """),
    ),
    'function f() /* c */ { x; }': (
        inspect.cleandoc("""
            function f() {
              /* c */
              x;
            }
        """),
        inspect.cleandoc("""
            function f() {
              x;
            }
        """),
    ),
    'class C /* c */ { m() {} }': (
        inspect.cleandoc("""
            class C {
              /* c */
              m() {}
            }
        """),
        inspect.cleandoc("""
            class C {
              m() {}
            }
        """),
    ),
    'switch (x) /* c */ { case 1: y; }': (
        inspect.cleandoc("""
            switch (x) {
              /* c */
              case 1:
                y;
            }
        """),
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
            }
        """),
    ),
    'x = () => /* c */ { y; };': (
        inspect.cleandoc("""
            x = () => {
              /* c */
              y;
            };
        """),
        inspect.cleandoc("""
            x = () => {
              y;
            };
        """),
    ),
    'x = () => /* c */ y;': (
        inspect.cleandoc("""
            x = () => y;
            /* c */
        """),
        'x = () => y;',
    ),
    'export /* c */ default x;': (
        inspect.cleandoc("""
            export default x;
            /* c */
        """),
        'export default x;',
    ),
    'export /* c */ var x = 1;': (
        inspect.cleandoc("""
            export var x = 1;
            /* c */
        """),
        'export var x = 1;',
    ),
    'export default /* c */ function f() {}': (
        inspect.cleandoc("""
            export default function f() {}
            /* c */
        """),
        'export default function f() {}',
    ),
    'x = f(/* c */ 1); y = 2;': (
        inspect.cleandoc("""
            x = f(1);
            /* c */
            y = 2;
        """),
        inspect.cleandoc("""
            x = f(1);
            y = 2;
        """),
    ),
    'x = f(/* c */ 1);': (
        inspect.cleandoc("""
            x = f(1);
            /* c */
        """),
        'x = f(1);',
    ),
    'for (/* c */ let i = 0; i < 1; i++) x;': (
        inspect.cleandoc("""
            for (let i = 0; i < 1; i++) {
              /* c */
              x;
            }
        """),
        inspect.cleandoc("""
            for (let i = 0; i < 1; i++) {
              x;
            }
        """),
    ),
    'x = { a: 1 /* c */ }; y;': (
        inspect.cleandoc("""
            x = { a: 1 };
            /* c */
            y;
        """),
        inspect.cleandoc("""
            x = { a: 1 };
            y;
        """),
    ),
    'x = [1, /* c */ 2]; y;': (
        inspect.cleandoc("""
            x = [1, 2];
            /* c */
            y;
        """),
        inspect.cleandoc("""
            x = [1, 2];
            y;
        """),
    ),
}

A_HASH_BANG_LINE = {
    inspect.cleandoc("""
        #!/usr/bin/env node
        x = 1;
    """): (
        inspect.cleandoc("""
            #!/usr/bin/env node
            x = 1;
        """),
        'x = 1;',
    ),
    '#!/usr/bin/env node': (
        '#!/usr/bin/env node',
        '',
    ),
    '#!/usr/bin/env node\n': (
        '#!/usr/bin/env node',
        '',
    ),
    inspect.cleandoc("""
        #!/usr/bin/env node
        /* a */ x = 1; /* b */
    """): (
        inspect.cleandoc("""
            #!/usr/bin/env node
            /* a */
            x = 1;
            /* b */
        """),
        'x = 1;',
    ),
    inspect.cleandoc("""
        #!/usr/bin/env node
        // a
    """): (
        inspect.cleandoc("""
            #!/usr/bin/env node
            // a
        """),
        '',
    ),
}

#: In `x = / /* c` the two slashes are the regular expression `/ /`, so `/*` opens no comment: the
#: first file reads as `x = / / * c`, and the second is refused, since its last slash opens a
#: regular expression nothing closes.
A_SLASH_THAT_OPENS_NO_COMMENT = {
    'x = / /* c': (
        'x = / / * c;',
        'x = / / * c;',
    ),
    'x = / /* c */': (
        'x = / /* c */',
        'x = / /* c */',
    ),
}


def every_program_holding_a_comment() -> dict[str, tuple[str, str]]:
    return {
        **A_COMMENT_LEADING_A_STATEMENT,
        **A_COMMENT_LEADING_A_CLAUSE_BODY,
        **A_COMMENT_BEHIND_THE_LAST_ITEM,
        **A_COMMENT_NO_CARRIER_STANDS_AT,
        **A_HASH_BANG_LINE,
        'x = / /* c': A_SLASH_THAT_OPENS_NO_COMMENT['x = / /* c'],
    }
