from __future__ import annotations

from test.lib.scripts.js.text import a_program_of_lines


def a_string_array_whose_rotation_runs(
    holder_head: str = 'function',
    target: int = 3,
    replacement_head: str = 'function',
    rotation_head: str = 'function',
) -> str:
    return a_program_of_lines(
        F"{holder_head} A() {{ var s = ['3', '5'];"
        F' A = {replacement_head} () {{ return s; }}; return A(); }}',
        'function ACC(i, k) { i = i - 0; var a = A();'
        ' var r = a[i]; return r; }',
        F'({rotation_head} (getArray, target) {{',
        '  var arr = getArray();',
        '  while (!![]) {',
        '    try {',
        '      var sum = parseInt(ACC(0)) / 1;',
        "      if (sum === target) break; else arr['push'](arr['shift']());",
        "    } catch (e) { arr['push'](arr['shift']()); }",
        '  }',
        F'}})(A, {target});',
        'console.log(ACC(0));',
    )
