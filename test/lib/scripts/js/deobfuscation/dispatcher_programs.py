from __future__ import annotations

A_LENGTH_HELPER = [
    'function setLen(fn, length = 1) {',
    '  Object["defineProperty"](fn, "length", { "value": length, "configurable": false });',
    '  return fn;',
    '}',
]


def a_router(
    dict_lines: list[str],
    *,
    router: str = 'd',
    payload: str = 'p',
    cache: str = 'c',
    lengths: str = '{}',
) -> list[str]:
    return [
        F'var {cache} = Object["create"](null);',
        F'var {payload};',
        F'function {router}(name, flagArg, returnTypeArg, fnLengths = {lengths}) {{',
        '  var output;',
        '  var fns = {',
        *dict_lines,
        '  };',
        F'  if (flagArg === "clearF") {{ {payload} = []; }}',
        '  if (flagArg === "createF") {',
        '    function createFunction() {',
        F'      var fn = function (...args) {{ {payload} = args; return fns[name].apply(this); }};',
        '      var fnLength = fnLengths[name];',
        '      if (fnLength) { setLen(fn, fnLength); }',
        '      return fn;',
        '    }',
        F'    output = {cache}[name] || ({cache}[name] = createFunction());',
        '  } else {',
        '    output = fns[name]();',
        '  }',
        '  if (returnTypeArg === "wrapF") { return { "wk": output }; }',
        '  else { return output; }',
        '}',
    ]


def a_dispatcher(
    dict_lines: list[str],
    tail_lines: list[str],
    *,
    prefix_lines: list[str] | None = None,
    lengths: str = '{}',
) -> str:
    """
    A program declaring the length helper and the router `d` with its payload `p` and its cache `c`,
    between *prefix_lines* and *tail_lines*.
    """
    return '\n'.join((
        *(prefix_lines or ()),
        *A_LENGTH_HELPER,
        *a_router(dict_lines, lengths=lengths),
        *tail_lines,
    ))
