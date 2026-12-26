"""
The parts of a string array an obfuscator adds to a program: the function `A` holding the strings,
an accessor `D` in each of the forms it is written in, and the rotation. The code of the accessors
is the obfuscator's own, with shorter names; the programs around it are written by hand, because
Node runs each of them.
"""
from __future__ import annotations

from test.lib.scripts import a_program


def a_table(*strings: str) -> str:
    return F'function A() {{ var s = {list(strings)!r}; A = function () {{ return s; }}; return A(); }}\n'


def a_rotation(checksum: str, target: int) -> str:
    return a_program(F"""
        (function (get, target) {{
          var a = get();
          while (!![]) {{
            try {{
              var c = {checksum};
              if (c === target) break; else a['push'](a['shift']());
            }} catch (e) {{ a['push'](a['shift']()); }}
          }}
        }}(A, {target}));
    """)


PLAIN = 'function D(i, k) { i = i - 0x0; var a = A(); var r = a[i]; return r; }\n'

_BASE64 = """
    var f = function (s) {
      var c = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';
      var o = '', r = '';
      for (var b = 0x0, u, e, p = 0x0; e = s['charAt'](p++); ~e && (u = b % 0x4 ? u * 0x40 + e : e,
        b++ % 0x4) ? o += String['fromCharCode'](0xff & u >> (-0x2 * b & 0x6)) : 0x0) {
        e = c['indexOf'](e);
      }
      for (var q = 0x0, l = o['length']; q < l; q++) {
        r += '%' + ('00' + o['charCodeAt'](q)['toString'](0x10))['slice'](-0x2);
      }
      return decodeURIComponent(r);
    };
"""

_RC4 = """
    var g = function (s, k) {
      var x = STATE, j = 0x0, q, r = '';
      s = f(s);
      var n;
      for (n = 0x0; n < 0x100; n++) { x[n] = n; }
      for (n = 0x0; n < 0x100; n++) {
        j = (j + x[n] + k['charCodeAt'](n % k['length'])) % 0x100, q = x[n], x[n] = x[j], x[j] = q;
      }
      n = 0x0, j = 0x0;
      for (var y = 0x0; y < s['length']; y++) {
        n = (n + 0x1) % 0x100, j = (j + x[n]) % 0x100, q = x[n], x[n] = x[j], x[j] = q,
        r += String['fromCharCode'](s['charCodeAt'](y) ^ x[(x[n] + x[j]) % 0x100]);
      }
      return r;
    };
"""


def _caching_in_its_arguments(helpers: str, helper: str, once: str, call: str, before_forwarding: str = '') -> str:
    return a_program(F"""
        function D(a, b) {{
          var t = A();
          D = function (i, k) {{
            i = i - 0x0;
            var v = t[i];
            if (D['ready'] === undefined) {{
              {helpers}
              D['read'] = {helper}, a = arguments, D['ready'] = !![];
            }}
            var w = t[0x0], m = i + w, h = a[m];
            return !h ? ({once}v = {call}, a[m] = v) : v = h, v;
          }};
          {before_forwarding}
          return D(a, b);
        }}
    """)


def _caching_in_an_object(helpers: str, helper: str, once: str, call: str) -> str:
    return a_program(F"""
        function D(i, k) {{
          i = i - 0x0;
          var t = A();
          var v = t[i];
          if (D['ready'] === undefined) {{
            {helpers}
            D['read'] = {helper}, D['kept'] = {{}}, D['ready'] = !![];
          }}
          var w = t[0x0], m = i + w, h = D['kept'][m];
          return !h ? ({once}v = {call}, D['kept'][m] = v) : v = h, v;
        }}
    """)


def _caching_until_the_table_turns(helpers: str, helper: str, once: str, call: str) -> str:
    return a_program(F"""
        function D(i, k) {{
          i = i - 0x0;
          var t = A();
          var v = t[i];
          if (D['ready'] === undefined) {{
            {helpers}
            D['read'] = {helper}, D['kept'] = {{}}, D['ready'] = !![];
          }}
          var w = t[0x0];
          D['state'] !== w && (D['kept'] = {{}}, D['state'] = w);
          var h = D['kept'][i];
          return h === undefined ? ({once}v = {call}, D['kept'][i] = v) : v = h, v;
        }}
    """)


_CHECKED_BASE64 = """
    var f = function (s) {
      var c = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';
      var o = '', r = '';
      var n = o + f;
      var w = ('' + function () { return 0x0; })['indexOf']('\\x0a') !== -0x1;
      for (var b = 0x0, u, e, p = 0x0; e = s['charAt'](p++); ~e && (u = b % 0x4 ? u * 0x40 + e : e,
        b++ % 0x4) ? o += w || n['charCodeAt'](p + 0xa) - 0xa !== 0x0
          ? String['fromCharCode'](0xff & u >> (-0x2 * b & 0x6)) : b : 0x0) {
        e = c['indexOf'](e);
      }
      for (var q = 0x0, l = o['length']; q < l; q++) {
        r += '%' + ('00' + o['charCodeAt'](q)['toString'](0x10))['slice'](-0x2);
      }
      return decodeURIComponent(r);
    };
"""

_WATCH = R"""
    var S = function (d) {
      this['decoder'] = d;
      this['states'] = [0x1, 0x0, 0x0];
      this['fresh'] = function(){return 'newState';};
      this['head'] = '\\w+ *\\(\\) *{\\w+ *';
      this['tail'] = '[\'|"].+[\'|"];? *}';
    };
    S['prototype']['check'] = function () {
      var g = new RegExp(this['head'] + this['tail']);
      var h = g['test'](this['fresh']['toString']()) ? --this['states'][0x1] : --this['states'][0x0];
      return this['run'](h);
    };
    S['prototype']['run'] = function (c) {
      if (!Boolean(~c)) { return c; }
      return this['next'](this['decoder']);
    };
    S['prototype']['next'] = function (d) {
      for (var m = 0x0, n = this['states']['length']; m < n; m++) {
        this['states']['push'](Math['round'](Math['random']()));
        n = this['states']['length'];
      }
      return d(this['states'][0x0]);
    };
    if (('' + function () { return 0x0; })['indexOf']('\x0a') === -0x1) { new S(D)['check'](); }
"""


def _defending_itself(helpers: str, helper: str, call: str, watched_once: bool) -> str:
    """
    An accessor watched for being formatted, which the obfuscator writes on one line.
    """
    kept = "D['kept'][i]"
    watch = F"if (D['once'] === undefined) {{ {_WATCH} D['once'] = !![]; }}" if watched_once else _WATCH
    lines = F"""
        function D(i, k) {{
          i = i - 0x0;
          var t = A();
          var v = t[i];
          if (D['ready'] === undefined) {{
            {helpers}
            D['read'] = {helper};
            D['kept'] = {{}};
            D['ready'] = !![];
          }}
          var w = t[0x0];
          if (D['state'] !== w) {{ D['kept'] = {{}}; D['state'] = w; }}
          var h = {kept};
          if (h === undefined) {{ {watch} v = {call}; {kept} = v; }} else {{ v = h; }}
          return v;
        }}
    """.splitlines()
    return ' '.join(line.strip() for line in lines) + '\n'


_OF_BASE64 = (_BASE64, 'f', '', "D['read'](v)")
_OF_RC4 = (
    _BASE64 + _RC4.replace('STATE', '[]'),
    'g',
    "D['once'] === undefined && (D['once'] = !![]), ",
    "D['read'](v, k)",
)
_OF_THE_NEWEST_RC4 = (_BASE64 + _RC4.replace('STATE', '{ __proto__: null }'), *_OF_RC4[1:])

BASE64_CACHING_IN_ITS_ARGUMENTS = _caching_in_its_arguments(*_OF_BASE64)

BASE64_CALLED_BEFORE_IT_FORWARDS = _caching_in_its_arguments(*_OF_BASE64, 'D(0x0);')

BASE64_CACHING_IN_AN_OBJECT = _caching_in_an_object(*_OF_BASE64)

BASE64 = {
    'base64 caching in its arguments': BASE64_CACHING_IN_ITS_ARGUMENTS,
    'base64 caching in an object': BASE64_CACHING_IN_AN_OBJECT,
    'base64 caching until the table turns': _caching_until_the_table_turns(*_OF_BASE64),
}

RC4 = {
    'rc4 caching in its arguments': _caching_in_its_arguments(*_OF_RC4),
    'rc4 caching in an object': _caching_in_an_object(*_OF_RC4),
    'rc4 caching until the table turns': _caching_until_the_table_turns(*_OF_THE_NEWEST_RC4),
}

BASE64_DEFENDING_ITSELF = _defending_itself(_CHECKED_BASE64, 'f', "D['read'](v)", False)

RC4_DEFENDING_ITSELF = _defending_itself(
    _CHECKED_BASE64 + _RC4.replace('STATE', '{ __proto__: null }'), 'g', "D['read'](v, k)", True
)
