"""
The parts of a string array an obfuscator adds to a program: the function or the variable `A`
holding the strings, an accessor `D` in each of the forms it is written in, and the rotation. The
code of the accessors is the obfuscator's own, with shorter names; the programs around it are
written by hand, because Node runs each of them.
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


def a_variable(*strings: str) -> str:
    return F'var A = {list(strings)!r};\n'


def a_counted_rotation(turns: int | str) -> str:
    return a_program(F"""
        (function (a, n) {{
          var f = function (k) {{ while (--k) {{ a['push'](a['shift']()); }} }};
          f(++n);
        }}(A, {turns}));
    """)


def a_rotation_of_a_variable(checksum: str, target: int) -> str:
    return a_rotation(checksum, target).replace('var a = get();', '').replace('(get, target)', '(a, target)')


def reading_a_variable(accessor: str) -> str:
    return accessor.replace('var t = A();', '').replace('t[', 'A[')


PLAIN_READING_A_VARIABLE = 'var D = function (i, k) { i = i - 0x0; var v = A[i]; return v; };\n'

PLAIN_REPLACING_ITSELF = a_program("""
    function D(a, b) {
      return D = function (i, k) { i = i - 0x0; var v = A[i]; return v; }, D(a, b);
    }
""")

_COOKIE_CHECK = R"""
    (function (a, n) {
      var f = function (k) { while (--k) { a['push'](a['shift']()); } };
      var g = function () {
        var h = {
          'data': { 'key': 'cookie', 'value': 'timeout' },
          'setCookie': function (r, s, v, o) {
            o = o || {};
            var u = s + '=' + v;
            var w = 0x0;
            for (var w = 0x0, l = r['length']; w < l; w++) {
              var x = r[w];
              u += ';\x20' + x;
              var y = r[x];
              r['push'](y);
              l = r['length'];
              if (y !== !![]) { u += '=' + y; }
            }
            o['cookie'] = u;
          },
          'removeCookie': function () { return 'dev'; },
          'getCookie': function (p, q) {
            p = p || function (z) { return z; };
            var m = p(new RegExp('(?:^|;\x20)' + q['replace'](/([.$?*|{}()[]\/+^])/g, '$1') + '=([^;]*)'));
            var c = function (e, t) { e(++t); };
            c(f, n);
            return m ? decodeURIComponent(m[0x1]) : undefined;
          }
        };
        var i = function () {
          var j = new RegExp('\x5cw+\x20*\x5c(\x5c)\x20*{\x5cw+\x20*[\x27|\x22].+[\x27|\x22];?\x20*}');
          return j['test'](h['removeCookie']['toString']());
        };
        h['updateCookie'] = i;
        var b = '';
        var d = h['updateCookie']();
        if (!d) {
          h['setCookie'](['*'], 'counter', 0x1);
        } else if (d) {
          b = h['getCookie'](null, 'counter');
        } else {
          h['removeCookie']();
        }
      };
      g();
    }(A, TURNS));
"""


def a_rotation_behind_a_cookie_check(turns: int) -> str:
    """
    A rotation that turns nothing where its code was formatted, which the obfuscator writes on one
    line.
    """
    lines = _COOKIE_CHECK.replace('TURNS', str(turns)).replace("{ return 'dev'; }", "{return 'dev';}").splitlines()
    return ' '.join(line.strip() for line in lines) + '\n'


_GLOBAL_OBJECTS = {
    'made from text': """
        var g = function () {
          var r;
          try { r = Function('return (function() ' + '{}.constructor("return this")( )' + ');')(); } catch (e) { r = window; }
          return r;
        };
        var w = g();
    """,
    'told by its type': """
        var w = typeof window !== 'undefined' ? window
          : typeof process === 'object' && typeof require === 'function' && typeof global === 'object' ? global : this;
    """,
}

_ATOB = """
    function (z) {
      var c = 'ALPHABET';
      var s = String(z)['replace'](/=+$/, '');
      for (var b = 0x0, u, e, p = 0x0, o = ''; e = s['charAt'](p++); ~e && (u = b % 0x4 ? u * 0x40 + e : e,
        b++ % 0x4) ? o += String['fromCharCode'](0xff & u >> (-0x2 * b & 0x6)) : 0x0) { e = c['indexOf'](e); }
      return o;
    }
"""

_ATOB_OF_THE_HOST = _ATOB.replace('ALPHABET', 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')

_ATOB_OF_ITS_OWN = _ATOB.replace('ALPHABET', 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=')

_DECODES_BASE64 = """
    D['read'] = function (z) {
      var s = atob(z);
      var r = [];
      for (var q = 0x0, l = s['length']; q < l; q++) {
        r += '%' + ('00' + s['charCodeAt'](q)['toString'](0x10))['slice'](-0x2);
      }
      return decodeURIComponent(r);
    };
"""

_DECODES_RC4 = """
    var h = function (s, k) {
      var x = [], j = 0x0, q, r = '', z = '';
      s = atob(s);
      for (var m = 0x0, l = s['length']; m < l; m++) {
        z += '%' + ('00' + s['charCodeAt'](m)['toString'](0x10))['slice'](-0x2);
      }
      s = decodeURIComponent(z);
      var n;
      for (n = 0x0; n < 0x100; n++) { x[n] = n; }
      for (n = 0x0; n < 0x100; n++) {
        j = (j + x[n] + k['charCodeAt'](n % k['length'])) % 0x100;
        q = x[n]; x[n] = x[j]; x[j] = q;
      }
      n = 0x0; j = 0x0;
      for (var y = 0x0; y < s['length']; y++) {
        n = (n + 0x1) % 0x100; j = (j + x[n]) % 0x100;
        q = x[n]; x[n] = x[j]; x[j] = q;
        r += String['fromCharCode'](s['charCodeAt'](y) ^ x[(x[n] + x[j]) % 0x100]);
      }
      return r;
    };
    D['read'] = h;
"""


def _reading_through_atob(atob: str, decodes: str, once: str, call: str) -> str:
    return a_program(F"""
        var D = function (i, k) {{
          i = i - 0x0;
          var v = A[i];
          if (D['ready'] === undefined) {{
            {atob}
            {decodes}
            D['kept'] = {{}};
            D['ready'] = !![];
          }}
          var y = D['kept'][i];
          if (y === undefined) {{ {once} v = {call}; D['kept'][i] = v; }} else {{ v = y; }}
          return v;
        }};
    """)


_READS_BASE64 = (_DECODES_BASE64, '', "D['read'](v)")

_READS_RC4 = (_DECODES_RC4, "if (D['once'] === undefined) { D['once'] = !![]; }", "D['read'](v, k)")

_WAYS_TO_ATOB = {
    F'through the atob of a global object {found}':
        F"(function () {{ {code} w['atob'] || (w['atob'] = {_ATOB_OF_THE_HOST}); }}());"
    for found, code in _GLOBAL_OBJECTS.items()
}

BASE64_THROUGH_THE_HOST = {way: _reading_through_atob(atob, *_READS_BASE64) for way, atob in _WAYS_TO_ATOB.items()}

RC4_THROUGH_THE_HOST = {way: _reading_through_atob(atob, *_READS_RC4) for way, atob in _WAYS_TO_ATOB.items()}

BASE64_THROUGH_THE_HOST_DEFENDING_ITSELF = ' '.join(
    line.strip()
    for line in _reading_through_atob(next(iter(_WAYS_TO_ATOB.values())), _DECODES_BASE64, _WATCH, "D['read'](v)").splitlines()
) + '\n'

BASE64_THROUGH_ITS_OWN_ATOB = _reading_through_atob(F'var atob = {_ATOB_OF_ITS_OWN};', *_READS_BASE64)

RC4_THROUGH_ITS_OWN_ATOB = _reading_through_atob(F'var atob = {_ATOB_OF_ITS_OWN};', *_READS_RC4)
