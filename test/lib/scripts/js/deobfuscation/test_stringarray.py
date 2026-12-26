from __future__ import annotations

import inspect
import re

from test import TestBase, opportunity, todo, wontfix
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.deobfuscation.string_array_programs import (
    BASE64,
    BASE64_CACHING_IN_AN_OBJECT,
    BASE64_CACHING_IN_ITS_ARGUMENTS,
    BASE64_CALLED_BEFORE_IT_FORWARDS,
    BASE64_DEFENDING_ITSELF,
    PLAIN,
    RC4,
    RC4_DEFENDING_ITSELF,
    a_rotation,
    a_table,
)
from test.lib.scripts.js.differential import (
    BOTH_MODELS,
    each_program_still_prints,
    prints,
    what_each_deobfuscated_script_pins,
    what_each_deobfuscated_script_prints,
    what_each_script_pins,
    what_each_script_prints,
)
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.run import deobfuscate_source, deobfuscate_with_only, folded

from refinery.lib.scripts import _replace_in_parent
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.deobfuscation.stringarray import JsStringArrayResolver
from refinery.lib.scripts.js.deobfuscation.stringarray.codec import Encoding
from refinery.lib.scripts.js.deobfuscation.stringarray.kits import (
    array_function,
    find_accessor_functions,
)
from refinery.lib.scripts.js.model import JsIdentifier, JsNumericLiteral
from refinery.lib.scripts.js.options import ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer


class TestStringArray(TestJsDeobfuscator):

    _DEFAULT_PRESET_BODY = (
        r"(function(_0x13a108,_0x20b5f6){var _0x2bca43=_0x1b07,_0x36965a=_0x13a108();while(!![]){try{var _0x29"
        r"3699=-parseInt(_0x2bca43(0xa7))/0x1+-parseInt(_0x2bca43(0xa1))/0x2*(-parseInt(_0x2bca43(0xab))/0x3)+"
        r"parseInt(_0x2bca43(0xa3))/0x4*(-parseInt(_0x2bca43(0xa9))/0x5)+parseInt(_0x2bca43(0xa6))/0x6+parseIn"
        r"t(_0x2bca43(0xaa))/0x7*(parseInt(_0x2bca43(0xa2))/0x8)+-parseInt(_0x2bca43(0xa4))/0x9*(-parseInt(_0x"
        r"2bca43(0xa5))/0xa)+-parseInt(_0x2bca43(0xa0))/0xb;if(_0x293699===_0x20b5f6)break;else _0x36965a['pus"
        r"h'](_0x36965a['shift']());}catch(_0x35acf4){_0x36965a['push'](_0x36965a['shift']());}}}(_0x2fc0,0x82"
        r"7c2));function _0x1b07(_0x3a2c1f,_0x271b5b){_0x3a2c1f=_0x3a2c1f-0xa0;var _0x2fc00e=_0x2fc0();var _0x"
        r"1b0775=_0x2fc00e[_0x3a2c1f];return _0x1b0775;}var msg=_0xe6abe5(0xac);function _0x2fc0(){var _0x581e"
        r"61=['2435007zbgngY','test\x20string','12767458FlCTYp','2BveYOA','96VHQLDe','160CSMRCB','486kcIkKD','"
        r"183450npXmbZ','4067550xFhrYl','462884STmCds','log','50725EqKMLb','48769HzjsUR'];_0x2fc0=function(){r"
        r"eturn _0x581e61;};return _0x2fc0();}console[_0xe6abe5(0xa8)](msg);"
    )

    _ANOTHER_DEFAULT_PRESET = (
        r"var a0_0x2c3e37=a0_0x49d0;(function(_0x22f723,_0x2ae067){var _0x44e1b5=a0_0x49d0,_0x233725=_0x22f723"
        r"();while(!![]){try{var _0x42191d=-parseInt(_0x44e1b5(0x118))/0x1*(parseInt(_0x44e1b5(0x115))/0x2)+-p"
        r"arseInt(_0x44e1b5(0x114))/0x3+-parseInt(_0x44e1b5(0x10f))/0x4+parseInt(_0x44e1b5(0x112))/0x5*(parseI"
        r"nt(_0x44e1b5(0x110))/0x6)+-parseInt(_0x44e1b5(0x113))/0x7+-parseInt(_0x44e1b5(0x111))/0x8+parseInt(_"
        r"0x44e1b5(0x117))/0x9;if(_0x42191d===_0x2ae067)break;else _0x233725['push'](_0x233725['shift']());}ca"
        r"tch(_0x26885e){_0x233725['push'](_0x233725['shift']());}}}(a0_0x5e20,0x76d77));function a0_0x5e20(){"
        r"var _0xebcd2e=['6187984HjEGYX','3025955lELTMk','5609527CXgeZA','2102268YTUxUr','393990qBBLKs','other"
        r"\x20text','28457280NRcwqd','4jVcUTN','log','866964rjPxvH','6EHpCtJ'];a0_0x5e20=function(){return _0x"
        r"ebcd2e;};return a0_0x5e20();}var note=a0_0x2c3e37(0x116);function a0_0x49d0(_0x1d9b53,_0x12948e){_0x"
        r"1d9b53=_0x1d9b53-0x10e;var _0x5e2043=a0_0x5e20();var _0x49d07b=_0x5e2043[_0x1d9b53];return _0x49d07b"
        r";}console[a0_0x2c3e37(0x10e)](note);"
    )

    @classmethod
    def _default_preset(cls, accessor: str = '_0xe6abe5') -> str:
        source = cls._DEFAULT_PRESET_BODY
        if accessor == '_0xe6abe5':
            return F'var _0xe6abe5=_0x1b07;{source}'
        return source.replace('_0xe6abe5', accessor)

    def test_string_array_default_preset(self):
        result = self._deobfuscate(self._default_preset())
        self.assertEqual("console.log('test string');", result)

    def test_string_array_without_rotation(self):
        result = self._deobfuscate(_UNROTATED_SOURCE)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_indices_spelled_as_strings(self):
        preset = self._default_preset()
        source = preset.replace(
            '_0xe6abe5(0xac)', "_0xe6abe5('0xac')"
        ).replace(
            '_0xe6abe5(0xa8)', "_0xe6abe5('0xa8')"
        )
        self.assertEqual(preset.count('_0xe6abe5('), source.count("_0xe6abe5('0x"))
        self.assertEqual("console.log('test string');", self._deobfuscate(source))

    def test_string_array_checksum_indices_spelled_as_strings(self):
        preset = self._default_preset()
        source = re.sub(r'_0x2bca43\((0x[0-9a-f]+)\)', r"_0x2bca43('\1')", preset)
        self.assertEqual(preset.count('_0x2bca43(0x'), source.count("_0x2bca43('0x"))
        self.assertEqual("console.log('test string');", self._deobfuscate(source))

    def test_string_array_index_string_that_is_no_number_keeps_its_call(self):
        """
        The decoder's subtraction reads `'1_72'` as `NaN`: a numeric separator is allowed in a
        numeric literal but not in a string converted to a number.
        """
        source = self._default_preset().replace('_0xe6abe5(0xac)', "_0xe6abe5('1_72')")
        self.assertIn("var msg = _0x1b07('1_72');", self._deobfuscate(source).splitlines())

    def test_string_array_parameter_named_like_the_decoder_keeps_its_call(self):
        source = self._default_preset() + 'function g(_0x1b07){return _0x1b07(0xac);}unknown(g);'
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log('test string');
                function g(_0x1b07) {
                  return _0x1b07(0xac);
                }
                unknown(g);
                """
            ),
            self._deobfuscate(source),
        )

    def test_string_array_local_named_like_an_alias_keeps_its_call(self):
        source = self._default_preset() + (
            'function g(){var _0xe6abe5=unknown();return _0xe6abe5(0xac);}unknown(g);'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log('test string');
                function g() {
                  var _0xe6abe5 = unknown();
                  return _0xe6abe5(0xac);
                }
                unknown(g);
                """
            ),
            self._deobfuscate(source),
        )

    def test_string_array_index_read_from_an_object_stored_to_after_its_literal(self):
        source = self._default_preset() + 'var o={k:0xac};o.k=0xa8;console.log(_0xe6abe5(o.k));'
        result = self._deobfuscate(source)
        self.assertIn(result.splitlines()[-1], {
            'console.log(_0x1b07(o.k));',
            "console.log('log');",
        })

    def test_string_array_decoder_that_changes_its_index_before_subtracting_is_not_read(self):
        source = _UNROTATED_SOURCE.replace(
            '_0x3a2c1f=_0x3a2c1f-0x0;',
            '_0x3a2c1f=0x1-_0x3a2c1f;_0x3a2c1f=_0x3a2c1f-0x0;',
        ).replace(
            r"['log','test\x20string']",
            r"['test\x20string','log']",
        )
        self.assertEqual(_UNROTATED_SOURCE.count('_0x3a2c1f=') + 1, source.count('_0x3a2c1f='))
        self.assertIn(r"['test\x20string','log']", source)
        result = self._deobfuscate(source)
        self.assertIn(result.splitlines()[-1], {
            'console[_0x1b07(0x0)](msg);',
            "console.log('test string');",
        })

    def test_string_array_decoder_with_a_fractional_offset_is_not_read(self):
        source = _UNROTATED_SOURCE.replace('_0x3a2c1f-0x0;', '_0x3a2c1f-0.5;')
        self.assertNotEqual(_UNROTATED_SOURCE, source)
        self.assertEqual('console[_0x1b07(0x0)](msg);', self._deobfuscate(source).splitlines()[-1])

    def test_string_array_self_overwriting_decoder_reusing_its_parameter_names(self):
        source = (
            "function V(){var a=['str0','str1','str2'];V=function(){return a;};return V();}"
            'function N(t,n){const Y=V();N=function(t,n){t=t-0x10;let R=Y[t];return R;};return N(t,n);}'
            'console.log(N(0x11));'
        )
        self.assertEqual("console.log('str1');", self._deobfuscate(source))

    def test_string_array_self_overwriting_decoder_that_changes_its_index_before_forwarding(self):
        source = (
            "function V(){var a=['str0','str1','str2'];V=function(){return a;};return V();}"
            'function N(t,n){const Y=V();t=t+0x1;N=function(Z,o){Z=Z-0x10;let R=Y[Z];return R;};'
            'return N(t,n);}'
            'console.log(N(0x10));'
        )
        self.assertIn(self._deobfuscate(source).splitlines()[-1], {
            'console.log(N(0x10));',
            "console.log('str1');",
        })

    def test_string_array_decoder_declared_again_later_answers_every_call_with_the_later_declaration(self):
        source = _UNROTATED_SOURCE + "function _0x1b07(a,b){return 'evil';}"
        self.assertEqual("console.evil('evil');", self._deobfuscate(source))

    def test_string_array_decoder_replaced_by_a_var_of_its_name_answers_every_call_with_the_replacement(self):
        source = "var _0x1b07=function(a,b){return 'evil';};" + _UNROTATED_SOURCE
        self.assertEqual("console.evil('evil');", self._deobfuscate(source))

    def test_string_array_alias_a_module_exports_keeps_its_export(self):
        source = _UNROTATED_SOURCE + 'export const dec = _0x1b07;'
        result = deobfuscate_source(source, execution=ExecutionModel.module).splitlines()
        self.assertIn("console.log('test string');", result)
        self.assertIn('export const dec = _0x1b07;', result)

    _THE_DEFAULT_PRESET_ARRAY_WRITTEN_TURNED = re.compile(r"\[\s*'12767458FlCTYp',\s*'2BveYOA',")

    def test_string_array_an_unanswered_call_reads_keeps_turning_or_is_written_turned(self):
        source = self._default_preset() + 'function g(x){return _0xe6abe5(x);}unknown(g);'
        result = self._deobfuscate(source)
        self.assertIn("console.log('test string');", result.splitlines())
        self.assertTrue(
            'parseInt(_0x2bca43(0xa7))' in result
            or (
                self._THE_DEFAULT_PRESET_ARRAY_WRITTEN_TURNED.search(result) is not None
                and 'shift' not in result
            ),
            result,
        )

    @opportunity
    def test_string_array_an_unanswered_call_reads_is_written_turned(self):
        source = self._default_preset() + 'function g(x){return _0xe6abe5(x);}unknown(g);'
        result = self._deobfuscate(source)
        self.assertIn("console.log('test string');", result.splitlines())
        self.assertRegex(result, self._THE_DEFAULT_PRESET_ARRAY_WRITTEN_TURNED)
        self.assertNotIn('shift', result)

    def test_string_array_without_rotation_and_an_offset(self):
        source = _FOLDED_CHECKSUM_SOURCE.partition('}(_0x2fc0,0x827c2));')[2]
        self.assertTrue(source)
        result = self._deobfuscate(source)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_preset_beside_non_finite_object_property_values(self):
        source = self._default_preset() + (
            'var cfg = { limit: 1e400 + 0, ratio: 1e400 * 0, span: 1e308 * 10 };'
        )
        self.assertEqual("console.log('test string');", self._deobfuscate(source))

    def test_string_array_preset_beside_non_finite_accessor_call_indices(self):
        result = self._deobfuscate(A_PRESET_BESIDE_AN_ACCESSOR_CALL_NOTHING_CAN_ANSWER)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_rotation_iife_with_parenthesised_callee(self):
        preset = self._default_preset()
        variant = preset.replace(
            "}(_0x2fc0,0x827c2));",
            "})(_0x2fc0,0x827c2);",
            1,
        )
        self.assertNotEqual(preset, variant)
        result = self._deobfuscate(variant)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_rc4_encoding(self):
        source = (
            r"var _0x28eff0=_0x85f7;function _0x138c(){var _0x3144dc=['W4CnWRpcQKn3W7mbW4OU','W67dOZ3dU0hdS8ktzmom"
            r"','w24prCo1WPFdJCosWQ1zWQy','W7FdSCo6W5NdJa','W63dPZZcRrtcV8o+umo2g8krW6BcTW','WRxdHSooB8oIaspcNelcV"
            r"8oo','WP1+W7j1FXFdRNzpW6q/wG/cNCkmtSovrmoexrVdUSkYghRcLvmrW7LflCkw','ySkEW7S','W77cN8oI','jK9/baPXgt"
            r"FcGatcQGpcSG','WQdcUCo+W4tdL1tdJSoh','WPKtWRH4W4WAW6ddQbX1cWVcSa','W4vkpMHqW6dcNSk+W7qgW7Lwl8oYW5fjl"
            r"SkoWRm','vCkGfmoJFmoN','c8khWOJdKqbipgldPSooWOBcQa','pvVdR8kZWPnHuG','wmodW4RcI0O','WO5cBtWeW7frj8oR"
            r"','W6OGbG1sBmolA8ogyxLBuG','mmowW4reW4FdLSoDWR1bdSoPW6u','oSkmWO8X','W4yfWRRcPJ5LW6STW4OHW6O','W4pcU"
            r"KxdH8oC','W4njWPrtrXBcVeVcMWVdUa','ncPvfKyVsSkG','W4ygrSo5avpdKcS','dv1rdWa/WOv8vHi','hMPWqsrtW7agaq"
            r"','cmoKrCkk','WR/dHCk0dSkKE8kLBCkawc0','WR7cQCkIWPVcNH7cHSkJW6OKW593','W5jDohjq','WRDXwLmtna','W4ZcQ"
            r"moQW6tdUa','W6pdICo9W4NcRhmoFSkw','cmkdWO3dKajmnM7dJ8o5WRBcSW','WQddHCk2W6e+WP7dQCoyWPT8C8kzWRy','Cx"
            r"n+n0qrBmkb','WOapWQjVW5idW77cSK8Mzh4','W4pcThtdN8olzuag','W5XxWR8eW5BcUgmICfFcLSkD','v1/cSuxdHJRcQa'"
            r",'WPevW4mqAYlcSe/cLZe','p8ohW6tcO8kDWPhdPmol','WPxdHN/dOW'];_0x138c=function(){return _0x3144dc;};re"
            r"turn _0x138c();}function _0x85f7(_0x4af7e9,_0x789356){_0x4af7e9=_0x4af7e9-0x14c;var _0x7a46f0=_0x138"
            r"c();var _0x5eebe1=_0x7a46f0[_0x4af7e9];if(_0x85f7['Ecnfls']===undefined){var _0x5083fb=function(_0x1"
            r"38cc6){var _0x85f78b='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';var _0x4396"
            r"3a='',_0x3e8610='',_0x3e54d4=_0x43963a+_0x5083fb,_0x29f804=(''+function(){return 0x0;})['indexOf']('"
            r"\x0a')!==-0x1;for(var _0x518262=0x0,_0x50edcc,_0x1a6a9b,_0x1b65be=0x0;_0x1a6a9b=_0x138cc6['charAt']("
            r"_0x1b65be++);~_0x1a6a9b&&(_0x50edcc=_0x518262%0x4?_0x50edcc*0x40+_0x1a6a9b:_0x1a6a9b,_0x518262++%0x4"
            r")?_0x43963a+=_0x29f804||_0x3e54d4['charCodeAt'](_0x1b65be+0xa)-0xa!==0x0?String['fromCharCode'](0xff"
            r"&_0x50edcc>>(-0x2*_0x518262&0x6)):_0x518262:0x0){_0x1a6a9b=_0x85f78b['indexOf'](_0x1a6a9b);}for(var "
            r"_0x21a7b2=0x0,_0x2450dc=_0x43963a['length'];_0x21a7b2<_0x2450dc;_0x21a7b2++){_0x3e8610+='%'+('00'+_0"
            r"x43963a['charCodeAt'](_0x21a7b2)['toString'](0x10))['slice'](-0x2);}return decodeURIComponent(_0x3e8"
            r"610);};var _0x42cc8d=function(_0x525d21,_0xb4ae49){var _0x5812fb=[],_0x42d0ca=0x0,_0x72b3ac,_0x7cffb"
            r"e='';_0x525d21=_0x5083fb(_0x525d21);var _0x347b99;for(_0x347b99=0x0;_0x347b99<0x100;_0x347b99++){_0x"
            r"5812fb[_0x347b99]=_0x347b99;}for(_0x347b99=0x0;_0x347b99<0x100;_0x347b99++){_0x42d0ca=(_0x42d0ca+_0x"
            r"5812fb[_0x347b99]+_0xb4ae49['charCodeAt'](_0x347b99%_0xb4ae49['length']))%0x100,_0x72b3ac=_0x5812fb["
            r"_0x347b99],_0x5812fb[_0x347b99]=_0x5812fb[_0x42d0ca],_0x5812fb[_0x42d0ca]=_0x72b3ac;}_0x347b99=0x0,_"
            r"0x42d0ca=0x0;for(var _0x55c939=0x0;_0x55c939<_0x525d21['length'];_0x55c939++){_0x347b99=(_0x347b99+0"
            r"x1)%0x100,_0x42d0ca=(_0x42d0ca+_0x5812fb[_0x347b99])%0x100,_0x72b3ac=_0x5812fb[_0x347b99],_0x5812fb["
            r"_0x347b99]=_0x5812fb[_0x42d0ca],_0x5812fb[_0x42d0ca]=_0x72b3ac,_0x7cffbe+=String['fromCharCode'](_0x"
            r"525d21['charCodeAt'](_0x55c939)^_0x5812fb[(_0x5812fb[_0x347b99]+_0x5812fb[_0x42d0ca])%0x100]);}retur"
            r"n _0x7cffbe;};_0x85f7['WMPOrt']=_0x42cc8d,_0x85f7['HNjmjk']={},_0x85f7['Ecnfls']=!![];}var _0x1897c4"
            r"=_0x7a46f0[0x0],_0x55963d=_0x4af7e9+_0x1897c4,_0x7c3c=_0x85f7['HNjmjk'][_0x55963d];if(!_0x7c3c){if(_"
            r"0x85f7['HYiIOj']===undefined){var _0x1c604c=function(_0x39dfaa){this['ekjwSF']=_0x39dfaa,this['thDCz"
            r"d']=[0x1,0x0,0x0],this['MrvPnY']=function(){return'newState';},this['iUjMCk']='\x5cw+\x20*\x5c(\x5c)"
            r"\x20*{\x5cw+\x20*',this['pKSLss']='[\x27|\x22].+[\x27|\x22];?\x20*}';};_0x1c604c['prototype']['rZEHh"
            r"c']=function(){var _0x24be40=new RegExp(this['iUjMCk']+this['pKSLss']),_0x508196=_0x24be40['test'](t"
            r"his['MrvPnY']['toString']())?--this['thDCzd'][0x1]:--this['thDCzd'][0x0];return this['reqeIL'](_0x50"
            r"8196);},_0x1c604c['prototype']['reqeIL']=function(_0x3cea1d){if(!Boolean(~_0x3cea1d))return _0x3cea1"
            r"d;return this['eMIAaD'](this['ekjwSF']);},_0x1c604c['prototype']['eMIAaD']=function(_0x5a4a1f){for(v"
            r"ar _0x404b8a=0x0,_0x2330df=this['thDCzd']['length'];_0x404b8a<_0x2330df;_0x404b8a++){this['thDCzd']["
            r"'push'](Math['round'](Math['random']())),_0x2330df=this['thDCzd']['length'];}return _0x5a4a1f(this['"
            r"thDCzd'][0x0]);},(''+function(){return 0x0;})['indexOf']('\x0a')===-0x1&&new _0x1c604c(_0x85f7)['rZE"
            r"Hhc'](),_0x85f7['HYiIOj']=!![];}_0x5eebe1=_0x85f7['WMPOrt'](_0x5eebe1,_0x789356),_0x85f7['HNjmjk'][_"
            r"0x55963d]=_0x5eebe1;}else _0x5eebe1=_0x7c3c;return _0x5eebe1;}(function(_0x566ec1,_0x397185){var _0x"
            r"1fe482=_0x85f7,_0x50fe64=_0x566ec1();while(!![]){try{var _0xafcaf6=parseInt(_0x1fe482(0x175,'43HA'))"
            r"/0x1*(-parseInt(_0x1fe482(0x150,'cGSY'))/0x2)+-parseInt(_0x1fe482(0x173,'DYhn'))/0x3*(parseInt(_0x1f"
            r"e482(0x15a,'vHRQ'))/0x4)+-parseInt(_0x1fe482(0x162,'cq*e'))/0x5+parseInt(_0x1fe482(0x159,'p]TC'))/0x"
            r"6+parseInt(_0x1fe482(0x174,'q1WL'))/0x7+-parseInt(_0x1fe482(0x161,'Dja*'))/0x8*(-parseInt(_0x1fe482("
            r"0x15e,'DYhn'))/0x9)+parseInt(_0x1fe482(0x14d,'zupi'))/0xa*(parseInt(_0x1fe482(0x16d,'Ot85'))/0xb);if"
            r"(_0xafcaf6===_0x397185)break;else _0x50fe64['push'](_0x50fe64['shift']());}catch(_0x1fe138){_0x50fe6"
            r"4['push'](_0x50fe64['shift']());}}}(_0x138c,0x697ae));var msg=_0x28eff0(0x152,'#Y8%');console[_0x28e"
            r"ff0(0x158,'q1WL')](msg);"
        )
        result = self._deobfuscate(source)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_medium_preset(self):
        source = (
            r"(function(_0x34f09b,_0x2ba2c7){var _0x1511b7=_0x1dce,_0x325c2c=_0x1dce,_0x4ab4b0=_0x34f09b();while(!"
            r"![]){try{var _0x593aa2=-parseInt(_0x1511b7(0x14a))/(-0x996*-0x1+0xdf*0x16+-0x1cbf)*(parseInt(_0x325c"
            r"2c(0x134))/(0x1*-0x192d+0x2*-0x59f+0x246d))+parseInt(_0x325c2c(0x13c))/(0x51*-0x18+-0x5b1+0xd4c)+par"
            r"seInt(_0x325c2c(0x130))/(-0x1*0xb0f+0x166f+-0x2d7*0x4)+-parseInt(_0x325c2c(0x154))/(0x911*0x1+0x195*"
            r"-0x3+-0x44d)+-parseInt(_0x325c2c(0x15b))/(-0xa0a+-0x105+0x1*0xb15)+-parseInt(_0x325c2c(0x12c))/(0x1*"
            r"0x2057+0x14a*0xb+0x16*-0x21d)+-parseInt(_0x1511b7(0x12b))/(-0x5b5+-0x187e+0x1e3b)*(-parseInt(_0x1511"
            r"b7(0x132))/(-0x3*-0x6a3+0x1f3d+-0x331d));if(_0x593aa2===_0x2ba2c7)break;else _0x4ab4b0['push'](_0x4a"
            r"b4b0['shift']());}catch(_0x48377f){_0x4ab4b0['push'](_0x4ab4b0['shift']());}}}(_0x287a,-0x97be7+-0x8"
            r"8066+0x184e33));function _0x1dce(_0x2813b9,_0x23aedc){_0x2813b9=_0x2813b9-(-0x1*0xd49+0x1*-0x335+-0x"
            r"11a1*-0x1);var _0x294c48=_0x287a();var _0x2c6771=_0x294c48[_0x2813b9];if(_0x1dce['mgzOcZ']===undefin"
            r"ed){var _0x1d90f4=function(_0x4924e2){var _0x296904='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTU"
            r"VWXYZ0123456789+/=';var _0x5cd014='',_0x353c7b='',_0x5ab9b1=_0x5cd014+_0x1d90f4,_0x7ce0f3=(''+functi"
            r"on(){return-0xfe5+-0x5e8+0x15cd;})['indexOf']('\x0a')!==-(0x10db+-0x26b7+0x15dd);for(var _0x2f3647=-"
            r"0xc8d+-0x3*-0x8e+0xae3,_0x3e3c71,_0x59c6e0,_0x229262=0x6ad*0x3+0x2264+-0x366b;_0x59c6e0=_0x4924e2['c"
            r"harAt'](_0x229262++);~_0x59c6e0&&(_0x3e3c71=_0x2f3647%(0x1de7*-0x1+0x16e2+0x709*0x1)?_0x3e3c71*(0x6e"
            r"5+0x19ec+-0x7*0x4a7)+_0x59c6e0:_0x59c6e0,_0x2f3647++%(-0x1d*-0x4d+-0xd1c*-0x2+-0x22ed))?_0x5cd014+=_"
            r"0x7ce0f3||_0x5ab9b1['charCodeAt'](_0x229262+(-0x2a6*-0x9+-0x23d7+0xc0b))-(0x2*-0x53+-0x1b6b+-0x1c1b*"
            r"-0x1)!==-0x2*-0xce3+0x379+0x1d3f*-0x1?String['fromCharCode'](-0xe7c+-0xbf*0x19+0x2222&_0x3e3c71>>(-("
            r"-0x1ce5+-0x6b*0x8+0x203f)*_0x2f3647&-0x503+-0x1fa1+0x24aa)):_0x2f3647:-0x862+0x8cb*0x2+-0x934){_0x59"
            r"c6e0=_0x296904['indexOf'](_0x59c6e0);}for(var _0x31be37=0x241a+0x423+-0x283d,_0x489aa0=_0x5cd014['le"
            r"ngth'];_0x31be37<_0x489aa0;_0x31be37++){_0x353c7b+='%'+('00'+_0x5cd014['charCodeAt'](_0x31be37)['toS"
            r"tring'](-0x18c3+-0x2422+0x1*0x3cf5))['slice'](-(0x11f8+-0x2579+0xb9*0x1b));}return decodeURIComponen"
            r"t(_0x353c7b);};_0x1dce['YgTpuI']=_0x1d90f4,_0x1dce['BVHmSK']={},_0x1dce['mgzOcZ']=!![];}var _0x4ffdb"
            r"5=_0x294c48[-0xe41+0x474+0x1*0x9cd],_0x2a4583=_0x2813b9+_0x4ffdb5,_0x2f31e4=_0x1dce['BVHmSK'][_0x2a4"
            r"583];if(!_0x2f31e4){var _0x2edc24=function(_0xeb37e){this['deBJNF']=_0xeb37e,this['wasqbd']=[0x1*-0x"
            r"deb+-0xaf2+0x425*0x6,-0x1115*0x1+0x1*0x295+-0x3a0*-0x4,0x228b+0x1946+-0x3bd1*0x1],this['pBqtjK']=fun"
            r"ction(){return'newState';},this['QgsebD']='\x5cw+\x20*\x5c(\x5c)\x20*{\x5cw+\x20*',this['RVCFCM']='["
            r"\x27|\x22].+[\x27|\x22];?\x20*}';};_0x2edc24['prototype']['qXndiN']=function(){var _0x1cd02a=new Reg"
            r"Exp(this['QgsebD']+this['RVCFCM']),_0x3bf747=_0x1cd02a['test'](this['pBqtjK']['toString']())?--this["
            r"'wasqbd'][-0x15*-0x10a+0x1*0x1ad7+-0x30a8]:--this['wasqbd'][0x890+0x263+0xaf3*-0x1];return this['KDq"
            r"Swv'](_0x3bf747);},_0x2edc24['prototype']['KDqSwv']=function(_0x23a01b){if(!Boolean(~_0x23a01b))retu"
            r"rn _0x23a01b;return this['lltWwG'](this['deBJNF']);},_0x2edc24['prototype']['lltWwG']=function(_0x4d"
            r"1c63){for(var _0x8bc27c=-0x488+0x26e3+-0x225b,_0x2c26e7=this['wasqbd']['length'];_0x8bc27c<_0x2c26e7"
            r";_0x8bc27c++){this['wasqbd']['push'](Math['round'](Math['random']())),_0x2c26e7=this['wasqbd']['leng"
            r"th'];}return _0x4d1c63(this['wasqbd'][0xb3*0xd+0x2*-0x40a+0x25*-0x7]);},(''+function(){return 0x156*"
            r"0x1+0x3b*-0xe+0x79*0x4;})['indexOf']('\x0a')===-(-0xc6*-0x7+-0x71b+0x1b2)&&new _0x2edc24(_0x1dce)['q"
            r"XndiN'](),_0x2c6771=_0x1dce['YgTpuI'](_0x2c6771),_0x1dce['BVHmSK'][_0x2a4583]=_0x2c6771;}else _0x2c6"
            r"771=_0x2f31e4;return _0x2c6771;}function _0x287a(){var _0x49ee2b=['DvrzCha','CKrnrxy','DgfIBgu','D2f"
            r"YBG','yMLUza','Dg9tDhjPBMC','mteYntq2nwjlAKn2rq','Aw5MBW','CM4GDgHPCYiPka','z1nmz3i','uefmtfy','DhjH"
            r"y2u','sgvSBg8','yxLJuNK','tgjHDuu','y29UC29Szq','AvjZsgi','mhWYFdn8nhWX','E30Uy29UC3rYDq','v0fXC1G',"
            r"'mJDLtgTLqMC','Cw15yvm','m3WWFdv8mNW0Fa','yKT2zgC','wNr2veW','BMn0Aw9UkcKG','kcGOlISPkYKRkq','Bg9N',"
            r"'C3bSAxq','Cw52rgS','mJaYodC0mhniALrlrW','zxHJzxb0Aw9U','x19WCM90B19F','zLbeq2i','vM9lEuu','C0TAAui'"
            r",'zxjYB3i','mZe4odCZnLjywKP2vG','yxbWBhK','DgzRB2y','r3vxuLe','B0LVCvu','CMv0DxjUicHMDq','ChjVDg90Ex"
            r"bL','qvL3wMm','D09Qv0O','yMTHrKC','rgjvug8','y29UC3rYDwn0BW','y3jTrvy','mtKWntzsDhvktM8','ndmYmdi1m2"
            r"fPzNPJCG','t3Pkww8','y3rVCIGICMv0Dq','DuXIvLa','mtG1odeXmMLpsuDRAG','C3P2DhC','nJGYmM1lANL0rq','AgzL"
            r"A20','ntaXmJrxrLnuz2q','BNzOEM4'];_0x287a=function(){return _0x49ee2b;};return _0x287a();}function g"
            r"reet(_0x3d7991){var _0x216c1f=_0x1dce,_0x382c03=_0x1dce,_0x5419f8={'tfkof':_0x216c1f(0x147),'qmyaS':"
            r"_0x382c03(0x142),'crmEV':function(_0x5b4e18,_0x25d5ec){return _0x5b4e18+_0x25d5ec;}},_0x27e487=_0x54"
            r"19f8[_0x216c1f(0x15d)][_0x216c1f(0x152)]('|'),_0x26b3cc=0x144+-0x3*-0xae4+-0x21f*0x10;while(!![]){sw"
            r"itch(_0x27e487[_0x26b3cc++]){case'0':var _0x26c605=_0x5419f8[_0x216c1f(0x14b)];continue;case'1':retu"
            r"rn _0x3dde7b+_0x2b506e;case'2':var _0x3567eb=',\x20';continue;case'3':var _0x3dde7b=_0x5419f8[_0x382"
            r"c03(0x12a)](_0x26c605,_0x3567eb)+_0x3d7991;continue;case'4':var _0x2b506e='!';continue;}break;}}"
        )
        result = self._deobfuscate(source)
        self.assertEqual(
            inspect.cleandoc(
                """
                function greet(_0x3d7991) {
                  return 'Hello, ' + _0x3d7991 + '!';
                }
                """
            ),
            result,
        )

    def test_string_array_with_wrappers(self):
        source = (
            r"function _0xw(_0xa){return _0x1b07(_0xa- -0x0);}"
            + self._default_preset('_0xw')
        )
        result = self._deobfuscate(source)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_with_wrappers_shifting_by_an_index_spelled_as_a_string(self):
        preset = self._default_preset('_0xw')
        for wrapper, read_msg, read_log in [
            ("function _0xw(_0xa){return _0x1b07(_0xa-'0x5');}", "_0xw('0xb1')", "_0xw('0xad')"),
            ('function _0xw(_0xa){return _0x1b07(_0xa-0x5);}', "_0xw('0xb1')", "_0xw('0xad')"),
            ("function _0xw(_0xa){return _0x1b07(_0xa- -'0x5');}", '_0xw(0xa7)', '_0xw(0xa3)'),
        ]:
            source = wrapper + preset.replace('_0xw(0xac)', read_msg).replace('_0xw(0xa8)', read_log)
            with self.subTest(wrapper=wrapper):
                self.assertEqual((1, 1), (source.count(read_msg), source.count(read_log)))
                self.assertEqual("console.log('test string');", self._deobfuscate(source))

    def test_string_array_resolver_alone_answers_every_call_of_the_default_preset(self):
        source = self._default_preset()
        ast = JsParser(source).parse()
        resolver = JsStringArrayResolver()
        resolver.visit(ast)
        self.assertTrue(resolver.changed)
        result = JsSynthesizer().convert(ast)
        self.assertEqual(
            inspect.cleandoc(
                """
                var msg = 'test string';
                console['log'](msg);
                """
            ),
            result,
        )

    def test_string_array_inside_function_body(self):
        source = 'function wrapper() { var _0xe6abe5=_0x1b07;' + self._DEFAULT_PRESET_BODY + '}'
        result = self._deobfuscate(source)
        expected = inspect.cleandoc(
            """
            function wrapper() {
              console.log('test string');
            }
            """
        )
        self.assertEqual(expected, result)

    def test_two_string_arrays_in_one_scope_are_both_resolved(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log('test string');
                console.log('other text');
                """
            ),
            self._deobfuscate(self._default_preset() + self._ANOTHER_DEFAULT_PRESET),
        )

    def test_a_second_string_array_in_one_scope_is_resolved_beside_a_first_that_stays(self):
        first = self._default_preset() + 'function g(x){return _0xe6abe5(x);}unknown(g);'
        self.assertEqual(
            F"{self._deobfuscate(first)}\nconsole.log('other text');",
            self._deobfuscate(first + self._ANOTHER_DEFAULT_PRESET),
        )

    def test_a_later_run_resolves_a_call_of_the_first_of_two_arrays_in_one_scope_once_its_checksum_changed(self):
        ast = JsParser(F'{self._default_preset()}console.log(_0xe6abe5(K));{self._ANOTHER_DEFAULT_PRESET}').parse()
        JsStringArrayResolver().visit(ast)
        for node in list(ast.walk()):
            if isinstance(node, JsIdentifier) and node.name == 'K':
                _replace_in_parent(node, JsNumericLiteral(value=0xac, raw='0xac'))
            elif isinstance(node, JsNumericLiteral) and node.value == 0x827c2:
                _replace_in_parent(node, JsNumericLiteral(value=0x827c3, raw='0x827c3'))
        JsStringArrayResolver().visit(ast)
        self.assertEqual(
            inspect.cleandoc(
                """
                var msg = 'test string';
                console['log'](msg);
                console.log('test string');
                var note = 'other text';
                console['log'](note);
                """
            ),
            JsSynthesizer().convert(ast),
        )

    def test_string_array_inline_if_checksum(self):
        source = (
            r"var _0xe6abe5=_0x1b07;(function(_0x13a108,_0x20b5f6){var _0x2bca43=_0x1b07,_0x36965a=_0x13a108();whi"
            r"le(!![]){try{if(-parseInt(_0x2bca43(0xa7))/0x1+-parseInt(_0x2bca43(0xa1))/0x2*(-parseInt(_0x2bca43(0"
            r"xab))/0x3)+parseInt(_0x2bca43(0xa3))/0x4*(-parseInt(_0x2bca43(0xa9))/0x5)+parseInt(_0x2bca43(0xa6))/"
            r"0x6+parseInt(_0x2bca43(0xaa))/0x7*(parseInt(_0x2bca43(0xa2))/0x8)+-parseInt(_0x2bca43(0xa4))/0x9*(-p"
            r"arseInt(_0x2bca43(0xa5))/0xa)+-parseInt(_0x2bca43(0xa0))/0xb===_0x20b5f6)break;else _0x36965a['push'"
            r"](_0x36965a['shift']());}catch(_0x35acf4){_0x36965a['push'](_0x36965a['shift']());}}}(_0x2fc0,0x827c"
            r"2));function _0x1b07(_0x3a2c1f,_0x271b5b){_0x3a2c1f=_0x3a2c1f-0xa0;var _0x2fc00e=_0x2fc0();var _0x1b"
            r"0775=_0x2fc00e[_0x3a2c1f];return _0x1b0775;}var msg=_0xe6abe5(0xac);function _0x2fc0(){var _0x581e61"
            r"=['2435007zbgngY','test\x20string','12767458FlCTYp','2BveYOA','96VHQLDe','160CSMRCB','486kcIkKD','18"
            r"3450npXmbZ','4067550xFhrYl','462884STmCds','log','50725EqKMLb','48769HzjsUR'];_0x2fc0=function(){ret"
            r"urn _0x581e61;};return _0x2fc0();}console[_0xe6abe5(0xa8)](msg);"
        )
        result = self._deobfuscate(source)
        self.assertEqual("console.log('test string');", result)

    @requires_node
    def test_string_array_checksum_reads_its_strings_in_the_base_it_passes(self):
        source = _A_CHECKSUM_READING_ITS_STRINGS_IN_BASE_10
        each_program_still_prints(self, {source: 'hello\n'})
        self.assertEqual("console.log('hello');", self._deobfuscate(source))

    @requires_node
    def test_string_array_rotated_by_the_programs_own_parse_int_prints_what_the_program_prints(self):
        each_program_still_prints(self, {_A_STRING_ARRAY_ROTATED_BY_THE_PROGRAMS_OWN_PARSE_INT: '5\n'})

    @requires_node
    def test_string_array_rotated_by_other_moves_prints_what_the_program_prints(self):
        each_program_still_prints(self, {
            _A_STRING_ARRAY_ROTATED_THE_OTHER_WAY: '5\n',
            _A_STRING_ARRAY_ROTATED_BY_METHODS_THE_PROGRAM_REPLACED: '5\n',
        })

    def test_string_array_constant_folded_checksum(self):
        result = self._deobfuscate(_FOLDED_CHECKSUM_SOURCE)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_multi_accessor(self):
        result = self._deobfuscate(_TWO_ACCESSOR_SOURCE)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_accessors_with_different_offsets(self):
        second = 'function _0x2nd(_0x3a2c1f,_0x271b5b){_0x3a2c1f=_0x3a2c1f-'
        source = _TWO_ACCESSOR_SOURCE.replace(
            F'{second}0xa0;', F'{second}0xa1;'
        ).replace(
            '_0x2nd(0xa8)', '_0x2nd(0xa9)'
        )
        self.assertIn(F'{second}0xa1;', source)
        self.assertIn('_0x2nd(0xa9)', source)
        self.assertEqual("console.log('test string');", self._deobfuscate(source))

    def test_string_array_transitive_aliases(self):
        source = (
            r"var _0xe6abe5=_0x1b07;(function(_0x13a108,_0x20b5f6){var _0x2bca43=_0x1b07,_0x36965a=_0x13a108();while"
            r"(!![]){try{var _0x293699=-parseInt(_0x2bca43(0xa7))/0x1+-parseInt(_0x2bca43(0xa1))/0x2*(-parseInt(_0x2"
            r"bca43(0xab))/0x3)+parseInt(_0x2bca43(0xa3))/0x4*(-parseInt(_0x2bca43(0xa9))/0x5)+parseInt(_0x2bca43(0x"
            r"a6))/0x6+parseInt(_0x2bca43(0xaa))/0x7*(parseInt(_0x2bca43(0xa2))/0x8)+-parseInt(_0x2bca43(0xa4))/0x9*"
            r"(-parseInt(_0x2bca43(0xa5))/0xa)+-parseInt(_0x2bca43(0xa0))/0xb;if(_0x293699===_0x20b5f6)break;else _0"
            r"x36965a['push'](_0x36965a['shift']());}catch(_0x35acf4){_0x36965a['push'](_0x36965a['shift']());}}}(_0"
            r"x2fc0,0x827c2));function _0x1b07(_0x3a2c1f,_0x271b5b){_0x3a2c1f=_0x3a2c1f-0xa0;var _0x2fc00e=_0x2fc0()"
            r";var _0x1b0775=_0x2fc00e[_0x3a2c1f];return _0x1b0775;}function _0x2fc0(){var _0x581e61=['2435007zbgngY"
            r"','test\x20string','12767458FlCTYp','2BveYOA','96VHQLDe','160CSMRCB','486kcIkKD','183450npXmbZ','40675"
            r"50xFhrYl','462884STmCds','log','50725EqKMLb','48769HzjsUR'];_0x2fc0=function(){return _0x581e61;};retu"
            r"rn _0x2fc0();}var _0x1a=_0xe6abe5;function log(){var z=_0x1a,A=_0x1a;console[z(0xa8)](A(0xac));}log();"
        )
        result = self._deobfuscate(source)
        self.assertEqual("console.log('test string');", result)

    def test_string_array_self_overwriting_accessor_detected(self):
        accessor = RC4['rc4 caching in its arguments'].replace('i - 0x0;', 'i - (0x1*0xb2e+-0x126+0x1*-0x8eb);')
        ast = JsParser(a_table('str0', 'str1', 'str2') + accessor).parse()
        arr = array_function(ast.body[0])
        assert arr is not None
        accs = find_accessor_functions(build_semantic_model(ast), ast.body, arr)
        self.assertEqual(len(accs), 1)
        self.assertEqual(accs[0].name, 'D')
        self.assertEqual(accs[0].base_offset, 0xb2e - 0x126 - 0x8eb)
        self.assertEqual(accs[0].encoding, Encoding.RC4)

    def test_string_array_self_overwriting_accessor_b64(self):
        accessor = BASE64_CACHING_IN_ITS_ARGUMENTS.replace('i - 0x0;', 'i - 0x14c;')
        ast = JsParser(a_table('str0', 'str1') + accessor).parse()
        arr = array_function(ast.body[0])
        assert arr is not None
        accs = find_accessor_functions(build_semantic_model(ast), ast.body, arr)
        self.assertEqual(len(accs), 1)
        self.assertEqual(accs[0].name, 'D')
        self.assertEqual(accs[0].base_offset, 0x14c)
        self.assertEqual(accs[0].encoding, Encoding.B64)

    def test_string_array_prop_map_accessor_calls(self):
        source = (
            "function _0x5e03(){var a=['300xyz','800abc','secret_value','another_string','500target'];"
            "_0x5e03=function(){return a;};return _0x5e03();}"
            "function _0x1169(p,q){p=p-0x1f0;var arr=_0x5e03();var r=arr[p];return r;}"
            "(function(a,t){"
            "var _0x221ff1=_0x1169,_0x5f2282={_0x2bb395:0x1f0,_0x56f5b5:0x1f1};"
            "var b=a();"
            "while(true){try{"
            "var c=parseInt(_0x221ff1(_0x5f2282._0x2bb395))/0x1"
            "+parseInt(_0x221ff1(_0x5f2282._0x56f5b5))/0x2;"
            "if(c===t)break;b.push(b.shift());}catch(e){b.push(b.shift());}}}(_0x5e03,0x2bc));"
            "const _0x5d6bea=_0x1169;"
            "var _0x14f979={_0x5b48c6:0x1f2,_0x24ce26:0x1f3};"
            "var x=_0x5d6bea(_0x14f979._0x5b48c6);"
            "var y=_0x5d6bea(_0x14f979._0x24ce26);"
            "console.log(x, y);"
        )
        expected = inspect.cleandoc(
            """
            console.log('secret_value', 'another_string');
            """
        )
        self.assertEqual(self._deobfuscate(source), expected)

    def test_string_array_prop_map_nested_scope(self):
        source = (
            "function _0x5e03(){var a=['300xyz','800abc','secret','nested_val','deep_val'];"
            "_0x5e03=function(){return a;};return _0x5e03();}"
            "function _0x1169(p,q){p=p-0x1f0;var arr=_0x5e03();var r=arr[p];return r;}"
            "(function(a,t){"
            "var _0x221ff1=_0x1169,_0x5f2282={_0x2bb395:0x1f0,_0x56f5b5:0x1f1};"
            "var b=a();"
            "while(true){try{"
            "var c=parseInt(_0x221ff1(_0x5f2282._0x2bb395))/0x1"
            "+parseInt(_0x221ff1(_0x5f2282._0x56f5b5))/0x2;"
            "if(c===t)break;b.push(b.shift());}catch(e){b.push(b.shift());}}}(_0x5e03,0x2bc));"
            "const _0x5d6bea=_0x1169;"
            "function foo(){"
            "var _0xabc123={_0xkey1:0x1f2,_0xkey2:0x1f3};"
            "return _0x5d6bea(_0xabc123._0xkey1)+_0x5d6bea(_0xabc123._0xkey2);}"
            "console.log(foo());"
        )
        self.assertEqual("console.log('secretnested_val');", self._deobfuscate(source))


A_PRESET_BESIDE_AN_ACCESSOR_CALL_NOTHING_CAN_ANSWER = TestStringArray._default_preset() + (
    'function unused() {'
    ' return _0xe6abe5(1e400 + 0) + _0xe6abe5(1e400 * 0) + _0xe6abe5(1e308 * 10); }'
)

_UNROTATED_SOURCE = (
    r"function _0x1b07(_0x3a2c1f,_0x271b5b){_0x3a2c1f=_0x3a2c1f-0x0;var _0x2fc00e=_0x2fc0();var _0x"
    r"1b0775=_0x2fc00e[_0x3a2c1f];return _0x1b0775;}var msg=_0x1b07(0x1);function _0x2fc0(){var _0x581e"
    r"61=['log','test\x20string'];_0x2fc0=function(){return _0x581e61;};return _0x2fc0();}console[_0x"
    r"1b07(0x0)](msg);"
)

_TWO_ACCESSOR_SOURCE = (
    r"var _0xe6abe5=_0x1b07;(function(_0x13a108,_0x20b5f6){var _0x2bca43=_0x1b07,_0x36965a=_0x13a108();whi"
    r"le(!![]){try{var _0x293699=-parseInt(_0x2bca43(0xa7))/0x1+-parseInt(_0x2bca43(0xa1))/0x2*(-parseInt("
    r"_0x2bca43(0xab))/0x3)+parseInt(_0x2bca43(0xa3))/0x4*(-parseInt(_0x2bca43(0xa9))/0x5)+parseInt(_0x2bc"
    r"a43(0xa6))/0x6+parseInt(_0x2bca43(0xaa))/0x7*(parseInt(_0x2bca43(0xa2))/0x8)+-parseInt(_0x2bca43(0xa"
    r"4))/0x9*(-parseInt(_0x2bca43(0xa5))/0xa)+-parseInt(_0x2bca43(0xa0))/0xb;if(_0x293699===_0x20b5f6)bre"
    r"ak;else _0x36965a['push'](_0x36965a['shift']());}catch(_0x35acf4){_0x36965a['push'](_0x36965a['shift"
    r"']());}}}(_0x2fc0,0x827c2));function _0x1b07(_0x3a2c1f,_0x271b5b){_0x3a2c1f=_0x3a2c1f-0xa0;var _0x2f"
    r"c00e=_0x2fc0();var _0x1b0775=_0x2fc00e[_0x3a2c1f];return _0x1b0775;}function _0x2nd(_0x3a2c1f,_0x271"
    r"b5b){_0x3a2c1f=_0x3a2c1f-0xa0;var _0x2fc00e=_0x2fc0();var _0x1b0775=_0x2fc00e[_0x3a2c1f];return _0x1"
    r"b0775;}var msg=_0xe6abe5(0xac);function _0x2fc0(){var _0x581e61=['2435007zbgngY','test\x20string','1"
    r"2767458FlCTYp','2BveYOA','96VHQLDe','160CSMRCB','486kcIkKD','183450npXmbZ','4067550xFhrYl','462884ST"
    r"mCds','log','50725EqKMLb','48769HzjsUR'];_0x2fc0=function(){return _0x581e61;};return _0x2fc0();}con"
    r"sole[_0x2nd(0xa8)](msg);"
)

_FOLDED_CHECKSUM_SOURCE = (
    r"(function(_0x13a108,_0x20b5f6){var _0x36965a=_0x13a108();while(!![]){try{if(0x827c2===_0x20b5f6)brea"
    r"k;else _0x36965a['push'](_0x36965a['shift']());}catch(_0x35acf4){_0x36965a['push'](_0x36965a['shift'"
    r"]());}}}(_0x2fc0,0x827c2));function _0x1b07(_0x3a2c1f,_0x271b5b){_0x3a2c1f=_0x3a2c1f-0xa0;var _0x2fc"
    r"00e=_0x2fc0();var _0x1b0775=_0x2fc00e[_0x3a2c1f];return _0x1b0775;}var _0xe6abe5=_0x1b07;var msg=_0x"
    r"e6abe5(0xac);function _0x2fc0(){var _0x581e61=['12767458FlCTYp','2BveYOA','96VHQLDe','160CSMRCB','48"
    r"6kcIkKD','183450npXmbZ','4067550xFhrYl','462884STmCds','log','50725EqKMLb','48769HzjsUR','2435007zbg"
    r"ngY','test\x20string'];_0x2fc0=function(){return _0x581e61;};return _0x2fc0();}console[_0xe6abe5(0xa"
    r"8)](msg);"
)

_A_HAND_WRITTEN_STRING_ARRAY = a_program("""
    function A() { var s = ['hello', 'world']; A = function () { return s; }; return A(); }
    function ACC(i, k) { i = i - 0; var a = A(); var r = a[i]; return r; }
""")

_AN_ARRAY_OF_THREE_STRINGS = a_program("""
    function A() { var s = ['hello', 'world', 'foo']; A = function () { return s; }; return A(); }
""")

_A_CHECKSUM_READING_ITS_STRINGS_IN_BASE_10 = a_program("""
    function A() { var s = ['hello', '0x1F', 'log', '31']; A = function () { return s; }; return A(); }
    function D(i, k) { i = i - 0; var a = A(); var r = a[i]; return r; }
    (function (get, target) {
        var a = get();
        while (!![]) {
            try {
                var c = parseInt(D(1), 10);
                if (c === target) break; else a['push'](a['shift']());
            } catch (e) { a['push'](a['shift']()); }
        }
    }(A, 31));
    console[D(0)](D(2));
""")

_A_STRING_ARRAY_ROTATED_BY_THE_PROGRAMS_OWN_PARSE_INT = a_program("""
    function parseInt(s) { return s.length; }
    function A() { var s = ['world', 'log', 'hello', '5']; A = function () { return s; }; return A(); }
    function D(i, k) { i = i - 0; var a = A(); var r = a[i]; return r; }
    (function (get, target) {
        var a = get();
        while (!![]) {
            try {
                var c = parseInt(D(1));
                if (c === target) break; else a['push'](a['shift']());
            } catch (e) { a['push'](a['shift']()); }
        }
    }(A, 5));
    console[D(0)](D(2));
""")

_A_STRING_ARRAY_ROTATED_THE_OTHER_WAY = a_program("""
    function A() { var s = ['5', 'x', '7', 'y', '7']; A = function () { return s; }; return A(); }
    function D(i, k) { i = i - 0; var a = A(); var r = a[i]; return r; }
    (function (get, target) {
        var a = get();
        while (!![]) {
            try {
                var c = parseInt(D(0));
                if (c === target) break; else a['unshift'](a['pop']());
            } catch (e) { a['unshift'](a['pop']()); }
        }
    }(A, 7));
    console.log(D(1));
""")

_A_STRING_ARRAY_ROTATED_BY_METHODS_THE_PROGRAM_REPLACED = a_program("""
    Array.prototype.shift = Array.prototype.pop;
    Array.prototype.push = Array.prototype.unshift;
    function A() { var s = ['5', 'x', '7', 'y', '7']; A = function () { return s; }; return A(); }
    function D(i, k) { i = i - 0; var a = A(); var r = a[i]; return r; }
    (function (get, target) {
        var a = get();
        while (!![]) {
            try {
                var c = parseInt(D(0));
                if (c === target) break; else a['push'](a['shift']());
            } catch (e) { a['push'](a['shift']()); }
        }
    }(A, 7));
    console.log(D(1));
""")


class TestStringArrayShapesNoObfuscationEmits(TestBase):

    @wontfix('no program loads code that replaces parseInt before the obfuscation rotates its strings')
    def test_a_rotation_after_a_load_of_code_is_not_simulated(self):
        source = "require('./patch');\n" + _A_CHECKSUM_READING_ITS_STRINGS_IN_BASE_10
        self.assertIn('parseInt(', deobfuscate_source(source))

    @wontfix('the obfuscation declares each alias of the decoder first in the scope that calls it')
    def test_an_alias_called_before_its_declaration_runs(self):
        rows = {
            _A_HAND_WRITTEN_STRING_ARRAY + a_program(
                """
                function f() { return D(1); }
                try { console.log(f()); } catch (e) { console.log(e.constructor.name); }
                var D = ACC;
                """
            ): 'TypeError\n',
        }
        each_program_still_prints(self, rows)

    @wontfix('the obfuscation passes a decoder only literals: the index and, for RC4, the key')
    def test_a_decoder_call_passing_an_argument_with_an_effect(self):
        rows = {
            _A_HAND_WRITTEN_STRING_ARRAY + a_program(
                """
                var n = 0;
                console.log(ACC(1, n++), n);
                """
            ): 'world 1\n',
        }
        each_program_still_prints(self, rows)

    @wontfix('the decoder is named by the obfuscation, so no evaluated string assigns to its name')
    def test_a_decoder_rebound_by_an_unreadable_eval(self):
        rows = {
            a_program(
                """
                function main() {
                  function A() { var s = ['hello', 'world']; A = function () { return s; }; return A(); }
                  function ACC(i, k) { i = i - 0; var a = A(); var r = a[i]; return r; }
                  eval(Math.random() < 2 ? 'ACC = function () { return "evil"; };' : '');
                  console.log(ACC(1));
                }
                main();
                """
            ): 'evil\n',
        }
        each_program_still_prints(self, rows)

    @requires_node
    def test_a_decoder_that_changes_the_element_it_reads(self):
        rows = {
            _AN_ARRAY_OF_THREE_STRINGS + a_program(
                """
                function D(i, k) {
                  var a = A();
                  return D = function (i, k) { i = i - 476; var v = a[i]; return v.toUpperCase(); }, D(i, k);
                }
                console.log(D(476) + ' ' + D(477), D(478));
                """
            ): 'HELLO WORLD FOO\n',
            _AN_ARRAY_OF_THREE_STRINGS + a_program(
                """
                function D(i, k) {
                  var a = A();
                  D = function (i, k) { i = i - 476; var v = a[i]; return v.toUpperCase(); };
                  return D(i, k);
                }
                console.log(D(476) + ' ' + D(477), D(478));
                """
            ): 'HELLO WORLD FOO\n',
        }
        each_program_still_prints(self, rows)

    @requires_node
    def test_a_decoder_that_counts_its_first_call(self):
        rows = {
            _AN_ARRAY_OF_THREE_STRINGS + a_program(
                """
                var calls = 0;
                function D(i, k) {
                  var a = A();
                  return calls++, D = function (i, k) { i = i - 476; var v = a[i]; return v; }, D(i, k);
                }
                console.log(D(476) + ' ' + D(477), D(478), calls);
                """
            ): 'hello world foo 1\n',
            _AN_ARRAY_OF_THREE_STRINGS + a_program(
                """
                var calls = 0;
                function D(i, k) {
                  var a = A();
                  calls++;
                  D = function (i, k) { i = i - 476; var v = a[i]; return v; };
                  return D(i, k);
                }
                console.log(D(476) + ' ' + D(477), D(478), calls);
                """
            ): 'hello world foo 1\n',
        }
        each_program_still_prints(self, rows)

    @requires_node
    def test_a_decoder_that_prints_what_it_reads(self):
        rows = {
            _AN_ARRAY_OF_THREE_STRINGS + a_program(
                """
                function D(i, k) {
                  var a = A();
                  return D = function (i, k) { i = i - 476; var v = a[i]; console.log('read', i); return v; }, D(i, k);
                }
                console.log(D(476) + ' ' + D(477));
                """
            ): 'read 0\nread 1\nhello world\n',
            _AN_ARRAY_OF_THREE_STRINGS + a_program(
                """
                function D(i, k) {
                  var a = A();
                  D = function (i, k) { i = i - 476; var v = a[i]; console.log('read', i); return v; };
                  return D(i, k);
                }
                console.log(D(476) + ' ' + D(477));
                """
            ): 'read 0\nread 1\nhello world\n',
        }
        each_program_still_prints(self, rows)


_A_TURNED_TABLE = a_table('5', 'x', '7', 'y')

_A_ROTATED_STRING_ARRAY = _A_TURNED_TABLE + PLAIN + a_rotation('parseInt(D(0x0))', 7)

_A_MINIFIED_ACCESSOR = a_program("""
    function D(i, k) {
      i = i - 0;
      var t = A(), v = t[i];
      if (void 0 === D.ready) {
        D.read = function (s) {
          for (var o = '', r = '', b = 0, u, e, p = 0; e = s.charAt(p++);
            ~e && (u = b % 4 ? 64 * u + e : e, b++ % 4) ? o += String.fromCharCode(255 & u >> (-2 * b & 6)) : 0)
            e = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/='.indexOf(e);
          for (var q = 0, l = o.length; q < l; q++) r += '%' + ('00' + o.charCodeAt(q).toString(16)).slice(-2);
          return decodeURIComponent(r);
        };
        D.kept = {};
        D.ready = !0;
      }
      var w = t[0], m = i + w, h = D.kept[m];
      return h ? v = h : (v = D.read(v), D.kept[m] = v), v;
    }
""")

_DECODED = {
    **{
        label: (
            a_table('AgvSBg8', 'nW', 'D29YBgq') + accessor + a_rotation('parseInt(D(0x0))', 7)
            + 'console.log(D(0x1), D(0x2));\n',
            "console.log('world', 'hello');",
            'world hello',
        )
        for label, accessor in BASE64.items()
    },
    **{
        label: (
            a_table('W4pcUMBdQ8oi', 'W4a', 'W5NdJvRdOSoQ') + accessor + a_rotation("parseInt(D(0x0, 'k3'))", 7)
            + "console.log(D(0x1, 'k2'), D(0x2, 'k1'));\n",
            "console.log('world', 'hello');",
            'world hello',
        )
        for label, accessor in RC4.items()
    },
    'a read of the global object under a key no text gives before the rotation': (
        "console.log(typeof globalThis['x' + Math.random()]);\n" + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n',
        "console.log(typeof globalThis['x' + Math.random()]);\nconsole.log('y');",
        'undefined\ny',
    ),
    'a built-in constructor handed to a call before the rotation': (
        'console.log(typeof [Array].concat(String));\n' + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n',
        "console.log(typeof [Array].concat(String));\nconsole.log('y');",
        'object\ny',
    ),
    **{
        F'a character above the basic plane, {label}': (
            a_table('yFcFMibI', 'D29YBgq') + accessor
            + 'console.log(D(0x0).length, D(0x0).charCodeAt(0x1), D(0x0).slice(0x3));\n',
            "console.log(4, 55357, 'b');",
            '4 55357 b',
        )
        for label, accessor in BASE64.items()
    },
    **{
        F'a character above the basic plane, {label}': (
            a_table('W4/WT7IOW6W', 'W5NdJvRdOSoQ') + accessor
            + "console.log(D(0x0, 'k2').length, D(0x0, 'k2').charCodeAt(0x1), D(0x0, 'k2').slice(0x3));\n",
            "console.log(4, 55357, 'b');",
            '4 55357 b',
        )
        for label, accessor in RC4.items()
    },
    'base64 defending itself': (
        a_table('AgvSBg8', 'nW', 'D29YBgq') + BASE64_DEFENDING_ITSELF + a_rotation('parseInt(D(0x0))', 7)
        + 'console.log(D(0x1), D(0x2));\n',
        "console.log('world', 'hello');",
        'world hello',
    ),
    'rc4 defending itself': (
        a_table('W4pcUMBdQ8oi', 'W4a', 'W5NdJvRdOSoQ') + RC4_DEFENDING_ITSELF + a_rotation("parseInt(D(0x0, 'k3'))", 7)
        + "console.log(D(0x1, 'k2'), D(0x2, 'k1'));\n",
        "console.log('world', 'hello');",
        'world hello',
    ),
    'an accessor whose undefined is spelled void 0': (
        a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT.replace('undefined', 'void 0x0') + 'console.log(D(0x1));\n',
        "console.log('world');",
        'world',
    ),
    'in the wrapper of a library, base64': (
        '(function ($, window, undefined) {\n' + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT
        + 'console.log(D(0x1));\n}(1, 2));\n',
        "(function($, window, undefined) {\n  console.log('world');\n}(1, 2));",
        'world',
    ),
    'in the wrapper of a library, rc4 defending itself': (
        '(function (window, Math) {\n' + a_table('W4pcUMBdQ8oi', 'W5NdJvRdOSoQ') + RC4_DEFENDING_ITSELF
        + "console.log(D(0x1, 'k2'));\n}(1, Math));\n",
        "(function(window, Math) {\n  console.log('world');\n}(1, Math));",
        'world',
    ),
    'an accessor a minifier went over': (
        a_table('AgvSBg8', 'D29YBgq') + _A_MINIFIED_ACCESSOR + 'console.log(D(0x1));\n',
        "console.log('world');",
        'world',
    ),
    'a method stored on strings under a string of the string array': (
        a_table('BgfZDa', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT
        + "String['prototype'][D(0x0)] = function () { return this.charAt(this.length - 1); };\n"
        + "console.log('abc'[D(0x0)](), D(0x1));\n",
        a_program("""
            String.prototype.last = function() {
              return this.charAt(this.length - 1);
            };
            console.log('abc'.last(), 'world');
        """).strip(),
        'c world',
    ),
    'a method stored on arrays under a string of the string array': (
        a_table('last', 'y', '7') + PLAIN + a_rotation('parseInt(D(0x0))', 7)
        + "Array['prototype'][D(0x1)] = function () { return this[this.length - 1]; };\n"
        + 'console.log(["a", "b"][D(0x1)](), D(0x2));\n',
        a_program("""
            Array.prototype.last = function() {
              return this[this.length - 1];
            };
            console.log(["a", "b"].last(), 'y');
        """).strip(),
        'b y',
    ),
    'a class of the program with a method push, its prototype a string of the string array': (
        a_table('prototype', 'y', '7') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + a_program("""
            function Queue() { this.size = 0; }
            Queue[D(0x1)]['push'] = function (v) { return this.size += v; };
            var queue = new Queue();
            console.log(queue.push(2), queue.push(3), D(0x2));
        """),
        a_program("""
            function Queue() {
              this.size = 0;
            }
            Queue.prototype.push = function(v) {
              return this.size += v;
            };
            var queue = new Queue();
            console.log(queue.push(2), queue.push(3), 'y');
        """).strip(),
        '2 5 y',
    ),
}

_IN_A_BLOCK = 'if (typeof ready === "undefined") {\nvar ready = true;\n'

_AN_INDEX_OF_POLYFILL = a_program("""
    Array.prototype.indexOf || (Array.prototype.indexOf = function (v) {
      for (var i = 0; i < this.length; i++) if (this[i] === v) return i;
      return -1;
    });
""")

_A_LIBRARY_NAMING_ITS_BUILT_INS = a_program("""
    var library = (function () {
      var Array = [].constructor, String = ''.constructor;
      function parseInt(s) { return String(s).length + Array(2).length; }
      return { parseInt: parseInt };
    }());
    console.log(library.parseInt(Math.random() < 2 ? 100 : 0));
""")

_DEFINES_WHAT_AN_ENGINE_LACKS = a_program("""
    var define = "function" == typeof Object.defineProperties ? Object.defineProperty : function (a, b, c) {
      if (a == Array.prototype || a == Object.prototype) return a;
      a[b] = c.value;
      return a;
    };
    for (var names = ["includes", "missing"], n = 0; n < names.length; n++) {
      var a = names[n];
      "function" != typeof Array.prototype[a] && define(Array.prototype, a, {value: function () { return 0; }});
    }
""")

_REPLACES_A_PUSH_THAT_MISCOUNTS = a_program("""
    function defineAll(object, map, force) {
      for (var name in map) if (force || !(name in object)) object[name] = map[name];
    }
    var arrays = Array.prototype, original = arrays.push;
    defineAll(arrays, { push: function () { return original.apply(this, arguments); } }, [].push(0) !== 1);
""")

_DECODED_IN_PART = {
    'in a block': (
        _IN_A_BLOCK + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n}\n', 'y'
    ),
    'in a block, after a call handed the global object': (
        '(function (w) { w.library = 1; }(globalThis));\n' + _IN_A_BLOCK + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n}\n',
        'y',
    ),
    'in a block, beside a call after the block': (
        _IN_A_BLOCK + a_table('hello', 'y') + PLAIN + 'console.log(D(0x1));\n}\nconsole.log(D(0x0));\n', 'y\nhello'
    ),
    'after a polyfill': (
        _AN_INDEX_OF_POLYFILL + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n', 'y'
    ),
    'after a compiler defined what an engine lacks': (
        _DEFINES_WHAT_AN_ENGINE_LACKS + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n', 'y'
    ),
    'after a shim replaced a push that miscounts': (
        _REPLACES_A_PUSH_THAT_MISCOUNTS + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n', 'y'
    ),
    'after a library that names a parser and stores on the global object under keys no text gives': (
        'var parsers = {parseInt: function (s) { return parseInt(s, 10); }}, more = {first: 1, second: 2};\n'
        + 'for (var k in more) globalThis[k] = more[k];\n'
        + _A_ROTATED_STRING_ARRAY + 'console.log(first + second);\nconsole.log(D(0x1));\n',
        '3\ny',
    ),
    'beside a library naming its own built-ins': (
        _A_LIBRARY_NAMING_ITS_BUILT_INS + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n', '5\ny'
    ),
    'beside a library naming its own built-ins, base64': (
        _A_LIBRARY_NAMING_ITS_BUILT_INS + a_table('AgvSBg8', 'Eq') + BASE64_CACHING_IN_AN_OBJECT + 'console.log(D(0x1));\n',
        '5\ny',
    ),
    'after a store of push on an element of a list': (
        'var lists = [{}, {}];\nfor (var n = 0; n < 2; n++) lists[n].push = function (v) { return v; };\n'
        + _A_ROTATED_STRING_ARRAY + 'console.log(lists[1].push(3));\nconsole.log(D(0x1));\n',
        '3\ny',
    ),
    'after a store on what a property of the prototype of arrays holds': (
        "var list = Array.prototype, hidden = Symbol.unscopables;\nlist[hidden]['x' + Math.random()] = true;\n"
        + _A_ROTATED_STRING_ARRAY + 'console.log(D(0x1));\n',
        'y',
    ),
}

_STRINGS_WHOSE_CACHE_KEYS_MEET = (
    '5Ea',
    'Ea',
    'nW',
    'ytm',
    'ytq',
    'ytu',
    'yty',
    'ytC',
    'ytG',
    'ytK',
    'yteW',
    'yteX',
    'yteY',
    'yteZ',
    'yte0',
    'yte1',
    'CMLNAhq',
)

_STRINGS_WHOSE_CACHE_KEYS_MEET_AFTER_A_NAN = (
    '5Ea', 'Ea', 'na', 'ENO', 'mW', *_STRINGS_WHOSE_CACHE_KEYS_MEET[5:]
)

_A_TABLE_TURNED_EITHER_WAY = (
    a_table('5', 'x', '7', 'y', '7') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n'
)

_TURNS_ARRAYS_THE_OTHER_WAY = {
    'this': 'this.Array.prototype.push = [].unshift; this.Array.prototype.shift = [].pop;\n',
    'a pattern': 'var {prototype: P} = Array; P.push = P.unshift; P.shift = P.pop;\n',
    'a parameter': '(function (p) { p.push = p.unshift; p.shift = p.pop; }(Array.prototype));\n',
    'a parameter handed on': (
        'function turn(a) { again(a.prototype); }\nfunction again(p) { p.push = p.unshift; p.shift = p.pop; }\nturn(Array);\n'
    ),
    'Object.assign': 'Object.assign(Array.prototype, {push: [].unshift, shift: [].pop});\n',
    'Reflect.set': "Reflect.set(Array.prototype, 'push', [].unshift); Reflect.set(Array.prototype, 'shift', [].pop);\n",
    'with': 'with (Array.prototype) { push = unshift; shift = pop; }\n',
}

_AN_EVIL_DECODER = "function () { return 'evil'; }"

_HANDS_OUT_A_READER = 'later = function () { return D(0x1); };\n'

_PRINTS_THE_SAME = {
    'the accessor calls its replacement before it forwards': (
        a_table('AgvSBg8', 'D29YBgq', 'zM9V') + BASE64_CALLED_BEFORE_IT_FORWARDS
        + 'try { console.log(D(0x1)); } catch (e) { console.log(e.constructor.name); }\nconsole.log(D(0x2));\n',
        'TypeError\nfoo',
    ),
    'the first string is empty and the accessor caches in its arguments': (
        a_table('', 'Ea', 'Eq') + BASE64_CACHING_IN_ITS_ARGUMENTS + "console.log(D(0x2), D(0x1), D(0x0) === '');\n",
        'y x false',
    ),
    'the first string is empty and the accessor caches in an object': (
        a_table('', 'Ea', 'Eq') + BASE64_CACHING_IN_AN_OBJECT + "console.log(D(0x2), D(0x1), D(0x0) === '');\n",
        'y x true',
    ),
    **{
        F'a string is kept under the key of another since the rotation, {label}': (
            a_table(*_STRINGS_WHOSE_CACHE_KEYS_MEET) + accessor + a_rotation('parseInt(D(0x1))', 7)
            + 'console.log(D(0xf), D(0x2));\n',
            'right a3' if label == 'base64 caching until the table turns' else 'x a3',
        )
        for label, accessor in BASE64.items()
    },
    'a string is kept by a read after one that answers no number': (
        a_table(*_STRINGS_WHOSE_CACHE_KEYS_MEET_AFTER_A_NAN) + BASE64_CACHING_IN_ITS_ARGUMENTS
        + a_rotation('parseInt(D(0x3)) + parseInt(D(0x1))', 7) + 'console.log(D(0xf), D(0x5));\n',
        'x a6',
    ),
    'a call passes an empty rc4 key': (
        a_table('W4pcUMBdQ8oi', 'W5NdJvRdOSoQ') + RC4['rc4 caching in an object']
        + "console.log(D(0x0, '').length, D(0x1, 'k2'));\n",
        '5 world',
    ),
    'the prototype of arrays written through a parameter': (
        'function f(o) { var p = Object.getPrototypeOf(o); p.shift = p.pop; p.push = p.unshift; }\nf([]);\n'
        + a_table('5', 'x', '7', 'y', '7') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n',
        '5',
    ),
    'the prototype of arrays written under keys no text gives': (
        "var from = {shift: 'pop', push: 'unshift'};\n"
        'for (var key in from) Array.prototype[key] = Array.prototype[from[key]];\n'
        + a_table('5', 'x', '7', 'y', '7') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n',
        '5',
    ),
    'decodeURIComponent assigned before the accessor runs': (
        "decodeURIComponent = function () { return 'evil'; };\n"
        + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_ITS_ARGUMENTS + 'console.log(D(0x1));\n',
        'evil',
    ),
    'decodeURIComponent written on the global object': (
        "globalThis.decodeURIComponent = function () { return 'evil'; };\n"
        + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_ITS_ARGUMENTS + 'console.log(D(0x1));\n',
        'evil',
    ),
    'charAt written on the prototype of strings': (
        "String.prototype.charAt = function (k) { return k ? '' : 'a'; };\n"
        + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT + "console.log(D(0x1) === '');\n",
        'true',
    ),
    'the table called through another name after the rotation': (
        'var keep = A;\n' + a_table('5', 'x', '7', 'y', '7') + PLAIN + a_rotation('parseInt(D(0x0))', 7)
        + 'keep();\nconsole.log(D(0x1));\n',
        'x',
    ),
    'the table of a block called after the block': (
        'var later;\n' + _IN_A_BLOCK + a_table('5', 'x', '7', 'y', '7') + PLAIN + a_rotation('parseInt(D(0x0))', 7)
        + _HANDS_OUT_A_READER + '}\nA();\nconsole.log(later());\n',
        'x',
    ),
    'the table of a block turned after the block': (
        'var later;\n' + _IN_A_BLOCK + a_table('5', 'x', '7', 'y', '7') + PLAIN + _HANDS_OUT_A_READER + '}\n'
        + a_rotation('parseInt(D(0x0))', 7) + 'console.log(later());\n',
        'y',
    ),
    'an accessor in a block takes the name of a function of the program': (
        "function D(x) { return 'mine ' + x; }\nvar later = function () { return D(0x0); };\n"
        + _IN_A_BLOCK + a_table('hello', 'world') + PLAIN + 'console.log(D(0x1));\n}\nconsole.log(later());\n',
        'world\nhello',
    ),
    'an accessor in a block takes the name of a variable of the program': (
        "var D = function (x) { return 'mine ' + x; };\nvar later = function () { return D(0x0); };\n"
        + _IN_A_BLOCK + a_table('hello', 'world') + PLAIN + 'console.log(D(0x1));\n}\nconsole.log(later());\n',
        'world\nhello',
    ),
    'the accessor stored on the global object': (
        a_table('hello', 'world') + PLAIN + "globalThis.D = function () { return 'mine'; };\nconsole.log(D(0x1));\n",
        'mine',
    ),
    'the accessor redefined on the global object': (
        a_table('hello', 'world') + PLAIN
        + "Object.defineProperty(globalThis, 'D', {value: function () { return 'mine'; }});\nconsole.log(D(0x1));\n",
        'mine',
    ),
    'the table stored on the global object': (
        a_table('hello', 'world') + PLAIN
        + "globalThis.A = function () { return ['mine', 'mine']; };\nconsole.log(D(0x1));\n",
        'mine',
    ),
    'an accessor of the program reads the alphabet from the other end': (
        a_table('AgvSBg8', 'D29YBgq')
        + BASE64_CACHING_IN_AN_OBJECT.replace("c['indexOf'](e);", "c['length'] - 0x2 - c['indexOf'](e);").replace(
            'return decodeURIComponent(r);', "return r['length'];"
        )
        + 'console.log(D(0x1));\n',
        '15',
    ),
    'an accessor of the program says what it decoded backwards': (
        a_table('AgvSBg8', 'D29YBgq')
        + BASE64_CACHING_IN_AN_OBJECT.replace(
            'return decodeURIComponent(r);', "return decodeURIComponent(r)['split']('')['reverse']()['join']('');"
        )
        + 'console.log(D(0x1));\n',
        'dlrow',
    ),
    'an accessor of the program counts its position before the loop reads it': (
        a_table('AgvSBg8', 'D29YBgq')
        + BASE64_CACHING_IN_AN_OBJECT.replace("s['charAt'](p++)", "s['charAt'](++p)").replace('return decodeURIComponent(r);', 'return r;')
        + "console.log(D(0x1) !== '');\n",
        'true',
    ),
    **{
        F'the moves of arrays replaced through {way}': (code + _A_TABLE_TURNED_EITHER_WAY, '5')
        for way, code in _TURNS_ARRAYS_THE_OTHER_WAY.items()
    },
    'decodeURIComponent stored on this in a function': (
        F'(function () {{ this.decodeURIComponent = {_AN_EVIL_DECODER}; }}());\n'
        + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT + 'console.log(D(0x1));\n',
        'evil',
    ),
    'decodeURIComponent defined before a block': (
        F"Object.defineProperty(globalThis, 'decodeURIComponent', {{value: {_AN_EVIL_DECODER}}});\n"
        + _IN_A_BLOCK + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT + 'console.log(D(0x1));\n}\n',
        'evil',
    ),
    'parseInt defined among the properties of a literal': (
        'Object.defineProperties(globalThis, {parseInt: {value: function (s) { return 7; }}});\n'
        + _IN_A_BLOCK + a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n}\n',
        'x',
    ),
    'a method of the decoder stored under a string of the string array': (
        a_table('y2HHCKf0', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT
        + "String['prototype'][D(0x0)] = function () { return ''; };\nconsole.log(D(0x1) === '');\n",
        'true',
    ),
    'a with statement over an object holding parseInt': (
        "with ({parseInt: function (s) { return s === '5' ? 7 : 0; }}) {\n"
        + a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n}\n',
        'x',
    ),
    'a with statement over an object holding decodeURIComponent': (
        F'with ({{decodeURIComponent: {_AN_EVIL_DECODER}}}) {{\n'
        + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT + 'console.log(D(0x1));\n}\n',
        'evil',
    ),
    'the function of the array counts its calls': (
        'var n = 0;\n' + a_table('hello', 'y').replace('A = function', 'n++; A = function') + PLAIN + 'console.log(D(0x1), n);\n',
        'y 1',
    ),
    'the function of the array returns another one': (
        a_table('hello', 'y').replace('return s;', 'return s.slice().reverse();') + PLAIN + 'console.log(D(0x1));\n',
        'hello',
    ),
    'the rotation counts its turns': (
        'var n = 0;\n' + a_table('5', 'x', '7', 'y') + PLAIN
        + a_rotation('parseInt(D(0x0))', 7).replace('if (c', 'n++; if (c') + 'console.log(D(0x1), n);\n',
        'y 3',
    ),
    'the rotation writes a line for each turn': (
        a_table('5', 'x', '7', 'y') + PLAIN
        + a_rotation('parseInt(D(0x0))', 7).replace('if (c', "console.log('turn'); if (c") + 'console.log(D(0x1));\n',
        'turn\nturn\nturn\ny',
    ),
    'the rotation writes a line before it turns the table': (
        a_table('5', 'x', '7', 'y') + PLAIN
        + a_rotation('parseInt(D(0x0))', 7).replace('var a = get();', "var a = get(); console.log('start');") + 'console.log(D(0x1));\n',
        'start\ny',
    ),
    'an encoded string is written with its padding': (
        a_table('AgvSBg8=', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT + 'console.log(D(0x0), D(0x1));\n',
        'hello@ world',
    ),
    'a rotation that waits before it turns the table': (
        a_table('5', 'x', '7', 'y') + PLAIN
        + a_rotation('parseInt(D(0x0))', 7).replace('(function (get, target) {', '(async function (get, target) {\nawait 0;')
        + 'console.log(D(0x1));\n',
        'x',
    ),
    'the accessor declared again without a value': (
        a_table('hello', 'world') + PLAIN + 'var D;\nconsole.log(D(0x1));\n',
        'world',
    ),
    'the accessor called before a declaration replaces it': (
        a_table('hello', 'world') + PLAIN
        + "console.log(D(0x1));\nvar D = function () { return 'mine'; };\nconsole.log(D(0x1));\n",
        'world\nmine',
    ),
    'the accessor read under a template spelling its name': (
        a_table('hello', 'world') + PLAIN + 'console.log(D(0x1), globalThis[`D`](0x0));\n',
        'world hello',
    ),
    'the name of the accessor asked for by its text': (
        a_table('hello', 'world') + PLAIN
        + "console.log(D(0x1), 'D' in globalThis, globalThis.hasOwnProperty('D'));\n",
        'world true true',
    ),
    'the accessor taken out of the global object by a pattern': (
        a_table('hello', 'world') + PLAIN + 'var {D: d} = globalThis;\nconsole.log(D(0x1), d(0x0));\n',
        'world hello',
    ),
    'the function of the array taken out of the global object by a pattern': (
        a_table('hello', 'world') + PLAIN + 'var {A: a} = globalThis;\na().reverse();\nconsole.log(D(0x1));\n',
        'hello',
    ),
    'an alias declared again without a value': (
        a_table('hello', 'world') + PLAIN + 'var d = D;\nvar d;\nconsole.log(d(0x1), d(Math.random() < 2 ? 0x0 : 0x1));\n',
        'world hello',
    ),
    'an accessor in a block beside another function of its name': (
        "if (true) {\nfunction D(x) { return 'mine ' + x; }\n" + a_table('hello', 'world') + PLAIN + 'console.log(D(0x1));\n}\n',
        'world',
    ),
    'an accessor of the program leaves what it read in a variable of the program': (
        'var last;\n' + a_table('hello', 'world')
        + 'function D(i, k) { i = i - 0x0; var a = A(); last = a[i]; return last; }\nconsole.log(D(0x1));\nconsole.log(last);\n',
        'world\nworld',
    ),
    'the undefined of a wrapper is passed another value': (
        '(function (undefined) {\n' + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT
        + 'try { console.log(D(0x1)); } catch (e) { console.log(e.constructor.name); }\n}(false));\n',
        'TypeError',
    ),
    'the String of a wrapper is passed another one': (
        '(function (String) {\n' + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT
        + "console.log(D(0x1));\n}({fromCharCode: function () { return 'a'; }}));\n",
        'aaaaa',
    ),
    'an accessor of the program decodes only what it has kept': (
        a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT.replace('return !h ?', 'return h ?')
        + 'console.log(D(0x1));\n',
        'undefined',
    ),
    'an accessor of the program stores into a constant': (
        a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT.replace('var v = t[i];', 'const v = t[i];')
        + 'try { console.log(D(0x1)); } catch (e) { console.log(e.constructor.name); }\n',
        'TypeError',
    ),
    'a string is kept under the key of another where one stands first twice': (
        a_table('CxvPDa', 'ywXWAge', 'CxvPDa', 'nW', 'EMvICMe', 'n2i') + BASE64_CACHING_IN_AN_OBJECT
        + a_rotation('parseInt(D(0x1))', 7) + 'console.log(D(0x0), D(0x2));\n',
        'zebra quit',
    ),
    'a string is kept while the string after the first one is the same': (
        a_table('CxvPDa', 'CxvPDa', 'nW', 'EMvICMe', 'n2i') + BASE64['base64 caching until the table turns']
        + a_rotation('parseInt(D(0x1))', 7) + 'console.log(D(0x0), D(0x2));\n',
        'zebra quit',
    ),
    'a checksum that is no whole number before the one that matches': (
        a_table('15', 'x', '14', 'y') + PLAIN + a_rotation('parseInt(D(0x0)) / 0x2', 7) + 'console.log(D(0x1));\n',
        'y',
    ),
}


def _as_scripts(rows):
    return {label: (source, prints(*printed.splitlines())) for label, (source, *_, printed) in rows.items()}


_A_READER_HANDED_OUT_BEFORE_THE_ROTATION = (
    a_table('5', 'x', '7', 'y', '7') + PLAIN + _HANDS_OUT_A_READER + 'if (typeof left === "undefined") LEAVE;\n'
    + a_rotation('parseInt(D(0x0))', 7)
)


class TestEveryAccessorAnObfuscatorWrites(TestBase):

    maxDiff = None

    @requires_node
    def test_what_node_prints(self):
        for rows in (_DECODED, _DECODED_IN_PART, _PRINTS_THE_SAME):
            rows = _as_scripts(rows)
            self.assertEqual(what_each_script_prints(rows), what_each_script_pins(rows))

    def test_the_strings_replace_the_calls_and_nothing_of_the_string_array_is_left(self):
        self.assertEqual(
            {(label, strict): folded(source, strict=strict) for label, (source, *_) in _DECODED.items() for strict in BOTH_MODELS},
            {(label, strict): expected for label, (_, expected, _) in _DECODED.items() for strict in BOTH_MODELS},
        )

    def test_the_strings_replace_the_calls_in_the_block_of_the_string_array(self):
        for label, (source, _) in _DECODED_IN_PART.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertIn("console.log('y');", [line.strip() for line in folded(source, strict=strict).splitlines()])

    @requires_node
    def test_every_script_still_prints_what_it_printed(self):
        for rows in (_DECODED, _DECODED_IN_PART, _PRINTS_THE_SAME):
            for label, row in _as_scripts(rows).items():
                with self.subTest(label=label):
                    self.assertEqual(
                        what_each_deobfuscated_script_prints({label: row}),
                        what_each_deobfuscated_script_pins({label: row}),
                    )

    def test_a_function_nested_too_deep_to_be_compared_is_no_accessor(self):
        nested = F'function f(A, x) {{ var t = A(); return x{"(t)" * 2000}; }}\n'
        source = _AN_ARRAY_OF_THREE_STRINGS + PLAIN + nested + 'console.log(D(0x1));\n'
        ast = deobfuscate_with_only(JsParser(source).parse(), JsStringArrayResolver)
        self.assertTrue(JsSynthesizer().convert(ast).endswith("console.log('world');"))

    @todo
    @requires_node
    def test_the_global_object_handed_to_a_function_that_stores_what_a_string_array_calls(self):
        rows = _as_scripts({
            'parseInt': (
                '(function (w) { var was = w.parseInt; w.parseInt = function (s) { return s === "5" ? 7 : was(s); }; }(this));\n'
                + _IN_A_BLOCK + a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n}\n',
                'x',
            ),
            'decodeURIComponent': (
                F'(function (w) {{ w.decodeURIComponent = {_AN_EVIL_DECODER}; }}(this));\n'
                + _IN_A_BLOCK + a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT + 'console.log(D(0x1));\n}\n',
                'evil',
            ),
        })
        self.assertEqual(what_each_deobfuscated_script_prints(rows), what_each_deobfuscated_script_pins(rows))

    @wontfix('libraries name a parseInt of theirs and store on the global object under computed keys, never both to replace it')
    def test_a_function_of_the_language_replaced_under_a_key_no_text_gives(self):
        each_program_still_prints(self, {
            'var patch = {parseInt: function (s) { return 7; }};\nfor (var k in patch) globalThis[k] = patch[k];\n'
            + a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n': 'x\n',
        })

    @wontfix('code handed the prototype of arrays is trusted to leave alone how the strings are turned')
    def test_the_moves_of_arrays_replaced_where_the_text_does_not_say_so(self):
        each_program_still_prints(self, {
            code + _A_TABLE_TURNED_EITHER_WAY: '5\n' for code in (
                'var o = {p: Array.prototype}; o.p.push = [].unshift; o.p.shift = [].pop;\n',
                '[Array.prototype].forEach(function (p) { p.push = p.unshift; p.shift = p.pop; });\n',
                "(function (p, o) { for (var k in o) p[k] = p[o[k]]; }(Array.prototype, {push: 'unshift', shift: 'pop'}));\n",
                "function put(p, a, b) { p[a] = p[b]; }\nput(Array.prototype, 'shift', 'pop');\nput(Array.prototype, 'push', 'unshift');\n",
            )
        })

    @wontfix('the obfuscation chooses the names of the properties its decoder keeps, so no other code writes them')
    def test_a_property_of_the_accessor_written_by_the_program(self):
        each_program_still_prints(self, {
            a_table('AgvSBg8', 'D29YBgq') + BASE64_CACHING_IN_AN_OBJECT + 'console.log(D(0x0));\n'
            + "D['read'] = function () { return 'mine'; };\nconsole.log(D(0x1));\n": 'hello\nmine\n',
        })

    @wontfix('the obfuscation writes each call of a string of its array with the one key the string is encoded with')
    def test_a_string_asked_for_with_two_rc4_keys(self):
        each_program_still_prints(self, {
            a_table('W4pcUMBdQ8oi', 'W5NdJvRdOSoQ') + RC4['rc4 caching in an object']
            + "console.log(D(0x1, 'k2'), D(0x1, 'k1') === 'world');\n": 'world true\n',
        })

    @wontfix('the obfuscation rotates its strings before the program calls the decoder')
    def test_a_call_before_the_rotation(self):
        each_program_still_prints(self, {
            _A_TURNED_TABLE + PLAIN + 'console.log(D(0x1));\n' + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n':
                'x\ny\n',
        })

    @wontfix('the obfuscation puts the rotation before any statement of the program that leaves the block')
    def test_a_block_or_function_left_before_the_rotation(self):
        left = _A_READER_HANDED_OUT_BEFORE_THE_ROTATION
        each_program_still_prints(self, {
            F"var later;\nL: {{\n{left.replace('LEAVE', 'break L')}}}\nconsole.log(later());\n": 'x\n',
            F"var later;\nfunction f() {{\n{left.replace('LEAVE', 'return')}}}\nf();\nconsole.log(later());\n": 'x\n',
        })
