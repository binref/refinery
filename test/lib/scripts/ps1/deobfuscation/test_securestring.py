from __future__ import annotations

from inspect import cleandoc

from test import backlog, lines_executed
from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.deobfuscation import Ps1SecureStringDecryptor
from refinery.lib.scripts.ps1.deobfuscation.securestring import _find_key_argument
from refinery.lib.scripts.ps1.model import Ps1CommandInvocation
from refinery.lib.scripts.ps1.parser import Ps1Parser

_PW_UNDER_KEY_1_TO_16 = (
    '76492d1116743f0423413b16050a5345MgB8AEwAcwB1AE0AdABUAEgATwA1ADMARwA4AG8AbQBvADUAMgBsAGYAZgBo'
    'AEEAPQA9AHwAOAA1AGEAZQBiAGYANQA5ADAAOQBhADkANgAxADkAMgBjADUAZgBmADUANgA0ADkAZABmADEAMQBiAGYAZABmAA=='
)

_PW_ZHE_1_UNDER_KEY_1_TO_16 = (
    '76492d1116743f0423413b16050a5345MgB8AFUATwB2AG4ASAAyADEAZwBJADkAawBkADIAcQB4ADYAQwAxACsAawBG'
    'AFEAPQA9AHwAYgBlAGYAMAA3ADcANAA4ADUAZgAxAGIAOABlAGUANQAyADIANwBhAGYAMAA0AGMAYQAwADIAOQA1ADMAYgBhAA=='
)


class TestPs1SecureString(TestPs1):

    def test_securestring_key_argument_matched(self):
        script = Ps1Parser("ConvertTo-SecureString 'AAAA' -Key (1..16)").parse()
        cmd = next(n for n in script.walk() if isinstance(n, Ps1CommandInvocation))
        key = _find_key_argument(cmd)
        self.assertIsNotNone(key)
        self.assertEqual(len(key), 16)


class TestPs1ADecryptedSecureStringStaysASecureString(TestPs1):

    def test_a_decrypted_password_is_written_as_the_secure_string_it_was(self):
        self._assertDeobfuscatesTo(cleandoc(F"""
            $s = '{_PW_UNDER_KEY_1_TO_16}' | ConvertTo-SecureString -Key (1..16)
            $c = New-Object PSCredential('u', $s)
            Write-Host $c.GetNetworkCredential().Password
        """), cleandoc("""
            $s = ConvertTo-SecureString 'pw' -AsPlainText -Force
            $c = New-Object PSCredential ('u', $s)
            Write-Host $c.GetNetworkCredential().Password
        """))

    def test_a_password_with_a_letter_outside_latin_1_is_decrypted_whole(self):
        self._assertDeobfuscatesTo(cleandoc(F"""
            $s = '{_PW_ZHE_1_UNDER_KEY_1_TO_16}' | ConvertTo-SecureString -Key (1..16)
            $c = New-Object PSCredential('u', $s)
            Write-Host $c.GetNetworkCredential().Password
        """), cleandoc("""
            $s = ConvertTo-SecureString 'PwЖ1' -AsPlainText -Force
            $c = New-Object PSCredential ('u', $s)
            Write-Host $c.GetNetworkCredential().Password
        """))


class TestPs1ASecureStringIsDecryptedOnlyUnderItsOwnKey(TestPs1):

    def test_a_secure_string_handed_another_key_stays_encrypted(self):
        self._assertUnchanged(
            F"Write-Host ('{_PW_UNDER_KEY_1_TO_16}' | ConvertTo-SecureString -Key (2..17))",
            Ps1SecureStringDecryptor)

    def test_a_secure_string_handed_to_a_function_the_script_names_after_the_cmdlet_stays_encrypted(self):
        self._assertUnchanged(cleandoc(F"""
            function ConvertTo-SecureString {{
              $input
            }}
            Write-Host ('{_PW_UNDER_KEY_1_TO_16}' | ConvertTo-SecureString -Key (1..16))
        """), Ps1SecureStringDecryptor)


class TestPs1DecryptingSecureStringsCostsWorkLinearInTheirNumber(TestPs1):

    @backlog
    def test_the_work_grows_linearly_in_the_number_of_secure_strings(self):
        def work(count: int) -> int:
            line = F"Write-Host ('{_PW_UNDER_KEY_1_TO_16}' | ConvertTo-SecureString -Key (1..16));"
            ast = Ps1Parser(line * count).parse()
            return lines_executed(lambda: Ps1SecureStringDecryptor().visit(ast))
        self.assertWorkGrowsLinearly(work, 10)
