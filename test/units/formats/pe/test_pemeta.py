import json

from ....lib.asn1 import THREE_SIGNERS
from ... import TestUnitBase
from .. import test_pkcs7


class TestPEMeta(TestUnitBase):

    def test_rw_dotnet_sample(self):
        data = self.download_sample('426ace19debaba6f262dcd3ce429dc8fc0b233f3fa02262375c4641d9f466709')
        unit = self.load()
        result = json.loads(unit(data))

        self.assertIn('Version', result)
        self.assertIn('Header', result)
        self.assertIn('DotNet', result)
        self.assertIn('TimeStamp', result)
        self.assertIn('Signature', result)

        self.assertEqual(result['Version']['ProductName'], 'shimgenerator')
        self.assertEqual(result['DotNet']['ModuleName'], 'shimgen.exe')

        self.assertEqual(result['TimeStamp']['Linker'][:19], '2017-06-03 22:05:18')
        self.assertEqual(result['TimeStamp']['Signed'][:19], '2019-06-03 21:07:55')

        sys: str = result['Header']['Subsystem']
        sys = sys.upper()
        self.assertTrue(sys.startswith('WINDOWS'))
        self.assertTrue(sys.endswith('CUI'))
        self.assertLessEqual(len(sys), 12)
        self.assertEqual(result['Header']['Type'], 'EXE')
        self.assertEqual(result['Header']['ImageBase'], 0x00400000)

        self.assertEqual(result['Signature']['Serial'], '07fb45d9f70b5529036097b4f4e14370')

    def test_rw_delphi_sample(self):
        data = self.download_sample('ce1cd24a782932e1c28c030da741a21729a3c5930d8358079b0f91747dd0d832')
        unit = self.load()
        result = json.loads(unit(data))

        self.assertIn('TimeStamp', result)
        self.assertIn('Signature', result)

        self.assertEqual(result['TimeStamp']['Delphi'][:19], '2013-05-18 21:34:26')
        self.assertEqual(result['TimeStamp']['Linker'][:19], '2013-05-18 17:34:25')
        self.assertEqual(result['TimeStamp']['Signed'][:19], '2013-05-18 17:39:43')

        self.assertEqual(result['Signature']['Subject'], 'Usoris Systems')
        self.assertEqual(result['Signature']['Serial'], '67fd5aec0d8f9f6f1caa40589f568a0c')

        signature = self.ldu('pesig')(data)

        self.assertIn(signature, data)
        data = data.replace(signature, B'')
        result = json.loads(unit(data))

        self.assertNotIn('Signature', result)

    def test_adware_sample(self):
        data = self.download_sample('7fa4aeffba01ad34ed2fa4b77d3dee11fd881075f37a5b840e15ec86bef320ab')
        unit = self.load()
        result = json.loads(unit(data))

        self.assertIn('Signature', result)
        self.assertIn('Serial', result['Signature'])
        self.assertEqual(result['Signature']['Serial'], '0ce8111784c41955f33511aeb28c9ab8')

    def test_the_signing_time_comes_from_the_counter_signature_of_the_primary_signer(self):
        from refinery.units.formats.pe.pemeta import pemeta
        info = pemeta.parse_signature(bytes(test_pkcs7.TestPKCS7.SIGNATURE1))
        self.assertEqual(info['Timestamp'], '2021-01-28 16:57:36+00:00')
        self.assertEqual(info['TimestampIssuer'], 'DigiCert SHA2 Assured ID Timestamping CA')

    def test_a_signing_time_inside_a_nested_signature_is_not_the_file_signing_time(self):
        from refinery.units.formats.pe.pemeta import pemeta
        data = bytes(test_pkcs7.TestPKCS7.SIGNATURE1)
        unsigned = [1, 0, 4, 0, 6]
        counter = test_pkcs7._chain(data, [*unsigned, 0])[-1]
        info = pemeta.parse_signature(test_pkcs7._spliced(data, unsigned, counter.start, counter.end, B''))
        self.assertNotIn('Timestamp', info)
        self.assertEqual(info['Serial'], '0ce8111784c41955f33511aeb28c9ab8')

    def test_a_damaged_content_type_costs_nothing_of_the_signature(self):
        from refinery.units.formats.pe.pemeta import pemeta
        data = bytearray(test_pkcs7.TestPKCS7.SIGNATURE1)
        intact = pemeta.parse_signature(bytes(data))
        data[14] = 0x05
        self.assertEqual(pemeta.parse_signature(bytes(data)), intact)

    def test_a_signer_identified_by_its_key_keeps_the_signing_time(self):
        from refinery.units.formats.pe.pemeta import pemeta
        data = bytes(test_pkcs7.TestPKCS7.SIGNATURE1)
        signer = [1, 0, 4, 0]
        sid = test_pkcs7._chain(data, [*signer, 1])[-1]
        data = test_pkcs7._spliced(data, signer, sid.start, sid.end, bytes.fromhex('8014' + '11' * 20))
        expected = {
            'Timestamp': '2021-01-28 16:57:36+00:00',
            'TimestampIssuer': 'DigiCert SHA2 Assured ID Timestamping CA',
            'TimestampVerified': False,
            'TimestampFlags': ['SIGNER_CERTIFICATE_MISSING'],
        }
        self.assertEqual(pemeta.parse_signature(data), expected)

    def test_the_time_of_an_rfc3161_timestamp_token_is_the_signing_time(self):
        for sha256, time, issuer in (
            (
                '2178989d216d0d62d354076e7fb172b6450695613bc971495e14a21a2d6a7603',
                '2020-03-03 08:42:47+00:00',
                'Symantec Time Stamping Services CA - G2',
            ),
            (
                'c6bb166294257e53d0d4b9ef6fe362c8cbacef5ec2bd26f98c6d7043284dec73',
                '2024-09-15 19:12:28+00:00',
                'SSL.com Timestamping Issuing RSA CA R1',
            ),
            (
                'cdbc92e0d280e54a66c347b0178d0b34a9ee8fc6c241ebfeb48bdcb31ddd774c',
                '2022-09-30 06:57:08+00:00',
                'GlobalSign Timestamping CA - SHA384 - G4',
            ),
            (
                'dcbbae5a1c61dbbbb7dcd6dc5dd1eb1169f5329958d38b58c3fd9384081c9b78',
                '2021-04-08 11:54:00.949000+00:00',
                'Microsoft Time-Stamp PCA 2010',
            ),
        ):
            with self.subTest(sha256):
                result = json.loads(bytes(self.load()(self.download_sample(sha256))))
                signature = result['Signature']
                self.assertEqual(
                    (signature['Timestamp'], signature['TimestampIssuer'], signature['TimestampVerified']),
                    (time, issuer, True),
                )
                self.assertNotIn('TimestampFlags', signature)
                self.assertEqual(result['TimeStamp']['Signed'], time)

    def test_a_forged_counter_signature_time_is_shown_with_a_flag(self):
        data = self.download_sample('480ca9086fd1999975c1c060a36c57a746f87e51681417d8c8b89648796f78ca')
        self.assertEqual(data.count(B'131211205913Z'), 1)
        result = json.loads(bytes(self.load()(data.replace(B'131211205913Z', B'141211205913Z'))))
        signature = result['Signature']
        self.assertEqual(signature['Timestamp'], '2014-12-11 20:59:13+00:00')
        self.assertEqual(signature['TimestampVerified'], False)
        self.assertEqual(signature['TimestampFlags'], ['TIMESTAMP_SIGNATURE_INVALID'])
        self.assertEqual(result['TimeStamp']['Signed'], '2014-12-11 20:59:13+00:00')

    def test_a_forged_timestamp_token_time_is_shown_with_a_flag(self):
        data = self.download_sample('cdbc92e0d280e54a66c347b0178d0b34a9ee8fc6c241ebfeb48bdcb31ddd774c')
        self.assertEqual(data.count(B'20220930065708Z'), 1)
        result = json.loads(bytes(self.load()(data.replace(B'20220930065708Z', B'20230930065708Z'))))
        signature = result['Signature']
        self.assertEqual(signature['Timestamp'], '2023-09-30 06:57:08+00:00')
        self.assertEqual(signature['TimestampVerified'], False)
        self.assertEqual(signature['TimestampFlags'], ['TIMESTAMP_CONTENT_DIGEST_MISMATCH'])
        self.assertEqual(result['TimeStamp']['Signed'], '2023-09-30 06:57:08+00:00')

    def test_each_signer_named_by_its_key_identifier_shows_its_certificate(self):
        from refinery.units.formats.pe.pemeta import pemeta
        self.assertEqual(pemeta.parse_signature(THREE_SIGNERS), {
            'Timestamp': '2026-12-23 14:51:07+00:00',
            'TimestampIssuer': 'ecdsa-signer',
            'TimestampVerified': True,
            'Signer': [
                {
                    'Subject': 'ecdsa-signer',
                    'ValidSince': '2026-12-23 14:51:06+00:00',
                    'ValidUntil': '2036-12-20 14:51:06+00:00',
                    'Serial': '16a4242cec58910fc1f4e784867d80cb313ca4ff',
                    'Issuer': 'ecdsa-signer',
                    'Fingerprint': '62cf40ffeb1960942eea2896adb61e5e652226fd',
                },
                {
                    'Subject': 'dsa-signer',
                    'ValidSince': '2026-12-23 14:51:07+00:00',
                    'ValidUntil': '2036-12-20 14:51:07+00:00',
                    'Serial': '7facad614662be066c63989eada0efb6d6ee2f98',
                    'Issuer': 'dsa-signer',
                    'Fingerprint': '08c13dbe33cab52ab598603f295a4a8aa7fe08da',
                },
                {
                    'Subject': 'pss-signer',
                    'ValidSince': '2026-12-23 14:51:06+00:00',
                    'ValidUntil': '2036-12-20 14:51:06+00:00',
                    'Serial': '3456e38df6b34f803fe3dea84c1edf06e8378684',
                    'Issuer': 'pss-signer',
                    'Fingerprint': 'd08d8dbdf2e1ad39cd784ca7493e8b721cefc1f1',
                },
            ],
        })

    def test_signature_reader_is_closed_after_use(self):
        from refinery.units.formats.pe.pesig import pesig
        data = self.download_sample('7fa4aeffba01ad34ed2fa4b77d3dee11fd881075f37a5b840e15ec86bef320ab')
        unit = self.load()
        with self.assertNoInstanceSurvives(pesig):
            self.assertIn('Signature', json.loads(data | unit | str))

    def test_serial_overflow_and_authenticode_info(self):
        data = self.download_sample('480ca9086fd1999975c1c060a36c57a746f87e51681417d8c8b89648796f78ca')
        unit = self.load()
        result = data | unit | json.loads

        self.assertIn('Signature', result)
        self.assertIn('Serial', result['Signature'])
        self.assertEqual(result['Signature']['ProgramName'], 'KMSpico')
        self.assertEqual(result['Signature']['MoreInfo'], 'http://forums.mydigitallife.''info/threads/49108')
        self.assertEqual(result['Signature']['Serial'], 'ab81dc9f367529be42665b07570ffa05')

    def test_broken_signature_01(self):
        data = self.download_sample('2178989d216d0d62d354076e7fb172b6450695613bc971495e14a21a2d6a7603')
        unit = self.load()
        result = data | unit | json.loads

        self.assertIn('Signature', result)
        self.assertIn('Serial', result['Signature'])
        self.assertEqual(result['Signature']['ProgramName'], 'MozDef Corp')
        self.assertEqual(result['Signature']['Subject'], 'outlook.com')

    def test_broken_signature_02(self):
        data = self.download_sample('dcbbae5a1c61dbbbb7dcd6dc5dd1eb1169f5329958d38b58c3fd9384081c9b78')
        unit = self.load()
        result = data | unit | json.loads
        self.assertIn('Signature', result)
        self.assertIn('Serial', result['Signature'])
        self.assertEqual(result['Signature']['ProgramName'], 'Microsoft Windows')
        self.assertEqual(result['Signature']['Subject'], 'Microsoft Windows')

    def test_all_pids_can_be_shortened(self):
        from refinery.units.formats.pe.pemeta import RICH, ShortPID, get_rich_short_pid
        pids = set()
        for r in RICH['pid'].values():
            pids.add(get_rich_short_pid(r))
        self.assertSetEqual(pids, set(ShortPID))
        with self.assertRaises(LookupError):
            get_rich_short_pid('BOGUS')

    def test_version(self):
        data = self.download_sample('fd687a05b13c4f87f139d043c4d9d936b73762d616204bfb090124fd163c316e')
        unit = self.load()
        test = data | unit | json.loads
        self.assertEqual(test['DotNet']['RuntimeVersion'], '2.5')
        self.assertEqual(test['DotNet']['Version'], '1.1')
        self.assertEqual(test['DotNet']['VersionString'], 'v4.0.30319')
        self.assertEqual(test['DotNet']['Release'], '4.2.6.1')
        self.assertEqual(test['DotNet']['EntryPoint'], 0x06400002)
        self.assertEqual(test['Version']['FileVersion'], '7.4.1.7')
        self.assertEqual(test['Version']['InternalName'], 'rewrwr.exe')
        self.assertEqual(test['Version']['LegalCopyright'], 'Copyright ©  2023')
        self.assertEqual(test['Version']['OriginalFilename'], 'rewrwr.exe')
        self.assertEqual(test['Version']['ProductName'], 'rewrwr')
        self.assertEqual(test['Version']['ProductVersion'], '7.4.1.7')
        self.assertEqual(test['Version']['AssemblyVersion'], '4.2.6.1')

    def test_version_is_kept_when_the_icon_group_names_no_existing_icon(self):
        import struct
        from refinery.lib.shared.pefile import pefile
        data = bytearray(self.download_sample('7fa4aeffba01ad34ed2fa4b77d3dee11fd881075f37a5b840e15ec86bef320ab'))
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
        group_icons = next(e for e in pe.DIRECTORY_ENTRY_RESOURCE.entries if e.id == pefile.RESOURCE_TYPE['RT_GROUP_ICON'])
        for name in group_icons.directory.entries:
            for language in name.directory.entries:
                offset = pe.get_offset_from_rva(language.data.struct.OffsetToData)
                count = struct.unpack_from('<H', data, offset + 4)[0]
                for k in range(count):
                    struct.pack_into('<H', data, offset + 6 + 14 * k + 12, 0x7FFF)
        test = data | self.load('-V') | json.loads
        self.assertEqual(test['Version']['ProductName'], 'ChogolisaPurviewInstall')
        self.assertEqual(test['Version']['FileVersion'], '1.3.9.7')
        self.assertNotIn('Language', test['Version'])
