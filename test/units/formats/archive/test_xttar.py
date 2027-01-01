import base64
import gzip
import tarfile

from ... import TestUnitBase


class TestTarFileExtractor(TestUnitBase):

    def test_simple_archive(self):
        data = bytes.fromhex(
            '425A6839314159265359B51B05CA000156FF84C38040006001FF80100014C873719E30008005083000F803003269A0C86086'
            '988D183003269A0C86086988D181148226994D3D27A9A0C4D0369A4F535FA4FCD30FD8DCE45896BBBC64032DA0A3663C32E1'
            '4126932511BE7594C6C132485024C410924C5249A07CF68202ADD883EB70AF23E3A74C15A89CE49212E3663C695486A900CE'
            'F99056C3CA992511DC4C4D86DA11384B6D6DA272A5168D825D625E9DDBE4275132C93892EEF33ECA89521282752B41341331'
            '3A9D8C1334D05B84CEB6ACC884BD2F7B89E027BE5AC6BB04B1F31354CC30DEA07F8BB9229C28485A8D82E500'
        )

        self.assertSetEqual({
            'test/foo',
            'test/sub/bar',
            'test/sub/baz'
        }, set(self.load(list=True)(data).decode('ascii').split('\n')))

        self.assertSetEqual(
            {B'Refinery!', B'Binary Refinery!'},
            {bytes(c) for c in self.load('*sub/*').process(data)}
        )

    def test_hard_link_is_extracted_with_the_content_of_its_target(self):
        data = base64.b64decode(
            'H4sIAP+BNmsAA+3UPQ6AIAwFYI7SE5gWBM+DP4kuYLQO3l4cHGQ1SIx8S9OFvA6P3rKt2smJhBDRGAPnDOIZkALSirRGbHQN'
            'SGiUFIApQ122le0Sojx9Jz7uI3gcoPOOB8e5oxQZdH7es/c/LPf+S9mQAOpf+Jx+3v+iKP7rACaTjkMACgAA'
        )
        self.assertEqual({(str(chunk['path']), bytes(chunk)) for chunk in data | self.load()}, {
            ('data.bin', B'the content'),
            ('copy.bin', B'the content'),
        })

    def test_hard_link_to_a_symbolic_link_loop_does_not_stop_the_extraction(self):
        data = base64.b64decode(
            'H4sIAAAAAAAC/+3VQQrCMBCF4TlKTiCxmSbnCUhRECppBI9v6krqom4SlPzfZoZsJvAYZrqkJR/yI0s9tvCqr1psazG+9et7'
            '8M6KsdLAfckxlZHSp2nNX9Cr6zzfas/Y3/9tH8bBiRlafK7z/T/HdPrB/NUHMUfyr7//sfr5/yJ//chfHfe/Vf5cQQAAAAAAAAAA'
            'AAD4f0+QQg2VACgAAA=='
        )
        self.assertEqual({(str(chunk['path']), bytes(chunk)) for chunk in data | self.load() | []}, {
            ('first.txt', B'first'),
            ('last.txt', B'last'),
        })

    def test_damaged_archive_behind_other_data_is_an_error(self):
        archive = bytearray(gzip.decompress(base64.b64decode(
            'H4sIAP+BNmsAA+3UPQ6AIAwFYI7SE5gWBM+DP4kuYLQO3l4cHGQ1SIx8S9OFvA6P3rKt2smJhBDRGAPnDOIZkALSirRGbHQN'
            'SGiUFIApQ122le0Sojx9Jz7uI3gcoPOOB8e5oxQZdH7es/c/LPf+S9mQAOpf+Jx+3v+iKP7rACaTjkMACgAA'
        )))
        prefix = bytes(400)
        self.assertEqual(len(prefix + archive | self.load(list=True) | []), 2)
        archive[0] ^= 0xFF
        with self.assertRaises(tarfile.ReadError):
            prefix + archive | self.load(list=True) | None

    def test_member_with_a_time_before_1970_does_not_stop_the_extraction(self):
        data = base64.b64decode(
            'H4sIAAiDNmsAA+3WQQrCMBAF0K49xVxAnTFNunLv0isUm2IXVUgj5DDeVVOFFopQUJMgzttkV34Z/iR1Yzq7ss5m4SCiUgr6'
            '05uePQkkBUmJJPICkLwiAwyYaXDpbGl8lE+/M/25H1H3808dgiWzL91Ol5U2604fzqcqxCqY7T8pGHcB+v77XSAycN8O8sqf'
            '959yaG3T6u2SEBep07DYwrV+NH//K7gNrr7/MkfB938Mz/mnTsFSscfGBK7/W+9/3HD/Y3jMP3UIxhhj0d0BHUATggAUAAA='
        )
        chunks = data | self.load() | []
        self.assertEqual([str(chunk['path']) for chunk in chunks], ['first.txt', 'second.txt', 'third.txt'])
        self.assertEqual([bytes(chunk) for chunk in chunks], [B'first', B'second', B'third'])
        self.assertEqual(str(chunks[0]['date']), '2026-12-31 16:29:27')
