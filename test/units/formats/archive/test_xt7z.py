import base64
import codecs
import hashlib
import lzma
import struct
import tracemalloc
import zlib

import pytest

from unittest import mock

from ... import TestUnitBase


from refinery.lib.un7z import (
    SIGNATURE_HEADER_SIZE,
    SzArchive,
    SzCannotUnpack,
    SzCorruptArchive,
    SzInvalidPassword,
    SzPasswordRequired,
    SzUnsupportedMethod,
)
from Cryptodome.Cipher import AES

from refinery.lib.un7z.coders import (
    CODEC_AES256SHA256,
    CODEC_ARM,
    CODEC_ARM64,
    CODEC_ARMT,
    CODEC_BCJ_X86,
    CODEC_COPY,
    CODEC_DELTA,
    CODEC_IA64,
    CODEC_LZMA2,
    CODEC_PPC,
    CODEC_RISCV,
    CODEC_SPARC,
    decompress_folder,
)
from refinery.lib.un7z.headers import BindPair, Coder, Folder, parse_signature_header, SIGNATURE


def _filter_empty_input(codec_id: bytes, properties: bytes) -> bytes:
    coder = Coder(codec_id=codec_id, num_in_streams=1, num_out_streams=1, properties=properties)
    folder = Folder(coders=[coder], bind_pairs=[], packed_indices=[0], unpack_sizes=[0])
    return bytes(decompress_folder(folder, [memoryview(b'')]))


_SIMPLE_ARCHIVE = base64.b64decode(
    'N3q8ryccAAT9xtacpQAAAAAAAAAiAAAAAAAAAEerl+XBRlkrcJwwoqgijCyuEh0SqLfjamv2F2vNJGFGyHDfpAAAgTMHrg/QDrA8'
    'nzkQnJ+m1TPasi6xAvSHzZaZrISLD+EsvFULZ44Kf7Ewy47PApbKruXCaOSUsjzeqpG8VBcx66h2cV/lnGDfUjtVsyGBHmmmTaSI'
    '/atXtuwiN5mGrqyFZTC/V2VEohWua1Yk1K+jXy+32hBwnK2clyr3rN5LAbv5g2wXBiABCYCFAAcLAQABIwMBAQVdABAAAAyAlgoB'
    'ouB4BAAA'
)
_EMPTY_ARCHIVE = base64.b64decode('N3q8ryccAASNm9UPAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
_SIMPLE_ARCHIVE_AES_PROPERTIES = bytes.fromhex('530ff859ee94e504551ff3b54819ac695c2a')
_SIMPLE_ARCHIVE_AES_STREAM = bytes.fromhex('c146592b709c30a2a8228c2cae121d12a8b7e36a6bf6176bcd246146c870dfa4')


def _aes_decrypt(properties: bytes, password: str = 'boom') -> bytes:
    coder = Coder(codec_id=CODEC_AES256SHA256, num_in_streams=1, num_out_streams=1, properties=properties)
    folder = Folder(coders=[coder], bind_pairs=[], packed_indices=[0], unpack_sizes=[len(_SIMPLE_ARCHIVE_AES_STREAM)])
    return bytes(decompress_folder(folder, [memoryview(_SIMPLE_ARCHIVE_AES_STREAM)], password))


def _with_plain_header(archive: bytes, files_end: int, header: bytes | bytearray) -> bytearray:
    data = bytearray(archive[:files_end]) + header
    struct.pack_into('<QQI', data, 12, files_end - SIGNATURE_HEADER_SIZE, len(header), zlib.crc32(header))
    struct.pack_into('<I', data, 8, zlib.crc32(data[12:32]))
    return data


_PLAIN_AND_ENCRYPTED_ARCHIVE = base64.b64decode(
    'N3q8ryccAARWqzZTqwAAAAAAAAAhAAAAAAAAANO/gPoBAA9wbGFpbiB0ZXh0IGZpbGUKAFcRh66hrtSzOyJfww7B2B5D7oVoN3bK'
    'g+oQzf9c9L8NAACBMweuMZmWtaOA8hqWYzvagmlFYokPXL1GKkuPUlxfxxQxGQAonYQSd4+jiGPsq/uBhmpmil4dVHEhK8s+CPfu'
    'btAb93DFeGTTIOLysk61LtriiCj2PPbTuKOUsQf7IkD4vPAXDLOYkox/gJJi+xnEdposNeoXBjQBCXcABwsBAAEjAwEBBV0AEAAA'
    'DICOCgH2z3lvAAA='
)
_PLAIN_AND_ENCRYPTED_FILES_END = 84
_PLAIN_AND_ENCRYPTED_HEADER = lzma.decompress(
    bytes.fromhex('5D00100000') + (142).to_bytes(8, 'little') + _PLAIN_AND_ENCRYPTED_ARCHIVE[84:203],
    format=lzma.FORMAT_ALONE,
)


def _plain_and_encrypted_archive_with_aes_cycle_power(power: int) -> bytearray:
    header = bytearray(_PLAIN_AND_ENCRYPTED_HEADER)
    first_aes_property = header.index(CODEC_AES256SHA256) + len(CODEC_AES256SHA256) + 1
    header[first_aes_property] = header[first_aes_property] & 0xC0 | power
    return _with_plain_header(_PLAIN_AND_ENCRYPTED_ARCHIVE, _PLAIN_AND_ENCRYPTED_FILES_END, header)


def _plain_and_encrypted_archive_with_zstandard_behind_aes() -> bytearray:
    header = bytearray(_PLAIN_AND_ENCRYPTED_HEADER)
    lzma2_coder_with_properties = bytes([0x20 | len(CODEC_LZMA2)]) + CODEC_LZMA2
    zstandard_coder_with_properties = bytes([0x24]) + bytes.fromhex('04F71101')
    lzma2 = header.index(lzma2_coder_with_properties, header.index(CODEC_AES256SHA256))
    header[lzma2:lzma2 + len(lzma2_coder_with_properties)] = zstandard_coder_with_properties
    return _with_plain_header(_PLAIN_AND_ENCRYPTED_ARCHIVE, _PLAIN_AND_ENCRYPTED_FILES_END, header)


class Test7zipFileExtractor(TestUnitBase):

    TESTFILE1_CONTENT = 'Hello, this is a test file for 7zip archive testing.'
    TESTFILE2_CONTENT = 'Second file for testing purposes.'

    LZMA_ARCHIVE = base64.b64decode(
        'N3q8ryccAAQXa3/2swAAAAAAAAAhAAAAAAAAAKsDpUngAFQARV0AJBlJmG8WAoyLktVrywEc3aGe27pL8HOviCZKe7dipsZBOMuv'
        'PGa8aOyjedMPAUT2o/fNEUBnTSYF/RKO6sYV5xPJZycAAAAAgTMHrg/Smro9QMCQ0v99aU2Hej2pCKJZ2zAHVVF91CzaMd7DmZYE'
        'RTgR3bxbCIU3T5S8pIeKXSNBjRg66UYcjkRHR0XA1fUMSBeSRGTLKWnV0rOoggmSTW+nXaMlCh6sNxF03hcGTQEJZgAHCwEAASMD'
        'AQEFXQAQAAAMgI4KAbh91MYAAA=='
    )

    def test_simple_archive(self):
        data = base64.b64decode(
            'N3q8ryccAAT9xtacpQAAAAAAAAAiAAAAAAAAAEerl+XBRlkrcJwwoqgijCyuEh0SqLfjamv2F2vNJGFGyHDfpAAAgTMHrg/QDrA8'
            'nzkQnJ+m1TPasi6xAvSHzZaZrISLD+EsvFULZ44Kf7Ewy47PApbKruXCaOSUsjzeqpG8VBcx66h2cV/lnGDfUjtVsyGBHmmmTaSI'
            '/atXtuwiN5mGrqyFZTC/V2VEohWua1Yk1K+jXy+32hBwnK2clyr3rN5LAbv5g2wXBiABCYCFAAcLAQABIwMBAQVdABAAAAyAlgoB'
            'ouB4BAAA'
        )
        self.assertEqual(str(data | self.load('foo.txt', pwd='boom')), 'binary')
        self.assertEqual(str(data | self.load('bar.txt', pwd='boom')), 'refinery')
        self.assertEqual(str(data | self.load(pwd='boom')), 'refinery\nbinary')

    def test_lzma2_archive(self):
        data = self.LZMA_ARCHIVE
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        self.assertEqual(
            str(data | self.load('testfile2.txt')),
            self.TESTFILE2_CONTENT,
        )

    def test_stored_checksum_matches_the_extracted_content(self):
        data = data = self.LZMA_ARCHIVE
        for item in data | self.load() | []:
            self.assertEqual(item['checksum'], zlib.crc32(bytes(item)))
            self.assertEqual(item['uncompressed'], len(item))

    def test_the_crc32_variable_is_the_hash_of_the_extracted_content(self):
        """
        The checksum recorded in the archive is exposed as `checksum` rather than `crc32`, so that
        `crc32` keeps its meaning as the hash that refinery computes from a chunk.
        """
        data = data = self.LZMA_ARCHIVE
        for item in data | self.load() | []:
            self.assertEqual(
                str(item['crc32']).lower(),
                F'{zlib.crc32(bytes(item)):08x}')

    def test_copy_archive(self):
        data = base64.b64decode(
            'N3q8ryccAATV3ry4uAAAAAAAAAAhAAAAAAAAAPmK4mhIZWxsbywgdGhpcyBpcyBhIHRlc3QgZmlsZSBmb3IgN3ppcCBhcmNoaXZl'
            'IHRlc3RpbmcuU2Vjb25kIGZpbGUgZm9yIHRlc3RpbmcgcHVycG9zZXMuAACBMweuMZteOBUeTiwYUilXw9rvnuUG3YxlvmJASy/I'
            'RcLkJHEsq8dSAXwG960+okv09mOGIoYD0xKQ9cRRAhRmAoIfKshbG4ezwH/CeCc2+JwGQiGCBuwyhlFT4lCwAVcSFwZVAQljAAcL'
            'AQABIwMBAQVdABAAAAyAjgoBVneb0wAA'
        )
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        self.assertEqual(
            str(data | self.load('testfile2.txt')),
            self.TESTFILE2_CONTENT,
        )

    def test_bzip2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAASi3/WtzQAAAAAAAAAhAAAAAAAAAB4cmg5CWmg5MUFZJlNZ7/FvQgAACJ+AQAUAgABACAAv5d8QIABISqNNNqZHqaZl'
            'MDUDQ0AA0uzP4pGqpGbylTs3ER3MWtSu0wQhdiBnn8wLXLQwzHXYOA4hCTlqu8BYiSfF3JFOFCQ7/FvQgAAAgTMHrg/T9x39QMCQ'
            'zuXLdvZJSIc4yQfj74r1UdaYCw6QpvV7JtUPVRY2Uz1BTAOycUGUotfFN3hgMwv8Ps0MgqS9znjZdrxQKpouuNw8iLUVHpWMPyE4'
            '0bnXpQOqVksoU0ayFwZoAQllAAcLAQABIwMBAQVdABAAAAyAjgoBjYC0JwAA'
        )
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        self.assertEqual(
            str(data | self.load('testfile2.txt')),
            self.TESTFILE2_CONTENT,
        )

    def test_deflate_archive(self):
        data = base64.b64decode(
            'N3q8ryccAATt5tfzrgAAAAAAAAAhAAAAAAAAADZlwXg9ikEKgDAMBL+yD5Be/YJ3X1BqagOlCUn04OsVQWFOM7NQ7zIhGjseMoI8'
            'ULkTqhjmixXZSuOT3sRjTysVGds/fR56mIqTpxsAAIEzB64P0lo1/UDAkM7lyzKfD+fbU7s7uFPwYKo7zOo6/Uj9PjzSsEZ7nmBD'
            'gAjsHLAgzCKZzSxgSRKvvwmMFQFr8X3yOFNg6n4GfbnRfGm842RmcJ4KpvQU3kOUaSkT1ty7MgAXBkgBCWYABwsBAAEjAwEBBV0A'
            'EAAADICOCgGSSMI5AAA='
        )
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        self.assertEqual(
            str(data | self.load('testfile2.txt')),
            self.TESTFILE2_CONTENT,
        )

    def test_bcj_lzma2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAASemVy6WwEAAAAAAAAiAAAAAAAAAPIagZfgAWAA2V0AJpaOcAAX9+wFu+r0/5QBL0TuTr0I2yvxU9Plq7xO/c6hY0BI'
            'QykUfFcxmm1nJkkaGBLomg0YBj0sy/fHRpK4HzK+n2a7pvMs7BoPjYRR4KMdxlRcAmPnIxssdTsViK93hg6CDnFX3993m5Mx8Cdy'
            'sqgbdjmgIuHU/hAgDwEbHHEK0MFX9FapG8VxumqEuT3nPhDRaCxUlYb6lavOen3DTOPgnVNLDHxB9kA+nEpOyxx4VnQ4lfuujXqo'
            'k7i3D2S9A8FQ5BAliUOdji17F5uUn+I340aXXJ2AcgAAAIEzB64P1THNtWclRSgpPiuA+7TQfN5mduIuXz7UF31PG57homE+86d8'
            'hQKF3fC+JP0UadcypUOH6Ww2xucc1MTot1deug/A4YFZdqUkN2GjWInOvbMNUA0DXa2WV1s78S+ECgg2wXefHQY3OToME9r27ihe'
            'auMhABcGgOEBCXoABwsBAAEjAwEBBV0AEAAADICOCgFmALAlAAA='
        )
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        stub = bytes(data | self.load('stub.exe'))
        self.assertTrue(stub.startswith(b'MZ'))
        self.assertEqual(len(stub), 301)

    def test_delta_lzma2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAARLM8XMxwAAAAAAAAAhAAAAAAAAAFo57FYBAFRIZWxsJ8e0CPk9U6wBCq1BtwFFElSsAfb4Rbr9Aw0A0Qv3UOnnCfNI'
            'CAQCuAvvDlT1CfS66vf8QRv/vff7CEW6/QMNAA72AVT1CfSsBwcLUP/+8wO/AAAAgTMHrg/TNZE9QLuUZBziaOwpkP6J08w/fkVs'
            '+HyPG7SZpyLx59aGTKBe/Ss/5caZg05niOXLSCL3QC1zKPvwdH3X1Qmq4mYeLq9lugTIg//B7nnrU+BeKBDCFWB5aZ5y8EAchzqu'
            'WHRxSHIAFwZZAQluAAcLAQABIwMBAQVdABAAAAyAngoBiR1okwAA'
        )
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        self.assertEqual(
            str(data | self.load('testfile2.txt')),
            self.TESTFILE2_CONTENT,
        )

    def test_ppmd_archive(self):
        data = base64.b64decode(
            'N3q8ryccAATTe/ZPpgAAAAAAAAAhAAAAAAAAAA30yVQASB9MFwg3MfvtCvPCySuxiY3rdpKM9ADX4DWIOyCqqLmSMhVzfYuy7Y2q'
            'wAGxqb3VwQFI9l7OLaM1uwVWAAAAgTMHrg/R1LcIoJCgd7D++v1R570Z1NON1fIMqFjQwWq/jo/5bzPedJOEHN8DUvvsJ47Iw1TX'
            'fBhj3kPcfVemL28H4h7KmrOxqUOekep67+BWmI+4rrO0rrx0gfrj802VlJPbiT0AFwY+AQloAAcLAQABIwMBAQVdABAAAAyAjgoB'
            'O3I9sQAA'
        )
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        self.assertEqual(
            str(data | self.load('testfile2.txt')),
            self.TESTFILE2_CONTENT,
        )

    DEFLATE64_ARCHIVE = base64.b64decode(
        'N3q8ryccAASXzpbMrgAAAAAAAAAhAAAAAAAAACYfpAU9ikEKgDAMBL+yD5Be/YJ3X1BqagOlCUn04OsVQWFOM7NQ7zIhGjseMoI8'
        'ULkTqhjmixXZSuOT3sRjTysVGds/fR56mIqTpxsAAIEzB64P0lo1/UDAkM7l30UpeDKqr9MF9yyL2dyBv0cQc5Iu4RhHoFIz1b7U'
        'AjikBrUQdMTrEeqXY4mf5m4yijjl3nVzt2iWATkcaESi5zJUI7qqZBfyaSh7KWwQaqg3EkajqYAXBkgBCWYABwsBAAEjAwEBBV0A'
        'EAAADICOCgHJWZxoAAA='
    )

    def test_deflate64_archive(self):
        data = self.DEFLATE64_ARCHIVE
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        self.assertEqual(
            str(data | self.load('testfile2.txt')),
            self.TESTFILE2_CONTENT,
        )

    @pytest.mark.cythonized
    def test_the_deflate64_decoder_is_freed_without_the_collector(self):
        from refinery.lib.seven.deflate import BitLDecoder
        unit = self.load('testfile.txt')

        def extract():
            self.assertEqual(str(self.DEFLATE64_ARCHIVE | unit), self.TESTFILE1_CONTENT)

        with self.assertNoInstanceSurvives(BitLDecoder):
            extract()

    def test_archive_with_directory(self):
        data = base64.b64decode(
            'N3q8ryccAASj9eqasgAAAAAAAAAhAAAAAAAAAIrd+dzgAGcANV0AJBlJmG8WAoyLktVrywEc3aGe27pL8HOviCZKe7dipsZBOMuv'
            'PGa8aOyjedMPAUWAAGlONoAAAACBMweuD9HFlIygkKB3XsVAGJoF8qhc9LcNimSxiImV4QooX5zjYBk68bRjTQofjhWL9NnJgPfg'
            'rHvVrBSLCWUgvhx+he+3B5EUYJpq1wJxTDXNMFxjz7XiRR8TreI4f1hxM71tb3OgB1jstYWMTQtrt5wAFwY9AQl1AAcLAQABIwMB'
            'AQVdABAAAAyAsgoBMAaqtwAA'
        )
        self.assertEqual(
            str(data | self.load('subdir/testfile.txt')),
            self.TESTFILE1_CONTENT,
        )
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )

    def test_arm_lzma2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAATIIzSCDQIAAAAAAABaAAAAAAAAADsdSuDgBJsCBV0AP5FFhGg73t6mDyPw1CQZWyyYzE3Vdn+mon5ixJIUBIQpY02F'
            'v2lJe6GxnzJLXGwsZJXZpzb+UdXHnKUPe82PLdAlZG61KKh38/6d7qdPLD/+37ynHMn+cOMTSxCfH6DQ7WoWTTgGOIezueSGpxlO'
            'p7XgdeAZmxhb3EsSxDukg5TAxZ/pJqZIWAr4T8o+92+3kZuj+ztgmGw4/jIQ5eLuwmBfH+1V74US3b+J/IVl3sy5BJF+MkzUTr2z'
            'eVkjXHemHA0auT7L2LU7v77AlPg57roXNGAQXQLgrxPAtwa0rfz1PakECrtDd1Q6peOwykq1Faew2FCGjEcV5Nn7f9Th36hXEP46'
            'AF65vGUUaHxhBf9KWxLUQjesZRWMJh3KNNE8g4SQzv5yX4/ed5ZLofFKECqUnSYjjqGR5at2sbwnq/WlJKXsD8NGm7xAlZG1mBrk'
            '9YEXV/R39bHvjJmowx8cG+RfPdrP03d1dnfbRNmn6A7aCZpcAw/p7r5sOvYehaMMZTN/BUSSJ/mxK4PwiAXexGLq/Wyy1QwYGPhG'
            'NjCq7fMwO65OU9bG1YbWH+4zVXfv3fnIKUMnN/yfcwQ8FWgXU46QsgXBC90CFPu+c0O32IaVUVkgraSzrh0pu22K/xKEQ6kRwhgm'
            '3n2m1rhIZ5ToBzfu7nVuv2ThZRU0nor3XCWnblUAAAABBAYAAQmCDQAHCwEAAiEhAQAEAwMFAQEADISchJwACAoBDQOIhwAABQEZ'
            'AQAREQBhAHIAbQAuAGUAbABmAAAAGQIAABQKAQA6istmcbLcARUGAQAgAAAAAAA='
        )
        elf = bytes(data | self.load('arm.elf'))
        self.assertTrue(elf.startswith(b'\x7fELF'))
        self.assertEqual(len(elf), 1180)

    def test_arm64_filter_with_start_offset_restores_branch_and_page_addresses(self):
        data = base64.b64decode(
            'N3q8ryccAASEssCbrwEAAAAAAABqAAAAAAAAANTDdjbgA/8Bp10AP5FFhGg9iabaisyW0qLC2GZroZQphAVLDdoLZrY/CG5yYNnl'
            'jmOJjuq2KwpT4vluJDZ9KSwcz6a6wzKcuAY6c4VoRnD+o43lyFSw6znHhcsid9dtYCnBv+cm0/ICl+6lbW0Y3DV1ZpH3+wH+pxET'
            'NIgdgov8oQ7ngK+HO0LHP/gLeqwjmmOQWPn4bPB/QtSq/pTPox2SLjpamLHXPBE3JmtX3u9Ft7KkutTOJwFY/WPUQiLMm3QLUFc9'
            'oV4kdkEoPp5z/DNnTPQ39/23yzgl4LsW9EGG1sZo5uJIv5paUQVM2/atraRuHkd1HTkBWk3a8js+AP141i+bA7iUDA8114/KUYjE'
            'ShYnkUgHv1oK1Hep8arIJ2aP27yrNH51WgQIgWA5MicJdeQqFvdBj3mCnI7m+vbPO5mt2rYY4vjkqnH9/b8nJqVKJpftyhoV3f3T'
            'ph0bnoADIdDojH9NK7N3/10ufBQk+jq6cBxc+2IMzPxNkLEmRtKwNjVY7rsYKuOLeD/ZCn+nWoPLXAbv15gbQ/qYSkKNOEpQE72c'
            'YilGLJODiAXKkrIoAAEEBgABCYGvAAcLAQACISEBACEKBEQOIQABAAyEAIQAAAgKAZ8qMssAAAUBGQ8AAAAAAAAAAAAAAAAAAAAR'
            'FQBhAHIAbQA2ADQALgBlAGwAZgAAABQKAQAgn00m3GbdARUGAQAgAAAAAAA='
        )
        elf = bytes(data | self.load('arm64.elf'))
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            'c20ef7a780167b3a346befd520dd3e29ce8f16ea69892e4cd9978f1d93c6b0ef',
        )

    def test_riscv_lzma2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAAQgXy3PfgEAAAAAAABaAAAAAAAAAH0JNffgA/8Bdl0AP5FFhGg9iabaisyYKV2u6UPlnY7JVDj4RKZHPxqX'
            'b2vXOaHkJOw13zT7jmmrzxZCXVlL1ruNjfeGsKuUGvIABq5IMwV96tJj2Ly1VYXXq6xgQSXigDXclOckeO+jYCAdfyj'
            'bd2VARYTYzxtgE1WTYGhyxPu16UAbpO2rhChlUkBs7daoRjOrGaHSpPuPW1O5upJKubGkIQ/UY0ZHzQPKgM7UpeL9GY'
            'TB3gCd7LiVyPtWKwb8ZP+SDYmsIZ4UHU4tX3tF7xrIIQQqsz4VxNxlrxpPVU37Um8e4vmi/D6AHDig1KdTxiaAuNFy'
            'j8q30E5YXqd3uvFTjKCdOjF/DzQO2dzgClGkq8AVpol8KniAu7yoKpi3ftSCAE4YZQ/v2YEPZnW6ODSFD235JlDpS1'
            'omRz/dCYno/y3EFAaPuc44qJDksHI1+3jRq8gvc94Ow6wnchirU0UCr7ZTRfkiZn/bMkK2h0yvVy8qwRy4iAIVm7JO'
            'u7jvowAAAQQGAAEJgX4ABwsBAAIhIQEAAQsBAAyEAIQAAAgKAWM+Bx0AAAUBGQQAAAAAERUAcgBpAHMAYwB2AC4AZQBs'
            'AGYAAAAUCgEA9tEzk/+y3AEVBgEAIAAAAAAA'
        )
        elf = bytes(data | self.load('riscv.elf'))
        self.assertTrue(elf.startswith(b'\x7fELF'))
        self.assertEqual(len(elf), 1024)

    def test_riscv_lzma2_complex_archive(self):
        data = base64.b64decode(
            'N3q8ryccAATRStxTcgIAAAAAAABiAAAAAAAAAOrD2Y3gEvcCal0AP5FFhGg9iabaisyYKV2u6mzxVwq25KRI9vps7f5/'
            'tszUJzHl66DSdbAEAgLuam295YUrJetLJQLZOUrL5CBqJTNnHu+K1u1qKV7ji5mD7RZ4sT1ydO2RG9xPd2dXzzdx08'
            'Zg3UG4Rjg/Ka5hWvWwKedYbXa5P4vofYTSWSs58zZXwfr2SBx1SFJHmGfMPN5j2kMn8qOA8D+OTqwo9wn7gMrTC7N'
            'eT46qHfQqBJXkaiJYzeSGYnOr2gnIagx6/b9SNdQgVxE4VBLxA+JEXeu7eQyxEOtZxbq76JrjVktDY0zD5a9YpIww'
            'g/wYp0TUn6kRsTLzXd4ukjRg83eYNqR/1Z8tx3xiSALpNEYkHD+ZLaUQkNR0f8qRRmDPamqI2lzhhNCIt7bS/eD+V'
            '+VHFiE3eD57DdxDD1NrJSNSfNcHPGPFf+b9Fxo1nBKXtRxJJblwEPeLTrV9TzwZgzohXlU/jXxGqyvVB918/M0LLkG'
            'beb93Cr8uebHwg6n9m19HPmEDShnFK93DKzNQAF4K3tbBAbSmIb93UsnYTDq3kx2POl1IFJh9x4KezCr9zktDCfRpk'
            '8WvLzhOpVInm0n7Y9+rAyqmQzF5uAeNPsbp7uilUUjlMmCvakFFd/FVoxFuksGfZuynSY0Xn+DxbaacDHzVgkaw/Xp'
            'RfWRzjjXJHV1r1SOLHbMhELJ1PoPdMicuugJg0CpAZSxwn1gUjZmU6pngzGKC/1rKYnRGhkfos8QZS1Hrup+1NNLF'
            'Q2Nco1t96wkklHEUgwAfjlVn+JLKpcJd4Yv6CA1taSol0OcockFchg3mLztm+jKcgIpzAAEEBgABCYJyAAcLAQACIS'
            'EBAQELAQAMkviS+AAICgGv5/QTAAAFARkEAAAAABEZAGMAbwBtAHAAbABlAHgALgBlAGwAZgAAABkCAAAUCgEA0XME'
            'Egez3AEVBgEAIAAAAAAA'
        )
        elf = bytes(data | self.load('complex.elf'))
        self.assertTrue(elf.startswith(b'\x7fELF'))
        self.assertEqual(len(elf), 4856)

    def test_armt_lzma2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAARUoHhj/wEAAAAAAABaAAAAAAAAACyYlHbgBF8B910AP5FFhGg73t6mDyPw1CQZ4obAtK/pg9mVj8LWTfht6u/3ELYp'
            'ZjYMYgx/HW6rIZoE3z3NYYqq4q0gTUvo4HY1p6/IpdbFB0vhQmyyYku331AQiRCbFIumn7x+o8KfoNA8Wbfk/WjXms12xc9tsCap'
            'S8SisVKvIPuWg4rVnvaUCJumKl+wA144GZyTD5Py/KCT//UJP3jCYxOC3+hHHbBMbRDHj/RgGmuFGgKuZcHGXRJNePgyiVFMiRdj'
            '5PfFXhBjNlvN1kvyRb6T6Us1BGs28dTwxZxZGpML2EOPzR07xRWy0Bbtwnvdi1U+8YCnLHqqg5Yr7gaxHR0dWQuc6d4UCpwww+/a'
            'pKk+fRf5Acph4o+Sv88Ss4N3TbSdrajWoInYtBaTTMzt2IQ0gUN/i9RKc8R0z+NdnKppQK4FHgLE9ymfyh/lbZHfRBwyGRk1JK8/'
            'ngpHpWB7ZoP0Gp3zxIZrejg2Mazt8oI+r8kE6xoTLVvJYTMKRDU2Lg9NABckVGUPHZRIwE7ZvrWgJv0CrkwbIiF6MMoqDA9Pqs2J'
            '0xjmMfnPjc+PXij+QKuR6GSjamLCdpUtznK44KgF8FMEdGUMWVvk1oeqguGxxQl3i9JGnVt0uFUmOTwnSUDAZueEjH2peQ0BcOu7'
            'l4G9pTFjilotvOesCLBX3QAAAQQGAAEJgf8ABwsBAAIhIQEABAMDBwEBAAyEYIRgAAgKASH0Qu0AAAUBGQEAERMAYQByAG0AdAAu'
            'AGUAbABmAAAAGQAUCgEAN0oHZ3Gy3AEVBgEAIAAAAAAA'
        )
        elf = bytes(data | self.load('armt.elf'))
        self.assertTrue(elf.startswith(b'\x7fELF'))
        self.assertEqual(len(elf), 1120)

    def test_ppc_lzma2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAASfEOzHDgIAAAAAAABaAAAAAAAAAJOANNDgBH8CBl0AP5FFhGg0igkKQGKupMuxyMT5+Gev27eWFPBVL+RskG25oAMP'
            '3baUKfFTyRddGqZP+TE9aKkTCbLVjwOEjB6EZMJ+2j0zm+VUvHcl4Xsc3A9HURVV6tIxfPcPMITBzIonhzarF5Fcb9GloymeHOdt'
            'cbsGim1gRsB/lNIgVawZM6E7fDynfI0NPtQnOJXydUJQWElhP2G9aRwFTYcI01KmSN/+8E4LfnQ8629d1MdG9xAkrc6OxPL/vGs2'
            'u9h58RKKjlFZHPCgUjX0szv5vgzRwkcsU2kHSxPZ2DefJFTcQ3hGQoHetZdMd+8FcK15MqySjhDQKWiuhcuW1fCf8iKJDFC2ofDa'
            'XfYF++CYj8WNjkSsZaw2DeOe6JrJt2+rffvqYFeXvte+5RyunFw1cvhSAtoMcqB6mrAkOOvRCnr7yUToUKY0F0MWc9eac00sgARp'
            'Zn1jU2fayKadmM09ZAOBuYActQlrVsNQtfq1WwDR3fpiF8tJUNt0UA0OcwD2u5g1QzuG+pz0tS2CwXDpoNmYumAsXBID15oLZUCr'
            'OWm3M/oNU6nPFQhSS9tWBNSU4ML2yXnu0o2zLYKmMrUWaCQbpYNWpte504q67UPTwqnaY34gUjNvraKt7ei9IeXnFKm1wgQwm7oa'
            'iZV6tF0CLvpESHLv2RtSHpHhAXU0fI00AsG1aottLfUAAQQGAAEJgg4ABwsBAAIhIQEABAMDAgUBAAyEgISAAAgKAZBXShEAAAUB'
            'GQEAEREAcABwAGMALgBlAGwAZgAAABkCAAAUCgEAvXU+Z3Gy3AEVBgEAIAAAAAAA'
        )
        elf = bytes(data | self.load('ppc.elf'))
        self.assertTrue(elf.startswith(b'\x7fELF'))
        self.assertEqual(len(elf), 1152)

    def test_sparc_lzma2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAASm5BGZxwEAAAAAAABaAAAAAAAAAP+jkpfgBS8Bv10AP5FFhGhEVFTiWxGbpUpBeHf01BDZmzmxB7Vha2AvsB6G4/7/'
            'c0UPIfUujZQBvpj9vkYJoT0qS9OcdelrsEgOVKUSUlibKW5oTZmwClWpOe8FHGw1OQq3PiFRxhTt9aNcuAn696pEnCobPB1qXoif'
            'vbsooIODKf44nGDcWEtYBHfeTQ3IC6g7MgzywWe0Vuhc8RNqOJ06lYoltay6BzRCspS+aqkiVXrCu9TLjXP9SCMbWz9wvU5UYIsr'
            'Oq181+N+2TPPHgeRLSBzPOszWH+TK2mR/oDzTiRjXiNBKLJi0JCT8q4dLNj4Fg2iVWgq1K396drHGdop+m8rZ6AwswsYHOAkgugd'
            'zLyY41pOHvb9UFckhkuHEutMZn0cqcoqbKZ3cuytRSVzL4cXq+NFcNy+UQ2MNykgOFwUBkBgGgx0kWFbnuWatZSzCdCPapCeqXzv'
            'TTxUiIt2ejCvx/JfLw4kQqk5XNK31YClW00UFC7bblP5O0EeF+FZeiiZZ7CfIOmAzDOvNqc2XS9V/OF2VDCPzvRA0Ki+/nMH+wOz'
            'CrfdMQtNfcvwjk9K8fDEDPDPH6Zzpys+HFSmc5JNG4IgGIPKAAEEBgABCYHHAAcLAQACISEBAAQDAwgFAQAMhTCFMAAICgFdAMMT'
            'AAAFARkBABEVAHMAcABhAHIAYwAuAGUAbABmAAAAFAoBALKjc2dxstwBFQYBACAAAAAAAA=='
        )
        elf = bytes(data | self.load('sparc.elf'))
        self.assertTrue(elf.startswith(b'\x7fELF'))
        self.assertEqual(len(elf), 1328)

    def test_ia64_lzma2_archive(self):
        data = self.download_sample('93e4a4ef84920e4223ad429fb4a95527855d7769e73b63010e7195fdd4e2f662')
        pe = bytes(data | self.load('wmisecur.exe'))
        self.assertTrue(pe.startswith(b'MZ'))
        self.assertEqual(len(pe), 40408)

    def test_bcj2_lzma2_archive(self):
        data = base64.b64decode(
            'N3q8ryccAAT8KfEPfQEAAAAAAAAjAAAAAAAAAATKamABAN0BANngAVQA0l0AJpaOcAAX9+wFu+r0/5QBL0TuTr0I2yvxU9Plq7xO'
            '/c6hY0BIQykUfFcxmm1nJkkaGBLomg0YBj0sy/fHRpK4HzK+n2a7pvMs7BoPjYRR4KMdxlRcAmPnIxssdTsViK93hg6CDnFX3993'
            'm5Mx8CdysqgbdjmgIuHU/hAgDpaO/JGmsBKGag7zPfXX72oZ74A/pF6OlddWk3rd1AvaeCHdGklVyz6Ub3P5GtHGJJUS6D3bGur0'
            'TskdvL7F+6qE8WD0erp3z3pd9jmlcS7n9a3o4srtAAAAAAAA+QAAARIAAAEMAK///AAAAIEzB65txXT13tdVOaMRmA3Zt/g0LjsN'
            'co2gs8PiPx6Sz3Z8q9iL+11S4mF5ZdFIQBYXcovhJGH+seOxK7pXD9CD4+sQBnQ5FMk17RKJq53GQGCxFtiUKjcTlnwaWvI3zLyg'
            'LeXW7ydsq6i4H54N8UYmNlhoVuwryFz6N3VmfblgcX+RCK3RWQAXBoDzAQmAigAHCwEAASMDAQEFXQAQAAAMgK4KAQhBETwAAA=='
        )
        stub = bytes(data | self.load('stub.exe'))
        self.assertTrue(stub.startswith(b'MZ'))
        self.assertEqual(len(stub), 301)
        self.assertEqual(
            str(data | self.load('testfile.txt')),
            self.TESTFILE1_CONTENT,
        )

    def test_every_file_of_a_bcj2_archive_made_by_7zip_matches_its_original(self):
        data = self.download_sample('4a5ef525037ce7059e124876c9d31153b495fd0fdcc7ac06484fe1668f90f314')
        files = {chunk['path']: hashlib.sha256(chunk).hexdigest() for chunk in data | self.load() | [...]}
        self.assertEqual(files, {
            'License.txt': '519ac0a4bded9c18ea02e0afb71f663d8c47373bd9facd3ac96a79f51d77765d',
            '7-zip32.dll': 'ebb037cb88bccc3ae22f46f3dbd5c9b308c31dc36002305cb4e05f56964e917b',
        })

    def test_a_checksum_stored_with_its_block_does_not_shift_the_checksums_of_later_files(self):
        """
        7-Zip stores the checksum of a file with its block only when it updates an archive that
        already does so. 7-Zip 26.03 wrote this archive while it updated such an archive.
        """
        data = base64.b64decode(
            'N3q8ryccAAT0Rn71XwAAAAAAAACiAAAAAAAAANXDyoMBAA50aGUgZmlyc3QgZmlsZQoAAQAgdGhlIHNlY29uZCBmaWxlLCBhIGxp'
            'dHRsZSBsb25nZXIKAAEAInRoZSB0aGlyZCBmaWxlLCBhZGRlZCBieSBhbiB1cGRhdGUKAAEEBgADCRMlJwAHCwMAASEhAQABISEB'
            'AAEhIQEADA8hIwoAgLEexnAACAoB54tTLgscbIEAAAUDGQMAAAARNQBvAG4AZQAuAHQAeAB0AAAAdAB3AG8ALgB0AHgAdAAAAHQA'
            'aAByAGUAZQAuAHQAeAB0AAAAFBoBAH6YG36MYN0Bfpgbfoxg3QEJxht+jGDdARUOAQAgAAAAIAAAACAAAAAAAA=='
        )
        files = {chunk['path']: hashlib.sha256(chunk).hexdigest() for chunk in data | self.load() | [...]}
        self.assertEqual(files, {
            'one.txt': '95a2c91d3a8dea036c1306b1722816367e3c5889f87219981b5ee01c7c32ae2e',
            'two.txt': '3ff04c96b1304784d6a8d3021819360e77f42ceaba3690b2da14378473cec2d3',
            'three.txt': 'a274dca46d517c43e9853727938953a7a7276865ae707feb7dfeda78e7a412be',
        })

    def test_a_folder_whose_coder_reads_its_own_output_is_corrupt(self):
        copy = Coder(codec_id=CODEC_COPY, num_in_streams=1, num_out_streams=1, properties=b'')
        folder = Folder(
            coders=[copy, copy],
            # the main output comes from coder 0, which reads coder 1, which reads itself
            bind_pairs=[BindPair(in_index=0, out_index=1), BindPair(in_index=1, out_index=1)],
            packed_indices=[],
            unpack_sizes=[1, 1],
        )
        with self.assertRaises(SzCorruptArchive):
            decompress_folder(folder, [])

    def test_a_branch_filter_without_a_start_offset_refuses_any_properties(self):
        for codec in (CODEC_BCJ_X86, CODEC_PPC, CODEC_IA64, CODEC_ARM, CODEC_ARMT, CODEC_SPARC):
            with self.subTest(codec=codec.hex()), self.assertRaises(SzUnsupportedMethod):
                _filter_empty_input(codec, bytes(4))

    def test_an_arm64_or_riscv_start_offset_has_four_bytes(self):
        for codec in (CODEC_ARM64, CODEC_RISCV):
            for properties in (bytes(2), bytes(5)):
                with self.subTest(codec=codec.hex(), size=len(properties)), self.assertRaises(SzUnsupportedMethod):
                    _filter_empty_input(codec, properties)

    def test_an_arm64_start_offset_is_a_multiple_of_four_and_a_riscv_start_offset_of_two(self):
        with self.assertRaises(SzUnsupportedMethod):
            _filter_empty_input(CODEC_ARM64, (2).to_bytes(4, 'little'))
        with self.assertRaises(SzUnsupportedMethod):
            _filter_empty_input(CODEC_RISCV, (1).to_bytes(4, 'little'))
        self.assertEqual(_filter_empty_input(CODEC_RISCV, (2).to_bytes(4, 'little')), b'')

    def test_a_delta_filter_takes_exactly_one_property_byte(self):
        for properties in (b'', bytes(2)):
            with self.subTest(size=len(properties)), self.assertRaises(SzUnsupportedMethod):
                _filter_empty_input(CODEC_DELTA, properties)

    def test_a_damaged_first_file_of_an_archive_without_encryption_fails_alone(self):
        data = bytearray(self.download_sample('4950524235e3e594afe8b60ec3a7dc7ca9431b27e5c4bb728d166f403ef83131'))
        # the packed data of the first file starts right after the signature header
        data[SIGNATURE_HEADER_SIZE + 16] ^= 0xFF
        with self.load_logged() as (unit, log):
            paths = [chunk['path'] for chunk in data | unit | [...]]
        self.assertEqual(len(paths), 262)
        self.assertNotIn('abc.py', paths)
        self.assertEqual(log, ['extraction failure for abc.py: Corrupt input data'])

    def test_the_plain_file_of_an_archive_with_one_plain_and_one_encrypted_file_is_extracted(self):
        data = base64.b64decode(
            'N3q8ryccAARWqzZTqwAAAAAAAAAhAAAAAAAAANO/gPoBAA9wbGFpbiB0ZXh0IGZpbGUKAFcRh66hrtSzOyJfww7B2B5D7oVoN3bK'
            'g+oQzf9c9L8NAACBMweuMZmWtaOA8hqWYzvagmlFYokPXL1GKkuPUlxfxxQxGQAonYQSd4+jiGPsq/uBhmpmil4dVHEhK8s+CPfu'
            'btAb93DFeGTTIOLysk61LtriiCj2PPbTuKOUsQf7IkD4vPAXDLOYkox/gJJi+xnEdposNeoXBjQBCXcABwsBAAEjAwEBBV0AEAAA'
            'DICOCgH2z3lvAAA='
        )
        with self.load_logged() as (unit, log):
            files = {chunk['path']: bytes(chunk) for chunk in data | unit | [...]}
        self.assertEqual(files, {'a.txt': B'plain text file\n'})
        self.assertEqual(len(log), 1)
        self.assertIn('b.txt', log[0])

    def test_an_encrypted_folder_with_more_key_rounds_than_7zip_supports_fails_alone(self):
        data = _plain_and_encrypted_archive_with_aes_cycle_power(25)
        with self.load_logged() as (unit, log):
            files = {chunk['path']: bytes(chunk) for chunk in data | unit | [...]}
        self.assertEqual(files, {'a.txt': B'plain text file\n'})
        self.assertEqual(log, ['extraction failure for b.txt: AES-256-SHA-256 key derivation with 2^25 rounds is not supported.'])

    def test_an_encrypted_folder_with_an_unsupported_codec_fails_alone(self):
        data = _plain_and_encrypted_archive_with_zstandard_behind_aes()
        with self.load_logged() as (unit, log):
            files = {chunk['path']: bytes(chunk) for chunk in data | unit | [...]}
        self.assertEqual(files, {'a.txt': B'plain text file\n'})
        self.assertEqual(log, ['extraction failure for b.txt: Unsupported codec: 04f71101'])

    def test_a_false_signature_before_an_encrypted_archive_does_not_stop_its_extraction_with_a_password(self):
        stub_with_a_false_signature = SIGNATURE + bytes(26)
        data = stub_with_a_false_signature + _SIMPLE_ARCHIVE
        files = {chunk['path']: bytes(chunk) for chunk in data | self.load(pwd='boom') | [...]}
        self.assertEqual(files, {'bar.txt': B'refinery', 'foo.txt': B'binary'})

    def test_with_a_password_an_input_in_which_no_signature_opens_fails_with_the_damage_it_found(self):
        stub_with_a_false_signature = SIGNATURE + bytes(26)
        corrupt = bytearray(_SIMPLE_ARCHIVE)
        corrupt[28] ^= 0xFF
        with self.assertRaises(SzCorruptArchive) as failure:
            _ = stub_with_a_false_signature + corrupt | self.load(pwd='boom') | []
        self.assertEqual(str(failure.exception), 'Start header CRC mismatch: expected 0x9cd6c6fd, computed 0x42d3c00c.')

    def test_a_wrong_password_for_an_encrypted_header_fails_with_the_password_hint(self):
        data = self.download_sample('ce970ff0f1d20ad7471f224dafd7a7beef82713ea67a0278d94e8a38a92132fe', key='OKFR20ALOEN23UPS')
        with self.assertRaises(ValueError) as failure:
            _ = data | self.load(pwd='wrong') | []
        self.assertEqual(str(failure.exception), 'cannot open the encrypted archive; the password is likely invalid.')

    def test_a_folder_that_the_password_probe_decompresses_is_not_decompressed_again(self):
        data = self.download_sample('ce970ff0f1d20ad7471f224dafd7a7beef82713ea67a0278d94e8a38a92132fe', key='OKFR20ALOEN23UPS')
        with mock.patch.object(SzArchive, '_decompress_folder', autospec=True, side_effect=SzArchive._decompress_folder) as decompress:
            paths = [chunk['path'] for chunk in data | self.load() | [...]]
        self.assertEqual(paths, ['FlareSay.exe'])
        self.assertEqual(decompress.call_count, 1)

    def test_a_file_that_fails_its_checksum_fails_with_a_hint_to_use_lenience(self):
        data = bytearray(base64.b64decode(TestUn7zDirect.COPY_ARCHIVE))
        data[SIGNATURE_HEADER_SIZE + 8] ^= 0xFF
        with self.load_logged() as (unit, log):
            files = {chunk['path']: bytes(chunk) for chunk in data | unit | [...]}
        self.assertEqual(files, {'testfile2.txt': self.TESTFILE2_CONTENT.encode()})
        self.assertEqual(len(log), 1)
        self.assertIn('testfile.txt', log[0])
        self.assertTrue(log[0].endswith('(use -L to extract it anyway)'))

    def test_an_empty_archive_made_by_7zip_extracts_nothing_and_logs_nothing(self):
        with self.load_logged() as (unit, log):
            chunks = _EMPTY_ARCHIVE | unit | []
        self.assertEqual((chunks, log), ([], []))

    def test_a_damaged_encoded_header_that_still_parses_lists_its_files_with_a_warning(self):
        data = bytearray(base64.b64decode(TestUn7zDirect.COPY_ARCHIVE))
        data[187] ^= 0x80
        with self.load_logged() as (unit, log):
            files = {chunk['path']: bytes(chunk) for chunk in data | unit | [...]}
        self.assertEqual(files, {
            'testfile.txt': self.TESTFILE1_CONTENT.encode(),
            'testfile2.txt': self.TESTFILE2_CONTENT.encode(),
        })
        self.assertEqual(log, [
            'The checksum of the decoded header is 0x8ee9c6f7, but the archive stores 0xd39b7756; the file list may be damaged.'
        ])

    def test_a_file_that_fails_its_checksum_comes_out_under_lenience_with_a_warning_unless_quiet(self):
        data = bytearray(base64.b64decode(TestUn7zDirect.COPY_ARCHIVE))
        data[SIGNATURE_HEADER_SIZE + 8] ^= 0xFF
        damaged = bytearray(self.TESTFILE1_CONTENT.encode())
        damaged[8] ^= 0xFF
        with self.load_logged('-L') as (unit, log):
            files = {chunk['path']: bytes(chunk) for chunk in data | unit | [...]}
        self.assertEqual(files['testfile.txt'], damaged)
        self.assertEqual(len(log), 1)
        self.assertTrue(log[0].startswith('extracting testfile.txt despite an error: CRC mismatch'))
        with self.load_logged('-L', '-Q') as (unit, log):
            files = {chunk['path']: bytes(chunk) for chunk in data | unit | [...]}
        self.assertEqual(files['testfile.txt'], damaged)
        self.assertEqual(log, [])


class TestUn7zDirect(TestUnitBase):

    TESTFILE_CONTENT = 'Hello, this is a test file for 7zip archive testing.'

    # Plain-header archive: COPY archive with encoded header replaced by raw
    # inner header bytes. Header starts at file byte 216 (after 32-byte sig + 184 data).
    PLAIN_HEADER = (
        'N3q8ryccAATXtIS4uAAAAAAAAACOAAAAAAAAAFZ3m9NIZWxsbywgdGhpcyBpcyBhIHRlc3QgZmlsZSBmb3IgN3ppcCBhcmNoaXZl'
        'IHRlc3RpbmcuU2Vjb25kIGZpbGUgZm9yIHRlc3RpbmcgcHVycG9zZXMuAACBMweuMZteOBUeTiwYUilXw9rvnuUG3YxlvmJASy/I'
        'RcLkJHEsq8dSAXwG960+okv09mOGIoYD0xKQ9cRRAhRmAoIfKshbG4ezwH/CeCc2+JwGQiGCBuwyhlFT4lCwAVcSAQQGAAIJNCEA'
        'BwsCAAEBAAEBAAw0IQAICgHEeOBMYmlyvwAABQIZBQAAAAAAETcAdABlAHMAdABmAGkAbABlAC4AdAB4AHQAAAB0AGUAcwB0AGYA'
        'aQBsAGUAMgAuAHQAeAB0AAAAGQQAAAAAFBIBAJdQ8J8ZstwBffXwnxmy3AEVCgEAIAAAACAAAAAAAA=='
    )
    HEADER_OFFSET = 216

    # The COPY archive (uncompressed) is used as the base for corruption tests
    # because byte modifications in the data region directly affect content CRCs.
    COPY_ARCHIVE = (
        'N3q8ryccAATV3ry4uAAAAAAAAAAhAAAAAAAAAPmK4mhIZWxsbywgdGhpcyBpcyBhIHRlc3QgZmlsZSBmb3IgN3ppcCBhcmNoaXZl'
        'IHRlc3RpbmcuU2Vjb25kIGZpbGUgZm9yIHRlc3RpbmcgcHVycG9zZXMuAACBMweuMZteOBUeTiwYUilXw9rvnuUG3YxlvmJASy/I'
        'RcLkJHEsq8dSAXwG960+okv09mOGIoYD0xKQ9cRRAhRmAoIfKshbG4ezwH/CeCc2+JwGQiGCBuwyhlFT4lCwAVcSFwZVAQljAAcL'
        'AQABIwMBAQVdABAAAAyAjgoBVneb0wAA'
    )

    # The directory archive contains a subdir/ entry and two testfile.txt files.
    DIR_ARCHIVE = (
        'N3q8ryccAASj9eqasgAAAAAAAAAhAAAAAAAAAIrd+dzgAGcANV0AJBlJmG8WAoyLktVrywEc3aGe27pL8HOviCZKe7dipsZBOMuv'
        'PGa8aOyjedMPAUWAAGlONoAAAACBMweuD9HFlIygkKB3XsVAGJoF8qhc9LcNimSxiImV4QooX5zjYBk68bRjTQofjhWL9NnJgPfg'
        'rHvVrBSLCWUgvhx+he+3B5EUYJpq1wJxTDXNMFxjz7XiRR8TreI4f1hxM71tb3OgB1jstYWMTQtrt5wAFwY9AQl1AAcLAQABIwMB'
        'AQVdABAAAAyAsgoBMAaqtwAA'
    )

    def test_corrupt_data_crc(self):
        data = bytearray(base64.b64decode(self.COPY_ARCHIVE))
        data[40] ^= 0xFF
        ar = SzArchive(data)
        with self.assertRaises(SzCorruptArchive):
            ar.files[0].decompress()

    def test_corrupt_header_crc(self):
        data = bytearray(base64.b64decode(self.COPY_ARCHIVE))
        data[-10] ^= 0xFF
        with self.assertRaises(SzCorruptArchive):
            SzArchive(data)

    def test_corrupt_signature(self):
        data = bytearray(base64.b64decode(self.COPY_ARCHIVE))
        data[0:6] = b'\x00' * 6
        with self.assertRaises(SzCorruptArchive):
            parse_signature_header(data)

    def test_corrupt_start_header_crc(self):
        data = bytearray(base64.b64decode(self.COPY_ARCHIVE))
        data[8:12] = b'\xFF\xFF\xFF\xFF'
        with self.assertRaises(SzCorruptArchive):
            parse_signature_header(data)

    def test_password_required(self):
        data = base64.b64decode(
            'N3q8ryccAAT9xtacpQAAAAAAAAAiAAAAAAAAAEerl+XBRlkrcJwwoqgijCyuEh0SqLfjamv2F2vNJGFGyHDfpAAAgTMHrg/QDrA8'
            'nzkQnJ+m1TPasi6xAvSHzZaZrISLD+EsvFULZ44Kf7Ewy47PApbKruXCaOSUsjzeqpG8VBcx66h2cV/lnGDfUjtVsyGBHmmmTaSI'
            '/atXtuwiN5mGrqyFZTC/V2VEohWua1Yk1K+jXy+32hBwnK2clyr3rN5LAbv5g2wXBiABCYCFAAcLAQABIwMBAQVdABAAAAyAlgoB'
            'ouB4BAAA'
        )
        ar = SzArchive(data)
        with self.assertRaises(SzPasswordRequired):
            ar.files[0].decompress()

    def test_a_wrong_password_for_an_encrypted_header_is_an_invalid_password(self):
        data = self.download_sample('ce970ff0f1d20ad7471f224dafd7a7beef82713ea67a0278d94e8a38a92132fe', key='OKFR20ALOEN23UPS')
        with self.assertRaises(SzCannotUnpack) as failure:
            SzArchive(data, 'wrong')
        self.assertEqual(
            (type(failure.exception), str(failure.exception)),
            (SzInvalidPassword, 'The encoded header does not decode to a plain header.'),
        )

    def test_damaged_data_of_a_folder_that_is_not_encrypted_is_corruption_even_with_a_password(self):
        data = bytearray(_PLAIN_AND_ENCRYPTED_ARCHIVE)
        data[SIGNATURE_HEADER_SIZE] = 0x03
        plain = next(file for file in SzArchive(data, 'boom').files if file.name == 'a.txt')
        with self.assertRaises(SzCannotUnpack) as failure:
            plain.decompress()
        self.assertEqual((type(failure.exception), str(failure.exception)), (SzCorruptArchive, 'Corrupt input data'))

    def test_aes_cycle_power_above_24_is_unsupported(self):
        for power in (25, 62):
            properties = bytes([0x40 | power]) + _SIMPLE_ARCHIVE_AES_PROPERTIES[1:]
            with self.assertRaises(SzUnsupportedMethod):
                _aes_decrypt(properties)

    def test_aes_cycle_power_63_uses_the_padded_password_as_key(self):
        properties = bytes([0x40 | 63]) + _SIMPLE_ARCHIVE_AES_PROPERTIES[1:]
        key = 'boom'.encode('utf-16le').ljust(32, b'\0')
        iv = _SIMPLE_ARCHIVE_AES_PROPERTIES[2:]
        expected = AES.new(key, AES.MODE_CBC, iv).decrypt(_SIMPLE_ARCHIVE_AES_STREAM)
        self.assertEqual(_aes_decrypt(properties), expected)

    def test_aes_one_byte_properties_have_no_salt_and_no_iv(self):
        self.assertEqual(_aes_decrypt(bytes([0x01])), _aes_decrypt(bytes([0x41, 0x00, 0x00])))

    def test_aes_empty_properties_mean_one_round_without_salt_and_iv(self):
        self.assertEqual(_aes_decrypt(b''), _aes_decrypt(bytes([0x40, 0x00, 0x00])))

    def test_directory_entry_returns_empty(self):
        data = base64.b64decode(self.DIR_ARCHIVE)
        ar = SzArchive(data)
        dirs = [f for f in ar.files if f.is_dir]
        self.assertTrue(len(dirs) > 0)
        self.assertEqual(dirs[0].decompress(), b'')

    def test_signature_header_parsing(self):
        data = base64.b64decode(self.COPY_ARCHIVE)
        sh = parse_signature_header(data)
        self.assertTrue(data[:6] == SIGNATURE)
        self.assertGreater(sh.next_header_size, 0)
        self.assertGreater(sh.archive_size, 0)

    def test_szfile_properties(self):
        data = base64.b64decode(self.DIR_ARCHIVE)
        ar = SzArchive(data)
        f = ar.files[0]
        _ = f.mtime
        _ = f.ctime
        _ = f.atime
        _ = f.attributes

    def test_timestamps_archive(self):
        data = base64.b64decode(
            'N3q8ryccAAS10C3/xQAAAAAAAAAhAAAAAAAAAI812xLgAFQARV0AJBlJmG8WAoyLktVrywEc3aGe27pL8HOviCZKe7dipsZBOMuv'
            'PGa8aOyjedMPAUT2o/fNEUBnTSYF/RKO6sYV5xPJZycAAAAAgTMHrg/Smro9QMCQ0v99aU2Hej2pCKJZ2zAHVVF91CzaMd7DmZYE'
            'RTgR3bxbCIU3T5S8pIeKXSNBjRg66UYcjkRHR0XA1fUMNF6W5hHQSNQq3TrRtn3T3drRp04hVVHncQZ1vIeAr+/IKY7MlD8ysCi6'
            'CGQeABcGTQEJeAAHCwEAASMDAQEFXQAQAAAMgL4KAUuzRNUAAA=='
        )
        ar = SzArchive(data)
        files = {f.name: f for f in ar.files}
        self.assertIn('testfile.txt', files)
        self.assertIn('testfile2.txt', files)
        for f in ar.files:
            self.assertIsNotNone(f.mtime)
            self.assertIsNotNone(f.ctime)
            self.assertIsNotNone(f.atime)
        self.assertEqual(
            codecs.decode(files['testfile.txt'].decompress()),
            self.TESTFILE_CONTENT,
        )

    def test_empty_file_archive(self):
        data = base64.b64decode(
            'N3q8ryccAARmgAGIpAAAAAAAAAAhAAAAAAAAAP8nbvcBADNIZWxsbywgdGhpcyBpcyBhIHRlc3QgZmlsZSBmb3IgN3ppcCBhcmNo'
            'aXZlIHRlc3RpbmcuAAAAgTMHrg/ReeggoJCgd17FQBiOPXE11yDcq9jW7gBXtxj0CGHLUht7E8Lo0jQ+6N/SmQKQoLdZSChHCO1V'
            'BGcXXeOkKi2hhSnIAPtsFqGJkgSVPzB2w1mPWDkU8OK4zUawhxOPI0d+/xcfIBcGOAEJbAAHCwEAASMDAQEFXQAQAAAMgIYKAcGF'
            'kfAAAA=='
        )
        ar = SzArchive(data)
        files = {f.name: f for f in ar.files}
        self.assertIn('empty.txt', files)
        self.assertIn('testfile.txt', files)
        self.assertEqual(files['empty.txt'].decompress(), b'')
        self.assertFalse(files['empty.txt'].is_dir)
        self.assertEqual(
            codecs.decode(files['testfile.txt'].decompress()),
            self.TESTFILE_CONTENT,
        )

    # ---- Helpers for plain-header corruption tests ----

    @staticmethod
    def _fix_crcs(data: bytearray) -> bytearray:
        # Recompute next_header_crc and start_header_crc after header modifications.
        header_offset = 32 + int.from_bytes(data[12:20], 'little')
        header_data = bytes(data[header_offset:])
        new_crc = zlib.crc32(header_data) & 0xFFFFFFFF
        struct.pack_into('<I', data, 28, new_crc)
        start_crc = zlib.crc32(bytes(data[12:32])) & 0xFFFFFFFF
        struct.pack_into('<I', data, 8, start_crc)
        return data

    def _make_modified(self, modifications: dict) -> bytearray:
        # Create modified plain-header archive with in-place byte changes.
        data = bytearray(base64.b64decode(self.PLAIN_HEADER))
        for offset, value in modifications.items():
            data[self.HEADER_OFFSET + offset] = value
        return self._fix_crcs(data)

    def _rebuild_header(self, new_header: bytes) -> bytearray:
        # Rebuild archive with a completely replaced header section.
        data = bytearray(base64.b64decode(self.PLAIN_HEADER))
        new_data = bytearray(data[:self.HEADER_OFFSET]) + bytearray(new_header)
        struct.pack_into('<Q', new_data, 20, len(new_header))
        return self._fix_crcs(new_data)

    # ---- Corruption tests using the plain-header archive ----

    def test_plain_header_sanity(self):
        data = base64.b64decode(self.PLAIN_HEADER)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)
        self.assertEqual(codecs.decode(ar.files[0].decompress()), self.TESTFILE_CONTENT)

    def test_unexpected_top_level_property(self):
        # header[0] HEADER(0x01) -> invalid(0x03) => __init__.py:153
        data = self._make_modified({0: 0x03})
        with self.assertRaises(SzCorruptArchive):
            SzArchive(data)

    def test_signature_header_property_access(self):
        # Access ar.signature_header => __init__.py:128-129
        data = base64.b64decode(self.PLAIN_HEADER)
        ar = SzArchive(data)
        sh = ar.signature_header
        self.assertEqual(sh.major_version, 0)
        self.assertGreater(sh.archive_size, 0)

    def test_no_substreams_info(self):
        # Remove SUBSTREAMS_INFO block => __init__.py:193,207-208,279
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        # header[0:23] = HEADER+MAIN_STREAM+PACK_INFO+UNPACK_INFO
        # header[23:35] = SUBSTREAMS_INFO block, header[35] = END main
        new_header = old_header[:23] + b'\x00' + old_header[36:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)
        self.assertEqual(codecs.decode(ar.files[0].decompress()), self.TESTFILE_CONTENT)

    def test_unknown_property_in_files_info(self):
        # header[38] DUMMY(0x19) -> unknown(0x1A) => headers.py:462
        data = self._make_modified({38: 0x1A})
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)
        self.assertEqual(codecs.decode(ar.files[0].decompress()), self.TESTFILE_CONTENT)

    def test_mtime_external_reference(self):
        # header[111] external=1 for MTIME => headers.py:436-437
        data = self._make_modified({111: 0x01})
        ar = SzArchive(data)
        for f in ar.files:
            self.assertIsNone(f.mtime)

    def test_attributes_external_reference(self):
        # header[131] external=1 for WIN_ATTRIBUTES => headers.py:452-453
        data = self._make_modified({131: 0x01})
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)

    def test_a_file_with_data_whose_attributes_carry_the_directory_flag_is_listed_and_extracted_as_a_file(self):
        first_file_attributes = 132
        data = self._make_modified({first_file_attributes: 0x30})
        ar = SzArchive(data)
        self.assertEqual(
            [(f.name, f.is_dir, f.attributes) for f in ar.files],
            [('testfile.txt', False, 0x30), ('testfile2.txt', False, 0x20)],
        )
        self.assertEqual(
            {chunk['path']: bytes(chunk) for chunk in data | self.load() | [...]},
            {'testfile.txt': self.TESTFILE_CONTENT.encode(), 'testfile2.txt': B'Second file for testing purposes.'},
        )

    def test_ctime_property(self):
        # header[108] MTIME(0x14) -> CTIME(0x12) => headers.py:442
        data = self._make_modified({108: 0x12})
        ar = SzArchive(data)
        for f in ar.files:
            self.assertIsNone(f.mtime)
            self.assertIsNotNone(f.ctime)

    def test_atime_property(self):
        # header[108] MTIME(0x14) -> ATIME(0x13) => headers.py:443-444
        data = self._make_modified({108: 0x13})
        ar = SzArchive(data)
        for f in ar.files:
            self.assertIsNone(f.mtime)
            self.assertIsNotNone(f.atime)

    def test_name_external_reference(self):
        # header[47] external=1 for NAME => headers.py:397-398
        data = self._make_modified({47: 0x01})
        ar = SzArchive(data)
        for f in ar.files:
            self.assertEqual(f.name, '')

    def test_unknown_property_in_parse_header(self):
        # Replace MAIN_STREAM with unknown prop => headers.py:498-499
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        main_body = old_header[2:36]  # 34 bytes of MAIN_STREAM content
        new_header = bytes([0x01, 0x1A, 34]) + main_body + old_header[36:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)

    def test_archive_props_in_header(self):
        # Insert ARCHIVE_PROPS before MAIN_STREAM => headers.py:480-485
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        new_header = old_header[:1] + bytes([0x02, 0x00]) + old_header[1:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)
        self.assertEqual(codecs.decode(ar.files[0].decompress()), self.TESTFILE_CONTENT)

    def test_unknown_property_in_substreams(self):
        # Replace CRC in SUBSTREAMS with unknown => headers.py:366-367
        old_header = bytearray(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        # header[24]=CRC(0x0A) -> unknown(0x1A), header[25]=size to skip
        # Skip 8 bytes [26..33] (the two 4-byte CRCs), leaving [34]=END-sub, [35]=END-main
        old_header[24] = 0x1A
        old_header[25] = 0x08
        data = bytearray(base64.b64decode(self.PLAIN_HEADER)[:self.HEADER_OFFSET]) + old_header
        self._fix_crcs(data)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)

    def test_undefined_crcs_in_substreams(self):
        # Use bitmask CRC with none defined => headers.py:177
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        # Replace CRC section with: CRC(0x0A) not-all(0) bitmap(0x00) END-sub(0) END-main(0)
        new_sub = bytes([0x0A, 0x00, 0x00, 0x00, 0x00])
        new_header = old_header[:24] + new_sub + old_header[36:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)
        self.assertEqual(codecs.decode(ar.files[0].decompress()), self.TESTFILE_CONTENT)

    def test_unknown_property_in_main_streams(self):
        # Insert unknown prop in _parse_main_streams_info => headers.py:516-517
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        # Insert unknown(0x1A) + size(0) before PACK_INFO at header[2]
        new_header = old_header[:2] + bytes([0x1A, 0x00]) + old_header[2:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)
        self.assertEqual(codecs.decode(ar.files[0].decompress()), self.TESTFILE_CONTENT)

    def test_unknown_property_in_unpack_info(self):
        # Add unknown prop in UNPACK_INFO => headers.py:329-330
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        # header[22]=END(0x00) of UNPACK_INFO. Insert unknown before it.
        new_header = old_header[:22] + bytes([0x1A, 0x00]) + old_header[22:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)

    def test_unknown_property_in_pack_info(self):
        # Add unknown prop in PACK_INFO => headers.py:234-235
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        # PACK_INFO at header[2..8]: [2]=0x06,[3]=0,[4]=2,[5]=SIZE,[6]=52,[7]=33,[8]=END
        new_header = old_header[:8] + bytes([0x1A, 0x00]) + old_header[8:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual(len(ar.files), 2)

    def test_a_file_count_above_the_stored_names_lists_the_named_files(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        one_million = bytes.fromhex('CF4042')
        new_header = old_header[:37] + one_million + old_header[38:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual([f.name for f in ar.files], ['testfile.txt', 'testfile2.txt'])

    def test_a_file_count_one_above_the_stored_names_lists_no_name_read_from_another_property(self):
        data = self._make_modified({37: 0x03})
        ar = SzArchive(data)
        self.assertEqual([f.name for f in ar.files], ['testfile.txt', 'testfile2.txt'])

    def test_a_header_cut_inside_the_attributes_keeps_the_attributes_it_stores(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        data = self._rebuild_header(old_header[:136])
        ar = SzArchive(data)
        self.assertEqual([(f.name, f.attributes) for f in ar.files], [('testfile.txt', 0x20), ('testfile2.txt', 0)])

    def test_a_file_count_above_the_stored_timestamps_lists_the_files_with_timestamps(self):
        original = SzArchive(base64.b64decode(self.PLAIN_HEADER))
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        one_million = bytes.fromhex('CF4042')
        padding_property = bytes([0x19])
        new_header = old_header[:37] + one_million + old_header[38:45] + padding_property + old_header[46:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual([(f.name, f.mtime) for f in ar.files], [('', f.mtime) for f in original.files])

    def test_a_file_count_above_two_to_the_31_minus_one_is_unsupported(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_31 = bytes.fromhex('F000000080')
        new_header = old_header[:37] + two_to_the_31 + old_header[38:]
        data = self._rebuild_header(new_header)
        with self.assertRaises(SzUnsupportedMethod):
            SzArchive(data)

    def test_a_file_count_of_two_to_the_31_minus_one_with_two_names_lists_two_files(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_31_minus_one = bytes.fromhex('F0FFFFFF7F')
        new_header = old_header[:37] + two_to_the_31_minus_one + old_header[38:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual([f.name for f in ar.files], ['testfile.txt', 'testfile2.txt'])

    def test_a_long_empty_stream_vector_of_zero_bytes_lists_only_the_files_that_streams_back(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_31_minus_one = bytes.fromhex('F0FFFFFF7F')
        empty_stream_property_of_4096_zero_bytes = bytes.fromhex('0E9000') + bytes(0x1000)
        new_header = old_header[:37] + two_to_the_31_minus_one + empty_stream_property_of_4096_zero_bytes + old_header[38:]
        ar = SzArchive(self._rebuild_header(new_header))
        self.assertEqual(
            [(f.name, codecs.decode(f.decompress())) for f in ar.files],
            [('testfile.txt', self.TESTFILE_CONTENT), ('testfile2.txt', 'Second file for testing purposes.')],
        )

    def test_a_long_empty_stream_vector_of_zero_bytes_is_read_in_less_memory_than_the_archive_takes(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_31_minus_one = bytes.fromhex('F0FFFFFF7F')
        empty_stream_property_of_a_mebibyte_of_zero_bytes = bytes.fromhex('0ED00000') + bytes(0x100000)
        new_header = old_header[:37] + two_to_the_31_minus_one + empty_stream_property_of_a_mebibyte_of_zero_bytes + old_header[38:]
        data = self._rebuild_header(new_header)
        tracemalloc.start()
        try:
            ar = SzArchive(data)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual([f.name for f in ar.files], ['testfile.txt', 'testfile2.txt'])
        self.assertLess(peak, len(data))

    def test_a_long_empty_stream_vector_of_set_bits_after_the_files_lists_only_the_files(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_31_minus_one = bytes.fromhex('F0FFFFFF7F')
        two_clear_bits_then_set_bits = bytes([0b00111111]) + B'\xFF' * 0xFFF
        empty_stream_property_of_4096_bytes = bytes.fromhex('0E9000') + two_clear_bits_then_set_bits
        new_header = old_header[:37] + two_to_the_31_minus_one + empty_stream_property_of_4096_bytes + old_header[38:]
        ar = SzArchive(self._rebuild_header(new_header))
        self.assertEqual(
            [(f.name, codecs.decode(f.decompress())) for f in ar.files],
            [('testfile.txt', self.TESTFILE_CONTENT), ('testfile2.txt', 'Second file for testing purposes.')],
        )

    def test_a_long_empty_stream_vector_of_set_bits_after_the_files_is_read_in_less_memory_than_the_archive_takes(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_31_minus_one = bytes.fromhex('F0FFFFFF7F')
        two_clear_bits_then_set_bits = bytes([0b00111111]) + B'\xFF' * 0xFFFFF
        empty_stream_property_of_a_mebibyte = bytes.fromhex('0ED00000') + two_clear_bits_then_set_bits
        new_header = old_header[:37] + two_to_the_31_minus_one + empty_stream_property_of_a_mebibyte + old_header[38:]
        data = self._rebuild_header(new_header)
        tracemalloc.start()
        try:
            ar = SzArchive(data)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual([f.name for f in ar.files], ['testfile.txt', 'testfile2.txt'])
        self.assertLess(peak, len(data))

    def test_an_empty_archive_made_by_7zip_lists_no_files(self):
        self.assertEqual(SzArchive(_EMPTY_ARCHIVE).files, [])

    def test_an_empty_next_header_at_a_nonzero_offset_is_a_corrupt_archive(self):
        data = bytearray(_EMPTY_ARCHIVE)
        struct.pack_into('<Q', data, 12, 1)
        with self.assertRaises(Exception) as raised:
            SzArchive(self._fix_crcs(data))
        self.assertIsInstance(raised.exception, SzCorruptArchive)

    def test_a_folder_without_an_output_stream_is_a_corrupt_archive(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        first_folder = slice(13, 16)
        first_folder_unpack_size = slice(20, 21)
        without_coders = bytes([0])
        with_a_copy_coder_of_no_output_stream_and_its_two_packed_streams = bytes.fromhex('01110001000001')
        for name, folder in (
            ('no coders', without_coders),
            ('no output stream', with_a_copy_coder_of_no_output_stream_and_its_two_packed_streams),
        ):
            new_header = (
                old_header[:first_folder.start] + folder
                + old_header[first_folder.stop:first_folder_unpack_size.start] + old_header[first_folder_unpack_size.stop:]
            )
            with self.subTest(name):
                with self.assertRaises(Exception) as raised:
                    SzArchive(self._rebuild_header(new_header))
                self.assertIsInstance(raised.exception, SzCorruptArchive)

    def test_an_encoded_header_that_its_decoder_rejects_is_a_corrupt_archive(self):
        data = bytearray(base64.b64decode(self.COPY_ARCHIVE))
        first_byte_of_the_packed_header = SIGNATURE_HEADER_SIZE + 85
        data[first_byte_of_the_packed_header] ^= 0xFF
        with self.assertRaises(Exception) as raised:
            SzArchive(data)
        self.assertIsInstance(raised.exception, SzCorruptArchive)

    def test_an_encoded_header_that_decodes_to_nothing_is_a_corrupt_archive(self):
        archive = base64.b64decode(self.COPY_ARCHIVE)
        encoded_header_offset = 216
        old = archive[encoded_header_offset:]
        unpack_size_142 = bytes.fromhex('0C808E')
        unpack_size_0 = bytes.fromhex('0C00')
        new = old.replace(unpack_size_142, unpack_size_0)
        data = bytearray(archive[:encoded_header_offset]) + new
        struct.pack_into('<Q', data, 20, len(new))
        with self.assertRaises(Exception) as raised:
            SzArchive(self._fix_crcs(data))
        self.assertIsInstance(raised.exception, SzCorruptArchive)

    def test_an_encoded_header_whose_packed_stream_is_itself_is_a_corrupt_archive(self):
        archive = base64.b64decode(self.COPY_ARCHIVE)
        encoded_header_offset = 216
        old = archive[encoded_header_offset:]
        pack_position_184 = bytes.fromhex('80B8')
        size_25 = bytes([25])
        copy_coder = bytes.fromhex('0100')
        new = (
            old[:2] + pack_position_184 + old[3:5] + size_25 + old[6:12]
            + copy_coder + old[22:23] + size_25 + old[25:]
        )
        data = bytearray(archive[:encoded_header_offset]) + new
        struct.pack_into('<Q', data, 20, len(new))
        with self.assertRaises(Exception) as raised:
            SzArchive(self._fix_crcs(data))
        self.assertIsInstance(raised.exception, SzCorruptArchive)

    def test_a_pack_stream_count_above_the_sizes_the_header_stores_is_corrupt(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_28 = bytes.fromhex('F000000010')
        new_header = old_header[:4] + two_to_the_28 + old_header[5:]
        data = self._rebuild_header(new_header)
        with self.assertRaises(SzCorruptArchive):
            SzArchive(data)

    def test_a_folder_with_many_substreams_and_no_substream_sizes_lists_files_that_cannot_be_extracted(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_28 = bytes.fromhex('F000000010')
        substream_counts = bytes([0x0D]) + two_to_the_28 + bytes([0x01])
        new_header = old_header[:24] + substream_counts + old_header[34:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual([f.name for f in ar.files], ['testfile.txt', 'testfile2.txt'])
        for f in ar.files:
            with self.subTest(name=f.name), self.assertRaises(SzCorruptArchive):
                f.decompress()

    def test_a_substream_count_after_the_substream_sizes_is_corrupt(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_to_the_28 = bytes.fromhex('F000000010')
        substream_sizes = bytes([0x09])
        substream_counts = bytes([0x0D]) + two_to_the_28 + bytes([0x01])
        new_header = old_header[:24] + substream_sizes + substream_counts + old_header[34:]
        data = self._rebuild_header(new_header)
        with self.assertRaises(SzCorruptArchive):
            SzArchive(data)

    def test_files_beyond_the_data_streams_are_listed_and_cannot_be_extracted(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        one_substream_then_none = bytes([0x0D, 0x01, 0x00])
        new_header = old_header[:24] + one_substream_then_none + old_header[34:]
        data = self._rebuild_header(new_header)
        first, second = SzArchive(data).files
        self.assertEqual((first.name, codecs.decode(first.decompress())), ('testfile.txt', self.TESTFILE_CONTENT))
        self.assertEqual(second.name, 'testfile2.txt')
        with self.assertRaises(SzCorruptArchive):
            second.decompress()

    def test_data_streams_beyond_the_files_are_ignored(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_substreams_then_one = bytes([0x0D, 0x02, 0x01])
        first_substream_of_ten_bytes = bytes([0x09, 0x0A])
        new_header = old_header[:24] + two_substreams_then_one + first_substream_of_ten_bytes + old_header[34:]
        data = self._rebuild_header(new_header)
        ar = SzArchive(data)
        self.assertEqual(
            [(f.name, codecs.decode(f.decompress())) for f in ar.files],
            [('testfile.txt', self.TESTFILE_CONTENT[:10]), ('testfile2.txt', self.TESTFILE_CONTENT[10:])],
        )

    def test_a_last_substream_that_the_stored_sizes_leave_no_room_for_is_listed_and_cannot_be_extracted(self):
        old_header = bytes(base64.b64decode(self.PLAIN_HEADER)[self.HEADER_OFFSET:])
        two_substreams_then_one = bytes([0x0D, 0x02, 0x01])
        first_substream_beyond_its_folder = bytes([0x09, 0x40])
        new_header = old_header[:24] + two_substreams_then_one + first_substream_beyond_its_folder + old_header[34:]
        first, second = SzArchive(self._rebuild_header(new_header)).files
        self.assertEqual((first.name, codecs.decode(first.decompress())), ('testfile.txt', self.TESTFILE_CONTENT))
        self.assertEqual((second.name, second.size), ('testfile2.txt', None))
        with self.assertRaises(SzCorruptArchive):
            second.decompress()

    def test_a_file_name_with_a_lone_surrogate_is_extracted_with_a_replacement_character_in_its_path(self):
        data = bytearray(base64.b64decode(self.PLAIN_HEADER))
        name = data.index('testfile.txt'.encode('utf-16le'), self.HEADER_OFFSET)
        data[name:name + 2] = (0xD800).to_bytes(2, 'little')
        files = {str(chunk['path']): bytes(chunk) for chunk in self._fix_crcs(data) | self.load() | [...]}
        replacement_character = chr(0xFFFD)
        self.assertEqual(files, {
            F'{replacement_character}estfile.txt': self.TESTFILE_CONTENT.encode(),
            'testfile2.txt': B'Second file for testing purposes.',
        })

    def test_xt7z_raises_when_the_only_archive_in_the_input_is_corrupt(self):
        data = bytearray(base64.b64decode(self.PLAIN_HEADER))
        data[28] ^= 0xFF
        with self.assertRaises(SzCorruptArchive):
            _ = data | self.load() | []
