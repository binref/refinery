from .. import TestUnitBase
from ... import todo


class TestMimeWords(TestUnitBase):

    def test_real_world_example(self):
        unit = self.load()

        subjects = B'\n'.join([
            B'Doc. 1: =?UTF-8?B?0JLQvtC/0YDQvtGBINCd0KLQlCDQutC+0LzQsNC90LTQuNGA0L7QstC60Lgg0L/QviDQrdGB0YLQvtC90LjQuC5kb2N4?=',
            B'Doc. 2: =?UTF-8?B?0LvQuNGB0YLQuC3Qt9Cw0L/RgNC+0YjQtdC90L3Rjy5kb2M=?=',
            B'Doc. 3: =?UTF-8?Q?mingi_=C3=A4ge_fail=2Eddoc?=',
            B'Doc. 4: =?UTF-8?Q?OU=CC=88_tax_residency_certificate=2E=2Epdf?=',
            B'Doc. 5: =?UTF-8?Q?OU=CC=88_tax_residency_certificate=2Epdf?=',
            B'Doc. 6: =?UTF-8?Q?Valitsemise_mahu_v=C3=A4hendamine=5Fhaldusalade_kaupa_2019=2Exlsm?=',
        ])

        decoded = U'\n'.join([
            U'Doc. 1: Вопрос НТД командировки по Эстонии.docx',
            U'Doc. 2: листи-запрошення.doc',
            U'Doc. 3: mingi äge fail.ddoc',
            U'Doc. 4: OÜ tax residency certificate..pdf',
            U'Doc. 5: OÜ tax residency certificate.pdf',
            U'Doc. 6: Valitsemise mahu vähendamine_haldusalade kaupa 2019.xlsm'
        ]).encode('UTF8')

        self.assertEqual(decoded, unit(subjects))

    def test_only_the_words_that_cannot_be_decoded_are_left_unchanged(self):
        for word in (
            '=?unknown-8bit?Q?Hello?=',
            '=?hex?Q?4142?=',
            '=??Q?Hello?=',
            '=?utf-8?X?Hello?=',
            '=?utf-8?B?SGVsb?=',
            '=?iso-2022-jp?B?GyRCJA==?=',
        ):
            with self.subTest(word):
                data = F'=?utf-8?Q?J=C3=BCrgen?= wrote {word} to =?utf-8?Q?J=C3=B6rg?='
                goal = F'Jürgen wrote {word} to Jörg'
                self.assertEqual(data.encode('utf8') | self.load() | str, goal)

    def test_charset_followed_by_a_language(self):
        data = B'From: =?US-ASCII*EN?Q?Keith_Moore?= <moore@cs.utk.edu>'
        goal = B'From: Keith Moore <moore@cs.utk.edu>'
        self.assertEqual(data | self.load() | bytes, goal)

    @todo
    def test_space_between_adjacent_words_is_not_part_of_the_text(self):
        data = B'(=?ISO-8859-1?Q?a?= =?ISO-8859-1?Q?b?=)'
        self.assertEqual(data | self.load() | bytes, B'(ab)')
