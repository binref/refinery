from .. import TestUnitBase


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

    def test_space_between_adjacent_words_is_not_part_of_the_text(self):
        data = B'(=?ISO-8859-1?Q?a?= =?ISO-8859-1?Q?b?=)'
        self.assertEqual(data | self.load() | bytes, B'(ab)')

    def test_examples_from_rfc_2047(self):
        for data, goal in {
            '(=?ISO-8859-1?Q?a?=)'                               : '(a)',
            '(=?ISO-8859-1?Q?a?= b)'                             : '(a b)',
            '(=?ISO-8859-1?Q?a?=  =?ISO-8859-1?Q?b?=)'           : '(ab)',
            '(=?ISO-8859-1?Q?a?=\r\n    =?ISO-8859-1?Q?b?=)'     : '(ab)',
            '(=?ISO-8859-1?Q?a_b?=)'                             : '(a b)',
            '(=?ISO-8859-1?Q?a?= =?ISO-8859-2?Q?_b?=)'           : '(a b)',
        }.items():
            with self.subTest(data):
                self.assertEqual(data.encode('utf8') | self.load() | str, goal)

    def test_words_on_separate_lines_stay_on_separate_lines(self):
        data = B'=?utf-8?Q?one?=\n=?utf-8?Q?two?=\r\n=?utf-8?Q?three?='
        self.assertEqual(data | self.load() | bytes, B'one\ntwo\r\nthree')

    def test_space_next_to_a_word_that_cannot_be_decoded_is_kept(self):
        data = B'=?utf-8?Q?one?= =?unknown-8bit?Q?two?= =?utf-8?Q?three?='
        self.assertEqual(data | self.load() | bytes, B'one =?unknown-8bit?Q?two?= three')

    def test_character_split_between_adjacent_words(self):
        for data, goal in {
            '=?utf-8?Q?M=C3?= =?utf-8?Q?=A4rz?='           : 'März',
            '=?gb2312?Q?=D6=D0=CE?= =?gb2312?Q?=C4?='      : '中文',
        }.items():
            with self.subTest(data):
                self.assertEqual(data.encode('utf8') | self.load() | str, goal)

    def test_japanese_word_that_does_not_switch_back_to_ascii(self):
        data = B'=?iso-2022-jp?B?GyRCJDM=?= =?iso-2022-jp?Q?ab?='
        self.assertEqual(data | self.load() | str, 'こab')

    def test_hebrew_and_thai_charset_names(self):
        for data, goal in {
            '=?iso-8859-8-i?Q?=F9=EC=E5=ED?='   : 'שלום',
            '=?ISO-8859-8-E?Q?=F9=EC=E5=ED?='   : 'שלום',
            '=?windows-874?Q?=E4=B7=C2?='       : 'ไทย',
        }.items():
            with self.subTest(data):
                self.assertEqual(data.encode('utf8') | self.load() | str, goal)

    def test_word_that_decodes_to_lone_surrogate_is_left_unchanged(self):
        data = B'=?utf-8?Q?fine?= =?unicode-escape?Q?=5Cud800?='
        self.assertEqual(data | self.load() | str, 'fine =?unicode-escape?Q?=5Cud800?=')
