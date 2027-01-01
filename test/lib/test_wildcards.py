import fnmatch
import random

from refinery.lib.wildcards import NumberedPathMatcher

from .. import TestBase


def _names(parts: list[str | int]) -> list[str]:
    parts = list(parts)
    names = ['/'.join(map(str, parts))]
    for index in reversed(range(len(parts))):
        if isinstance(parts[index], int):
            del parts[index]
            names.append('/'.join(map(str, parts)))
    return names


class TestNumberedPathMatcher(TestBase):

    def test_numbers_can_be_left_out_starting_with_the_last_one(self):
        for pattern, goal in {
            'table/2/tr/3/td/1' : True,
            'table/2/tr/3/td'   : True,
            'table/2/tr/td'     : True,
            'table/tr/td'       : True,
            'table/tr/3/td'     : False,
            'table/tr/td/1'     : False,
            'table/2/tr/td/1'   : False,
            'table/3/tr/td'     : False,
            'table/2/tr'        : False,
            'tr/td'             : False,
        }.items():
            with self.subTest(pattern=pattern):
                matcher = NumberedPathMatcher(pattern, '/')
                self.assertEqual(matcher.matches(['table', 2, 'tr', 3, 'td', 1]), goal)

    def test_a_number_that_is_a_name_cannot_be_left_out(self):
        self.assertTrue(NumberedPathMatcher('pages/1/p', '/').matches(['pages', '1', 'p', 2]))
        self.assertFalse(NumberedPathMatcher('pages/p', '/').matches(['pages', '1', 'p', 2]))

    def test_the_separator_can_be_chosen(self):
        self.assertTrue(NumberedPathMatcher('a::b', '::').matches(['a', 1, 'b', 2]))
        self.assertFalse(NumberedPathMatcher('a/b', '::').matches(['a', 1, 'b', 2]))

    def test_wildcards_mean_the_same_as_in_fnmatch(self):
        names = ['', 'a', 'b', '[', ']', '!', '-', '*', '?', 'ab', '[a', '[]', 'a\nb', 'A', 'aXb', 'a/b', '\u00E4', '\u00C4']
        for pattern in (
            '', '*', '**', '?', '??', 'a*', '*b', 'a*b', 'a**b', '[ab]', '[!ab]', '[a-c]', '[c-a]', '[]]', '[!]]',
            '[', '[]', '[!]', '[a', '[*]', '[?]', '[a-]', '[-a]', '[!', ']', '*[!/]', '[[]', '\u00E4',
        ):
            for name in names:
                with self.subTest(pattern=pattern, name=name):
                    self.assertEqual(
                        NumberedPathMatcher(pattern, '/').matches([name]),
                        fnmatch.fnmatchcase(name, pattern),
                    )

    def test_case_is_only_ignored_on_request(self):
        for pattern, name in (('foo', 'FOO'), ('[a-f]oo', 'FOO'), ('\u00E4?', '\u00C4x')):
            with self.subTest(pattern=pattern):
                self.assertFalse(NumberedPathMatcher(pattern, '/').matches([name]))
                self.assertTrue(NumberedPathMatcher(pattern, '/', ignorecase=True).matches([name]))

    def test_one_matcher_answers_for_many_paths_like_a_check_of_every_name(self):
        rng = random.Random(0xBADF00D)
        paths = []
        for _ in range(300):
            path: list[str | int] = [rng.choice('ab')]
            for _ in range(rng.randint(1, 6)):
                path.append(rng.choice((1, 2, 'a', 'b', '1')))
            paths.append(path)
        paths.sort(key=str)
        for _ in range(300):
            pattern = ''.join(rng.choices(['a', 'b', '1', '2', '/', '/', '*', '?', '[12]', '[!1]'], k=rng.randint(1, 7)))
            matcher = NumberedPathMatcher(pattern, '/')
            for path in paths:
                self.assertEqual(
                    matcher.matches(path),
                    any(fnmatch.fnmatchcase(name, pattern) for name in _names(path)),
                    (pattern, path),
                )
