from __future__ import annotations

import tracemalloc

from typing import TYPE_CHECKING, Callable

from refinery.lib.qr import load

from ... import TestBase, lines_executed
from . import pictures

if TYPE_CHECKING:
    from PIL.Image import Image

_SMALL = b'https://ex.test/a'
_MEDIUM = b'https://ex.test/' + b'invoice/' * 9
_LARGE = b'https://ex.test/' + b'invoice/' * 36
_OTHER = b'https://ex.test/b'
_INNER = b'https://ex.test/i'
_OUTER = b'https://ex.test/' + b'o' * 120


class TestPicturesOfOneCode(TestBase):

    def _assert_codes_of_every_size_decode(self, distorted: Callable[[str], Image]):
        for code, payload in (
            (pictures.SMALL, _SMALL),
            (pictures.MEDIUM, _MEDIUM),
            (pictures.LARGE, _LARGE),
        ):
            with self.subTest(length=len(payload)):
                self.assertEqual(load(distorted(code)), [payload])

    def test_codes_drawn_with_whole_pixels_decode(self):
        self._assert_codes_of_every_size_decode(pictures.plain)

    def test_codes_resized_by_a_fraction_decode(self):
        self._assert_codes_of_every_size_decode(pictures.resized)

    def test_codes_in_strongly_compressed_jpeg_pictures_decode(self):
        self._assert_codes_of_every_size_decode(pictures.compressed)

    def test_codes_turned_by_a_quarter_decode(self):
        self._assert_codes_of_every_size_decode(pictures.turned_by_a_quarter)

    def test_codes_turned_by_a_few_degrees_decode(self):
        self._assert_codes_of_every_size_decode(pictures.turned_a_little)

    def test_codes_turned_by_more_than_a_right_angle_decode(self):
        self._assert_codes_of_every_size_decode(pictures.turned_by_any_angle)

    def test_white_codes_on_black_decode(self):
        self._assert_codes_of_every_size_decode(pictures.inverted)

    def test_mirrored_codes_decode(self):
        self._assert_codes_of_every_size_decode(pictures.mirrored)

    def test_black_codes_on_a_transparent_background_decode(self):
        self._assert_codes_of_every_size_decode(pictures.transparent)

    def test_orange_codes_on_yellow_decode(self):
        self._assert_codes_of_every_size_decode(pictures.coloured)

    def test_codes_with_little_contrast_decode(self):
        self._assert_codes_of_every_size_decode(pictures.low_in_contrast)

    def test_codes_with_a_logo_in_the_middle_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_a_logo)

    def test_codes_drawn_with_dots_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_dots_for_modules)

    def test_codes_with_rounded_finders_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_round_finders)

    def test_codes_on_a_page_of_text_decode(self):
        self._assert_codes_of_every_size_decode(pictures.on_a_page_of_text)

    def test_codes_seen_from_the_side_decode(self):
        self._assert_codes_of_every_size_decode(pictures.seen_from_the_side)

    def test_turned_blurred_and_noisy_codes_in_uneven_light_decode(self):
        self._assert_codes_of_every_size_decode(pictures.photographed)

    def test_codes_crossed_by_thin_lines_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_streaks)

    def test_codes_with_a_smudge_on_every_finder_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_smudged_finders)

    def test_codes_with_scattered_wrong_pixels_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_speckles)

    def test_codes_whose_finders_are_slanted_decode(self):
        self._assert_codes_of_every_size_decode(pictures.slanted)

    def test_codes_in_shade_beside_a_bright_light_decode(self):
        self._assert_codes_of_every_size_decode(pictures.in_shade_beside_a_bright_light)

    def test_a_dim_code_two_modules_away_from_a_bright_light_decodes(self):
        image = pictures.in_shade_beside_a_bright_light(pictures.SMALL, dark=30, light=50, margin=2)
        self.assertEqual(load(image), [_SMALL])

    def test_a_dense_code_on_bent_paper_decodes(self):
        self.assertEqual(load(pictures.on_bent_paper(pictures.LARGE)), [_LARGE])

    def test_a_code_whose_shades_differ_by_4_of_255_decodes(self):
        image = pictures.with_shades(pictures.drawn(pictures.MEDIUM, 4), 120, 124)
        self.assertEqual(load(image), [_MEDIUM])

    def test_16_bit_pictures_that_use_a_small_part_of_their_range_decode(self):
        image = pictures.drawn(pictures.MEDIUM, 4).convert('I')
        for dark, light in ((300, 4095), (1000, 60000), (0, 1)):
            with self.subTest(dark=dark, light=light):
                narrow = image.point(lambda shade: shade * ((light - dark) / 255) + dark)
                self.assertEqual(load(narrow.convert('I;16')), [_MEDIUM])


class TestPicturesOfManyCodes(TestBase):

    def test_a_code_inside_another_code_is_read_as_well(self):
        image = pictures.nested(pictures.OUTER, pictures.INNER)
        self.assertEqual(sorted(load(image)), [_INNER, _OUTER])

    def test_a_damaged_code_beside_a_clean_one_is_read_as_well(self):
        for damaged in (pictures.with_smudged_finders, pictures.with_streaks, pictures.photographed, pictures.inverted):
            with self.subTest(damaged=damaged.__name__):
                image = pictures.side_by_side(damaged(pictures.SMALL), pictures.plain(pictures.OTHER))
                self.assertEqual(sorted(load(image)), [_SMALL, _OTHER])

    def test_one_readable_code_among_many_unreadable_ones_is_read(self):
        image = pictures.among_crossed_out_codes(pictures.SMALL, pictures.OTHER, 5, 4)
        self.assertEqual(load(image), [_SMALL])

    def test_two_copies_of_one_code_are_both_read(self):
        for kind in (pictures.plain, pictures.turned_a_little, pictures.photographed):
            with self.subTest(kind=kind.__name__):
                image = kind(pictures.MEDIUM)
                self.assertEqual(load(pictures.side_by_side(image, image)), [_MEDIUM, _MEDIUM])

    def test_a_black_and_a_white_code_on_a_transparent_background_are_both_read(self):
        from PIL import ImageOps
        black = pictures.transparent(pictures.SMALL)
        white = pictures.clear_except(ImageOps.invert(pictures.drawn(pictures.OTHER, 4)), pictures.WHITE)
        self.assertEqual(sorted(load(self._joined(black, white))), [_SMALL, _OTHER])

    def test_a_code_on_an_opaque_picture_with_transparency_is_reported_once(self):
        self.assertEqual(load(pictures.plain(pictures.SMALL).convert('RGBA')), [_SMALL])

    @staticmethod
    def _joined(left: Image, right: Image) -> Image:
        from PIL import Image
        joined = Image.new('RGBA', (left.width + right.width, max(left.height, right.height)))
        joined.paste(left, (0, 0))
        joined.paste(right, (left.width, 0))
        return joined


class TestPicturesWithoutACode(TestBase):

    def test_nothing_is_read_from_noise_text_scenes_and_lone_finders(self):
        for name, image in {
            'noise'   : pictures.noise(300),
            'text'    : pictures.text_page(600, 400),
            'scene'   : pictures.busy_scene(400, 300),
            'finders' : pictures.wall_of_finders(pictures.SMALL, 5, 5),
        }.items():
            with self.subTest(name=name):
                self.assertEqual(load(image), [])


class TestCost(TestBase):

    @staticmethod
    def _work(image: Image) -> int:
        return lines_executed(lambda: load(image))

    def test_a_code_that_cannot_be_read_costs_at_most_20_times_as_much_as_one_that_can(self):
        for code in (pictures.SMALL, pictures.MEDIUM):
            readable, unreadable = pictures.drawn(code, 4), pictures.crossed_out(code)
            with self.subTest(side=readable.width):
                self.assertEqual((len(load(readable)), load(unreadable)), (1, []))
                self.assertLess(self._work(unreadable), 20 * self._work(readable))

    def test_the_work_grows_linearly_with_the_number_of_finders_that_belong_to_no_code(self):
        self.assertWorkGrowsLinearly(lambda rows: self._work(pictures.wall_of_finders(pictures.SMALL, 8, rows)), 2)

    def test_a_busy_scene_takes_at_most_50_executed_lines_per_pixel(self):
        scene = pictures.busy_scene(400, 300)
        self.assertLess(self._work(scene), 50 * scene.width * scene.height)

    def test_a_picture_that_is_half_a_busy_scene_and_half_noise_takes_at_most_18_traced_bytes_per_pixel(self):
        image = pictures.noise(700)
        image.paste(pictures.busy_scene(700, 350), (0, 0))
        load(pictures.noise(60))
        tracemalloc.start()
        try:
            load(image)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak / (image.width * image.height), 18)
