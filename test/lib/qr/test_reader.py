from __future__ import annotations

import math
import tracemalloc

from typing import TYPE_CHECKING, Callable

import PIL.Image

from refinery.lib.qr import load

from ... import TestBase, backlog, lines_executed, todo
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

    def test_codes_enlarged_so_that_modules_differ_by_a_pixel_decode(self):
        self._assert_codes_of_every_size_decode(pictures.enlarged_unevenly)

    def test_codes_in_strongly_compressed_jpeg_pictures_decode(self):
        self._assert_codes_of_every_size_decode(pictures.compressed)

    def test_codes_blurred_by_half_a_module_decode_from_jpeg_pictures(self):
        self._assert_codes_of_every_size_decode(pictures.blurred_by_half_a_module_and_compressed)

    def test_blurred_codes_that_every_edge_of_the_picture_cuts_by_half_a_module_decode(self):
        self._assert_codes_of_every_size_decode(pictures.blurred_and_cut_by_half_a_module)

    def test_codes_turned_by_a_quarter_decode(self):
        self._assert_codes_of_every_size_decode(pictures.turned_by_a_quarter)

    def test_codes_turned_by_a_few_degrees_decode(self):
        self._assert_codes_of_every_size_decode(pictures.turned_a_little)

    def test_codes_turned_by_more_than_a_right_angle_decode(self):
        self._assert_codes_of_every_size_decode(pictures.turned_by_any_angle)

    def test_white_codes_on_black_decode(self):
        self._assert_codes_of_every_size_decode(pictures.inverted)

    def test_white_codes_on_black_that_reach_every_edge_of_the_picture_decode(self):
        self._assert_codes_of_every_size_decode(pictures.inverted_without_a_margin)

    def test_black_codes_without_a_margin_on_a_black_page_decode(self):
        for scale in (8, 12):
            with self.subTest(scale=scale):
                self._assert_codes_of_every_size_decode(
                    lambda code: pictures.without_a_margin_on_a_black_page(code, scale))

    @todo
    def test_black_codes_with_small_modules_and_without_a_margin_on_a_black_page_decode(self):
        self._assert_codes_of_every_size_decode(lambda code: pictures.without_a_margin_on_a_black_page(code, 5))

    def test_mirrored_codes_decode(self):
        self._assert_codes_of_every_size_decode(pictures.mirrored)

    def test_black_codes_on_a_transparent_background_decode(self):
        self._assert_codes_of_every_size_decode(pictures.transparent)

    def test_codes_in_pictures_whose_alpha_channel_was_never_set_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_an_alpha_channel_that_was_never_set)

    def test_codes_in_pictures_that_are_almost_clear_decode(self):
        for alpha in (1, 3, 5, 9, 15, 25):
            with self.subTest(alpha=alpha):
                self._assert_codes_of_every_size_decode(lambda code: pictures.almost_clear(code, alpha))

    def test_codes_that_a_clear_part_of_the_picture_hides_decode(self):
        self._assert_codes_of_every_size_decode(pictures.hidden_in_the_clear_part)

    def test_malformed_transparency_hides_no_code(self):
        for mode, transparency in (('P', bytes([255]) * 257), ('P', 256), ('RGB', b'None')):
            with self.subTest(mode=mode, transparency=transparency):
                image = pictures.plain(pictures.MEDIUM).convert(mode)
                image.info['transparency'] = transparency
                self.assertEqual(load(image), [_MEDIUM])

    def test_orange_codes_on_yellow_decode(self):
        self._assert_codes_of_every_size_decode(pictures.coloured)

    def test_turned_codes_whose_grey_paper_has_no_margin_decode(self):
        self._assert_codes_of_every_size_decode(pictures.on_grey_paper_turned_by_45_degrees_on_white)

    def test_turned_codes_whose_dark_grey_paper_has_no_margin_decode(self):
        self._assert_codes_of_every_size_decode(
            lambda code: pictures.on_grey_paper_turned_by_45_degrees_on_white(code, 110))

    def test_codes_with_little_contrast_decode(self):
        self._assert_codes_of_every_size_decode(pictures.low_in_contrast)

    def test_codes_with_a_logo_in_the_middle_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_a_logo)

    def test_codes_drawn_with_dots_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_dots_for_modules)

    def test_codes_drawn_with_small_dots_decode(self):
        self._assert_codes_of_every_size_decode(lambda code: pictures.with_dots_for_modules(code, 4))

    def test_codes_printed_with_dots_that_are_smaller_than_their_modules_decode(self):
        self._assert_codes_of_every_size_decode(pictures.printed_with_dots)

    def test_a_code_in_noise_that_is_coarser_than_a_pixel_decodes(self):
        self.assertEqual(load(pictures.in_coarse_noise(pictures.MEDIUM)), [_MEDIUM])

    def test_codes_with_gaps_between_their_modules_decode(self):
        self._assert_codes_of_every_size_decode(lambda code: pictures.with_gaps_between_the_modules(code, 6))

    def test_codes_with_gaps_between_their_rows_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_gaps_between_the_rows)

    def test_codes_with_gaps_between_their_rows_decode_on_a_page_of_text(self):
        self._assert_codes_of_every_size_decode(pictures.with_gaps_between_the_rows_on_a_page_of_text)

    def test_codes_with_covered_timing_patterns_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_covered_timing_patterns)

    def test_codes_with_red_squares_in_their_finders_decode(self):
        self._assert_codes_of_every_size_decode(
            lambda code: pictures.with_coloured_squares_in_the_finders(code, (230, 60, 50)))

    def test_a_code_with_orange_squares_in_its_finders_decodes(self):
        image = pictures.with_coloured_squares_in_the_finders(pictures.SMALL, (250, 150, 40))
        self.assertEqual(load(image), [_SMALL])

    def test_codes_with_rounded_finders_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_round_finders)

    def test_codes_on_a_page_of_text_decode(self):
        self._assert_codes_of_every_size_decode(pictures.on_a_page_of_text)

    def test_codes_seen_from_the_side_decode(self):
        self._assert_codes_of_every_size_decode(pictures.seen_from_the_side)

    def test_codes_seen_from_the_side_at_a_short_distance_decode(self):
        self._assert_codes_of_every_size_decode(pictures.seen_from_a_short_distance)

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

    def test_codes_whose_finders_are_slanted_the_other_way_decode(self):
        self._assert_codes_of_every_size_decode(pictures.slanted_the_other_way)

    def test_codes_slanted_so_that_two_sides_meet_at_138_degrees_decode(self):
        for code, payload in ((pictures.SMALL, _SMALL), (pictures.MEDIUM, _MEDIUM)):
            with self.subTest(length=len(payload)):
                self.assertEqual(load(pictures.slanted_so_that_two_sides_meet_at_138_degrees(code)), [payload])

    def test_codes_slanted_along_one_axis_decode(self):
        self._assert_codes_of_every_size_decode(pictures.slanted_along_one_axis)

    def test_codes_in_shade_beside_a_bright_light_decode(self):
        self._assert_codes_of_every_size_decode(pictures.in_shade_beside_a_bright_light)

    def test_codes_in_a_dim_box_on_a_large_white_page_decode(self):
        self._assert_codes_of_every_size_decode(pictures.in_a_dim_box_on_a_large_white_page)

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

    def test_a_pixel_far_outside_of_the_range_of_all_others_hides_no_code(self):
        for mode, value in (('I;16', 65535), ('I', 1 << 30), ('F', -3.4e38), ('F', math.inf), ('F', math.nan)):
            with self.subTest(mode=mode, value=value):
                image = pictures.drawn(pictures.MEDIUM, 4).convert(mode)
                image.putpixel((0, 0), value)
                self.assertEqual(load(image), [_MEDIUM])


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

    def test_a_dense_code_with_small_modules_is_read_anywhere_among_unreadable_ones(self):
        readable, unreadable = pictures.drawn(pictures.LARGE, 2), pictures.crossed_out(pictures.LARGE, 2)
        for place in (5, 10, 15):
            with self.subTest(place=place):
                self.assertEqual(load(pictures.among(readable, unreadable, 5, 4, place)), [_LARGE])

    def test_a_slanted_code_is_read_anywhere_among_unreadable_ones(self):
        readable, unreadable = pictures.slanted(pictures.SMALL), pictures.crossed_out(pictures.MEDIUM)
        for place in (0, 10, 19):
            with self.subTest(place=place):
                self.assertEqual(load(pictures.among(readable, unreadable, 5, 4, place)), [_SMALL])

    def test_a_blurred_code_after_12_unreadable_ones_is_read(self):
        images = [pictures.crossed_out(pictures.MEDIUM)] * 12 + [pictures.blurred(pictures.SMALL)]
        self.assertEqual(load(pictures.sheet(images, 5)), [_SMALL])

    def test_every_code_on_a_page_that_a_fax_squeezed_to_half_its_height_is_read(self):
        images = [pictures.drawn(code, 5) for code in (pictures.SMALL, pictures.OTHER, pictures.INNER)]
        page = pictures.squeezed_as_by_a_fax(pictures.sheet(images * 10, 5))
        self.assertEqual(sorted(load(page)), sorted([_SMALL, _OTHER, _INNER] * 10))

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

    def test_a_code_with_gaps_between_its_modules_beside_a_clean_one_is_read_as_well(self):
        clean = pictures.plain(pictures.SMALL)
        for scale in (6, 7, 12):
            with self.subTest(scale=scale):
                gaps = pictures.with_gaps_between_the_modules(pictures.OTHER, scale)
                self.assertEqual(sorted(load(pictures.side_by_side(clean, gaps))), [_SMALL, _OTHER])

    @backlog
    def test_a_code_with_small_modules_and_gaps_between_them_beside_a_clean_one_is_read_as_well(self):
        gaps = pictures.with_gaps_between_the_modules(pictures.OTHER, 4)
        page = pictures.side_by_side(pictures.plain(pictures.SMALL), gaps)
        self.assertEqual(sorted(load(page)), [_SMALL, _OTHER])

    def test_a_white_code_with_gaps_between_its_modules_beside_a_black_one_on_a_transparent_background_is_read(self):
        from PIL import ImageOps
        black = pictures.transparent(pictures.SMALL)
        for scale in (6, 7, 12):
            with self.subTest(scale=scale):
                gaps = ImageOps.invert(pictures.with_gaps_between_the_modules(pictures.OTHER, scale))
                white = pictures.clear_except(gaps, pictures.WHITE)
                self.assertEqual(sorted(load(self._joined(black, white))), [_SMALL, _OTHER])

    def test_unreadable_codes_that_show_on_white_hide_no_code_that_shows_on_black(self):
        from PIL import ImageOps
        black = pictures.clear_except(ImageOps.invert(pictures.crossed_out(pictures.LARGE)), pictures.BLACK)
        white = pictures.clear_except(pictures.seen_from_the_side(pictures.LARGE), pictures.WHITE)
        self.assertEqual(load(self._joined(self._joined(black, black), white)), [_LARGE])

    def test_a_dim_code_beside_a_clean_one_is_read_as_well(self):
        image = pictures.in_a_dim_box_on_a_large_white_page(pictures.SMALL)
        image.paste(pictures.plain(pictures.OTHER), (300, 300))
        self.assertEqual(sorted(load(image)), [_SMALL, _OTHER])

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

    def test_nothing_is_read_from_a_picture_without_pixels(self):
        for mode in ('L', 'RGBA', 'I;16'):
            for size in ((0, 0), (0, 40), (40, 0)):
                with self.subTest(mode=mode, size=size):
                    self.assertEqual(load(PIL.Image.new(mode, size)), [])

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

    def test_a_picture_with_a_clear_margin_costs_at_most_as_much_as_it_does_on_white_and_on_black_together(self):
        for code in (pictures.SMALL, pictures.MEDIUM, pictures.LARGE):
            clear = pictures.with_a_clear_margin(code)
            white, black = (pictures.on_a_background(clear, shade) for shade in (pictures.WHITE, pictures.BLACK))
            with self.subTest(side=clear.width):
                self.assertEqual([len(load(image)) for image in (clear, white, black)], [1, 1, 1])
                self.assertLessEqual(self._work(clear), self._work(white) + self._work(black))

    def test_the_work_grows_linearly_with_the_number_of_finders_that_belong_to_no_code(self):
        self.assertWorkGrowsLinearly(lambda rows: self._work(pictures.wall_of_finders(pictures.SMALL, 8, rows)), 2)

    def test_a_busy_scene_takes_at_most_50_executed_lines_per_pixel(self):
        scene = pictures.busy_scene(400, 300)
        self.assertLess(self._work(scene), 50 * scene.width * scene.height)

    def test_an_area_of_small_dots_takes_at_most_50_executed_lines_per_pixel(self):
        dots = pictures.dotted(200)
        self.assertLess(self._work(dots), 50 * dots.width * dots.height)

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
