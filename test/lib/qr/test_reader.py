from __future__ import annotations

import hashlib
import io
import math
import tracemalloc

from typing import TYPE_CHECKING, Callable

import PIL.Image

from PIL.Image import Resampling

import pytest

from refinery.lib.qr import load
from refinery.lib.qr.reader import codes

from ... import TestBase, backlog, lines_executed, todo, wontfix
from . import pictures

if TYPE_CHECKING:
    from PIL.Image import Image

_SMALL = b'https://ex.test/a'
_MEDIUM = b'https://ex.test/' + b'invoice/' * 9
_LARGE = b'https://ex.test/' + b'invoice/' * 36
_OTHER = b'https://ex.test/b'
_INNER = b'https://ex.test/i'


class TestPicturesOfOneCode(TestBase):

    def _assert_codes_of_every_size_decode(self, distorted: Callable[[str], Image]):
        for code, payload in (
            (pictures.SMALL, _SMALL),
            (pictures.MEDIUM, _MEDIUM),
            (pictures.LARGE, _LARGE),
        ):
            with self.subTest(length=len(payload)):
                self.assertEqual(load(distorted(code)), [payload])

    def test_codes_resized_by_a_fraction_decode(self):
        self._assert_codes_of_every_size_decode(pictures.resized)

    def test_codes_enlarged_so_that_modules_differ_by_a_pixel_decode(self):
        self._assert_codes_of_every_size_decode(pictures.enlarged_unevenly)

    def test_codes_blurred_by_half_a_module_decode_from_jpeg_pictures(self):
        self._assert_codes_of_every_size_decode(pictures.blurred_by_half_a_module_and_compressed)

    def test_blurred_codes_that_every_edge_of_the_picture_cuts_by_half_a_module_decode(self):
        self._assert_codes_of_every_size_decode(pictures.blurred_and_cut_by_half_a_module)

    @wontfix('a made-up picture: only the look of its finders speaks for them, and finders are no longer combined by their look alone')
    def test_a_blurred_large_code_with_small_modules_that_ends_at_every_edge_of_the_picture_decodes(self):
        self.assertEqual(load(pictures.blurred_by_half_a_module_and_cut_at_its_edges(pictures.LARGE)), [_LARGE])

    def test_codes_that_every_edge_of_the_picture_cuts_by_four_fifths_of_a_module_decode(self):
        self._assert_codes_of_every_size_decode(pictures.cut_by_four_fifths_of_a_module)

    def test_a_code_whose_last_column_or_row_the_edge_of_the_picture_cuts_by_four_fifths_of_a_module_decodes(self):
        image = pictures.drawn(pictures.SMALL, 10)
        width, height = image.size
        for edge, box in (('right', (0, 0, width - 48, height)), ('bottom', (0, 0, width, height - 48))):
            with self.subTest(edge=edge):
                self.assertEqual(load(image.crop(box)), [_SMALL])

    def test_codes_turned_by_more_than_a_right_angle_decode(self):
        self._assert_codes_of_every_size_decode(pictures.turned_by_any_angle)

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

    def test_codes_in_pictures_whose_alpha_channel_was_never_set_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_an_alpha_channel_that_was_never_set)

    def test_codes_in_pictures_that_are_almost_clear_decode(self):
        for alpha in (1, 25):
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

    def test_turned_codes_whose_dark_grey_paper_has_no_margin_decode(self):
        self._assert_codes_of_every_size_decode(pictures.on_dark_grey_paper_turned_by_45_degrees_on_white)

    def test_codes_drawn_with_small_dots_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_small_dots_for_modules)

    def test_codes_printed_with_dots_that_are_smaller_than_their_modules_decode(self):
        self._assert_codes_of_every_size_decode(pictures.printed_with_dots)

    def test_a_code_in_noise_that_is_coarser_than_a_pixel_decodes(self):
        self.assertEqual(load(pictures.in_coarse_noise(pictures.MEDIUM)), [_MEDIUM])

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

    def test_codes_seen_from_the_side_at_a_short_distance_decode(self):
        self._assert_codes_of_every_size_decode(pictures.seen_from_a_short_distance)

    def test_codes_crossed_by_thin_lines_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_streaks)

    def test_codes_with_a_smudge_on_every_finder_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_smudged_finders)

    def test_codes_with_scattered_wrong_pixels_decode(self):
        self._assert_codes_of_every_size_decode(pictures.with_speckles)

    def test_slanted_codes_decode(self):
        small, medium, large = (pictures.SMALL, _SMALL), (pictures.MEDIUM, _MEDIUM), (pictures.LARGE, _LARGE)
        for slanted, examples in (
            (pictures.slanted_the_other_way, (small, medium, large)),
            (pictures.slanted_along_one_axis, (small, medium, large)),
            (pictures.slanted_so_that_two_sides_meet_at_138_degrees, (small, medium)),
        ):
            for code, payload in examples:
                with self.subTest(slanted=slanted.__name__, length=len(payload)):
                    self.assertEqual(load(slanted(code)), [payload])

    def test_codes_in_a_dim_box_on_a_large_white_page_decode(self):
        self._assert_codes_of_every_size_decode(pictures.in_a_dim_box_on_a_large_white_page)

    def test_a_dim_code_two_modules_away_from_a_bright_light_decodes(self):
        image = pictures.in_shade_two_modules_away_from_a_bright_light(pictures.SMALL)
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


class TestExactModules(TestBase):

    def _assert_modules_are_read_exactly_as_drawn(self, code: str, picture: Image):
        drawn = pictures.modules(code)
        rows = [[drawn.getpixel((x, y)) == pictures.BLACK for x in range(drawn.width)] for y in range(drawn.height)]
        self.assertEqual([found.modules for found in codes(picture)], [rows])

    def test_codes_enlarged_by_whole_factors_are_read_exactly_as_drawn(self):
        for scale in (1, 2, 3, 5, 8):
            with self.subTest(scale=scale):
                self._assert_modules_are_read_exactly_as_drawn(pictures.LONG, pictures.drawn(pictures.LONG, scale, 1))
        for method in (Resampling.BILINEAR, Resampling.BICUBIC, Resampling.LANCZOS):
            for factor in (3, 4, 5):
                with self.subTest(method=method.name, factor=factor):
                    image = pictures.drawn(pictures.LONG, 1, 1)
                    image = image.resize((image.width * factor, image.height * factor), method)
                    self._assert_modules_are_read_exactly_as_drawn(pictures.LONG, image)
        with self.subTest(damage='light pixel in the centre of a finder'):
            picture = pictures.with_boxes(pictures.DIGITS, 2, pictures.WHITE, (8, 8, 9, 9))
            self._assert_modules_are_read_exactly_as_drawn(pictures.DIGITS, picture)


class TestDamagedPatterns(TestBase):

    def test_codes_with_a_hole_in_the_centre_of_a_finder_decode(self):
        for scale, side in ((3, 1), (4, 1), (6, 2), (9, 3), (10, 3)):
            for column, row in ((4, 4), (18, 4), (4, 18)):
                with self.subTest(scale=scale, side=side, column=column, row=row):
                    left = column * scale + (scale - side) // 2
                    top = row * scale + (scale - side) // 2
                    hole = left, top, left + side, top + side
                    image = pictures.with_boxes(pictures.DIGITS, scale, pictures.WHITE, hole)
                    self.assertEqual(load(image), [b'01234567890123'])

    def test_codes_with_a_soft_light_on_one_half_of_a_finder_decode(self):
        for code, payload, radius in ((pictures.SMALL, _SMALL, 2.5), (pictures.MEDIUM, _MEDIUM, 3.0)):
            with self.subTest(length=len(payload), radius=radius):
                self.assertEqual(load(pictures.with_a_soft_light_on_one_half_of_a_finder(code, radius)), [payload])

    def test_codes_with_lines_and_wrong_pixels_decode(self):
        black, white = pictures.BLACK, pictures.WHITE
        stripes = [(24, row, 84, row + 1) for ring in (24, 72) for row in range(ring + 1, ring + 12, 2)]
        long, digits = (pictures.LONG, b'A' * 120), (pictures.DIGITS, b'01234567890123')
        letters = pictures.LETTERS, b'HELLO WORLD'
        for name, (code, payload), scale, shade, boxes in (
            ('two dark pixels in the light ring', digits, 10, black, [(162, 22, 163, 23), (166, 26, 167, 27)]),
            ('light pixels in the outer ring and the centre', long, 4, white, [(6, 18, 7, 19), (12, 18, 13, 19)]),
            ('dark stripes across the light ring', digits, 12, black, stripes),
            ('light line across the outer ring', digits, 5, white, [(5, 7, 40, 9)]),
            ('light line across the top of the centre', digits, 4, white, [(4, 13, 32, 15)]),
            ('light line down the left of the centre', digits, 6, white, [(21, 6, 23, 48)]),
            ('light line from the top edge into the centre', digits, 7, white, [(35, 7, 37, 39)]),
            (
                'wrong pixels at the centres of three modules',
                letters, 3, white, [(64, 31, 65, 32), (58, 31, 59, 32), (52, 31, 53, 32)],
            ),
        ):
            with self.subTest(name):
                self.assertEqual(load(pictures.with_boxes(code, scale, shade, *boxes)), [payload])

    def test_a_code_seen_from_the_side_with_a_dark_line_across_its_last_alignment_pattern_decodes(self):
        image = pictures.with_boxes(pictures.LONG, 5, pictures.BLACK, (0, 201, 235, 203))
        self.assertEqual(load(pictures.with_its_bottom_right_corner_pulled(image, 6)), [b'A' * 120])


class TestPhotos(TestBase):

    def _photo(self, digest: str) -> Image:
        return PIL.Image.open(io.BytesIO(self.download_sample(digest)))

    def test_photos_are_read(self):
        for name, digest, payloads in (
            (
                'red code inside a black one, Japanese text',
                '24fef8babbb2862f2f37fe05b74b45daaa87f1b0c5d7610c0f40eb63becfe9e1',
                [
                    '[\u5916\u5074QR\u30B3\u30FC\u30C9]\r\n \r\n*\uFF80\uFF9E\uFF8C\uFF9E\uFF99QR*\r\nhttp://d-qr.net/ex/'.encode('cp932'),
                    '[\u5185\u5074QR\u30B3\u30FC\u30C9]\r\n\r\n*\u30C0\u30D6\u30EBQR*\r\nhttp://d-qr.net/ex/'.encode('cp932'),
                ],
            ),
            (
                'coloured code with a picture in it, Japanese text',
                '3c0f9197a9cf3a87a0f0708d86c813e4885f7a91aa0c037d79dfe4215bf8775e',
                [
                    (
                        '<\uFF83\uFF9E\uFF7B\uFF9E\uFF72\uFF9DQR> \r\n'
                        '\uFF72\uFF97\uFF7D\uFF84\u5165\u308A\uFF76\uFF97\uFF70QR\uFF7A\uFF70\uFF84\uFF9E\r\n'
                        'http://d-qr.net/ex/ '
                    ).encode('cp932'),
                ],
            ),
            (
                'Chinese text',
                'd9963179c2ad6348af550870caaabbb49e2430a27f25ccd87af6b83ff160148b',
                [b'\x01\x10AD:SUB:\xB0\xA2;;'],
            ),
            (
                'picture with transparency',
                'b385ccac1c1354136a682ca7666732380f8c0f0b1fc0b23961ccc2bff9dedbc2',
                [b'Morden'],
            ),
            (
                'dense code seen from the side',
                'd4d28b177f8ce411276ec9e283d991097bdf75bd0ca662051abb9f35a9b047c0',
                [b'UI office hours signup\r\nhttp://www.corp.google.com/sparrow/ui_office_hours/ \r\n'],
            ),
            (
                'turned code on a creased shirt',
                '63b74438ac1bec2b277fd9b490338f1b08016f5c8c0f1cde2334da2380d52f63',
                [b'Google Print Ads - T.G.I.A.F. - January 31, 2008'],
            ),
            (
                'uneven modules on a shirt',
                'a18633bb972de993d453a6fae8334dbae8795a4646a1af57e1aeb82e7ab3f497',
                [b'http://code.google.com'],
            ),
            (
                'dim light that falls off',
                '7f893f6328502020ef979316c9befc1ee68833e4f01d1f960764ef458785a519',
                [b'MECARD:N:Sean Owen;TEL:+12125658770;EMAIL:srowen@google.com;;'],
            ),
            (
                'four codes on one sheet',
                '22aa7015f341ee8ecb8219e7790df7cb21814daf05c56e86953f24f09c87ea56',
                [
                    b"You earned the class a 5 MINUTE DANCE PARTY!!  Awesome!  Way to go!  Let's boogie!",
                    b'You earned the class 5 EXTRA MINUTES OF RECESS!!  Fabulous!!  Way to go!!',
                    b'You get to CREATE OUR JOURNAL PROMPT FOR THE DAY!  Yay!  Way to go!  ',
                    (
                        b"You get to SIT AT MRS. SIGMON'S DESK FOR A DAY!!  "
                        b'Awesome!!  Way to go!! Guess I better clean up! :)'
                    ),
                ],
            ),
        ):
            with self.subTest(name):
                self.assertEqual(sorted(load(self._photo(digest))), sorted(payloads))

    def test_a_photo_of_the_largest_code_size_is_read(self):
        payload, = load(self._photo('06bda8edf08c09e3fdb96df90cdede9c9ce1eb633e2482fb6605f9552f52a442'))
        self.assertEqual(len(payload), 2953)
        self.assertEqual(
            hashlib.sha256(payload).hexdigest(), 'b5959200afdb86e6d9b2d5a43327d25058c16b0a2e75db6b30f5313d4e718149')


class TestPicturesOfManyCodes(TestBase):

    def test_a_damaged_code_beside_a_clean_one_is_read_as_well(self):
        for damaged in (pictures.with_smudged_finders, pictures.with_streaks, pictures.photographed, pictures.inverted):
            with self.subTest(damaged=damaged.__name__):
                image = pictures.side_by_side(damaged(pictures.SMALL), pictures.plain(pictures.OTHER))
                self.assertEqual(sorted(load(image)), [_SMALL, _OTHER])

    def test_a_dense_code_with_small_modules_after_15_unreadable_ones_is_read(self):
        readable, unreadable = pictures.drawn(pictures.LARGE, 2), pictures.crossed_out(pictures.LARGE, 2)
        self.assertEqual(load(pictures.among(readable, unreadable, 5, 4, 15)), [_LARGE])

    def test_a_slanted_code_after_19_unreadable_ones_is_read(self):
        readable, unreadable = pictures.slanted(pictures.SMALL), pictures.crossed_out(pictures.MEDIUM)
        self.assertEqual(load(pictures.among(readable, unreadable, 5, 4, 19)), [_SMALL])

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

    def test_nothing_is_read_from_noise_text_scenes_lone_finders_and_empty_pictures(self):
        for name, image in {
            'noise'   : pictures.noise(300),
            'text'    : pictures.text_page(600, 400),
            'scene'   : pictures.busy_scene(400, 300),
            'finders' : pictures.wall_of_finders(pictures.SMALL, 5, 5),
            'white'   : PIL.Image.new('L', (50, 50), pictures.WHITE),
            'black'   : PIL.Image.new('L', (50, 50), pictures.BLACK),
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

    @pytest.mark.exhaustive
    def test_the_work_grows_linearly_with_the_number_of_finders_that_belong_to_no_code(self):
        self.assertWorkGrowsLinearly(lambda rows: self._work(pictures.wall_of_finders(pictures.SMALL, 8, rows)), 2)

    def test_a_busy_scene_takes_at_most_50_executed_lines_per_pixel(self):
        scene = pictures.busy_scene(400, 300)
        self.assertLess(self._work(scene), 50 * scene.width * scene.height)

    def test_an_area_of_small_dots_takes_at_most_50_executed_lines_per_pixel(self):
        dots = pictures.dotted(200)
        self.assertLess(self._work(dots), 50 * dots.width * dots.height)

    @pytest.mark.exhaustive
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
