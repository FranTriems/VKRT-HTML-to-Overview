"""Synthetic WebP container tests using small pre-encoded still fixtures."""
import base64
import unittest
import encode_webp as codec

FIXTURES = ['UklGRh4AAABXRUJQVlA4TBEAAAAvA8AAAAdQiirUo/+BiOh/AAA=', 'UklGRh4AAABXRUJQVlA4TBEAAAAvA8AAAAdQmaKUp/+BiOh/AAA=', 'UklGRjIAAABXRUJQVlA4ICYAAABwAQCdASoEAAQAAMASJZQCdAFAAAD+/qV09a8/ciVHBskU12AAAA==', 'UklGRjIAAABXRUJQVlA4ICYAAABwAQCdASoEAAQAAMASJZQCdAFAAAD+/XRj5HYQ3Wv9cXNkN4AAAA==']


class CodecTests(unittest.TestCase):
    def test_mux_and_negative_cases(self):
        for lossless, offset in ((True, 0), (False, 2)):
            stills = [base64.b64decode(s) for s in FIXTURES[offset:offset+2]]
            raw = codec.mux(stills, [60, 70], 4, 4, lossless)
            codec.verify_structure(raw, [60, 70], 4, 4, lossless)
            for bad, delays, width in ((raw[:-1], [60, 70], 4), (raw, [60, 71], 4), (raw, [60, 70], 5)):
                with self.assertRaises(RuntimeError):
                    codec.verify_structure(bad, delays, width, 4, lossless)
            with self.assertRaises(RuntimeError):
                codec.mux(stills, [0, 70], 4, 4, lossless)
            with self.assertRaises(RuntimeError):
                codec.mux(stills, [60], 4, 4, lossless)

    def test_psnr(self):
        self.assertEqual(codec.psnr(0), 999.0)
        self.assertAlmostEqual(codec.psnr(6.5025), 40.0)
