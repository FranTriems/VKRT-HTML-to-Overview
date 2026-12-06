"""Synthetic renderer tests; no browser or real network."""
import base64
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import zlib

import apng
import render


def fixture(width=2, height=2, rgba=False, pixel=b"\x21\x78\xc9", metadata=()):
    channels = 4 if rgba else 3
    if rgba and len(pixel) == 3:
        pixel += b"\xff"
    assert len(pixel) == channels
    raw = (b"\0" + pixel * width) * height
    header = struct.pack(">IIBBBBB", width, height, 8, 6 if rgba else 2, 0, 0, 0)
    return (apng.SIGNATURE + apng.chunk(b"IHDR", header)
            + b"".join(apng.chunk(k, v) for k, v in metadata)
            + apng.chunk(b"IDAT", zlib.compress(raw)) + apng.chunk(b"IEND", b""))


def inspect_tiny_export(body):
    """Separate tiny-fixture parser: validates CRC/order and decodes filter-zero data."""
    if body[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("signature")
    pos, sequence = 8, 0
    frames, delays, payload = [], [], bytearray()
    dimensions = count = plays = None
    ended = False
    while pos < len(body):
        if pos + 12 > len(body):
            raise ValueError("truncated")
        length, kind = struct.unpack_from(">I4s", body, pos)
        data = body[pos + 8:pos + 8 + length]
        crc = struct.unpack_from(">I", body, pos + 8 + length)[0]
        if zlib.crc32(kind + data) & 0xffffffff != crc:
            raise ValueError("CRC")
        pos += length + 12
        if kind == b"IHDR":
            dimensions = struct.unpack(">IIBBBBB", data)
        elif kind == b"acTL":
            count, plays = struct.unpack(">II", data)
        elif kind == b"fcTL":
            if payload:
                frames.append(zlib.decompress(payload))
                payload.clear()
            seq, w, h, x, y, num, den, dispose, blend = struct.unpack(">IIIIIHHBB", data)
            if seq != sequence or (w, h) != dimensions[:2] or (x, y, dispose, blend) != (0, 0, 0, 0):
                raise ValueError("frame control")
            sequence += 1
            delays.append((num, den))
        elif kind == b"IDAT":
            if len(delays) != 1:
                raise ValueError("IDAT order")
            payload.extend(data)
        elif kind == b"fdAT":
            if int.from_bytes(data[:4], "big") != sequence:
                raise ValueError("sequence")
            sequence += 1
            payload.extend(data[4:])
        elif kind == b"IEND":
            if data or pos != len(body):
                raise ValueError("trailer")
            frames.append(zlib.decompress(payload))
            ended = True
    if not ended or len(frames) != count or len(delays) != count:
        raise ValueError("frame count")
    return dimensions, frames, delays, plays


class PNGTests(unittest.TestCase):
    def test_rgb_rgba_roundtrip_and_filters(self):
        for rgba in (False, True):
            png = apng.read_png(fixture(rgba=rgba))
            pixel = b"\x21\x78\xc9" + (b"\xff" if rgba else b"")
            self.assertEqual(list(png.rows()), [pixel * 2] * 2)
        # Same known two pixels encoded under each PNG filter, with a zero prior row.
        for mode, filtered in ((0, b"\x0a\x14\x1e\x0b\x16\x21"),
                               (1, b"\x0a\x14\x1e\x01\x02\x03"),
                               (2, b"\x0a\x14\x1e\x0b\x16\x21"),
                               (3, b"\x0a\x14\x1e\x06\x0c\x12"),
                               (4, b"\x0a\x14\x1e\x01\x02\x03")):
            header = struct.pack(">IIBBBBB", 2, 1, 8, 2, 0, 0, 0)
            body = apng.SIGNATURE + apng.chunk(b"IHDR", header) + apng.chunk(b"IDAT", zlib.compress(bytes([mode]) + filtered)) + apng.chunk(b"IEND", b"")
            self.assertEqual(list(apng.read_png(body).rows()), [b"\x0a\x14\x1e\x0b\x16\x21"])

    def test_crc_truncation_trailer_palette_and_duplicate(self):
        good = fixture()
        bad = bytearray(good)
        bad[-5] ^= 1
        palette = apng.SIGNATURE + apng.chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 3, 0, 0, 0)) + good[33:]
        for data in (bytes(bad), good[:-1], good + b"x", palette, good[:33] + good[8:33] + good[33:]):
            with self.subTest(length=len(data)), self.assertRaises(apng.PNGError):
                apng.read_png(data)

    def test_bad_inflate_and_extra_pixels(self):
        header = fixture()[:33]
        for compressed in (b"broken", zlib.compress(b"\0" * 1000), zlib.compress(b"\5" + b"\0" * 6) * 2,
                           zlib.compress(b"\0" * 14) + zlib.compress(b"")):
            with self.assertRaises(apng.PNGError):
                apng.read_png(header + apng.chunk(b"IDAT", compressed) + apng.chunk(b"IEND", b""))

    def test_full_frame_apng_exact_pixels_timing_and_play_count(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / "a.png", root / "b.png"]
            paths[0].write_bytes(fixture())
            paths[1].write_bytes(fixture(pixel=b"\x21\x78\xca"))
            encoded = apng.write_apng(paths, [66.667, 81.234], root / "overview.png", plays=1)
            dims, frames, delays, plays = inspect_tiny_export((root / "overview.png").read_bytes())
            self.assertEqual(dims[:2], (2, 2))
            self.assertEqual(frames, [(b"\0" + p * 2) * 2 for p in (b"\x21\x78\xc9", b"\x21\x78\xca")])
            self.assertEqual(plays, 1)
            for expected, rational, receipt in zip((66.667, 81.234), delays, encoded):
                self.assertLessEqual(abs(rational[0] / rational[1] * 1000 - expected), 0.002)
                self.assertEqual(receipt["numerator"], rational[0])
            damaged = bytearray((root / "overview.png").read_bytes())
            damaged[-20] ^= 1
            with self.assertRaises(ValueError):
                inspect_tiny_export(bytes(damaged))

    def test_mismatched_dimensions_metadata_and_output_collision(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            a, b = root / "a.png", root / "b.png"
            a.write_bytes(fixture())
            for index, other in enumerate((fixture(width=3), fixture(rgba=True),
                                          fixture(metadata=((b"sRGB", b"\0"),)))):
                b.write_bytes(other)
                with self.assertRaises(apng.PNGError):
                    apng.write_apng([a, b], [66, 67], root / f"bad{index}.png")
            with self.assertRaises(FileExistsError):
                apng.write_apng([a], [67], a)
            self.assertEqual(a.read_bytes(), fixture())

    def test_invalid_delays_and_mutated_pixel_diagnostic(self):
        for value in (0, -1, float("nan"), float("inf"), 1001):
            with self.assertRaises(apng.PNGError):
                apng.delay_fraction(value)
        a = apng.pixel_diagnostics(apng.read_png(fixture()))
        b = apng.pixel_diagnostics(apng.read_png(fixture(pixel=b"\x22\x78\xc9")))
        self.assertNotEqual(a["decoded_sha256"], b["decoded_sha256"])


class PolicyTests(unittest.TestCase):
    def test_source_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "source.html"
            body = b"synthetic source only"
            path.write_bytes(body)
            with patch.object(render, "SOURCE_SHA256", hashlib.sha256(body).hexdigest()):
                self.assertEqual(render.load_source(path), body)
                path.write_bytes(body + b" ")
                with self.assertRaisesRegex(render.Hold, "SOURCE_DIGEST"):
                    render.load_source(path)

    def test_existing_empty_output_and_protected_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = render.reserve_output(root / "new", [])
            with self.assertRaisesRegex(render.Hold, "OUTPUT_COLLISION"):
                render.reserve_output(output, [])
            with self.assertRaisesRegex(render.Hold, "protected"):
                render.reserve_output(root / "forbidden", [root])

    def test_no_implicit_network_and_strict_urls(self):
        assets = render.Assets(False, [], Mock())
        with patch("render.http.client.HTTPSConnection") as connection:
            with self.assertRaisesRegex(render.Hold, "PERMISSION"):
                assets.fetch(render.FONT_CSS)
            connection.assert_not_called()
        for url in ("http://fonts.googleapis.com/", "https://user:pass@fonts.gstatic.com/",
                    "https://fonts.gstatic.com/other/font.woff2", "https://cdn.tailwindcss.com.evil/",
                    "https://cdn.tailwindcss.com:443/", "file:///C:/example.txt", "https://cdn.tailwindcss.com/?token=x"):
            self.assertFalse(render.Assets.permitted(url))
        self.assertFalse(render.parser().parse_args(["--source", "source.html", "--output", "out"]).allow_original_assets)

    def test_budget_timeout(self):
        budget = render.Budget(Path("unused"))
        budget.deadline = time.monotonic() - 1
        with self.assertRaisesRegex(render.Hold, "TIMEOUT"):
            budget.check()

    def test_missing_gl_and_missing_font_hold(self):
        probe = {"ready": "complete", "hidden": False, "viewport": [960, 540, 1],
                 "errors": [], "lost": False, "overflow": False, "gl": None}
        with self.assertRaisesRegex(render.Hold, "WEBGL"):
            render.validate_probe(probe, 960, 540)
        probe["gl"] = {"linked": True, "current_program": True, "lost": False,
                       "viewport": [0, 0, 960, 540], "buffer": [960, 540], "renderer": "Synthetic GPU"}
        probe["fonts"] = {"status": "loaded", "checks": [{"loaded": False}, {"loaded": False}]}
        with self.assertRaisesRegex(render.Hold, "FONT"):
            render.validate_probe(probe, 960, 540)
        probe["gl"]["renderer"] = "SwiftShader"
        with self.assertRaisesRegex(render.Hold, "fallback"):
            render.validate_probe(probe, 960, 540)

    def test_bound_parameters(self):
        args = render.parser().parse_args(["--source", "s", "--output", "o"])
        render.parameters(args)
        args.fps = 60
        with self.assertRaises(render.Hold):
            render.parameters(args)

    def test_incomplete_glitch_hold(self):
        with self.assertRaisesRegex(render.Hold, "INCOMPLETE"):
            render.verify_glitches({"live_history": {"events": []}, "frames": []})

    def test_cleanup_kills_waits_and_removes_only_own_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            browser = render.Browser.__new__(render.Browser)
            browser.output = Path(directory).resolve()
            browser.profile = browser.output / ".browser-synthetic"
            browser.profile.mkdir()
            browser.transport = Mock()
            browser.job = Mock()
            browser.budget = Mock()
            browser.process = Mock()
            browser.process.poll.return_value = None
            browser.log_thread = None
            browser.close()
            browser.process.kill.assert_called_once()
            browser.process.wait.assert_called_once_with(timeout=5)
            browser.job.terminate.assert_called_once()
            browser.job.drain.assert_called_once()
            browser.job.close.assert_called_once()
            self.assertFalse(browser.profile.exists())


class TransportTests(unittest.TestCase):
    def test_interleaved_asset_request_and_response(self):
        transport = Mock()
        assets = Mock()
        assets.data = {render.FONT_CSS: (b"body", "text/css")}
        cdp = render.CDP(transport, Mock(), "http://127.0.0.1:1/source", assets, [])
        cdp.budget.deadline = time.monotonic() + 10
        transport.receive.side_effect = [
            {"method": "Fetch.requestPaused", "params": {"requestId": "a", "request": {"url": render.FONT_CSS, "method": "GET", "headers": {}}}},
            {"id": 2, "result": {}}, {"id": 1, "result": {"ok": True}}]
        self.assertEqual(cdp.call("Synthetic.command"), {"ok": True})
        sent = json.loads(transport.send.call_args_list[1].args[0])
        self.assertEqual(sent["method"], "Fetch.fulfillRequest")
        self.assertEqual(base64.b64decode(sent["params"]["body"]), b"body")

    def test_unapproved_request_blocked(self):
        transport, assets = Mock(), Mock()
        assets.data = {}
        cdp = render.CDP(transport, Mock(), "http://127.0.0.1:1/source", assets, [])
        cdp.event({"method": "Fetch.requestPaused", "params": {"requestId": "b", "request": {"url": "https://example.invalid/upload", "method": "POST"}}})
        self.assertEqual(json.loads(transport.send.call_args.args[0])["method"], "Fetch.failRequest")
        self.assertTrue(cdp.failures)

    def websocket(self, chunks):
        ws = render.WebSocket.__new__(render.WebSocket)
        ws.buffer = bytearray()
        ws.sock = Mock()
        ws.sock.recv.side_effect = chunks
        return ws

    def test_fragmented_json_and_ping(self):
        ws = self.websocket([b"\x01\x05", b'{"x":', b"\x89\x01", b"p", b"\x80\x02", b"1}"])
        self.assertEqual(ws.receive(time.monotonic() + 1), {"x": 1})
        self.assertEqual(ws.sock.sendall.call_args.args[0][0], 0x8a)

    def test_transport_timeout_eof_mask_and_length(self):
        cases = ([b""], [b"\x81\x80"], [b"\x81\x7f", struct.pack(">Q", render.MAX_WIRE + 1)])
        for parts in cases:
            with self.assertRaises(render.Hold):
                self.websocket(parts).receive(time.monotonic() + 1)
        with self.assertRaisesRegex(render.Hold, "TIMEOUT"):
            self.websocket([]).exact(1, time.monotonic() - 1)


if __name__ == "__main__":
    unittest.main()
