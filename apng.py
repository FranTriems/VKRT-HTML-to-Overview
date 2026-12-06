"""Strict, bounded RGB/RGBA PNG reader and lossless full-frame APNG muxer.

Only 8-bit, noninterlaced truecolor screenshots are supported. IDAT bytes are
copied, never recompressed. This module is not the independent acceptance oracle.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import hashlib
from pathlib import Path
import struct
import zlib

SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_FILE = 16 * 1024 * 1024
MAX_PIXELS = 1920 * 1080
MAX_FRAMES = 900
META = {b"sRGB", b"gAMA", b"cHRM", b"pHYs", b"iCCP"}


class PNGError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise PNGError(message)


def chunk(kind: bytes, payload: bytes) -> bytes:
    return (struct.pack(">I", len(payload)) + kind + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff))


def chunks(data: bytes):
    require(len(data) <= MAX_FILE and data.startswith(SIGNATURE), "PNG size/signature")
    pos = len(SIGNATURE)
    count = 0
    while pos < len(data):
        require(pos + 12 <= len(data), "truncated chunk header")
        size = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4:pos + 8]
        require(all(65 <= c <= 90 or 97 <= c <= 122 for c in kind)
                and 65 <= kind[2] <= 90, "invalid chunk type")
        end = pos + 12 + size
        require(end <= len(data), "truncated chunk payload")
        body = data[pos + 8:end - 4]
        crc = struct.unpack_from(">I", data, end - 4)[0]
        require(zlib.crc32(kind + body) & 0xffffffff == crc, "CRC mismatch")
        count += 1
        require(count <= 8192, "too many chunks")
        yield kind, body
        pos = end
        if kind == b"IEND":
            require(size == 0 and pos == len(data), "IEND/trailing bytes")
            return
    raise PNGError("missing IEND")


@dataclass(frozen=True)
class PNG:
    ihdr: bytes
    metadata: tuple
    idat: tuple
    width: int
    height: int
    channels: int

    def filtered_rows(self):
        """Inflate at most one scanline plus one bounded input chunk at a time."""
        stride = self.width * self.channels + 1
        decoder = zlib.decompressobj()
        pending = bytearray()
        rows = 0
        for part in self.idat:
            todo = part
            while todo:
                try:
                    out = decoder.decompress(todo, stride - len(pending))
                except zlib.error as exc:
                    raise PNGError("invalid zlib stream") from exc
                tail = decoder.unconsumed_tail
                require(not decoder.unused_data, "trailing/concatenated zlib stream")
                require(out or len(tail) < len(todo), "stalled inflater")
                pending.extend(out)
                todo = tail
                if len(pending) == stride:
                    rows += 1
                    require(rows <= self.height and pending[0] <= 4,
                            "extra row or invalid filter")
                    yield bytes(pending)
                    pending.clear()
        require(decoder.eof and not pending and rows == self.height,
                "truncated or wrong-size raster")

    def rows(self):
        """Decode for local diagnostics, never used to manufacture screenshots."""
        previous = bytearray(self.width * self.channels)
        bpp = self.channels
        for filtered in self.filtered_rows():
            mode = filtered[0]
            row = bytearray(filtered[1:])
            if mode:
                for i, value in enumerate(row):
                    left = row[i - bpp] if i >= bpp else 0
                    above = previous[i]
                    corner = previous[i - bpp] if i >= bpp else 0
                    if mode == 1:
                        predictor = left
                    elif mode == 2:
                        predictor = above
                    elif mode == 3:
                        predictor = (left + above) // 2
                    else:
                        p = left + above - corner
                        a, b, c = abs(p - left), abs(p - above), abs(p - corner)
                        predictor = left if a <= b and a <= c else (above if b <= c else corner)
                    row[i] = (value + predictor) & 255
            yield bytes(row)
            previous = row


def read_png(path_or_bytes) -> PNG:
    if isinstance(path_or_bytes, bytes):
        data = path_or_bytes
    else:
        with Path(path_or_bytes).open("rb") as stream:
            data = stream.read(MAX_FILE + 1)
    header = None
    metadata = []
    idat = []
    seen = set()
    data_ended = False
    for kind, body in chunks(data):
        if header is None:
            require(kind == b"IHDR" and len(body) == 13, "IHDR must be first")
            header = body
            w, h, depth, color, comp, filt, interlace = struct.unpack(">IIBBBBB", body)
            require(0 < w <= 1920 and 0 < h <= 1080 and w * h <= MAX_PIXELS,
                    "dimensions out of bounds")
            require(depth == 8 and color in (2, 6) and (comp, filt, interlace) == (0, 0, 0),
                    "only noninterlaced RGB8/RGBA8; no palette")
        elif kind == b"IDAT":
            require(not data_ended, "noncontiguous IDAT")
            idat.append(body)
        elif kind == b"IEND":
            require(bool(idat), "missing IDAT")
        elif kind in META:
            require(not idat and kind not in seen, "metadata order/duplicate")
            if kind == b"sRGB":
                require(len(body) == 1 and body[0] <= 3 and b"iCCP" not in seen, "sRGB")
            elif kind == b"gAMA":
                require(len(body) == 4 and int.from_bytes(body, "big") > 0, "gAMA")
            elif kind == b"cHRM":
                require(len(body) == 32, "cHRM")
            elif kind == b"pHYs":
                require(len(body) == 9 and body[-1] <= 1, "pHYs")
            elif kind == b"iCCP":
                require(b"sRGB" not in seen and b"\0" in body, "iCCP conflict/name")
                name, compressed = body.split(b"\0", 1)
                require(1 <= len(name) <= 79 and len(compressed) > 1
                        and compressed[0] == 0, "iCCP header")
                d = zlib.decompressobj()
                try:
                    profile = d.decompress(compressed[1:], 4 * 1024 * 1024 + 1)
                except zlib.error as exc:
                    raise PNGError("iCCP zlib") from exc
                require(len(profile) <= 4 * 1024 * 1024 and d.eof
                        and not d.unused_data and not d.unconsumed_tail, "iCCP bounds")
            seen.add(kind)
            metadata.append((kind, body))
            data_ended = bool(idat)
        else:
            raise PNGError("unsupported chunk: " + kind.decode("ascii"))
    require(header is not None, "missing header")
    png = PNG(header, tuple(metadata), tuple(idat), w, h, 3 if color == 2 else 4)
    for _ in png.filtered_rows():
        pass
    return png


def delay_fraction(milliseconds: float) -> Fraction:
    require(isinstance(milliseconds, (int, float)) and 0 < milliseconds <= 1000,
            "delay must be positive and <= 1000 ms")
    # Microsecond rounding, then a bounded APNG rational; error is reported.
    value = Fraction(round(milliseconds * 1000), 1_000_000).limit_denominator(65535)
    require(0 < value.numerator <= 65535 and value.denominator <= 65535, "APNG delay range")
    require(abs(float(value) * 1000 - milliseconds) <= 0.002, "delay precision")
    return value


def write_apng(frame_paths, delays_ms, destination, *, plays=1, check=lambda: None):
    """Stream one source PNG at a time. Exclusive output; no repair or overwrite.

    Failure may leave an explicitly incomplete candidate file. The caller must
    return HOLD. A complete write is still pending independent pixel validation.
    """
    paths, delays = list(frame_paths), list(delays_ms)
    require(1 <= len(paths) <= MAX_FRAMES and len(paths) == len(delays), "frame/delay count")
    require(type(plays) is int and 0 <= plays <= 0xffffffff, "loop count")
    fractions = [delay_fraction(d) for d in delays]
    sequence = 0
    reference = None
    with Path(destination).open("xb") as output:
        output.write(SIGNATURE)
        for index, path in enumerate(paths):
            check()
            png = read_png(path)
            signature = (png.ihdr, png.metadata)
            if reference is None:
                reference = signature
                output.write(chunk(b"IHDR", png.ihdr))
                for kind, body in png.metadata:
                    output.write(chunk(kind, body))
                output.write(chunk(b"acTL", struct.pack(">II", len(paths), plays)))
            require(signature == reference, "frame dimensions/color metadata mismatch")
            delay = fractions[index]
            control = struct.pack(">IIIIIHHBB", sequence, png.width, png.height,
                                  0, 0, delay.numerator, delay.denominator, 0, 0)
            output.write(chunk(b"fcTL", control))
            sequence += 1
            for compressed in png.idat:
                if index == 0:
                    output.write(chunk(b"IDAT", compressed))
                else:
                    output.write(chunk(b"fdAT", struct.pack(">I", sequence) + compressed))
                    sequence += 1
            check()
        output.write(chunk(b"IEND", b""))
        output.flush()
    return [{"numerator": f.numerator, "denominator": f.denominator,
             "encoded_delay_ms": float(f) * 1000} for f in fractions]


def pixel_diagnostics(png: PNG, gold_rect=None):
    """Raw decoded-channel hash and sparse nonblank/gold diagnostics, not an oracle."""
    digest = hashlib.sha256()
    samples = set()
    gold = 0
    for y, row in enumerate(png.rows()):
        digest.update(row)
        if y % 8 == 0:
            for x in range(0, png.width, 8):
                offset = x * png.channels
                rgb = row[offset:offset + 3]
                alpha = row[offset + 3] if png.channels == 4 else 255
                samples.add(bytes(rgb) + bytes([alpha]))
                if gold_rect and gold_rect[0] <= x < gold_rect[2] and gold_rect[1] <= y < gold_rect[3]:
                    if alpha > 128 and rgb[0] > 180 and rgb[1] > 130 and rgb[2] < 170:
                        gold += 1
    return {"decoded_sha256": digest.hexdigest(), "sample_colors": len(samples),
            "gold_samples": gold}
