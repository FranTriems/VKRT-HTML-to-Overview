# Verification and claim boundaries

## Canonical vs delivery

The reference APNG master is preserved separately. The independent APNG oracle uses a different PNG parser and decoder from the writer. It compares complete decoded frame bytes, color metadata, frame delays and poster identity. SHA-256 binds file identity, not visual correctness or authorship. The delivered WebP is bound by its own hash and structural checks, not by the APNG pixel proof.

The offline codec uses Chromium canvas WebP encoding and muxes independent full-frame still payloads into a WebP animation. It preserves common ICC metadata. A separate ImageDecoder path checks all decoded frames, alpha, timing, and repeat count. Lossless equality refers to browser-decoded RGBA. For compact candidates, RGB PSNR = 10 log10(255²/MSE); the logo region is the measured DOM bounding rectangle. Floors of 35 dB overall and 32 dB in the logo region are engineering screens, not perceptual guarantees. No neural reconstruction or interpolation is used.

Reference acquisition received 615 screencast events, retained 207 frames, selected 81. FPS = (N−1)/(last timestamp − first timestamp), using seconds; effective playback cadence = N/duration. The maximum selected frame gap was 110 ms. The recorded loop join RGB MSE is 2119.52 vs median adjacent MSE 72.66 (ratio 29.17). This is a raster discontinuity indicator, not an assertion of perceived severity. Infinite repeat does not imply seamlessness.

## Reproducibility

`check.py` runs synthetic policy, mux, timing, capture-store and independent APNG fixtures without starting a browser or making network requests. `macro_capture.py` is the streaming entry point; the legacy synchronous helper in `render.py` remains as regression-tested support code. `oracle.py --output` verifies a newly captured APNG. `encode_webp.py` verifies the input again, then produces variants and per-frame metrics. The public adapter changes require separate Windows integration qualification; the reference animation itself is copied without recoding. `check.py --assets` checks the release manifest and the exact WebP container, dimensions, loop and delays. This does not rerun the browser pixel oracle without the canonical frame corpus. The repository intentionally does not contain that large corpus or raw diagnostic receipts.

Do not claim full Factory qualification, bit-identical cross-device capture, seamless looping, universal HTML support, or verified GitHub playback until appropriate independent evidence exists. For actual profile playback, use the platform checklist in `github.md`.
