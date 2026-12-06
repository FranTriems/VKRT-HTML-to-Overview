
    ██╗   ██╗██╗  ██╗██████╗ ████████╗
    ██║   ██║██║ ██╔╝██╔══██╗╚══██╔══╝
    ██║   ██║█████╔╝ ██████╔╝   ██║
    ╚██╗ ██╔╝██╔═██╗ ██╔══██╗   ██║
     ╚████╔╝ ██║  ██╗██║  ██║   ██║
      ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝

# VKRT HTML-to-Overview

**Browser-rendered art, with measurable fidelity.**

A Windows proof of concept that captures a pinned WebGL/Canvas scene, exports a lossless APNG master, and prepares animated WebP delivery candidates for GitHub profile READMEs. No external Python packages, model API, or persistent server are required.

> Motion and flashing: the animation below loops continuously. [View the static poster instead](assets/poster.png). The animation has not been formally assessed against accessibility flash thresholds.

[![VKRT storm — Arte · Ciencia · Tiempo](assets/overview.webp)](assets/poster.png)

## Demonstrated result

| Metric | Observed reference run |
|---|---:|
| Capture resolution | 960 × 540 |
| Selected frames | 81 distinct frames |
| Measured capture cadence | 16.26 FPS |
| Clip duration | 4.980 s |
| Lossless APNG master | 54.73 MiB |
| WebP Q90 delivery | 3.18 MiB |
| Minimum frame RGB PSNR | 38.92 dB |
| Minimum logo ROI RGB PSNR | 35.47 dB |
| Loop metadata | Infinite |

The master passed an independent decoded-pixel comparison against every selected frame. The Q90 WebP is **lossy**, not pixel-identical; it preserves the selected frame count and delays and passed a separate browser-decoded quality screen. These are historical observations of the reference run, not a universal benchmark. See [measurement definitions](docs/verification.md) and [release evidence](evidence.json).

## Architecture

```text
Pinned HTML + explicitly authorized original resources
                      |
           Chromium PNG screencast
                      |
       Timestamped frames + scene observations
                      |
      Lossless APNG master --> independent pixel oracle
                      |
     WebP encoder --> full-animation decoder + quality screen
                      |
       GitHub-ready candidate --> human / platform checks
```

The delivery layer never rewrites the source scene or canonical master. No interpolation or invented frames. The exporter is deliberately **demo-specific**; it does not accept arbitrary HTML, remote pages, or untrusted captures.

## Run locally

Requirements: Windows x64, CPython 3.14, installed Edge or compatible Chromium, a local fixed volume with at least 3 GiB free. The reference font profile requires Cascadia Code and JetBrains Mono as observed in the demo. No automatic installation. From the repository root in PowerShell:

```powershell
python -B check.py
$cap = Join-Path $env:USERPROFILE ('overview-capture-' + [Guid]::NewGuid().ToString('N'))
$delivery = Join-Path $env:USERPROFILE ('overview-delivery-' + [Guid]::NewGuid().ToString('N'))
python -B macro_capture.py --source (Resolve-Path source.html).Path --output $cap --allow-original-assets
if ($LASTEXITCODE -ne 0) { throw 'Capture failed' }
python -B oracle.py --output $cap
if ($LASTEXITCODE -ne 0) { throw 'Oracle failed' }
python -B encode_webp.py --capture $cap --output $delivery --authorize-offline-codec --allow-compact-candidates
```

Use fresh output directories outside every Git worktree. Choose a different fixed volume if needed. Capture explicitly contacts the original CDN/font endpoints; its font CSS and HTML are pinned. The codec reads local raster frames only. The public portable adapters have synthetic regression coverage; the reference measurements were obtained with the preceding private operator on Windows. Re-running on another driver, browser or font installation can fail the reference gates or produce different frames. Do not upload generated output directories or raw diagnostic logs.

## Use in a GitHub profile

Copy the validated animated asset to a public repository and reference its immutable commit URL in the profile README. No GitHub Pages or external hosting is required for the image. See [embedding and verification](docs/github.md). Actual GitHub playback is a separate platform test.

## Scope and security

- The original live shader is time-dependent and the exported animation repeats a finite clip. A seamless join is **not** established.
- Explicit asset consent, restricted browser targets, loopback proxy, disposable profile and bounded output are application-level controls, not an OS sandbox or OS-wide egress certification.
- The exact demo and observed fonts are pinned; this is not a universal converter or cross-platform release.
- The public source is a sanitized adaptation of the reference implementation; it contains no private orchestration or raw operational receipts.

See [SECURITY.md](SECURITY.md), [third-party notes](THIRD_PARTY.md) and [changelog](CHANGELOG.md). Developed using the VKRT Software Factory methodology; the private orchestration is not part of this repository.
