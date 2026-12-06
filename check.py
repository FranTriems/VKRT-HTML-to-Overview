"""Offline synthetic regression runner and optional release-asset hash check."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def check_assets():
    import encode_webp as codec
    manifest = json.loads((ROOT / 'SHA256SUMS.json').read_text(encoding='utf-8'))
    actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*')
              if p.is_file() and '.git' not in p.parts and '__pycache__' not in p.parts
              and p.name != 'SHA256SUMS.json'}
    if set(manifest) != actual:
        raise ValueError('manifest membership drift')
    for rel, digest in manifest.items():
        p = ROOT / rel
        if p.is_symlink() or not p.resolve().is_relative_to(ROOT) or sha(p) != digest:
            raise ValueError('manifest mismatch: ' + rel)
    evidence = json.loads((ROOT / 'evidence.json').read_text(encoding='utf-8'))
    raw = (ROOT / 'assets/overview.webp').read_bytes()
    codec.verify_structure(raw, evidence['delivery']['delays_ms'], 960, 540, False)
    print('RELEASE_ASSETS=PASS_HASH_AND_CONTAINER_ONLY')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--assets', action='store_true')
    args = p.parse_args()
    env = dict(os.environ)
    for key in ('PYTHONOPTIMIZE', 'PYTHONPATH', 'PYTHONHOME'):
        env.pop(key, None)
    commands = [('-m', 'unittest', 'discover', '-s', 'tests'),
                ('test_amendment.py', str(ROOT)), ('test_fonts.py', str(ROOT)),
                ('test_macro.py',), ('oracle.py', '--selftest')]
    for command in commands:
        subprocess.run([sys.executable, '-B', *command], cwd=ROOT, env=env, check=True, timeout=120)
    if args.assets:
        check_assets()
    print('CHECK=PASS_SYNTHETIC_REGRESSION_ONLY')


if __name__ == '__main__':
    main()
