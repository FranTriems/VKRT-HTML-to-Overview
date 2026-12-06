"""Encode a verified demo capture as animated WebP; no source rendering or external assets."""
import argparse
import base64
import hashlib
import json
import math
import os
import secrets
import shutil
import struct
import sys
import threading
import time
import statistics
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import render as r
import oracle

KIT = Path(__file__).resolve().parent
TARGET = 5 * 1024**2
SECONDARY = 10 * 1024**2
W, H = 960, 540

def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def chunk(k,d):return k+struct.pack('<I',len(d))+d+(b'\0' if len(d)%2 else b'')
def u24(n):need(0<=n<2**24,'u24');return n.to_bytes(3,'little')
def parse_riff(raw):
    need(len(raw)>=12 and raw[:4]==b'RIFF' and raw[8:12]==b'WEBP' and int.from_bytes(raw[4:8],'little')+8==len(raw),'RIFF header');i=12;out=[]
    while i<len(raw):
        need(i+8<=len(raw),'chunk header');k=raw[i:i+4];n=int.from_bytes(raw[i+4:i+8],'little');end=i+8+n;need(end+(n&1)<=len(raw),'chunk length');need(not n%2 or raw[end]==0,'padding');out.append((k,raw[i+8:end]));i=end+(n&1)
    return out
def still_payload(raw,lossless,w,h):
    chunks=parse_riff(raw);kind=b'VP8L' if lossless else b'VP8 ';icc=None
    # Chromium canvas may emit an sRGB ICC profile. Preserve it globally.
    if len(chunks)==3 and [k for k,d in chunks]==[b'VP8X',b'ICCP',kind]:
        need(chunks[0][1]==b'\x20\0\0\0'+u24(w-1)+u24(h-1),'still VP8X flags/dimensions');icc=chunks[1][1];need(128<=len(icc)<=65536 and icc[36:40]==b'acsp' and int.from_bytes(icc[:4],'big')==len(icc),'ICC profile');chunks=chunks[2:]
    need(len(chunks)==1 and chunks[0][0]==kind,'unexpected still WebP chunks')
    d=chunks[0][1]
    if lossless:
        need(len(d)>=5 and d[0]==0x2f,'VP8L signature');bits=int.from_bytes(d[1:5],'little');need(((bits&16383)+1,((bits>>14)&16383)+1)==(w,h) and (bits>>28)==0,'VP8L dimensions/alpha/version')
    else:
        need(len(d)>=10 and d[3:6]==b'\x9d\x01\x2a' and not(d[0]&1),'VP8 keyframe');need((int.from_bytes(d[6:8],'little')&16383,int.from_bytes(d[8:10],'little')&16383)==(w,h),'VP8 dimensions')
    return chunk(kind,d),icc
def mux(stills,delays,w,h,lossless):
    need(len(stills)==len(delays)>=2,'frame count');payloads=[still_payload(raw,lossless,w,h) for raw in stills];icc=payloads[0][1];need(all(p[1]==icc for p in payloads),'per-frame ICC drift')
    parts=[chunk(b'VP8X',bytes([0x22 if icc else 0x02])+b'\0'*3+u24(w-1)+u24(h-1))]
    if icc:parts.append(chunk(b'ICCP',icc))
    parts.append(chunk(b'ANIM',b'\0\0\0\xff\0\0'))
    for (payload,_),delay in zip(payloads,delays):
        need(type(delay) is int and 1<=delay<=1000,'delay');parts.append(chunk(b'ANMF',b'\0'*6+u24(w-1)+u24(h-1)+u24(delay)+b'\x02'+payload))
    body=b'WEBP'+b''.join(parts);return b'RIFF'+struct.pack('<I',len(body))+body
def verify_structure(raw,delays,w,h,lossless):
    chunks=parse_riff(raw);icc=len(chunks)>1 and chunks[1][0]==b'ICCP';head=1+int(icc);need(chunks[0]==(b'VP8X',bytes([0x22 if icc else 0x02])+b'\0'*3+u24(w-1)+u24(h-1)) and chunks[head]==(b'ANIM',b'\0\0\0\xff\0\0'),'animation header');need(len(chunks)==len(delays)+head+1,'animation frame count')
    for (k,d),delay in zip(chunks[head+1:],delays):
        need(k==b'ANMF' and d[:16]==b'\0'*6+u24(w-1)+u24(h-1)+u24(delay)+b'\x02','animation frame header');inner=b'WEBP'+d[16:];still_payload(b'RIFF'+struct.pack('<I',len(inner))+inner,lossless,w,h)
def psnr(mse):return 999.0 if mse==0 else 10*math.log10(255**2/mse)
class Server:
    def __init__(self,paths):
        self.paths=paths;self.token='/'+secrets.token_hex(24)+'/';outer=self
        class H(BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def setup(self):super().setup();self.connection.settimeout(5)
            def deny(self):
                try:self.send_response(403);self.send_header('Content-Length','0');self.send_header('Connection','close');self.end_headers()
                except OSError:pass
            do_CONNECT=do_POST=do_HEAD=deny
            def do_GET(self):
                host='127.0.0.1:'+str(outer.server.server_port);path=self.path
                if path.startswith('http://'+host+'/'):path=path[len('http://'+host):]
                if self.headers.get('Host')!=host or not path.startswith(outer.token) or self.headers.get('Authorization') or self.headers.get('Cookie'):return self.deny()
                name=path[len(outer.token):];entry=outer.paths.get(name)
                if entry is None:return self.deny()
                try:
                    raw,mime=entry;data=raw.read_bytes() if isinstance(raw,Path) else raw
                    self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('Content-Security-Policy',"default-src 'none'; connect-src 'self'; img-src 'self' blob: data:; base-uri 'none'; form-action 'none'");self.send_header('Connection','close');self.end_headers();self.wfile.write(data)
                except OSError:pass
        self.server=ThreadingHTTPServer(('127.0.0.1',0),H);self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.url=f'http://127.0.0.1:{self.server.server_port}'+self.token+'index.html'
    def start(self):self.thread.start()
    def close(self):self.server.shutdown();self.server.server_close();self.thread.join(3);need(not self.thread.is_alive(),'server cleanup')
    def link(self,name):return self.url.rsplit('/',1)[0]+'/'+name
def eval_js(cdp,expr,timeout=30):
    x=cdp.call('Runtime.evaluate',{'expression':expr,'returnByValue':True,'awaitPromise':True},timeout=timeout);need('exceptionDetails' not in x,'codec JS: '+str(x.get('exceptionDetails'))[:450]);return x['result'].get('value')
def jcall(name,*args):return name+'('+','.join(json.dumps(x) for x in args)+')'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--browser', type=Path)
    parser.add_argument('--authorize-offline-codec', action='store_true')
    parser.add_argument('--allow-compact-candidates', action='store_true')
    args = parser.parse_args()
    need(os.name == 'nt' and sys.version_info[:2] == (3, 14)
         and struct.calcsize('P') == 8 and args.authorize_offline_codec,
         'Windows x64 CPython 3.14 and explicit codec permission required')
    cap = r.local_path(args.capture)
    outpath = r.local_path(args.output)
    r.require_fixed_drive(outpath)
    need(shutil.disk_usage(outpath.parent).free >= 3 * 1024**3, 'need 3 GiB free')
    need(not cap.is_relative_to(outpath), 'output cannot contain capture')
    # The independent APNG oracle checks the complete capture before encoding.
    master = oracle.compare(cap, progress=True)
    report = json.loads((cap / 'RESULT.json').read_bytes())
    rows = report['frames']
    need(report.get('quality_gate') is True and master['frames'] <= 120, 'capture quality/budget')
    need(report['requested']['width'] == W and report['requested']['height'] == H, 'demo dimensions')
    delays = [row['delay_ms'] for row in rows]
    need(all(type(x) is int and 1 <= x <= 1000 for x in delays), 'integer frame timing')
    paths = [r.local_path(cap / f'frames/{i:06d}.png') for i in range(len(rows))]
    rect = report['scene_start']['rect']
    need(len(rect) == 4 and all(type(x) in (int, float) and math.isfinite(x) for x in rect)
         and 0 <= rect[0] < rect[2] <= W and 0 <= rect[1] < rect[3] <= H, 'logo ROI bounds')
    out = r.reserve_output(outpath, [KIT, cap])
    r.private_acl(out)
    r.WALL_LIMIT = 600
    result = {'status': 'HOLD', 'variants': [], 'master_sha256': master['apng_sha256'],
              'github_playback': 'UNVERIFIED', 'os_egress_attestation': 'NOT_CERTIFIED'}
    budget = browser = server = None
    try:
        budget = r.Budget(out)
        budget.start()
        resources = {'index.html': (b'<!doctype html><meta charset=utf-8><title>Raster codec</title>', 'text/html; charset=utf-8')}
        resources.update({f'f{i}.png': (path, 'image/png') for i, path in enumerate(paths)})
        server = Server(resources)
        server.start()
        browser = r.Browser(r.discover_browser(args.browser), out, server, budget, W, H)
        cdp = r.CDP(browser.start(), budget, server.url, r.Assets(False, [], budget), [])
        product = cdp.call('Browser.getVersion', browser=True)['product']
        page = r.target_census(cdp, result, product, 'about:blank')
        cdp.session = cdp.call('Target.attachToTarget', {'targetId': page, 'flatten': True}, browser=True)['sessionId']
        cdp.call('Page.enable')
        cdp.call('Runtime.enable')
        nav = cdp.call('Page.navigate', {'url': server.url})
        need(not nav.get('errorText'), 'codec page navigation failed')
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if eval_js(cdp, 'location.href === ' + json.dumps(server.url) + ' && document.readyState === "complete"', 3):
                break
            time.sleep(.1)
        else:
            raise RuntimeError('codec page not ready')
        r.target_census(cdp, result, product, server.url, page)
        need(eval_js(cdp, 'isSecureContext && typeof ImageDecoder !== "undefined" && typeof crypto.subtle !== "undefined"'), 'browser codec API')
        eval_js(cdp, (KIT / 'codec.js').read_text(encoding='utf-8') + '\ntrue')
        variants = [('lossless', 1.0)]
        if args.allow_compact_candidates:
            variants += [('q95', .95), ('q90', .90), ('q85', .85)]
        stills = {name: [] for name, _ in variants}
        source_hashes, adjacent = [], []
        total_bytes = 0
        for i, path in enumerate(paths):
            budget.check()
            need(sha(path) == rows[i]['sha256'], 'source frame changed')
            item = eval_js(cdp, jcall('encodeFrame', server.link(f'f{i}.png'), [q for _, q in variants]))
            need((item['width'], item['height']) == (W, H) and len(item['encoded']) == len(variants), 'encode result')
            source_hashes.append(item['source_hash'])
            if i:
                adjacent.append(item['adjacent_mse'])
            for (name, q), b64 in zip(variants, item['encoded']):
                raw = base64.b64decode(b64, validate=True)
                still_payload(raw, q == 1, W, H)
                total_bytes += len(raw)
                need(total_bytes <= 256 * 1024**2, 'codec memory payload budget')
                stills[name].append(raw)
        seam = eval_js(cdp, 'seamMSE()')
        median = statistics.median(adjacent)
        result['source_seam'] = {'mse_rgb': seam, 'adjacent_median_mse_rgb': median,
                                 'ratio_to_median': seam / median if median else None}
        for name, q in variants:
            raw = mux(stills.pop(name), delays, W, H, q == 1)
            verify_structure(raw, delays, W, H, q == 1)
            dest = out / (name + '.webp')
            dest.write_bytes(raw)
            resources[dest.name] = (dest, 'image/webp')
            metadata = eval_js(cdp, jcall('openAnimation', server.link(dest.name)))
            need(metadata['count'] == len(rows) and metadata['animated'] and metadata['repeat'] == 'infinite', 'animation metadata')
            metrics = []
            for i, path in enumerate(paths):
                budget.check()
                need(sha(path) == rows[i]['sha256'], 'source frame changed')
                m = eval_js(cdp, jcall('compareFrame', server.link(f'f{i}.png'), i, rect))
                need(m['source_hash'] == source_hashes[i] and m['duration_us'] == delays[i] * 1000
                     and m['complete'] and m['alpha_differences'] == 0, 'decoded frame metadata')
                metrics.append(m)
            eval_js(cdp, 'closeAnimation()')
            r.target_census(cdp, result, product, server.url, page)
            exact = all(m['changed_pixels'] == 0 and m['source_hash'] == m['decoded_hash'] for m in metrics)
            full = min(psnr(m['rgb_mse']) for m in metrics)
            roi = min(psnr(m['roi_mse']) for m in metrics)
            gate = exact if q == 1 else full >= 35 and roi >= 32
            result['variants'].append({'name': name, 'sha256': sha(dest), 'bytes': dest.stat().st_size,
                                       'frames': len(rows), 'duration_ms': sum(delays), 'plays': 0,
                                       'exact_browser_decoded_rgba': exact, 'quality_screen': gate,
                                       'min_frame_psnr_db': None if exact else full,
                                       'min_logo_roi_psnr_db': None if exact else roi})
            (out / (name + '_metrics.json')).write_text(json.dumps(metrics, indent=2, allow_nan=False), encoding='utf-8')
        need(any(v['quality_screen'] for v in result['variants']), 'no qualified variant')
        need(sha(cap / 'overview.png') == master['apng_sha256'], 'master changed')
        result['status'] = 'PASS_LOCAL_CODEC_CANDIDATES_ONLY'
    except (Exception, KeyboardInterrupt) as exc:
        result['error'] = type(exc).__name__ + ': ' + str(exc)[:500]
    finally:
        for obj in (browser, server, budget):
            if obj:
                try:
                    obj.close()
                except Exception as exc:
                    result.setdefault('cleanup_errors', []).append(type(exc).__name__)
                    result['status'] = 'HOLD'
        (out / 'CODEC_RESULT.json').write_text(json.dumps(result, indent=2, allow_nan=False), encoding='utf-8')
    print(result['status'])
    return 0 if result['status'].startswith('PASS') else 2


if __name__ == '__main__':
    raise SystemExit(main())
