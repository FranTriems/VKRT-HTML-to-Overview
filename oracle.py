"""Infinite-loop APNG oracle: independent decoded pixel comparison; no candidate import."""
import argparse, hashlib, json, struct, tempfile, zlib
from pathlib import Path
SIG=b'\x89PNG\r\n\x1a\n'; MAX_FILE=512*1024*1024; MAX_CHUNK=16*1024*1024
REFERENCE='80f0f2ada5fc8fe25641557403923ebe80e88eb6dff0f94b28728b2de7e119f7'
def need(ok,msg):
    if not ok:raise ValueError(msg)
def digest(raw):return hashlib.sha256(raw).hexdigest()
def chunks(path):
    need(path.is_file() and path.stat().st_size<=MAX_FILE,'file absent or over budget')
    with path.open('rb') as f:
        need(f.read(8)==SIG,'PNG signature')
        while True:
            head=f.read(8);need(len(head)==8,'truncated chunk');n,k=struct.unpack('>I4s',head);need(n<=MAX_CHUNK,'chunk budget')
            data=f.read(n);crc=f.read(4);need(len(data)==n and len(crc)==4 and zlib.crc32(k+data)&0xffffffff==struct.unpack('>I',crc)[0],'chunk CRC or length')
            if k==b'IEND':need(n==0 and not f.read(1),'IEND or trailing bytes')
            yield k,data
            if k==b'IEND':return

def info(header):
    need(len(header)==13,'IHDR length');w,h,depth,color,comp,flt,interlace=struct.unpack('>IIBBBBB',header);need(1<=w<=1920 and 1<=h<=1080 and depth==8 and color in (2,6) and (comp,flt,interlace)==(0,0,0),'PNG format');return w,h,3 if color==2 else 4

def paeth(a,b,c):
    p=a+b-c;pa=abs(p-a);pb=abs(p-b);pc=abs(p-c);return a if pa<=pb and pa<=pc else b if pb<=pc else c

def pixels(header,compressed):
    w,h,bpp=info(header);stride=w*bpp;size=(stride+1)*h;need(len(compressed)<=MAX_CHUNK,'compressed frame budget');dec=zlib.decompressobj();raw=dec.decompress(compressed,size+1);need(len(raw)==size and dec.eof and not dec.unused_data and not dec.unconsumed_tail,'deflate size/stream');previous=bytearray(stride);out=bytearray()
    for i in range(h):
        start=i*(stride+1);ft=raw[start];row=bytearray(raw[start+1:start+1+stride]);need(ft<=4,'PNG filter')
        if ft:
            for j in range(stride):
                a=row[j-bpp] if j>=bpp else 0;b=previous[j];c=previous[j-bpp] if j>=bpp else 0
                pred=a if ft==1 else b if ft==2 else (a+b)//2 if ft==3 else paeth(a,b,c)
                row[j]=(row[j]+pred)&255
        out.extend(row);previous=row
    return bytes(out)

META={b'sRGB',b'gAMA',b'cHRM',b'iCCP',b'sBIT',b'pHYs'}
def still(path):
    it=iter(chunks(path));k,header=next(it);need(k==b'IHDR','first chunk');info(header);comp=bytearray();meta=[];started=False;ended=False
    for k,d in it:
        if k==b'IDAT':need(not ended,'noncontiguous IDAT');comp.extend(d);started=True;need(len(comp)<=MAX_CHUNK,'frame budget')
        else:
            if started:ended=True
            if k in META:need(not started,'metadata after IDAT');meta.append((k,d))
            elif k==b'IEND':break
            elif k in (b'acTL',b'fcTL',b'fdAT',b'PLTE',b'tRNS',b'IHDR') or k[0]&32==0:raise ValueError('unexpected critical/animation chunk')
    need(started,'missing IDAT');return header,meta,pixels(header,comp)

def animation(path):
    it=iter(chunks(path));k,header=next(it);need(k==b'IHDR','first chunk');w,h,_=info(header);meta=[];count=None;seq=0;current=None;comp=bytearray();idx=0
    for k,d in it:
        if k in META:need(current is None and idx==0,'late metadata');meta.append((k,d))
        elif k==b'acTL':need(count is None and current is None and len(d)==8,'acTL');count,loops=struct.unpack('>II',d);need(2<=count<=450 and loops==0,'frame count or loop policy')
        elif k==b'fcTL':
            need(count is not None and len(d)==26,'fcTL');n,fw,fh,x,y,delay,den,dispose,blend=struct.unpack('>IIIIIHHBB',d);need(n==seq and (fw,fh,x,y,dispose,blend)==(w,h,0,0,0,0) and delay>0,'sequence/full-frame policy');seq+=1
            if current is not None:
                need(bool(comp),'missing frame data');yield header,meta,pixels(header,comp),current;idx+=1;comp=bytearray()
            current=delay*1000/(den or 100)
        elif k in (b'IDAT',b'fdAT'):
            need(current is not None and (k==b'IDAT')==(idx==0),'frame data ordering')
            if k==b'fdAT':need(len(d)>4 and struct.unpack('>I',d[:4])[0]==seq,'fdAT sequence');seq+=1;d=d[4:]
            comp.extend(d);need(len(comp)<=MAX_CHUNK,'frame data budget')
        elif k==b'IEND':
            need(current is not None and bool(comp) and count==idx+1,'missing/fewer frames');yield header,meta,pixels(header,comp),current;return
        elif k in (b'PLTE',b'tRNS',b'IHDR') or k[0]&32==0:raise ValueError('unsupported critical chunk')
    raise ValueError('missing end')

def compare(root,progress=False):
    root=root.resolve();report=json.loads((root/'RESULT.json').read_bytes());need(report.get('source_sha256')==REFERENCE,'source digest');frames=report.get('frames');need(isinstance(frames,list) and 2<=len(frames)<=450,'frame list');need((root/'frames').is_dir(),'frames directory');hashes=[];timing=[];last=None;poster_expected=None;count=0;poster=report.get('poster',{});poster_idx=poster.get('source_frame');need(type(poster_idx) is int and 0<=poster_idx<len(frames),'poster source index')
    for i,(header,meta,actual,delay) in enumerate(animation(root/'overview.png')):
        need(i<len(frames),'extra frame');item=frames[i];rel=f'frames/{i:06d}.png';need(item['path'].replace('\\','/')==rel,'frame path');p=root/rel;need(p.is_file() and not p.is_symlink() and p.resolve().parent==(root/'frames').resolve(),'frame path safety');raw=p.read_bytes();need(digest(raw)==item['sha256'],'frame sha mismatch');sh,sm,expected=still(p);need(sh==header and sm==meta and actual==expected,'decoded pixel or metadata mismatch at '+str(i));stamp=item['timestamp_ms'];need(type(stamp) in (int,float) and (last is None or stamp>last),'timestamps');last=stamp;need(type(item['delay_ms']) in (int,float) and abs(delay-item['delay_ms'])<=.01,'frame delay mismatch');hashes.append(digest(actual));timing.append(delay);count+=1
        if progress and count%10==0:print('ORACLE_FRAMES='+str(count)+'/'+str(len(frames)),flush=True)
        if i==poster_idx:poster_expected=(sh,sm,expected);need(poster.get('sha256')==item['sha256'],'poster receipt mismatch')
    need(count==len(frames) and len(set(hashes))>=max(2,len(hashes)//2),'count/static duplicates');need(digest((root/'poster.png').read_bytes())==poster['sha256'] and still(root/'poster.png')==poster_expected,'poster mismatch');return {'result':'PASS_EXPORT_DECODED_PIXEL_IDENTITY_ONLY','frames':count,'unique_pixels':len(set(hashes)),'duration_ms':sum(timing),'source_sha256':REFERENCE,'apng_sha256':digest((root/'overview.png').read_bytes()),'live_scene_authority':'SEPARATE_WITNESS_REQUIRED','github_playback':'UNVERIFIED','plays':0,'poster_source_frame':poster_idx}

def selftest():
    def c(k,d):return struct.pack('>I',len(d))+k+d+struct.pack('>I',zlib.crc32(k+d)&0xffffffff)
    hdr=struct.pack('>IIBBBBB',2,1,8,2,0,0,0);a=b'\x0a\x14\x1e\x28\x32\x3c';b=b'\x0a\x14\x1e\x28\x32\x3d';enc=lambda p:zlib.compress(b'\x00'+p);png=lambda p:SIG+c(b'IHDR',hdr)+c(b'IDAT',enc(p))+c(b'IEND',b'');ctl=lambda seq,delay=100:c(b'fcTL',struct.pack('>IIIIIHHBB',seq,2,1,0,0,delay,1000,0,0));apng=lambda p,plays=0,delay=100:SIG+c(b'IHDR',hdr)+c(b'acTL',struct.pack('>II',2,plays))+ctl(0)+c(b'IDAT',enc(a))+ctl(1,delay)+c(b'fdAT',struct.pack('>I',2)+enc(p))+c(b'IEND',b'')
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);(root/'frames').mkdir();(root/'poster.png').write_bytes(png(b));entries=[]
        for i,p in enumerate((a,b)):
            n=f'frames/{i:06d}.png';raw=png(p);(root/n).write_bytes(raw);entries.append({'path':n,'sha256':digest(raw),'timestamp_ms':i*100,'delay_ms':100})
        (root/'RESULT.json').write_text(json.dumps({'source_sha256':REFERENCE,'frames':entries,'poster':{'source_frame':1,'sha256':digest(png(b))}}));(root/'overview.png').write_bytes(apng(b));need(compare(root)['frames']==2,'positive fixture with non-first poster')
        def reject():
            try:compare(root)
            except ValueError:return
            raise AssertionError('negative escaped')
        for raw in (apng(a),apng(b)[:-1],apng(b)[:45]+bytes([apng(b)[45]^1])+apng(b)[46:],apng(b,plays=1),apng(b,delay=101)):
            (root/'overview.png').write_bytes(raw);reject()
        (root/'overview.png').write_bytes(apng(b));(root/'poster.png').write_bytes(png(a));reject()
    print('LOOP_ORACLE_SELFTEST=PASS;POSITIVE=1;NEGATIVE=6;SYNTHETIC_ONLY')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output');p.add_argument('--selftest',action='store_true');a=p.parse_args()
    if a.selftest:selftest()
    elif a.output:print(json.dumps(compare(Path(a.output)),indent=2))
    else:p.error('--output or --selftest')
