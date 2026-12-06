"""Bounded PNG screencast with a fast PNG screenshot fallback.
Uses pinned browser, asset, font and target controls. No visual source edits.
"""
import base64, hashlib, json, math, os, shutil, statistics, struct, time
from pathlib import Path
import render as r
import apng

MAX_CAPTURE_BYTES=220*1024**2
PREFERRED_BYTES=48*1024**2
HARD_BYTES=90*1024**2
CAP_SECONDS=12
MIN_FPS=12
TARGET_FPS=15
MAX_GAP=250

def need(ok, why): r.require(ok, why)

def frame_header(raw,w,h):
    need(33<=len(raw)<=apng.MAX_FILE and raw.startswith(apng.SIGNATURE) and raw[12:16]==b'IHDR','capture PNG header')
    need(struct.unpack('>II',raw[16:24])==(w,h),'capture dimensions')
    need(raw[24]==8 and raw[25] in (2,6) and raw[26:29]==b'\0\0\0','capture PNG format')

class Store:
    def __init__(self,root,width,height):
        self.root=root;root.mkdir();self.w=width;self.h=height;self.rows=[];self.bytes=0;self.total=0;self.last_seen=None;self.skipped=0;self.full=False;self.last_hash=None
    def add(self, raw, stamp, uncertainty, host):
        need(math.isfinite(stamp) and math.isfinite(uncertainty) and uncertainty>=0,'invalid capture time')
        self.total+=1
        if self.last_seen is not None and stamp<=self.last_seen:
            self.skipped+=1;return # redundant/out-of-order timestamps are not encoded
        self.last_seen=stamp
        if self.rows and stamp-self.rows[-1]['browser_ms']<45:self.skipped+=1;return # at most ~22 fps, no invented frames
        frame_header(raw,self.w,self.h)
        digest=r.sha(raw)
        if digest==self.last_hash:self.skipped+=1;return
        if len(self.rows)>=300 or self.bytes+len(raw)>MAX_CAPTURE_BYTES:
            self.full=True;self.skipped+=1;return
        rel=f'{len(self.rows):06d}.png';(self.root/rel).write_bytes(raw)
        self.rows.append({'file':rel,'sha256':digest,'browser_ms':stamp,'host_ms':host,'uncertainty_ms':uncertainty,'bytes':len(raw)})
        self.bytes+=len(raw);self.last_hash=digest

def wait_stable(cdp,budget,original,width,height):
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        budget.check();p=cdp.evaluate("typeof __vkrtObservation === 'function' ? __vkrtObservation() : null")
        if p and p.get('errors'):raise r.Hold('scene errors: '+str(p['errors']))
        if p and p.get('gl') and p.get('fonts',{}).get('status')=='loaded' and r.stable_text(p,original):
            r.validate_probe(p,width,height);return p
        time.sleep(.05)
    raise r.Hold('stable scene readiness timeout')

def capture_stream(cdp,args,store,budget,result,product,page_id,source_url):
    origin=float(cdp.evaluate('performance.timeOrigin'))
    start=time.monotonic();clock=time.time()*1000
    old=cdp.event;accept=True;started=False;incompatible=[]
    def event(message):
        if message.get('method')=='Page.screencastFrame':
            p=message['params'];need(message.get('sessionId')==cdp.session,'wrong screencast session')
            cdp.acknowledge('Page.screencastFrameAck',{'sessionId':p['sessionId']})
            if not accept or incompatible:return
            try:
                meta=p['metadata'];stamp=float(meta['timestamp'])*1000
                host=(time.monotonic()-start)*1000
                need(abs(stamp-(clock+host))<3000,'screencast timestamp outside clock bound')
                need(abs(float(meta['pageScaleFactor'])-1)<.001 and abs(float(meta['deviceWidth'])-args.width)<.01 and abs(float(meta['deviceHeight'])-args.height)<.01,'screencast viewport metadata drift')
                need(abs(float(meta['scrollOffsetX']))<.01 and abs(float(meta['scrollOffsetY']))<.01 and abs(float(meta['offsetTop']))<.01,'screencast offset drift')
                data=p['data'];need(len(data)<=4*((apng.MAX_FILE+2)//3),'screencast data bound')
                # CDP wall timestamp is metadata, not an independently measured presentation time.
                store.add(base64.b64decode(data,validate=True),stamp-origin,0.0,host)
            except (KeyError,TypeError,ValueError,r.Hold) as exc:
                incompatible.append(str(exc)[:180])
        elif message.get('method')=='Page.screencastVisibilityChanged' and not message.get('params',{}).get('visible',False):
            raise r.Hold('screencast hidden')
        else:old(message)
    cdp.event=event
    try:
        try:
            cdp.call('Page.startScreencast',{'format':'png','maxWidth':args.width,'maxHeight':args.height,'everyNthFrame':1})
            started=True
        except r.Hold as exc:
            if str(exc).startswith('CDP rejected Page.startScreencast:') and not cdp.failures:
                return 'CDP_PNG_SCREENCAST_UNSUPPORTED'
            raise
        until=time.monotonic()+CAP_SECONDS
        next_census=0.0
        while time.monotonic()<until and not incompatible:
            budget.check()
            # Browser-side timer yields to compositor; CDP.call pumps and ACKs events.
            cdp.evaluate('new Promise(resolve=>setTimeout(()=>resolve(true),150))')
            if time.monotonic()>=next_census:
                r.target_census(cdp,result,product,source_url,page_id);next_census=time.monotonic()+1
    finally:
        accept=False
        try:
            if started:cdp.call('Page.stopScreencast')
        finally:cdp.event=old
    if incompatible:
        result.setdefault('stream_incompatibilities',[]).extend(incompatible)
        return 'CDP_PNG_SCREENCAST_UNSUPPORTED'
    return 'CDP_PNG_SCREENCAST_BROWSER_WALL_TIMESTAMP'

def capture_fast(cdp,args,store,budget,result,product,page_id,source_url):
    # A single clock calibration, no per-frame font/shader/DOM calls.
    h0=time.monotonic();b0=float(cdp.evaluate('performance.now()'));h1=time.monotonic()
    base=(h0+h1)/2;cal_unc=(h1-h0)*500
    start=time.monotonic();next_census=0.0
    while time.monotonic()-start<CAP_SECONDS and not store.full:
        budget.check()
        if time.monotonic()>=next_census:
            r.target_census(cdp,result,product,source_url,page_id);next_census=time.monotonic()+1
        begin=time.monotonic()
        d=cdp.call('Page.captureScreenshot',{'format':'png','fromSurface':True,'captureBeyondViewport':False,'optimizeForSpeed':True},timeout=5)
        end=time.monotonic();mid=(begin+end)/2
        need(len(d['data'])<=4*((apng.MAX_FILE+2)//3),'screenshot data bound')
        store.add(base64.b64decode(d['data'],validate=True),b0+(mid-base)*1000,(end-begin)*500+cal_unc,(mid-start)*1000)
        # No frame duplication or forced playback speed.
        remaining=1/TARGET_FPS-(time.monotonic()-begin)
        if remaining>0:time.sleep(remaining)
    return 'CDP_FAST_PNG_SCREENSHOT_HOST_MIDPOINT'

def pulses(events):
    good=[]
    for i in range(1,len(events)-3):
        a,b,c,d=events[i:i+4]
        if events[i-1]['gold'] or [(e['gold'],e['burst']) for e in (a,b,c,d)]!=[(True,True),(True,False),(True,True),(False,False)]:continue
        if 100<=b['t']-a['t']<=250 and 190<=c['t']-a['t']<=350 and 450<=d['t']-a['t']<=750:good.append([a['t'],b['t'],c['t'],d['t']])
    return good

def measure(rows):
    gaps=[b['browser_ms']-a['browser_ms'] for a,b in zip(rows,rows[1:])]
    need(bool(gaps) and min(gaps)>0,'invalid frame cadence')
    # Integer millisecond delays; last frame is bounded by estimated median.
    delays=[max(1,round(g)) for g in gaps]+[max(1,round(statistics.median(gaps)))];span=sum(delays)
    return {'fps':(len(rows)-1)*1000/sum(gaps),'effective_fps':len(rows)*1000/span,'duration_ms':span,'max_gap_ms':max(delays),'delays':delays,'bytes':sum(x['bytes']+128 for x in rows)+4096}

def select(rows, events):
    """Bounded deterministic 5-second clips, preserve complete wave and native timing."""
    if len(rows)<2:return None
    choices=[]
    for a,b,c,d in pulses(events):
        # Start 1.0-2.0s before the pulse, end ~5s later, same nominal glitch phase.
        for pre in (1000,1250,1500,1750,2000):
            start=a-pre;end=start+5000
            clip=[x for x in rows if start<=x['browser_ms']<end]
            if len(clip)<2:continue
            m=measure(clip)
            if m['duration_ms']<4700 or m['duration_ms']>5300 or m['bytes']>HARD_BYTES or m['max_gap_ms']>1000:continue
            phases=[]
            for l,h in ((a,b),(b,c),(c,d)):
                ids=[i for i,x in enumerate(clip) if l<=x['browser_ms']<h]
                phases.append(ids)
            restored=[i for i,x in enumerate(clip) if d+450<x['browser_ms']<d+1500]
            phase_ok=all(phases) and bool(restored)
            quality=phase_ok and m['fps']>=MIN_FPS and m['effective_fps']>=MIN_FPS and m['max_gap_ms']<=MAX_GAP
            score=(bool(quality),bool(phase_ok),min(m['fps'],TARGET_FPS),m['bytes']<=PREFERRED_BYTES,-m['max_gap_ms'],-m['bytes'])
            choices.append((score,clip,m,{'event_ms':[a,b,c,d],'phase_indices':phases,'restored_indices':restored,'temporal_gate':bool(quality)}))
    if choices:return max(choices,key=lambda x:x[0])
    # Bounded diagnostic fallback, not final; no fabricated pulse or timing.
    clip=[];size=4096
    for x in rows:
        if clip and x['browser_ms']-clip[0]['browser_ms']>=5000:break
        if size+x['bytes']+128>HARD_BYTES:break
        clip.append(x);size+=x['bytes']+128
    if len(clip)<2:return None
    m=measure(clip)
    if m['max_gap_ms']>1000:return None
    return ((False,False,min(m['fps'],TARGET_FPS),m['bytes']<=PREFERRED_BYTES,-m['max_gap_ms'],-m['bytes']),clip,m,{'temporal_gate':False,'phase_indices':[],'restored_indices':[]})

def capture(cdp,args,output,result,budget,source,product,page_id,source_url):
    original=r.scene_text(source);probe=wait_stable(cdp,budget,original,args.width,args.height)
    result['shader_binding']=r.verify_shader(probe,source);result['scene_before_font']=probe
    result['font_platform_start']=r.qualify_fonts(cdp,result,'start',original,budget,args.width,args.height)
    choices=[];result['capture_attempts']=[]
    for mode,method in (('stream',capture_stream),('fast',capture_fast)):
        first=wait_stable(cdp,budget,original,args.width,args.height)
        store=Store(output/('raw_'+mode),args.width,args.height)
        print('CAPTURE_METHOD='+mode+';START',flush=True)
        timing=method(cdp,args,store,budget,result,product,page_id,source_url)
        if timing.endswith('UNSUPPORTED'):
            result['capture_attempts'].append({'method':timing});continue
        final=cdp.evaluate('__vkrtObservation()');r.validate_probe(final,args.width,args.height)
        need(r.verify_shader(final,source)==result['shader_binding'],'shader drift')
        history=cdp.evaluate('__vkrtHistory()')
        samples=[s for s in history['samples'] if first['now']<=s['t']<=final['now']]
        live_ok=(len(samples)>=30 and len({s['cloud'] for s in samples})>=5 and len({s['rain'] for s in samples})>=5 and all(a['uniform_time']<b['uniform_time'] for a,b in zip(samples,samples[1:])))
        need(live_ok,'cloud/rain motion not witnessed')
        selected=select(store.rows,history['events'])
        rec={'method':timing,'received':store.total,'retained':len(store.rows),'skipped':store.skipped,'storage_cap':store.full,'bytes':store.bytes,'motion_samples':len(samples),'selection':None if not selected else {**selected[2],'temporal_gate':selected[3]['temporal_gate']}}
        result['capture_attempts'].append(rec)
        print('CAPTURE_METHOD='+mode+';FRAMES='+str(len(store.rows))+';SELECTED_FPS='+str(round(selected[2]['fps'],2) if selected else 0),flush=True)
        if selected:
            choices.append((selected,store,first,final,history,timing))
            if selected[3]['temporal_gate']:break
    need(bool(choices),'no valid contiguous clip')
    (score,rows,m,phase),store,first,final,history,timing=max(choices,key=lambda x:x[0][0])
    result['font_platform_end']=r.qualify_fonts(cdp,result,'end',original,budget,args.width,args.height)
    result['scene_start']=first;result['scene_end']=final;result['live_history']=history
    result['achieved']={k:v for k,v in m.items() if k!='delays'};result['achieved']['frames']=len(rows);result['achieved']['timestamp_method']=timing
    result['clip_phase']=phase;result['clip_frame_origin_ms']=rows[0]['browser_ms'];result['capture_method']=timing
    (output/'frames').mkdir()
    for i,(item,delay) in enumerate(zip(rows,m['delays'])):
        p=store.root/item['file'];dest=output/f'frames/{i:06d}.png';shutil.copyfile(p,dest)
        need(r.sha(dest.read_bytes())==item['sha256'],'capture bytes drift')
        result['frames'].append({'path':f'frames/{i:06d}.png','sha256':item['sha256'],'timestamp_ms':item['browser_ms']-rows[0]['browser_ms'],'delay_ms':delay,'browser_ms':item['browser_ms'],'host_midpoint_uncertainty_ms':item['uncertainty_ms'] if timing.endswith('HOST_MIDPOINT') else None})

def assemble(output,result,budget):
    frames=result['frames'];paths=[output/f['path'] for f in frames];phase=result['clip_phase']
    # Independent oracle subsequently compares every decoded frame. Here only
    # inspect the phase samples and poster; original APNG muxer validates all PNGs.
    rect=result['scene_start']['rect'];phase_pixels=[]
    for inds in phase.get('phase_indices',[]):
        ranked=sorted(inds,key=lambda i:abs(frames[i]['browser_ms']-statistics.mean([frames[j]['browser_ms'] for j in inds])))[:3]
        phase_pixels.append([{'index':i,**apng.pixel_diagnostics(apng.read_png(paths[i]),rect)} for i in ranked])
    phase['pixel_samples']=phase_pixels
    phase['gold_witness']=len(phase_pixels)==3 and all(any(x['gold_samples']>0 for x in phase_pixels[j]) for j in (0,2))
    poster=phase.get('restored_indices',[0]);poster=poster[0] if poster else 0
    result['poster']={'path':'poster.png','source_frame':poster,'sha256':frames[poster]['sha256']}
    shutil.copyfile(paths[poster],output/'poster.png')
    apng.write_apng(paths,[f['delay_ms'] for f in frames],output/'overview.png',plays=0,check=budget.check)
    asset=output/'overview.png';need(asset.stat().st_size<=HARD_BYTES,'asset exceeds local publication budget')
    result['animation']={'path':'overview.png','sha256':r.sha(asset.read_bytes()),'bytes':asset.stat().st_size,'plays':0,'seamless_loop_proven':False}
    result['quality_gate']=bool(phase['temporal_gate'] and phase['gold_witness'])
    print('EXPORT=PASS;LOOP=INFINITE;QUALITY_GATE='+str(result['quality_gate']),flush=True)

def main():
    r.capture=capture;r.assemble=assemble;r.WALL_LIMIT=600
    args=r.parser().parse_args()
    if (args.width,args.height,args.fps,args.seconds)!=(960,540,15,12):raise SystemExit('This qualified-demo candidate supports only 960x540, target 15fps, 12s acquisition')
    return r.run(args)
if __name__=='__main__':raise SystemExit(main())
