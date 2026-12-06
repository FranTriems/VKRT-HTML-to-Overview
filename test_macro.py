"""Operator regression fixtures; no live Chromium or network."""
import json, struct, tempfile, zlib, types
from pathlib import Path
from unittest.mock import patch
import macro_capture as m
import render as r
import apng, oracle

def png(w,h,color):
    return apng.SIGNATURE+apng.chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,2,0,0,0))+apng.chunk(b'IDAT',zlib.compress((b'\0'+bytes(color)*w)*h))+apng.chunk(b'IEND',b'')

def events():
    out=[{'t':0,'gold':False,'burst':False}]
    for t in (2000,7000,12000):
        out.extend([{'t':t+d,'gold':g,'burst':b} for d,g,b in ((0,True,True),(180,True,False),(270,True,True),(600,False,False))])
    return out

def rows(gap,size=1000):
    return [{'browser_ms':t,'bytes':size,'uncertainty_ms':0} for t in range(0,12500,gap)]

def check():
    assert len(m.pulses(events()))==3
    v=m.select(rows(66),events());assert v[3]['temporal_gate'] and 4700<=v[2]['duration_ms']<=5300 and v[2]['fps']>=15
    assert not m.select(rows(260),events())[3]['temporal_gate']
    assert not m.select(rows(66),[])[3]['temporal_gate']
    assert m.select(rows(66,4*1024**2),events())[2]['bytes']<=m.HARD_BYTES
    assert m.select(rows(66,100*1024**2),events()) is None
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);store=m.Store(root/'raw',2,1)
        a=png(2,1,(10,20,30));store.add(a,100,0,0);store.add(a,120,0,0);store.add(a,90,0,0);store.add(png(2,1,(11,20,30)),170,0,0)
        assert len(store.rows)==2 and store.skipped==2
        try:store.add(png(3,1,(1,2,3)),250,0,0)
        except r.Hold:pass
        else:raise AssertionError('wrong dimensions accepted')
        # Exercise actual stream event/ack path with a bounded fake CDP transport.
        class FakeCDP:
            session='S';failures=[]
            def __init__(self):self.calls=[];self.acks=[];self.event=lambda ev:None;self.n=0
            def evaluate(self,expr):
                if expr=='performance.timeOrigin':return 1000000
                self.n+=1
                self.event({'method':'Page.screencastFrame','sessionId':'S','params':{'sessionId':1,'data':__import__('base64').b64encode(a).decode(),'metadata':{'timestamp':1000+self.n*.1,'pageScaleFactor':1,'deviceWidth':2,'deviceHeight':1,'scrollOffsetX':0,'scrollOffsetY':0,'offsetTop':0}}});return True
            def call(self,method,params=None):self.calls.append(method);return {}
            def acknowledge(self,method,params):self.acks.append((method,params))
        c=FakeCDP();st=m.Store(root/'stream',2,1);budget=types.SimpleNamespace(check=lambda:None);clock=[0]
        def tick():clock[0]+=.05;return clock[0]
        with patch.object(m,'CAP_SECONDS',.35),patch.object(m.time,'monotonic',tick),patch.object(m.time,'time',lambda:1000),patch.object(r,'target_census',lambda *x:None):
            assert m.capture_stream(c,types.SimpleNamespace(width=2,height=1),st,budget,{},'Edg/158','page','url').startswith('CDP_PNG_SCREENCAST')
        assert c.calls==['Page.startScreencast','Page.stopScreencast'] and len(c.acks)>=1 and len(st.rows)>=1
        # Complete mux+independent decode path on tiny positive and negative fixtures.
        cap=root/'capture';cap.mkdir();(cap/'frames').mkdir();frames=[]
        for i,col in enumerate(((220,190,50),(20,30,40),(240,190,60),(10,40,90))):
            raw=png(8,8,col);rel=f'frames/{i:06d}.png';(cap/rel).write_bytes(raw);frames.append({'path':rel,'sha256':r.sha(raw),'timestamp_ms':i*67,'delay_ms':67,'browser_ms':i*67})
        result={'source_sha256':r.SOURCE_SHA256,'scene_start':{'rect':[0,0,8,8]},'frames':frames,'clip_phase':{'temporal_gate':True,'phase_indices':[[0],[1],[2]],'restored_indices':[3]}}
        m.assemble(cap,result,budget);assert result['quality_gate'];(cap/'RESULT.json').write_text(json.dumps(result));v=oracle.compare(cap);assert v['frames']==4 and v['plays']==0 and v['unique_pixels']==4
        (cap/'frames/000000.png').write_bytes(png(8,8,(0,0,0)))
        try:oracle.compare(cap)
        except ValueError:pass
        else:raise AssertionError('drift escaped')
    print('MACRO_TEST=PASS;STREAM_ACK_AND_MUX_INTEGRATION;CADENCE_AND_SIZE_SELECTION;SYNTHETIC_ONLY')
if __name__=='__main__':check()
