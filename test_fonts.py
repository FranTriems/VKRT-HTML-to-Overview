"""Independent font-policy fixtures; no browser or network."""
import sys,copy
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
import render
p=render.FONT_BASELINE
assert len(p)==152 and [x['index'] for x in p]==list(range(152))
for x in p:
    i,t,f=x['index'],x['text'],x['fonts']
    assert render.font_profile_ok(i,t,f)
    assert not render.font_profile_ok(i,t,[])
    assert not render.font_profile_ok(i,t+'X',f)
    for field,value in [('familyName','Consolas'),('postScriptName','Changed'),('isCustomFont',not f[0]['isCustomFont']),('glyphCount',0),('glyphCount',True)]:
        bad=copy.deepcopy(f);bad[0][field]=value
        assert not render.font_profile_ok(i,t,bad),(i,field)
    assert not render.font_profile_ok(i,t,f+f)
assert not render.font_profile_ok(-1,p[0]['text'],p[0]['fonts'])
assert not render.font_profile_ok(150,p[0]['text'],p[0]['fonts'])
assert all(x['fonts'][0]['familyName']=='Cascadia Code' for x in p[:150])
assert all(x['fonts'][0]['familyName']=='JetBrains Mono' for x in p[150:])
print('FONT_PROFILE=PASS;POSITIVE=152;NEGATIVE=1218;SYNTHETIC_POLICY_ONLY')
