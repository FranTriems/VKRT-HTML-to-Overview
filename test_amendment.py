"""Independent synthetic policy regression, no browser or network."""
import sys
from pathlib import Path
from copy import deepcopy
sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
import render

def check(condition):
    if not condition: raise AssertionError('target policy regression')

def reject(targets, product='Chrome/158.0', url='about:blank', expected=None):
    try: render.target_identity(targets,product,url,expected)
    except render.Hold: return
    raise AssertionError('unexpected target accepted')

p={'type':'page','url':'about:blank','targetId':'page','attached':False}
u={'type':'browser_ui','url':'chrome://omnibox-popup.top-chrome/','targetId':'ui','attached':False}
check(render.target_identity([p],'Edg/158.0','about:blank')=='page')
check(render.target_identity([u,p],'Chrome/158.0','about:blank')=='page')
check(render.target_identity([p,u],'HeadlessChrome/158.0','about:blank')=='page')
for typ in ('service_worker','background_page','worker','iframe','other','tab','page'):
    reject([p,dict(u,type=typ,url='chrome-extension://example/')])
reject([p,u],'Edg/158.0')
reject([p,dict(u,attached=True)])
reject([p,dict(u,url='chrome://settings/')])
reject([p,dict(u,url=u['url']+'?x=1')])
reject([p,dict(u,targetId='page')])
reject([p,u,dict(u,targetId='ui2')])
reject([]);reject([dict(p,attached=True)]);reject([dict(p,url='https://example.com')]);reject([dict(p,targetId='')]);reject([dict(p,attached=None)]);reject([None]);reject([u])
url='http://127.0.0.1:5000/source/token'; q=dict(p,url=url,attached=True)
check(render.target_identity([q,u],'Chrome/158.0',url,'page')=='page')
reject([dict(q,targetId='other')],url=url,expected='page');reject([dict(q,attached=False)],url=url,expected='page');reject([p],url=url,expected='page')
print('TARGET_POLICY=PASS;POSITIVE=4;NEGATIVE=23;SYNTHETIC_ONLY')
