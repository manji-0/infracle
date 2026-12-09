from lib import *; from short import short
s=load('prototype/terraform/secure.tfstate.json')
def mk(keys):
    b=copy.deepcopy(s); cms=[]
    for i,(k,src) in enumerate(keys):
        r=copy.deepcopy(find(s,src)); addr=f'module.app[{k}]' if isinstance(k,int) else f'module.app["{k}"]'
        r['address']=addr+'.aws_instance.web'; r['name']='web'; r.pop('index',None); r['values']['id']=f'i-web-{k}'
        cms.append({'address':addr,'resources':[r]})
    b['values']['root_module']['child_modules']=cms; return b
b=mk([(0,'aws_instance.app["a"]'),(1,'aws_instance.app["c"]')])
rc,o=run(['import','terraform','-'],) if False else (0,'')
import subprocess
def gen(st):
    p=subprocess.run([B,'import','terraform','-'],input=json.dumps(st),capture_output=True,text=True); return [l[:150] for l in p.stdout.splitlines() if 'aws_instance.web' in l and l.startswith('const')]
print(gen(b))
print(gen(mk([('a-1','aws_instance.app["a"]'),('a_1','aws_instance.app["c"]')])))
print(gen(mk([('prod.a','aws_instance.app["a"]'),('prod-a','aws_instance.app["c"]')])))
# for_each keys differing only in punctuation / case at root
b2=copy.deepcopy(s)
clone(b2,'aws_instance.app["a"]','aws_instance.w["eu-1"]',index='eu-1',id='w1'); clone(b2,'aws_instance.app["c"]','aws_instance.w["eu_1"]',index='eu_1',id='w2'); clone(b2,'aws_instance.app["c"]','aws_instance.w["Eu1"]',index='Eu1',id='w3')
p=subprocess.run([B,'import','terraform','-'],input=json.dumps(b2),capture_output=True,text=True); print([l[:120] for l in p.stdout.splitlines() if 'aws_instance.w[' in l and l.startswith('const')])
