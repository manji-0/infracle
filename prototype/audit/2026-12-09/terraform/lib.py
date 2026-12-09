import json, os, subprocess, copy, sys, shutil
B='/private/tmp/claude-501/s/197959600708/scratchpad/audit/infracle'
REPO='/Users/manji0/src/infracle'
ROOT=os.path.dirname(os.path.abspath(__file__))
def load(p):
    if not p.startswith('/'): p=os.path.join(REPO,p)
    return json.load(open(p))
def mods(s):
    def w(m):
        yield m
        for c in m.get('child_modules',[]): yield from w(c)
    yield from w(s['values']['root_module'])
def res(s):
    for m in mods(s):
        for r in m.get('resources',[]): yield r
def find(s,addr):
    for r in res(s):
        if r['address']==addr: return r
    raise KeyError(addr)
def V(s,addr): return find(s,addr)['values']
def delete(s,addr):
    for m in mods(s):
        n=[r for r in m.get('resources',[]) if r['address']!=addr]
        if len(n)!=len(m.get('resources',[])): m['resources']=n; return
    raise KeyError(addr)
def add(s,addr,values,index=None,after=None):
    t,n=addr.split('.',1); name=n.split('[')[0]
    r={'address':addr,'mode':'managed','type':t,'name':name,'provider_name':'registry.terraform.io/hashicorp/'+t.split('_')[0],'schema_version':0,'values':values,'sensitive_values':{}}
    if index is not None: r['index']=index
    s['values']['root_module']['resources'].append(r); return r
def clone(s,addr,newaddr,index=None,**upd):
    r=copy.deepcopy(find(s,addr)); r['address']=newaddr
    r['name']=newaddr.split('.',1)[1].split('[')[0]
    if index is not None: r['index']=index
    else: r.pop('index',None)
    r['values'].update(upd)
    s['values']['root_module']['resources'].append(r); return r
def run(args,cwd=None):
    p=subprocess.run([B]+args,capture_output=True,text=True,cwd=cwd)
    return p.returncode,(p.stdout+p.stderr)
def case(name,base,mutate,intent,cmds=('verify',),show_gen=None,quiet=False):
    """base: state dict. mutate(s) mutates copy. intent: text placed after extends line.
    Returns dict of outputs. Writes everything in ROOT/cases/name."""
    d=os.path.join(ROOT,'cases',name); shutil.rmtree(d,ignore_errors=True); os.makedirs(d+'/old'); os.makedirs(d+'/new')
    s2=copy.deepcopy(base); mutate(s2)
    json.dump(base,open(d+'/base.state.json','w'),indent=1); json.dump(s2,open(d+'/mut.state.json','w'),indent=1)
    out={}; log=[]
    def R(label,args):
        rc,o=run(args,cwd=d); out[label]=(rc,o); log.append(f'$ infracle {" ".join(args)}\n[exit {rc}]\n{o}')
    R('import_old',['import','terraform','base.state.json','-o','old/generated.infra'])
    R('import_new',['import','terraform','mut.state.json','-o','new/generated.infra'])
    for v in ('old','new'):
        open(f'{d}/{v}/intent.infra','w').write('extends "./generated.infra"\n'+intent)
    for c in cmds:
        R(c+'_old',[c,'old/intent.infra']); R(c+'_new',[c,'new/intent.infra'])
    R('drift_oldmodel_newstate',['drift','old/intent.infra','mut.state.json'])
    R('drift_newmodel_newstate',['drift','new/intent.infra','mut.state.json'])
    R('importcheck_old_vs_newstate',['import','terraform','mut.state.json','-o','old/generated.infra','--check'])
    open(d+'/log.txt','w').write('\n'.join(log))
    try:
        dd=subprocess.run(['diff',d+'/old/generated.infra',d+'/new/generated.infra'],capture_output=True,text=True).stdout
    except Exception as e: dd=str(e)
    out['diff']=dd; open(d+'/gen.diff','w').write(dd)
    if not quiet:
        print('=== CASE',name)
        print('--- gen diff (old→new):'); print(dd[:3000] or '(none)')
        for k in out:
            if k in('diff','import_old'): continue
            rc,o=out[k]
            lines=[l for l in o.splitlines() if l.strip() and not l.startswith('bounds:')]
            if k.startswith('import_new') and rc==0: continue
            print(f'--- {k} [exit {rc}]'); print('\n'.join(lines[-14:]))
    return out
