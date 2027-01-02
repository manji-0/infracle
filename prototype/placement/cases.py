"""Every placement that the state allows, each a model of its own for the present binary, and the verdicts put together:
the same in all of them, or `not decided` (docs/unknown-placement.md). Compared with the placement each state was made from.

usage: python3 prototype/placement/cases.py target/release/infracle 300 [chance that the state holds a zone, 0.35]
"""
import sys,re,json,os,itertools,collections,random,concurrent.futures as c
import subprocess,tempfile
from stores import gen,SETS,Z
S=tempfile.mkdtemp()
def camel(s): return ''.join(w.capitalize() for w in re.split(r'[-_]',s))
def run(*a): q=subprocess.run([sys.argv[1],*a],capture_output=True,text=True,timeout=60); return q.returncode,q.stdout+q.stderr
def truth(kind,true,l):
    live=[any(z not in l for z in t) for t in true]; p=all(t[0] not in l for t in true)
    if 'pool' in kind: p=all(live) # any node serves
    return all(live), p and all(live), p
def one(seed):
    kind,multi,whole,R,zn,rs,true,shown,named,name=gen(seed,PZ); shown=[[z and z[-1] for z in t] for t in shown]; r=random.Random(seed*7+1)
    # after a failover, which the state of these does not show
    if kind in('sql','flat','shards'): true=[[t[i]]+t[:i]+t[i+1:] for t in true for i in [r.randrange(len(t)) if r.random()<.5 else 0]]
    d=f'{S}/c/{seed}'; os.makedirs(d,exist_ok=True)
    json.dump({"format_version":"1.0","terraform_version":"1.9.0","values":{"root_module":{"resources":rs}}},open(d+'/s.json','w'))
    _,t=run('import','terraform',d+'/s.json'); open(d+'/g.infra','w').write(t)
    nm=re.search(r'const (\w+)[^\n]*terraform: "(aws_elasticache_replication_group|google_\w+_instance)\.c"',t)[1]; reg=camel(R)
    zd={z:(re.search(r'const (\w+): Zone = \{ label: "'+zn(z)+'"',t) or [0,None])[1] for z in Z}; zone=lambda z:zd[z] or reg+z.upper()+'x'
    parts=[n for n,_ in re.findall(r'const (\w+): (Component|ElastiCacheSingleAz) = ',t) if n.startswith(nm)]
    fos=[n for n,b in re.findall(r'const (\w+): (?:Role|ElastiCacheMultiAz|CloudSql\w+|Memorystore\w+) = ([^\n]*)',t) if 'mode: "failover"' in b or re.search(r'const '+n+r': (ElastiCacheMultiAz|CloudSql|Memorystore\w+Ha)',t)]
    body=dict(re.findall(r'const (\w+): \w+ = ([^\n]*)',t))
    def ask(ins,f):
        i='extends "./g.infra"\n'+''.join(f'override {zd[z]} {{ maxRepair: 1h }}\n' if zd[z] else f'const {zone(z)}: Zone = {{ label: "{zn(z)}", in: {reg}, maxRepair: 1h }}\n' for z in Z)
        i+=''.join(f'override {n} {{ switchover: 30s{", maxLag: 60s" if "async" in body[n] else ""}  }}\n' for n in fos); q=nm; solo=''
        if kind=='sql1': q='Solo'; solo=', fulfils: [Solo]'; i+='const Solo: Role = { label: "s", needs: 1, replication: "none" }\n'
        if ins:
            for n,z in zip(parts,ins): i+=f'override {n} {{ in: {zone(z) if z!="?" else reg}{solo} }}\n'
        elif solo: i+=f'override {nm} {{ fulfils: [Solo] }}\n'
        i+=f'const App: Service = {{ label: "a", requires: [{q}], rto: 10s, rpo: 10s }}\n'+''.join(f'const L{l}: Scenario = {{ label: "{l}", fails: [{", ".join(zone(z) for z in l)}] }}\nsurvives(App, L{l})\nmeetsRto(App, L{l})\nmeetsRpo(App, L{l})\n' for l in SETS)
        open(f'{d}/{f}.infra','w').write(i); _,T=run('verify',f'{d}/{f}.infra')
        out={(k,l):v for k,l,v in re.findall(r'^(\w+)\(App, L(\w+)\): (met|unmet|not decided)',T,re.M)}
        assert len(out)==18,(seed,kind,T[-500:]); return out
    res={'now':ask(None,'now')}; n=None
    G=[x for q in rs if q['type']=='aws_subnet' for x in [q['values']['availability_zone'][-1]]]
    for way in('named','kept','any','cache'):
        cand=sorted(G) if whole else (sorted(named) if way=='named' else list(Z)+['?'])
        cand=cand or ['?']
        if kind=='nofail':
            known={z for z in shown[0] if z}; c0=set(known)|(set(cand) if None in shown[0] else set()); per=[[(z,) for z in sorted(c0)]]
        else:
            per=[]
            for s in shown:
                opts=[p for p in itertools.product(*[[z] if z else cand for z in s]) if not(multi and len(p)>1 and len(set(p))==1)] or [tuple('?' for _ in s)]
                # the state does not say which of them is the primary now
                if (kind=='sql' and way!='kept') or (way=='cache' and kind in('flat','shards')): opts=sorted(set(opts)|{(p[i],)+p[:i]+p[i+1:] for p in opts for i in range(len(p))})
                per.append(opts)
        N=1
        for p in per: N*=len(p)
        n=N if way=='any' else n
        if N>300: res[way]=None; continue
        all_=[ask([z for s in combo for z in s],way) for combo in itertools.product(*per)]
        res[way]={k:(all_[0][k] if len({a[k] for a in all_})==1 else 'not decided') for k in all_[0]}
    return seed,kind,true,shown,sorted(named),res,n
if __name__=='__main__':
    PZ=float(sys.argv[3]) if len(sys.argv)>3 else .35; K=range(int(sys.argv[2]))
    with c.ThreadPoolExecutor(8) as e: X=list(e.map(one,K))
    C=collections.Counter(); ex={}; skip=sum(None in x[5].values() for x in X)
    for seed,kind,true,shown,named,res,n in X:
        if None in res.values(): continue
        if PZ==1 and (kind not in('sql','redis','flat','shards') or any(z is None for t in shown for z in t)): continue   # only stores of which every zone is there
        C['stores',0,'',kind]+=1
        for l in SETS:
            for q,t in zip(('survives','meetsRto','meetsRpo'),truth(kind,true,l)):
                if q=='meetsRpo' and not(kind in('redis','flat') or (kind=='shards' and len(true[0])>1)): continue   # no copy that lags
                for w,o in res.items():
                    g=o[q,l]; k="right" if g==('met' if t else 'unmet') else ('not decided' if g=='not decided' else 'FALSE '+g); C[q,len(l),k,w]+=1
                    if w=='cache' and k.startswith('FALSE'): ex.setdefault((q,kind,k),(seed,l,true,shown,named))
    print('stores',len(X)-skip,'left out for more than 300 placements',skip,'most placements',max(x[6] for x in X))
    print({k[3]:n for k,n in C.items() if k[0]=='stores'})
    for k in sorted({k[:3] for k in C if k[0]!='stores'}): print(k,{w:C[k+(w,)] for w in('now','named','kept','any','cache')})
    for k,v in ex.items(): print('EX',k,v)
