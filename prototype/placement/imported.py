"""What the import writes for the random stores of `stores.py` (docs/unknown-placement.md, stage 3), against the placement
that each was made from, and against every placement that its state allows, each written out as a model of its own.

usage: python3 prototype/placement/imported.py target/release/infracle 300 [chance that the state holds a zone, 0.35] [alloydb]

- verdicts: of the generated file, against the truth. A false one may come only from a cache whose primary has moved (Decision 4).
- drift: none for the file as it is written. For zones written in an `override`, a finding or an error of `check` if and
  only if the state does not allow them.
"""
import sys,re,json,os,itertools,collections,random,tempfile,concurrent.futures as c
import cases
from stores import gen,SETS,Z,KINDS,ALLOYDB
S=tempfile.mkdtemp()
run=cases.run
def allowed(kind,multi,whole,shown,G):
    """The zones that the parts of each role may be in, in any order."""
    cand=G if whole else Z
    if kind=='nofail': return [{(z,) for z in (set(filter(None,shown[0]))|(set(cand) if None in shown[0] else set()))}]
    out=[]
    for s in shown:
        opts={p for p in itertools.product(*[[z] if z else cand for z in s]) if not(multi and len(p)>1 and len(set(p))==1)}
        out.append({tuple(sorted(p)) for p in opts})
    return out
def one(seed):
    kind,multi,whole,R,zn,rs,true,shown,named,name=gen(seed,PZ,MIX); r=random.Random(seed*7+1)
    shown=[[z and z[-1] for z in t] for t in shown]
    asked=true
    if kind in('sql','flat','shards'): true=[[t[i]]+t[:i]+t[i+1:] for t in true for i in [r.randrange(len(t)) if r.random()<.5 else 0]]
    moved=any(t[0]!=s[0] for t,s in zip(true,asked))
    d=f'{S}/{seed}'; os.makedirs(d); state=d+'/s.json'
    json.dump({"format_version":"1.0","terraform_version":"1.9.0","values":{"root_module":{"resources":rs}}},open(state,'w'))
    _,t=run('import','terraform',state); open(d+'/g.infra','w').write(t)
    nm=re.search(r'const (\w+)[^\n]*terraform: "(aws_elasticache_replication_group|google_\w+_instance)\.c"',t)[1]; reg=cases.camel(R)
    zd={z:(re.search(r'const (\w+): Zone = \{ label: "'+zn(z)+'"',t) or [0,None])[1] for z in Z}; zone=lambda z:zd[z] or reg+z.upper()+'x'
    body={n:b for n,b in re.findall(r'const (\w+): \w+ = ([^\n]*)',t)}
    parts=[n for n,_ in re.findall(r'const (\w+): (Component|ElastiCacheSingleAz) = ',t) if n.startswith(nm)]
    fos=[n for n,b in re.findall(r'const (\w+): (?:Role|ElastiCacheMultiAz|CloudSql\w+|Memorystore\w+|AlloyDb\w+) = ([^\n]*)',t) if 'mode: "failover"' in b or re.search(r'const '+n+r': (ElastiCacheMultiAz|CloudSql|Memorystore\w+Ha|AlloyDbHa)',t)]
    i='extends "./g.infra"\n'+''.join(f'override {zd[z]} {{ maxRepair: 1h }}\n' if zd[z] else f'const {zone(z)}: Zone = {{ label: "{zn(z)}", in: {reg}, maxRepair: 1h }}\n' for z in Z)
    i+=''.join(f'override {n} {{ switchover: 30s{", maxLag: 60s" if "async" in body[n] else ""}  }}\n' for n in fos); q=nm; asked=i
    if kind=='sql1': q='Solo'; asked+=f'const Solo: Role = {{ label: "s", needs: 1, replication: "none" }}\noverride {nm} {{ fulfils: [Solo] }}\n'
    asked+=f'const App: Service = {{ label: "a", requires: [{q}], rto: 10s, rpo: 10s }}\n'+''.join(f'const L{l}: Scenario = {{ label: "{l}", fails: [{", ".join(zone(z) for z in l)}] }}\nsurvives(App, L{l})\nmeetsRto(App, L{l})\nmeetsRpo(App, L{l})\n' for l in SETS)
    open(d+'/i.infra','w').write(asked); _,T=run('verify',d+'/i.infra')
    got={(k,l):v for k,l,v in re.findall(r'^(\w+)\(App, L(\w+)\): (met|unmet|not decided)',T,re.M)}
    bad=[] if len(got)==18 else [('no verdicts',T[-400:])]
    open(d+'/f.infra','w').write(i); code,T=run('drift',d+'/f.infra',state)
    if code or 'Drift' in T: bad.append(('drift of the file itself',T[-400:]))
    # `in` of every part by hand, and `attaches` of a cache node, which has to be that of its zone
    sizes=[1] if kind=='nofail' else [len(s) for s in shown]; may=allowed(kind,multi,whole,shown,sorted({q['values']['availability_zone'][-1] for q in rs if q['type']=='aws_subnet'}))
    net={q['values']['availability_zone'][-1]:re.search(r'const (\w+)[^\n]*terraform: "aws_subnet\.'+q['name']+'"',t)[1] for q in rs if q['type']=='aws_subnet'}
    tries=[tuple(r.choice(Z) for _ in range(sum(sizes))) for _ in range(6)]+[tuple(z for s in true for z in s)]
    n=0
    for zs in dict.fromkeys(tries):
        it=iter(zs); groups=[tuple(sorted(itertools.islice(it,k))) for k in sizes]
        # the shards are compared without regard to which is which
        ok=any(all(g in m for g,m in zip(groups,order)) for order in itertools.permutations(may))
        o=i+''.join(f'override {p} {{ in: {zone(z)}{", attaches: ["+(net.get(z) or "")+"]" if "aws" in rs[0]["type"] else ""} }}\n' for p,z in zip(parts,zs))
        open(d+'/o.infra','w').write(o); code,T=run('drift',d+'/o.infra',state); n+=1
        # where the state holds the zone of every part, the zones of the parts are compared as a set (docs/terraform.md, Drift check)
        ok=ok or not any(None in s for s in shown) and sorted(sorted(set(g)) for g in groups)==sorted(sorted(set(s)) for s in shown)
        if (code==0 and 'Drift' not in T)!=ok: bad.append((f'drift of {zs}, allowed: {ok}',T[-300:]))
    return seed,kind,true,shown,got,bad,n,moved
if __name__=='__main__':
    PZ=float(sys.argv[3]) if len(sys.argv)>3 else .35
    MIX=ALLOYDB if 'alloydb' in sys.argv else KINDS
    with c.ThreadPoolExecutor(8) as e: X=list(e.map(one,range(int(sys.argv[2]))))
    C=collections.Counter(); wrong=collections.Counter(); n=0
    for seed,kind,true,shown,got,bad,tried,moved in X:
        n+=tried
        for what,text in bad:
            wrong[what.split(' of ')[0]]+=1
            if sum(wrong.values())<=4: print('BAD',seed,kind,true,shown,what,text)
        for l in SETS:
            for q,t in zip(('survives','meetsRto','meetsRpo'),cases.truth(kind,true,l)):
                if q=='meetsRpo' and not(kind in('redis','flat') or (kind=='shards' and len(true[0])>1)): continue
                g=got.get((q,l)); k='right' if g==('met' if t else 'unmet') else g if g=='not decided' else f'FALSE {g}'+(' (the primary of a cache has moved)' if moved and kind in('flat','shards') and q!='survives' else ''); C[q,k]+=1
    for k in sorted(C): print(*k,C[k])
    print('stores',len(X),'zones written by hand',n,'wrong',dict(wrong))
