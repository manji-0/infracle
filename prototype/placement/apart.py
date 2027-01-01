"""Is the worst placement of each store, found alone, the worst of the model? Several stores that share zones, a service that
needs them through other roles and soft edges, and every check on one failure set, against the product of all placements
(docs/unknown-placement.md, Cost).

usage: python3 prototype/placement/apart.py target/release/infracle 0 1000   (the seeds)
"""
import sys,re,random,itertools,subprocess,tempfile,collections,concurrent.futures as c
Z=['ZA','ZB','ZC']; D=tempfile.mkdtemp()
def model(r,stores,where,only=None):
    o='const R: Region = { label: "r" }\n'+''.join(f'const {z}: Zone = {{ label: "{z}", in: R, maxRepair: {m} }}\n' for z,m in zip(Z,r['repair']))
    for i,(s,w) in enumerate(zip(stores,where)):
        lag=', maxLag: 60s' if s['copy']=='async' else ''
        o+=f'const D{i}: Role = {{ label: "d", needs: {s["needs"]}, mode: "failover", switchover: {s["move"]}, replication: "{s["copy"]}"{lag} }}\n'
        o+=''.join(f'const P{i}x{j}: Component = {{ label: "p", type: "rdbms", in: {z}, maxRepair: {s["own"][j]}, fulfils: [{"primary(D%d)"%i if j<s["needs"] else "D%d"%i}] }}\n' for j,z in enumerate(w))
    o+='const Mid: Role = { label: "m", needs: 1 }\n'+''.join(f'const M{j}: Component = {{ label: "m", type: "vm", in: {z}, maxRepair: 10m, requires: [{q}], fulfils: [Mid] }}\n' for j,(z,q) in enumerate(r['mid']))
    o+=f'const App: Service = {{ label: "a", requires: [{"D%d"%only if only is not None else r["needs"]}], rto: {r["rto"]}, rpo: 10s }}\nconst L: Scenario = {{ label: "l", fails: [{", ".join(r["lost"])}] }}\n'
    return o+'survives(App, L)\nmeetsRto(App, L)\nmeetsRpo(App, L)\n'
def ask(f,text):
    open(f,'w').write(text); q=subprocess.run([sys.argv[1],'verify',f],capture_output=True,text=True); T=q.stdout+q.stderr
    out={k:(v,x) for k,v,x in re.findall(r'^(\w+)\(App, L\): (met|unmet|not decided)(.*)',T,re.M)}
    assert len(out)==3,T[-900:]; return out
U={'s':1,'m':60,'h':3600,'d':86400}
def bad(q,a):
    """How bad a store alone is for the check `q`: what it says it takes, or whether it is down."""
    v,x=a[q]
    def time(x):
        m=re.search(r'(?:recovers at|loss) (\d+)(\w)',x); return float('inf') if not m else int(m[1])*U[m[2]]
    if q!='survives': return time(x)
    # A `soft(X, g)` asks whether the repairs of X take longer than g. The switchover after them does not count there.
    if v=='met': return (0,0)
    x=a['meetsRto'][1]; m=re.search(r'\(switchover (\d+)(\w)\)',x); return (1,time(x)-(int(m[1])*U[m[2]] if m else 0))
def one(seed):
    g=random.Random(seed); k=g.choice([2,2,3]); stores=[]
    for _ in range(k):
        n=g.choice([2,2,3]); needs=1
        opts=[p for p in itertools.product(*[g.sample(Z,g.choice([1,2,3])) for _ in range(n)]) if len(set(p))>1] or [tuple(Z[:2])+(Z[2],)*(n-2)]
        stores.append(dict(needs=needs,copy=g.choice(['sync','async']),move=g.choice(['30s','5m']),own=[g.choice(['1m','2h']) for _ in range(n)],opts=opts))
    ds=[f'D{i}' for i in range(k)]; lost=g.choice([['ZA'],['ZB'],['ZA','ZB'],['ZB','ZC'],['ZC']])+[f'P{i}x0' for i in range(k) if g.random()<.2]
    r=dict(repair=[g.choice(['5m','1h']) for _ in Z],mid=[(z,g.choice(ds)) for z in g.sample(Z,2)],lost=lost,rto=g.choice(['10s','2m','10m']),needs=', '.join(['Mid']+[g.choice([d,d,f'soft({d})',f'soft({d}, 1m)']) for d in ds]))
    f=f'{D}/{seed}.infra'; every=[ask(f,model(r,stores,w)) for w in itertools.product(*[s['opts'] for s in stores])]
    alone=[[ask(f,model(r,stores,[s['opts'][0] if j!=i else w for j,s in enumerate(stores)],i)) for w in st['opts']] for i,st in enumerate(stores)]
    res=[]
    for q in('survives','meetsRto','meetsRpo'):
        ends=[ask(f,model(r,stores,[st['opts'][pick(range(len(a)),key=lambda n:bad(q,a[n]))] for st,a in zip(stores,alone)]))[q][0] for pick in(max,min)]
        full={a[q][0] for a in every}; res.append((q,'same' if (set(ends)==full or (len(full)>1 and len(set(ends))>1)) else f'differs: all {sorted(full)}, alone {ends}'))
    return seed,len(every),res
if __name__=='__main__':
    with c.ThreadPoolExecutor(8) as e: X=list(e.map(one,range(*map(int,sys.argv[2:]))))
    C=collections.Counter(r for x in X for r in x[2]); print('models',len(X),'placements',sum(x[1] for x in X))
    for k in sorted(C): print(k,C[k])
    print('examples',[x[0] for x in X if any(a!='same' for _,a in x[2])][:8])
