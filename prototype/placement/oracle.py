"""The verdicts of `oneOf` and `apart` against every placement written out (docs/unknown-placement.md).

Each random model is asked once with its `oneOf`, and once for each placement as a model that says where every component is,
with the zones that the model does not declare added to it. The fold of those verdicts, and the length of the outage and the loss it shows,
have to be what the one answer says. What a placement is, is worked out here and not by the binary.

Seeds from a million on are of shapes that the others seldom have (`aimed`): a part that two roles share, copies of a ring that
share a zone, a grace that some repairs end within, an order of failures, and a store that stops the one that reads it.

usage: python3 prototype/placement/oracle.py target/release/infracle 0 300   (the seeds)
"""
import sys,re,os,random,itertools,subprocess,tempfile,collections,concurrent.futures as c
B=sys.argv[1]; D=tempfile.mkdtemp(); MOST=400
ZONES={'ZA':'T','ZB':'T','ZC':'T','ZD':'O'}
U={'ms':.001,'s':1,'m':60,'h':3600,'d':86400}
def sec(t):
    if t=='never' or t=='unbounded': return float('inf')
    return sum(float(n)*U[u] for n,u in re.findall(r'([\d.]+)(ms|s|m|h|d)',t)) if re.search(r'\d(ms|s|m|h|d)',t) else float(t or 0)
class M: pass
def make(seed):
    r=random.Random(seed); m=M(); m.r=r; m.parts={}; m.roles={}; m.extra=[]; sla=m.sla=r.random()<.2
    zs=['ZA','ZB']+(['ZC'] if r.random()<.5 else [])+(['ZD'] if r.random()<.25 else []); zs=['ZD'] if r.random()<.08 else zs; m.zones=zs
    dur=lambda: r.choice(['1m','10m','1h','5h'])
    rep=lambda p=.8: f', maxRepair: {dur()}' if r.random()<p else ''
    m.zrep={z:rep() for z in zs}; m.left=r.choice([2,3,3,4,5])
    def place():
        if m.left and r.random()<.7:
            m.left-=1; k=r.random()
            if k<.35: return ('one',['T'])
            if k<.45: return ('one',['T',r.choice(zs)])
            return ('one',r.sample(zs,r.randint(1,min(3,len(zs)))))
        return ('in',[r.choice(zs+['T'])])
    def part(n,ful,extra='',p=None): m.parts[n]=dict(place=p or place(),ful=ful,extra=extra+rep()+(f', sla: 99.9' if sla and r.random()<.2 else ''))
    kinds=['fo','fo','fo','plain','ring','cons','shards','switch']; names=[]
    for i in range(r.choice([1,2,2,3])):
        k=r.choice(kinds); n=f'R{i}'; f=''; ap=r.random()<.55
        req=lambda: r.choice(['','','']+[f', requires: [{w}]' for x in names for w in (x,f'soft({x})',f'soft({x}, 5m)',f'start({x})')])
        if k=='fo':
            q=r.choice(['sync','async','async','none',None]); f=f'mode: "failover", switchover: {r.choice(["30s","5m"])}, needs: 1'
            if q: f+=f', replication: "{q}"'
            if q=='async' and r.random()<.8: f+=', maxLag: 30s'
            if q=='sync' and r.random()<.3: f+=', withoutStandby: "block"'
            cnt=r.choice([2,2,3])
            for j in range(cnt): part(f'P{i}x{j}',f'primary({n})' if j==0 else n,req())
            if q and q!='none' or (q and r.random()<.5):
                if r.random()<.5: m.parts[f'B{i}']=dict(place=place(),ful=None,extra=f', backsUp: [{n}], backupInterval: {r.choice(["20s","6h"])}, retention: 9d'+(f', maxRestore: {dur()}' if r.random()<.7 else '')+rep())
        elif k=='plain':
            cnt=r.choice([1,2,3]); f=f'needs: {r.randint(1,cnt)}, interchangeable: true' if cnt>1 else 'needs: 1'
            if cnt>1 and r.random()<.3: f+=f', degradedBelow: {cnt}'
            for j in range(cnt): part(f'P{i}x{j}',n,req())
        elif k=='switch':
            f='needs: 1, switchover: 2m, interchangeable: true'
            for j in range(2): part(f'P{i}x{j}',n,req())
        elif k=='ring':
            sp=r.random()<.6 and len(zs)>1; cnt=r.choice([3,4]); ap=ap and not sp
            reps=2 if sp else 3; f=f'replicas: {reps}, needs: {r.choice([1,2])}, replication: "sync"'+(', spreadOver: "zone"' if sp else '')
            for j in range(cnt):
                p=None
                if sp: p=('one',r.sample(zs,2)) if m.left and r.random()<.7 else ('in',[zs[j%len(zs)]])
                if p and p[0]=='one': m.left-=1
                part(f'P{i}x{j}',n,req(),p)
        elif k=='cons':
            f='mode: "consensus", needs: 2, replication: "sync"'
            for j in range(3): part(f'P{i}x{j}',n,req())
        else:
            f='mode: "shards"'; ap=False
            for j in range(2): part(f'P{i}x{j}',n,req())
            if names and r.random()<.5: q=r.randrange(len(names)); m.extra[q]=m.extra[q][:-2]+f', fulfils: [{n}] }}'
        if sla and k not in('shards',) and r.random()<.5: f+=', sla: 99.9'+(', slaAcross: "zone"' if r.random()<.7 else '')
        if ap and sum(x['ful'] is not None and n in x['ful'] for x in m.parts.values())>1: f+=', apart: "zone"'; m.roles[n]='apart'
        elif 'spreadOver' in f: m.roles[n]=('spread',reps)
        else: m.roles[n]=None
        m.extra.append(f'const {n}: Role = {{ label: "r", {f} }}'); names.append(n)
    for x in list(m.parts.values()):      # a second role for a component
        if x['ful'] and not x['ful'].startswith('primary') and r.random()<.04: x['ful']+=f', {r.choice(names)}'
    m.app=[r.choice([n,n,n,f'soft({n})',f'soft({n}, 5m)']) for n in names]
    ev=zs+['T']+list(m.parts); pick=lambda: r.sample(zs,r.randint(1,min(2,len(zs)))) if r.random()<.75 else r.sample(ev,r.randint(1,3))
    m.sc=[]
    for i in range(3):
        fs=pick(); ds=[x for x in fs if r.random()<.35]; fs=[x for x in fs if x not in ds]; aft=r.random()<.3
        w=lambda x: f'after({x}, {r.choice(["30s","3m"])})' if aft and r.random()<.6 else x
        o=[f'{k}: [{", ".join(w(x) if k=="fails" else x for x in v)}]' for k,v in(('fails',fs),('destroys',ds)) if v]
        cor=[n for n,t in zip(names,m.extra) if 'replication' in t]
        if cor and r.random()<.15: o.append(f'corrupts: [{r.choice(cor)}], maxDetection: 1h')
        m.sc.append(f'const S{i}: Scenario = {{ label: "s", {", ".join(o)} }}')
    m.rto=r.choice(['20s','3m','30m','6h']); m.rpo=r.choice(['1s','1m','7h'])
    m.ask=[f'{k}(App, S{i})' for i in range(3) for k in('survives','meetsRto','meetsRpo')]+[f'survives(App, S{r.randrange(3)}).fullyUp()',f'tolerates(App, {r.choice([1,1,2])}).over("zone")','tolerates(App, 1)','tolerates(App, 1).over("zone").fullyUp()']
    return m
def aimed(seed):
    r=random.Random(seed); m=M(); m.r=r; m.parts={}; m.roles={}; m.extra=[]; m.sla=False; m.zones=['ZA','ZB','ZC']; k=seed%5
    d=lambda *x: f', maxRepair: {r.choice(x or ("1m","10m","1h"))}'
    m.zrep={z:d() for z in m.zones}; one=lambda n=3: ('one',r.sample(m.zones,n)) if r.random()<.85 else ('in',[r.choice(m.zones)])
    def role(n,f,parts,rule=None):
        m.extra.append(f'const {n}: Role = {{ label: "r", {f}{", apart: " + chr(34) + "zone" + chr(34) if rule=="apart" else ""} }}'); m.roles[n]=rule
        for p,ful,x in parts:
            if p in m.parts: m.parts[p]['ful']+=f', {ful}'
            else: m.parts[p]=dict(place=one(),ful=ful,extra=x)
    fo=lambda q: f'mode: "failover", needs: 1, switchover: {r.choice(["30s","5m"])}'+q
    lag=', replication: "async", maxLag: 30s'; m.app=['R0','R1']; ap=lambda: r.choice(['apart',None])
    after=lambda x: f'after({x}, {r.choice(["30s","3m","20m"])})' if k==3 and r.random()<.7 else x
    if k==0:
        role('R0',fo(r.choice(['',lag])),[('A','primary(R0)',d()),('B','R0',d())],ap()); role('R1',f'needs: {r.choice([1,2])}, interchangeable: true',[(r.choice('AB'),'R1',''),('C','R1',d())])
    elif k==1:
        role('R0','replicas: 2, needs: 1, replication: "sync", spreadOver: "zone"',[(p,'R0',d()) for p in 'ABC'],('spread',2)); m.app=['R0']
    elif k==4:
        role('R0',r.choice(['needs: 1',fo('')]),[('A','primary(R0)',d()),('B','R0',d())][:1 if r.random()<.5 else 2],None)
        if 'failover' not in m.extra[0]: m.parts={'A':dict(place=one(),ful='R0',extra=d())}
        elif 'B' not in m.parts: m.parts['B']=dict(place=one(),ful='R0',extra=d())
        role('R1',fo(lag),[('C','primary(R1)',', requires: [R0]'),('D','R1',r.choice(['',', requires: [R0]']))],ap()); m.app=['R1']
    else:
        role('R0',fo(r.choice(['',lag])),[('A','primary(R0)',d()),('B','R0',d())],ap()); role('R1',r.choice(['needs: 1, interchangeable: true',fo(lag)]),[('C','primary(R1)',d()),('D','R1',d())],ap())
        if 'failover' not in m.extra[1]: m.parts['C']['ful']='R1'
        m.app=[r.choice([n,f'soft({n}, {r.choice(["2m","5m","30m"])})']) for n in('R0','R1')]
    m.sc=[]
    for i in range(3):
        fs=r.sample(['A','B','C'],2) if k==1 and r.random()<.7 else r.sample(m.zones,r.choice([1,2])); ds=[x for x in fs if r.random()<.3]
        o=[f'{w}: [{", ".join(after(x) for x in v)}]' for w,v in(('fails',[x for x in fs if x not in ds]),('destroys',ds)) if v]
        m.sc.append(f'const S{i}: Scenario = {{ label: "s", {", ".join(o)} }}')
    m.rto=r.choice(['20s','3m','30m']); m.rpo=r.choice(['1s','1m','4m'])
    m.ask=[f'{q}(App, S{i})' for i in range(3) for q in('survives','meetsRto','meetsRpo')]+['tolerates(App, 1).over("zone")']
    return m
def text(m,at=None,more=0):
    o=['const T: Region = { label: "t" }']+(['const O: Region = { label: "o" }'] if 'ZD' in m.zones else [])
    o+=[f'const {z}: Zone = {{ label: "{z}", in: {ZONES[z]}{m.zrep[z]} }}' for z in m.zones]+[f'const U{i}: Zone = {{ label: "u", in: T }}' for i in range(more)]
    o+=m.extra
    for n,x in m.parts.items():
        k,v=x['place']; w=at[n] if at and n in at else v[0] if k=='in' else f'oneOf({", ".join(v)})'
        o.append(f'const {n}: Component = {{ label: "c", type: "rdbms", in: {w}{x["extra"]}'+(f', fulfils: [{x["ful"]}]' if x['ful'] else '')+' }')
    o+=m.sc+[f'const App: Service = {{ label: "a", requires: [{", ".join(m.app)}], rto: {m.rto}, rpo: {m.rpo} }}']
    return '\n'.join(o+m.ask)+'\n'
def run(m,f,t):
    open(f,'w').write(t); q=subprocess.run([B,'verify',f]+(['--basis','sla'] if m.sla else []),capture_output=True,text=True); T=q.stdout+q.stderr; os.unlink(f)
    out=[]
    for l in T.splitlines():
        g=re.match(r'(survives|meetsR[tp]o|tolerates)\(App, [^)]*\)\S*: (met|unmet|not decided)(.*)',l)
        if g:
            x=g[3]; s=re.search(r'recovers (?:at|within|no earlier than) ([^ ;)]+(?: \d+\w+)*)',x) or re.search(r'loss (unbounded|[^:;)]+)',x)
            d=re.search(r'down from ([^,]+),',x); out.append((g[2],sec(s[1])-(sec(d[1]) if d else 0) if s else None,x))
    return out if len(out)==len(m.ask) else T
def placements(m):
    op=[n for n,x in m.parts.items() if x['place'][0]=='one']; us=0
    def options(n,used):
        o=[]
        for w in m.parts[n]['place'][1]:
            o+=[z for z in m.zones if ZONES[z]=='T']+[f'U{i}' for i in range(used+1)] if w=='T' else [w]
        return list(dict.fromkeys(o))
    def walk(i,at,used):
        if i==len(op): yield dict(at); return
        for z in options(op[i],used):
            at[op[i]]=z; yield from walk(i+1,at,max(used,int(z[1:])+1) if z[0]=='U' else used)
        at.pop(op[i],None)
    def ok(at):
        for n,rule in m.roles.items():
            if not rule: continue
            zs=[at.get(p,x['place'][1][0]) for p,x in m.parts.items() if x['ful'] and n in re.findall(r'\w+',x['ful'])]
            if rule=='apart' and len(set(zs))==1 and zs[0]!='T': return False
            if rule!='apart' and len(set(zs))<rule[1]: return False
        return True
    return op,(a for a in walk(0,{},0) if ok(a))
def one(seed):
    m=(make if seed<10**6 else aimed)(seed); op,all_=placements(m)
    if not op: return 'nothing open',[],0
    f=f'{D}/{seed}.infra'; all_=list(itertools.islice(all_,MOST+1))
    if len(all_)>MOST: return 'many',[],0
    got=run(m,f,text(m))
    if not all_:
        if isinstance(got,str) and re.search('ApartBroken|RoleUnderfilled',got): return 'impossible',[],0
        return 'impossible',[(seed,'no placement and no error',str(got)[:300])],0
    each=[run(m,f,text(m,a,len(op))) for a in all_]
    bad=[e for e in each if isinstance(e,str)]
    if isinstance(got,str) or bad:
        if isinstance(got,str) and bad: return 'rejected',[],0
        if isinstance(got,str) and re.search('SpreadUnplaced.*`oneOf`',got): return 'a region in a spread',[],0
        return 'rejected',[(seed,'one rejects',(got if isinstance(got,str) else 'the open one passes: '+bad[0])[:900])],0
    out=[]; n=collections.Counter()
    for i,a in enumerate(m.ask):
        vs=[e[i] for e in each]; k={v[0] for v in vs}; want=k.pop() if len(k)==1 else 'not decided'; g=got[i]
        n[f'{a.split("(")[0]} {want}']+=1
        if 'TooMany' in g[2]: n['too many']+=1; continue
        if g[0]!=want: out.append((seed,a,f'got {g[0]}{g[2]}; want {want} of {collections.Counter(v[0] for v in vs)}'))
        elif want!='not decided' and g[1] is not None:
            t=[v[1] for v in vs if v[1] is not None]; e=max(t) if want=='met' else min(t)
            if abs(e-g[1])>1e-6: out.append((seed,a,f'shows {g[1]} s, want {e}: {g[2]}'))
    return 'asked',out,(n,len(each))
if __name__=='__main__':
    lo,hi=int(sys.argv[2]),int(sys.argv[3]); tot=collections.Counter(); what=collections.Counter(); runs=0; fails=[]
    with c.ThreadPoolExecutor(8) as x:
        for w,o,n in x.map(one,range(lo,hi)):
            what[w]+=1; fails+=o
            if n: tot+=n[0]; runs+=n[1]
    for f in fails[:12]: print(*f)
    print(dict(what),'placements',runs); print(dict(sorted(tot.items()))); print('failures',len(fails)); sys.exit(bool(fails))
