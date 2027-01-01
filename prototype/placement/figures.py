"""The figures of `oneOf` and `apart` against every placement written out (docs/unknown-placement.md, Figures).

Takes the random models of `oracle.py`, gives them figures, prices and a flow through a hop, and asks for `verify` and `cost` once with
the `oneOf` and once for each placement. The zones that the model does not declare are added without a figure. Every figure has to be the
lowest and the highest of those of the placements, every verdict the one they all give, and every cut set one that stops the service in
all of them or in some. The cut sets are put together here from those of each placement, and not by a diagram.

usage: python3 prototype/placement/figures.py target/release/infracle 0 300   (the seeds)
"""
import sys,re,os,random,itertools,subprocess,collections,concurrent.futures as c
import oracle as O
B=O.B; MOST=int(os.environ.get('MOST',60)); NUM=r'(-?\d+\.\d+)(?: to (-?\d+\.\d+))?'.replace(' to ','%? to ')
def model(seed):
    m=(O.make if seed<10**6 else O.aimed)(seed); r=random.Random(f'f{seed}'); m.fig={}; m.sla=m.sla
    for z in m.zones+['T','O']: m.fig[z]=f', mtbf: {r.choice([900,2000,5000,9000])}h, mttr: {r.choice([2,4,9])}h'
    if r.random()<.05: m.fig[r.choice(m.zones)]=''
    if r.random()<.35:
        w=('one',['T'] if r.random()<.3 else r.sample(m.zones,min(len(m.zones),2))); m.parts['Hop']=dict(place=w,ful=None,extra=', attaches: [Near, Far]')
        m.extra+=['const Near: Network = { label: "n", routes: { Far: [Hop] } }','const Far: Network = { label: "f", routes: { Near: [Hop] } }','const Way: Flow = { label: "w", from: Near, to: Far }']
        if r.random()<.6: m.app.append('Way')
    for n in m.parts:
        x=r.random(); m.fig[n]=f', mtbf: {r.choice([700,3000,8000])}h, mttr: {r.choice([1,3,12])}h'+(f', estimate: 99.{r.choice([5,7,95])}' if x<.15 else '') if x<.97 else ', estimate: 99.9'
        m.fig[n]+=f', monthlyCost: {r.choice([5,20])}'
    m.two=r.sample(m.app,r.randint(1,len(m.app))); m.want=[(r.choice([99.95,99.9,99.5,99,97]),r.choice([1,3,8,20])) for _ in 'ab']; m.ask=[]
    return m
def text(m,at=None,more=0):
    t=O.text(m,at,more)
    t=re.sub(r'^(const (\w+): (?:Region|Zone|Component) = \{ .*) \}$',lambda g:f'{g[1]}{m.fig.get(g[2],"")} }}',t,flags=re.M)
    t=re.sub(r', maxRepair: \w+','',t); t=re.sub(r'^const (S\d): Scenario.*\n','',t,flags=re.M)
    sv=lambda n,q,w:f'const {n}: Service = {{ label: "a", requires: [{", ".join(q)}], slo: {w[0]}, maxOutages: {w[1]}, downtimeCost: 100 }}'
    return re.sub(r'^const App: Service.*$',sv('App',m.app,m.want[0])+'\n'+sv('Two',m.two,m.want[1]),t,flags=re.M)
LINES={'avail':'availability (exact):','term':'switchover term:','with':'avail. with switchover:','full':'fully up:','every':'everyone served:','rates':'avail. (mtbf/mttr):'}
def val(s):
    g=re.match(r'\s*'+NUM,s)
    return ('nd',s) if 'not decided' in s else (float(g[1]),float(g[2] or g[1]))
def parse(m,T):
    """{(service, what): value}; a value is (low, high), ('nd', why), a word, or a dict"""
    o={}; s=None; head=None
    for l in T.splitlines():
        if g:=re.match(r'(service|flow) (\w+)',l): s=g[2]; continue
        if l.startswith('blast'): s='blast'; continue
        if l in('flows','links'): s=l; continue
        if s in('flows','links') and (g:=re.match(r'  (\w+)\s+\w+\s+(.*)',l)): o[g[1],'avail']=val(g[2]); continue
        if s=='blast':
            if g:=re.match(r'  (\w+): down (.*); degraded (.*)$',l):
                head=g[1]
                for lv,w in(('down',g[2]),('degraded',g[3])):
                    for x in re.findall(r'(\w+)(?: \(([^)]*)\))?',w if w!='-' else ''): o[x[0],'blast',head]=(lv,lv,x[1])
            elif g:=re.match(r'    (\w+): (\w+)(?: \(([^)]*)\))? in the worst placement, (\w+)',l): o[g[1],'blast',head]=(g[2],g[4],g[3] or '')
            elif g:=re.match(r'    (\w+): (not decided.*)',l): o[g[1],'blast',head]=('nd',g[2])
            continue
        for k,w in LINES.items():
            if l.startswith('  '+w): o[s,k]=val(l[2+len(w):])
        if g:=re.match(r'  slo [^:]*: (met|unmet|not decided)(.*)',l):
            o[s,'slo']=(g[1],g[2]); d=re.search('expected downtime '+NUM,l); o[s,'down']=val(d[0][18:]) if d else ('nd',g[2])
        if g:=re.match(r'  outage objective [^:]*:\s+(met|unmet|not decided)(.*)',l): o[s,'objective']=(g[1],g[2])
        if l.startswith('  outages:'):
            if 'not decided' in l: o[s,'outages']=('nd',l); continue
            q=re.search(rf'outages:\s+{NUM} per year(?:, mean {NUM} min)?  \(structure {NUM}/y(?: x {NUM} min)?; switchover {NUM}/y(?: x {NUM} min)?\)',l).groups()
            o[s,'outages']={i:(float(a),float(b or a)) for i,(a,b) in enumerate(zip(q[::2],q[1::2])) if a}
        if l.startswith('  minimal cut sets'): head='sure'; o[s,'sure']=('nd',l) if 'not decided' in l else {}; continue
        if l.startswith('  more, by where'): head='possible'; o[s,'possible']={}; continue
        if g:=re.match(r'    \{(.*)\}(?:  \((.*) of users\))?$',l): o[s,head][frozenset(g[1].split(', '))]=g[2] or ''
        if l.startswith('  importance'): o[s,'worth']=('nd',l) if 'not decided' in l else {}; continue
        if g:=re.match(rf'    (\w+)\s+I\(e\)\s+{NUM}%\s+gain\s+{NUM}%\s+switchover share\s+(.*)',l): o[s,'worth'][g[1]]=((float(g[2]),float(g[3] or g[2])),(float(g[4]),float(g[5] or g[4])),val(g[6]))
        elif (g:=re.match(r'    (\w+)\s+(not decided.*)',l)) and isinstance(o.get((s,'worth')),dict): o[s,'worth'][g[1]]=('nd',g[2])
        if g:=re.match(rf'  (?:downtime )?(\w+):\s+(.*)',l):
            if 'downtime' in l or g[1]=='total': o[g[1],'cost']=val(g[2]); u=re.search('unavailability '+NUM,l); o[g[1],'unav']=val(u[0][15:]) if u else ('nd',l)
    return o
def run(m,f,t):
    open(f,'w').write(t); T=''
    for k in('verify','cost'):
        q=subprocess.run([B,k,f]+(['--basis','sla'] if m.sla else []),capture_output=True,text=True); T+=q.stdout+q.stderr
        if 'error[' in T or 'panicked' in T: break
    os.unlink(f); return T if 'error[' in T or 'panicked' in T else parse(m,T)
U=re.compile(r'\bU\d+\b'); nd=lambda v:isinstance(v,tuple) and v[0] in('nd','not decided')
out=lambda v:nd(v) and bool(U.search(v[1])) and not 'Vacuous' in v[1]
def rng(vs):
    "what a figure is over the placements"
    if any(nd(v) and not out(v) for v in vs): return 'nd'
    vs=[v for v in vs if not nd(v)]
    return (min(v[0] for v in vs),max(v[1] for v in vs)) if vs else 'nd'
def same(a,b): return (a=='nd' and nd(b)) or (not nd(b) and a!='nd' and a==b)
def one(seed):
    m=model(seed); op,all_=O.placements(m)
    if not op: return 'nothing open',[],0
    f=f'{O.D}/f{seed}.infra'; all_=list(itertools.islice(all_,MOST+1))
    if len(all_)>MOST or not all_: return 'many or none',[],0
    got=run(m,f,text(m)); each=[run(m,f,text(m,a,len(op))) for a in all_]; bad=[e for e in each if isinstance(e,str)]
    if isinstance(got,str) or bad:
        ok=isinstance(got,str) and 'panicked' not in got and (bad or 'SpreadUnplaced' in got)
        return 'rejected',([] if ok else [(seed,'one rejects',(got if isinstance(got,str) else bad[0])[:600])]),0
    o=[]; n=collections.Counter(); fail=lambda k,g,w: o.append((seed,k,f'got {g}; want {w}'))
    for k in {k for e in [got]+each for k in e}:
        g=got.get(k); vs=[e.get(k) for e in each]
        if k[1] in('avail','term','with','full','every','down','cost','unav'):
            w=rng(vs); n[f'{k[1]} {"nd" if w=="nd" else "one" if w[0]==w[1] else "range"}']+=1
            if not same(w,g): fail(k,g,w)
        elif k[1]=='rates':
            if nd(got[k[0],'outages']): continue
            vs=[v or e[k[0],'avail'] for v,e in zip(vs,each) if not nd(e[k[0],'outages'])]; w=rng(vs); n['rates']+=1
            if not same(w,g): fail(k,g,w)
        elif k[1] in('slo','objective'):
            ks={v[0] for v in vs if not out(v)}; split=len(ks)>1; w=ks.pop() if len(ks)==1 and not any(out(v) for v in vs) else 'not decided'; n[f'{k[1]} {w}']+=1
            if g[0]!=w: fail(k,g,w)
            if split and not any(nd(v) and not out(v) for v in vs) and 'PlacementsDisagree' not in g[1]: fail(k,g,'a disagreement')
        elif k[1]=='outages':
            if any(nd(v) and not out(v) for v in vs) or all(nd(v) for v in vs): w='nd'
            else: vs=[v for v in vs if not nd(v)]; w={i:(min(v[i][0] for v in vs if i in v),max(v[i][1] for v in vs if i in v)) for i in range(6) if any(i in v for v in vs)}
            n['outages '+('nd' if w=='nd' else 'some')]+=1
            if not same(w,g): fail(k,g,w)
        elif k[1]=='sure':
            if nd(g) or any(nd(v) for v in vs):
                if not (nd(g) and any(nd(v) for v in vs)): fail(k,g,vs)
                continue
            ev=sorted({x for v in vs for s in v for x in s if not U.match(x)}); sure=[]; some=[]
            for z in range(4):
                for s in map(frozenset,itertools.combinations(ev,z)):
                    hit=[any(x<=s for x in v) for v in vs]
                    if all(hit) and not any(x<=s for x in sure): sure.append(s)
                    if any(hit) and not any(x<=s for x in some): some.append(s)
            some=[x for x in some if x not in sure]; n['sure cuts']+=len(sure); n['possible cuts']+=len(some)
            if set(g)!=set(sure): fail(k,sorted(map(sorted,g)),sorted(map(sorted,sure)))
            if set(got.get((k[0],'possible'),{}))!=set(some): fail((k[0],'possible'),sorted(map(sorted,got.get((k[0],'possible'),{}))),sorted(map(sorted,some)))
        elif k[1]=='worth':
            if any(nd(v) and not out(v) for v in vs) or all(nd(v) for v in vs):
                if not nd(g): fail(k,g,'nd')
                continue
            vs=[v for v in vs if not nd(v)]
            if nd(g): fail(k,g,'rows'); continue
            ev={e for v in vs for e in v if not U.match(e)}; z=(0.,0.)
            if set(g)!=ev: fail(k,set(g),ev); continue
            for e in ev:
                rs=[v.get(e,(z,z,z)) for v in vs]; n['worths']+=1
                if any(nd(r) for r in rs):
                    if not nd(g[e]): fail(k+(e,),g[e],'nd')
                    continue
                w=[rng([r[i] for r in rs]) for i in range(3)]
                if nd(g[e]) or not all(same(a,b) for a,b in zip(w,g[e])): fail(k+(e,),g[e],w)
        elif k[1]=='blast' and not U.match(k[2]):
            g=g or ('up','up',''); vs=[v or ('up','up','') for v in vs]; L=['down','degraded','up']
            if any(nd(v) for v in vs): w='nd'
            else: w=(min((v[0] for v in vs),key=L.index),max((v[0] for v in vs),key=L.index))
            n['blast '+('nd' if w=='nd' else 'one' if w[0]==w[1] else 'range')]+=1
            if not(nd(g) if w=='nd' else g[:2]==w): fail(k,g,w)
            elif w!='nd' and w[0]=='down':
                sh=lambda v:0. if v[0]!='down' else float(v[2].split('%')[0]) if v[2] else 100.
                a=[sh(v) for v in vs]; q=[float(x) for x in re.findall(r'([\d.]+)%',g[2])] or [100.]
                if any(0<x<100 for x in a) and (min(a),max(a))!=(q[0],q[-1]): fail(k,g,(min(a),max(a),'of users'))
    return 'asked',o,(n,len(each))
if __name__=='__main__':
    lo,hi=int(sys.argv[2]),int(sys.argv[3]); tot=collections.Counter(); what=collections.Counter(); runs=0; fails=[]
    with c.ThreadPoolExecutor(8) as x:
        for w,o,n in x.map(one,range(lo,hi)):
            what[w]+=1; fails+=o
            if n: tot+=n[0]; runs+=n[1]
    for f in fails[:12]: print(*f)
    print(dict(what),'placements',runs); print(dict(sorted(tot.items()))); print('failures',len(fails),'in',len({f[0] for f in fails}),'models'); sys.exit(bool(fails))
