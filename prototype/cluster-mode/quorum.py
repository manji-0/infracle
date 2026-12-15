# Mean-over-users availability of a cluster-mode group under three readings of the
# primary-quorum rule, by enumeration of independent events (no region).
import itertools
def u(mtbf,mttr): return mttr/(mtbf+mttr)
UZ=u(8760,4); UN=u(2000,1)
def run(shards, zones):
    # shards: list of (primary_zone, [replica_zones])
    nodes=[]
    for i,(p,rs) in enumerate(shards):
        nodes.append((i,True,p))
        for r in rs: nodes.append((i,False,r))
    ev=[('z',z) for z in zones]+[('n',k) for k in range(len(nodes))]
    n=len(shards); maj=n//2+1
    res={'none':0,'shards':0,'primaries':0}; every={'none':0,'shards':0,'primaries':0}
    for bits in itertools.product([0,1],repeat=len(ev)):
        pr=1.0; down=set()
        for b,(k,x) in zip(bits,ev):
            q=UZ if k=='z' else UN
            pr*= q if b else 1-q
            if b: down.add((k,x))
        up=[('n',k) not in down and ('z',nodes[k][2]) not in down for k in range(len(nodes))]
        prim=[any(up[k] for k in range(len(nodes)) if nodes[k][0]==i and nodes[k][1]) for i in range(n)]
        any_=[any(up[k] for k in range(len(nodes)) if nodes[k][0]==i) for i in range(n)]
        alive={'none':any_,'shards':any_}
        # primaries: a replica is promoted only if a majority of shards still have their primary
        k=sum(prim); alive['primaries']=[prim[i] or (any_[i] and k>=maj) for i in range(n)]
        for m in res:
            a=alive[m]; gate = True if m=='none' else sum(a)>=maj
            served=[a[i] and gate for i in range(n)]
            res[m]+=pr*sum(served)/n; every[m]+=pr*all(served)
    return res,every
for name,sh,zs in [
  ('2 shards, primaries split a/b', [('a',['b']),('b',['a'])], 'ab'),
  ('3 shards, every primary in a', [('a',['b']),('a',['c']),('a',['b'])], 'abc'),
  ('3 shards, primaries spread', [('a',['b']),('b',['c']),('c',['a'])], 'abc')]:
    r,e=run(sh,zs)
    print(name)
    for m in r: print(f'  {m:10s} mean {100*r[m]:.7f}%  everyone {100*e[m]:.7f}%  downtime {(1-r[m])*525960:.1f} min/y')
