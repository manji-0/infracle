"""Random stores whose true zones are known, and a state that holds only some of them (docs/unknown-placement.md)."""
import itertools,os,random,json,re,subprocess
Z='acd'
SETS=[''.join(s) for k in(1,2) for s in itertools.combinations(Z,k)]
def res(t,n,x): return {"address":f"{t}.{n}","mode":"managed","type":t,"name":n,"provider_name":"registry.terraform.io/hashicorp/"+t.split('_')[0].replace('aws','aws'),"values":x}
KINDS=['sql','sql1','redis','redis1','flat','single','nofail','shards']
ALLOYDB=['alloy','alloy1','pool','pool1']
def gen(seed,pz=.35,kinds=KINDS):
    # `pz` is the chance that the state holds a zone
    r=random.Random(seed); kind=r.choice(kinds); aws=kind in('flat','single','nofail','shards')
    R='ap-northeast-1' if aws else 'asia-northeast1'; zn=(lambda z:R+z) if aws else (lambda z:R+'-'+z)
    rs=[]
    hide=lambda z: zn(z) if r.random()<pz else None
    multi=None; whole=False
    if aws:
        G=r.sample(Z,r.randint(2,3)); held=[z for z in G if r.random()<.8]; whole=len(held)==len(G)
        rs+=[res("aws_subnet",z,{"id":"subnet-"+z,"vpc_id":"vpc-9","availability_zone":zn(z),"region":R}) for z in held]
        rs.append(res("aws_elasticache_subnet_group","g",{"id":"g","name":"g","subnet_ids":["subnet-"+z for z in G],"region":R}))
        multi=r.random()<.5
        def place(n,apart):
            while True:
                t=[r.choice(G) for _ in range(n)]
                if not apart or len(set(t))>1: return t
        v={"id":"c","replication_group_id":"c","region":R,"subnet_group_name":"g","security_group_ids":["sg-1"],"engine":"redis"}
        if kind=='shards':
            k=3; n=r.choice([1,2,3]); multi=multi and n>1
            true=[place(n,multi) for _ in range(k)]; v|={"num_node_groups":k,"replicas_per_node_group":n-1,"automatic_failover_enabled":True,"multi_az_enabled":multi}
            shown=[[hide(z) for z in t] for t in true]
            if r.random()<.8: v["node_group_configuration"]=[{"node_group_id":f"000{i+1}","primary_availability_zone":s[0],"replica_availability_zones":[x or "" for x in s[1:]],"replica_count":n-1,"slots":["0-5461","5462-10922","10923-16383"][i]} for i,s in enumerate(shown)]
            else: shown=[[None]*n for _ in true]
        else:
            n=1 if kind=='single' else r.choice([2,3]); fo=kind=='flat'; multi=multi and fo
            true=[place(n,multi)]; shown=[[hide(z) for z in true[0]]]
            v|={"num_cache_clusters":n,"num_node_groups":1,"replicas_per_node_group":n-1,"automatic_failover_enabled":fo,"multi_az_enabled":multi,"node_group_configuration":[{"node_group_id":"0001","primary_availability_zone":shown[0][0],"replica_availability_zones":[x or "" for x in shown[0][1:]],"replica_count":n-1}]}
            if kind=='nofail': # the primary may be any
                i=r.randrange(n); true=[[true[0][i]]]
        rs.append(res("aws_elasticache_replication_group","c",v)); name='ElasticacheReplicationGroupC'
    else:
        for z in Z:
            if r.random()<.75: rs.append(res("google_compute_disk",z,{"id":z,"name":z,"zone":zn(z)}))
        t=r.sample(Z,2); multi=True
        if kind=='sql': true=[t]; shown=[[hide(t[0]),hide(t[1])]]
        elif kind=='sql1': true=[t[:1]]; shown=[[None]]
        elif kind=='redis': true=[t]; shown=[[hide(t[0]),hide(t[1])]]
        else: true=[t[:1]]; shown=[[None]]
        if kind in ALLOYDB:
            # the nodes of a pool are in two zones or more, and the state has their number alone
            n=r.randint(2,9) if kind=='pool' else 2 if kind=='alloy' else 1
            while True:
                t=[r.choice(Z) for _ in range(n)]
                if n==1 or len(set(t))>1: break
            true=[t]; asked=hide(t[0]) if kind=='alloy1' else None; shown=[[asked]+[None]*(min(n,2)-1)]
            C=f"projects/p/locations/{R}/clusters/c"; pool='pool' in kind
            rs.append(res("google_alloydb_cluster","c",{"id":C,"name":C,"location":R,"project":"p","network_config":[{"network":"projects/p/global/networks/n"}]}))
            # the zone that a redundant instance was asked for says nothing of where it is
            zone=asked or (zn(r.choice(Z)) if kind=='alloy' and r.random()<.5 else None)
            rs.append(res("google_alloydb_instance","c",{"id":C+"/instances/c","name":C+"/instances/c","cluster":C,"instance_type":"READ_POOL" if pool else "PRIMARY","availability_type":None if pool else "REGIONAL" if kind=='alloy' else "ZONAL","gce_zone":zone,"read_pool_config":[{"node_count":n}] if pool else []})); name='AlloydbInstanceC'
        elif 'sql' in kind:
            lp=[{"zone":shown[0][0] or "","secondary_zone":(shown[0]+[None])[1] or ""}] if r.random()<.5 or any(shown[0]) else []
            rs.append(res("google_sql_database_instance","c",{"id":"c","name":"c","region":R,"database_version":"MYSQL_8_0","settings":[{"availability_type":"REGIONAL" if kind=='sql' else "ZONAL","edition":"ENTERPRISE","location_preference":lp,"ip_configuration":[{"ipv4_enabled":True}]}]})); name='SqlDatabaseInstanceC'
        else:
            rs.append(res("google_redis_instance","c",{"id":"c","name":"c","region":R,"tier":"STANDARD_HA" if kind=='redis' else "BASIC","location_id":shown[0][0],"alternative_location_id":(shown[0]+[None])[1]})); name='RedisInstanceC'
    r.shuffle(rs)
    text=json.dumps(rs); named={z for z in Z if '"'+zn(z)+'"' in text}
    return kind,multi,whole,R,zn,rs,true,shown,named,name
