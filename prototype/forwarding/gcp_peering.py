"""P82 to P85 oracle: VPC Network Peering of Google Cloud, and what is in a network that the state does not hold
(docs/terraform.md, Peerings of Google Cloud; What a state only names).

It makes random states of four VPC networks with peerings that both networks or only one of them has set up, ranges that
are private or privately used public ones, a Cloud SQL, a Memorystore and an AlloyDB instance with a private address, an internal load
balancer, a job behind a connector with a range of its own, an instance, and a group of machines of which the state names
no subnetwork. It finds from the rules of Google Cloud who gets where, and
compares that with what an attacker and a flow get to by the import. It shares no code with the
import. With CUT, one resource of that kind is missing from the state that the import reads, and the truth is still the
whole one.

Run: python3 prototype/forwarding/gcp_peering.py BINARY COUNT SEED [network|subnetwork|peering|connector|cluster]
"""

import json,random,subprocess,sys,os,re,collections,tempfile,concurrent.futures as cf
S=tempfile.mkdtemp(); R='asia-northeast1'; API='https://www.googleapis.com/compute/v1/'
NETS='abcd'
def res(a,v):
    t,n=a.split('.',1); return {"address":a,"mode":"managed","type":t,"name":n,"provider_name":"registry.terraform.io/hashicorp/google","values":v}
def net_id(n): return f"projects/{'p' if n!='c' else 'q'}/global/networks/{'default' if n in 'bc' else n}"
def world(r):
    w={'sub':{},'peer':{},'sql':{n for n in NETS if r.random()<.5},'job':{n for n in NETS if r.random()<.3},'group':{n for n in NETS if r.random()<.3}}
    for i,n in enumerate(NETS):
        for k in range(r.choice([1,2])): w['sub'][f'{n}{k}']=(f'10.{i}.{k}.0/24' if r.random()<.7 else f'{20+i}.0.{k}.0/24')
    for i,x in enumerate(NETS):
        for y in NETS[i+1:]:
            if r.random()<.5: continue
            ends={o:{'imp':r.choice([None,False,True,True]),'exp':r.choice([None,True,True,False]),'state':'INACTIVE'} for o in r.choice([x+y,x+y,x+y,x,y])}
            if len(ends)==2:
                for e in ends.values(): e['state']=r.choice(['ACTIVE','INACTIVE','ACTIVE'])
            w['peer'][x+y]=ends
    w['vm']={s for s in w['sub'] if r.random()<.4}
    w['redis']={n for n in NETS if r.random()<.3}; w['lb']={s for s in w['sub'] if r.random()<.3}
    # Its network is that of its cluster, or that of each endpoint of Private Service Connect.
    w['alloy']={n:r.choice(['peering','made','rule']) for n in NETS if r.random()<.4}
    return w
def state(w,r):
    o=[res('google_compute_network.'+n,{"id":net_id(n),"self_link":API+net_id(n),"name":net_id(n).split('/')[-1],"project":net_id(n).split('/')[1],"auto_create_subnetworks":False,"delete_default_routes_on_create":r.random()<.5}) for n in NETS]
    for s,c in w['sub'].items():
        i=f"projects/p/regions/{R}/subnetworks/{s}"; o.append(res('google_compute_subnetwork.'+s,{"id":i,"self_link":API+i,"name":s,"project":"p","region":R,"ip_cidr_range":c,"network":API+net_id(s[0])}))
    for p,ends in w['peer'].items():
        for n,e in ends.items():
            m=p.replace(n,''); link=lambda x: r.choice([API,''])+net_id(x)
            o.append(res('google_compute_network_peering.'+n+m,{"id":f"{n}/{n}{m}","name":n+m,"network":link(n),"peer_network":link(m),"state":e['state'],"import_subnet_routes_with_public_ip":e['imp'],"export_subnet_routes_with_public_ip":e['exp'],"import_custom_routes":False,"export_custom_routes":False}))
    for n in w['sql']: o.append(res('google_sql_database_instance.'+n,{"id":"sql"+n,"name":"sql"+n,"project":"p","region":R,"settings":[{"tier":"t","availability_type":"ZONAL","location_preference":[{"zone":R+"-a"}],"ip_configuration":[{"ipv4_enabled":False,"private_network":net_id(n)}]}]}))
    for n in w['job']:
        i=f"projects/p/locations/{R}/connectors/{n}"
        o+=[res('google_vpc_access_connector.'+n,{"id":i,"self_link":i,"name":n,"project":"p","region":R,"network":net_id(n),"ip_cidr_range":"10.99.0.0/28","subnet":[]}),
            res('google_cloud_run_v2_job.'+n,{"id":f"projects/p/locations/{R}/jobs/{n}","name":n,"project":"p","location":R,"template":[{"template":[{"service_account":"x@p.iam.gserviceaccount.com","vpc_access":[{"connector":i,"egress":"ALL_TRAFFIC","network_interfaces":[]}]}]}]})]
    for n in sorted(w['redis']): o.append(res('google_redis_instance.'+n,{"id":f"projects/p/locations/{R}/instances/{n}","name":n,"project":"p","region":R,"tier":"BASIC","location_id":R+"-a","current_location_id":R+"-a","authorized_network":net_id(n)}))
    for n,how in sorted(w['alloy'].items()):
        c=f"projects/p/locations/{R}/clusters/{n}"; sa=f"projects/t/regions/{R}/serviceAttachments/{n}"; i=f"projects/p/regions/{R}/forwardingRules/ep{n}"
        o+=[res('google_alloydb_cluster.'+n,{"id":c,"name":c,"project":"p","location":R,"network_config":[{"network":net_id(n)}] if how=='peering' else [],"psc_config":[{"psc_enabled":how!='peering'}]}),
            res('google_alloydb_instance.'+n,{"id":c+"/instances/i","name":c+"/instances/i","cluster":c,"instance_type":"PRIMARY","availability_type":"ZONAL","gce_zone":R+"-a","psc_instance_config":[{"service_attachment_link":API+sa,"psc_auto_connections":[{"consumer_project":"p","consumer_network":net_id(n)}] if how=='made' else []}] if how!='peering' else []})]
        if how=='rule': o.append(res('google_compute_forwarding_rule.ep'+n,{"id":i,"self_link":API+i,"name":"ep"+n,"project":"p","region":R,"load_balancing_scheme":"","target":API+sa,"network":API+net_id(n)}))
    for s in sorted(w['lb']):
        i=f"projects/p/regions/{R}/forwardingRules/{s}"; o.append(res('google_compute_forwarding_rule.'+s,{"id":i,"self_link":API+i,"name":s,"project":"p","region":R,"load_balancing_scheme":"INTERNAL","network":API+net_id(s[0]),"subnetwork":f"{API}projects/p/regions/{R}/subnetworks/{s}"}))
    for s in sorted(w['vm']):
        i=f"projects/p/zones/{R}-a/instances/{s}"; o.append(res('google_compute_instance.'+s,{"id":i,"self_link":API+i,"name":s,"project":"p","zone":R+"-a","machine_type":"e2-small","tags":[],"network_interface":[{"network":API+net_id(s[0]),"subnetwork":f"{API}projects/p/regions/{R}/subnetworks/{s}","access_config":[]}]}))
    for n in w['group']:
        t=f"projects/p/global/instanceTemplates/{n}"; g=f"projects/p/zones/{R}-a/instanceGroupManagers/{n}"
        o+=[res('google_compute_instance_template.'+n,{"id":t,"self_link":API+t,"name":n,"project":"p","tags":[],"service_account":[{"email":"x@p.iam.gserviceaccount.com","scopes":[]}],"network_interface":[{"network":API+net_id(n),"subnetwork":None,"access_config":[],"ipv6_access_config":[]}]}),
            res('google_compute_instance_group_manager.'+n,{"id":g,"self_link":API+g,"name":n,"project":"p","zone":R+"-a","version":[{"instance_template":API+t,"name":None,"target_size":[]}]})]
    return o
def exchanged(w,frm,to,cidr):
    'Whether the network `to` hands the route of a subnetwork with this range to the network `frm`.'
    ends=w['peer'].get(''.join(sorted(frm+to)))
    if not ends or len(ends)<2: return False
    return cidr.startswith('10.') or (ends[to]['exp'] is not False and ends[frm]['imp'] is True)
def truth(w,frm,dst):
    'From a subnetwork or a connector of the network `frm`. A target is a subnetwork, or the database or a machine of a network.'
    kind,n=dst
    if kind in('sub','vm','lb'): return n[0]==frm or exchanged(w,frm,n[0],w['sub'][n])
    if n==frm: return True
    return kind=='group' and any(exchanged(w,frm,n,c) for s,c in w['sub'].items() if s[0]==n)
CUT=sys.argv[4] if len(sys.argv)>4 else ''
TYPE={'cluster':'google_alloydb_cluster','network':'google_compute_network','subnetwork':'google_compute_subnetwork','peering':'google_compute_network_peering','connector':'google_vpc_access_connector'}
def look(b,d,w,r):
    os.makedirs(d,exist_ok=True); o=state(w,r)
    if CUT:
        may=[x['address'] for x in o if x['type']==TYPE[CUT]]; gone=r.choice(may) if may else None; o=[x for x in o if x['address']!=gone]
    st=d+'/state.json'; json.dump({"format_version":"1.0","terraform_version":"1.9.0","values":{"root_module":{"resources":o}}},open(st,'w'))
    sh=lambda *a:(lambda x:x.stdout+x.stderr)(subprocess.run([b,*a],capture_output=True,text=True,timeout=60))
    g=subprocess.run([b,'import','terraform',st],capture_output=True,text=True); assert g.returncode==0,g.stderr
    g=g.stdout; open(d+'/g.infra','w').write(g); has=lambda n: re.search(rf'^const {n}:',g,re.M)
    dst={'T'+s:('sub',s) for s in w['sub'] if has('Subnetwork'+s.upper())}
    T=''.join(f'const T{s}: Component = {{ label: "t{s}", type: "vm", scope: "global", attaches: [Subnetwork{s.upper()}] }}\n' for s in w['sub'] if 'T'+s in dst)
    dst|={'SqlDatabaseInstance'+n.upper():('sql',n) for n in w['sql'] if has('SqlDatabaseInstance'+n.upper())}
    dst|={'InstanceGroupManager'+n.upper():('group',n) for n in w['group'] if has('InstanceGroupManager'+n.upper())}
    dst|={'Instance'+s.upper():('vm',s) for s in w['vm'] if has('Instance'+s.upper())}
    dst|={'ForwardingRule'+s.upper():('lb',s) for s in w['lb'] if has('ForwardingRule'+s.upper())}
    dst|={f'RedisInstance{n.upper()}Primary':('redis',n) for n in w['redis'] if has(f'RedisInstance{n.upper()}Primary')}
    dst|={f'AlloydbInstance{n.upper()}Primary':('alloy',n) for n in w['alloy'] if has(f'AlloydbInstance{n.upper()}Primary')}
    src={'Subnetwork'+s.upper():s[0] for s in w['sub'] if has('Subnetwork'+s.upper())}
    # What is in the range of a connector is in the network itself.
    src|={'Network'+n.upper():n for n in w['job'] if has('Network'+n.upper())}
    # Nobody has to guess what guards the machines: this is about the ways.
    opened='const Open: Firewall = { label: "o", allowsAll: true }\n'+''.join(f'override {n} {{ guardedBy: [Open] }}\n' for n,(k,_) in dst.items() if k in('group','vm'))
    open(d+'/c.infra','w').write('extends "./g.infra"\n'+T+opened+''.join(f'resistsCompromise({n}, 0).from({s})\n' for n in dst for s in src))
    # A target that is on no network for sure stops the check of the other flows, so each but the subnetworks is asked alone.
    asks=[[n for n,(k,_) in dst.items() if k=='sub']]+[[n] for n,(k,_) in dst.items() if k!='sub']; f=''; off=set()
    for ns in asks:
        open(d+'/f.infra','w').write('extends "./g.infra"\n'+T+''.join(f'const F{s}Z{n}: Flow = {{ label: "f", from: {s}, to: {n} }}\n' for n in ns for s in src))
        said=sh('check',d+'/f.infra'); f+=said
        if 'error[NotAttached]' in said: off|={(s,n) for n in ns for s in src}
    c=sh('compromise',d+'/c.infra'); own=sh('check',d+'/g.infra'); dr=sh('drift',d+'/g.infra',st)
    got={(s,n):z for n,s,z in re.findall(r'^resistsCompromise\((\w+), 0\) from (\w+): (\w+)',c,re.M)}
    dead=set(re.findall(r'error\[Unreachable\][^\n]*?`F(\w+?)Z(\w+)`',f))|off
    wrong=set(re.findall(r'error\[(\w+)\]',f))-{'Unreachable','NotAttached'}|{'own '+e for e in re.findall(r'error\[(\w+)\]',own)}
    return dst,src,got,dead,wrong,c[-300:],re.findall(r'\[(Drift\w+)\]',dr)
def one(a):
    b,seed,i=a; r=random.Random(f'{seed}/{i}'); w=world(r); e=collections.Counter()
    dst,src,got,dead,wrong,tail,dr=look(b,f'{S}/{os.path.basename(b)}/{i}',w,r)
    for x in wrong: e['ERR '+x]+=1
    for x in dr: e['drift of its own state '+x]+=1
    if wrong: return i,e
    for s,frm in src.items():
        for n,d in dst.items():
            t=truth(w,frm,d); k=(s,n); g=got.get(k); what=f"{'connector' if s[0]=='N' else 'subnetwork'} to {d[0]}{' of its own network' if d[1][0]==frm else ''}"
            if len(w['peer'].get(''.join(sorted(frm+d[1][0])),'xx'))==1: what+=', set up by one side alone'
            if g is None: e['ERR no verdict '+tail]+=1; continue
            e['pairs']+=1
            if t and g=='met': e[f'FALSE met, {what}']+=1
            if not t and g!='met': e[f'too wide, {what}']+=1
            if t and k in dead: e[f'flow missing, {what}']+=1
            if not t and k not in dead: e[f'FALSE flow, {what}']+=1
    return i,e
if __name__=='__main__':
    b,n,seed=os.path.abspath(sys.argv[1]),int(sys.argv[2]),sys.argv[3]
    with cf.ThreadPoolExecutor(8) as x: rs=list(x.map(one,[(b,seed,i) for i in range(n)]))
    tot=sum((e for _,e in rs),collections.Counter()); first={}
    for i,e in rs:
        for k in e: first.setdefault(k,i)
    print(S)
    for k,c in sorted(tot.items()): print(c,k,'e.g.',first[k])
