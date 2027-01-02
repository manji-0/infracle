"""P79 to P81 oracle: peerings, NAT gateways and static routes of a VPN by longest prefix, and what a VPN gateway
propagates (docs/terraform.md, Peerings and NAT gateways by longest prefix; Static routes of a VPN; Routes that a VPN
gateway propagates).

It makes random AWS states of three VPCs with peerings, NAT gateways of both kinds, a Transit Gateway and a VPN, walks
each packet by its address through the route tables, and compares where it arrives with what an attacker and a flow get
to by the import. It shares no code with the import. With CUT, one resource of that kind is missing from the state that
the import reads, and the truth is still the whole one. With BGP=1 in the environment, BGP brings routes that the state
does not show, and only what an attacker gets to is compared.

Run: [BGP=1] python3 prototype/forwarding/prefixes.py BINARY COUNT SEED [table|assoc|nat|natsub|vpc|pcx|att|vpn|cgw]
"""

import json,random,subprocess,sys,os,re,collections,tempfile,concurrent.futures as cf
from ipaddress import ip_network as N, ip_address as A
S=tempfile.mkdtemp(); R='ap-northeast-1'
def res(a,v):
    t,n=a.split('.',1); return {"address":a,"mode":"managed","type":t,"name":n,"provider_name":"registry.terraform.io/hashicorp/aws","values":{**v,"region":R}}
ATTR={'igw':'gateway_id','vgw':'gateway_id','nat':'nat_gateway_id','pcx':'vpc_peering_connection_id','tgw':'transit_gateway_id'}
VP={'a':1,'b':2,'c':3}
ONP=['192.168.0.0/16','192.168.1.0/24','192.168.0.0/17','192.0.0.0/8','172.16.0.0/12','0.0.0.0/0']
BGP=os.environ.get('BGP')  # BGP brings routes that the state does not show: only what an attacker gets to is compared
def world(r):
    w={'sub':{},'tab':{},'nat':{},'pcx':{},'tgw':None,'igw':set(),'vgw':None}
    for v,i in VP.items():
        for s,k in(('p',1),('n',2),('q',130)): w['sub'][v+s]=N(f'10.{i}.{k}.0/24')
        if r.random()<.6: w['igw'].add(v)
        for k in range(r.choice([0,1,1,2])): w['nat'][f'nat-{v}{k}']=(v+('n' if k==0 else 'q'),r.choice(['public','private','private']))
    for x,y in('ab','bc','ac'):
        if r.random()<.5: w['pcx'][f'pcx-{x}{y}']=(x,y)
    if r.random()<.5: w['tgw']={'on':r.sample('abc',r.choice([2,3])),'net':r.random()<.5}
    w['vpn']={}
    if r.random()<.8:
        w['vgw']='a'
        for k in range(r.choice([1,1,2,2,3])): w['vpn'][f'v{k}']=(r.choice('xy'),None if r.random()<.15 else r.sample(ONP,r.choice([0,1,1,2])))
    w['prop']={s for s in w['sub'] if s[0]=='a' and w['vgw'] and r.random()<.5}
    w['adv']={n:r.sample(ONP[:5],r.choice([1,2])) if BGP and z is None else [] for n,(_,z) in w['vpn'].items()}
    for s in w['sub']:
        v=s[0]; t=[]
        if v in w['igw']: t.append('igw')
        t+=[n for n,(on,_) in w['nat'].items() if on[0]==v and on!=s]*2
        t+=[p for p,e in w['pcx'].items() if v in e]
        if w['tgw'] and v in w['tgw']['on']: t.append('tgw')
        if w['vgw']==v: t.append('vgw')
        o=[VP[x] for x in VP if x!=v]; tab={}
        for _ in range(r.randint(0,4)):
            d=r.choice(['0.0.0.0/0','0.0.0.0/0','10.0.0.0/8',f'10.{r.choice(o)}.0.0/16',f'10.{r.choice(o)}.0.0/17',f'10.{r.choice(o)}.1.0/24',*r.sample(ONP[:5],4),'10.2.0.0/15'])
            if t:
                to=r.choice(t)
                if to=='igw' and d!='0.0.0.0/0': continue
                if to=='vgw' and d.startswith('10.'): continue
                tab[d]=to
        w['tab'][s]=tab
    return w
def state(w):
    o=[]
    for v,i in VP.items():
        o.append(res('aws_vpc.'+v,{"id":"vpc-"+v,"cidr_block":f"10.{i}.0.0/16"}))
        if v in w['igw']: o.append(res('aws_internet_gateway.'+v,{"id":"igw-"+v,"vpc_id":"vpc-"+v}))
    for s,n in w['sub'].items():
        o+=[res('aws_subnet.'+s,{"id":"subnet-"+s,"vpc_id":"vpc-"+s[0],"availability_zone":R+"a","cidr_block":str(n)}),
            res('aws_route_table_association.'+s,{"id":"as-"+s,"subnet_id":"subnet-"+s,"route_table_id":"rtb-"+s}),
            res('aws_route_table.'+s,{"id":"rtb-"+s,"vpc_id":"vpc-"+s[0],"propagating_vgws":["vgw-a"] if s in w["prop"] and s!="aq" else [],"route":[{"cidr_block":d,ATTR[t[:3]]:{'igw':'igw-'+s[0],'vgw':'vgw-a','tgw':'tgw-1'}.get(t,t)} for d,t in w['tab'][s].items()]})]
    if 'aq' in w['prop']: o.append(res('aws_vpn_gateway_route_propagation.q',{"id":"p-q","route_table_id":"rtb-aq","vpn_gateway_id":"vgw-a"}))
    for n,(on,k) in w['nat'].items(): o.append(res('aws_nat_gateway.'+n[4:],{"id":n,"subnet_id":"subnet-"+on,"connectivity_type":k}))
    for p,(x,y) in w['pcx'].items(): o.append(res('aws_vpc_peering_connection.'+p[4:],{"id":p,"vpc_id":"vpc-"+x,"peer_vpc_id":"vpc-"+y,"accept_status":"active"}))
    if w['tgw']:
        net=w['tgw']['net']; d="disable" if net else "enable"
        o.append(res('aws_ec2_transit_gateway.t',{"id":"tgw-1","default_route_table_association":d,"default_route_table_propagation":d,"association_default_route_table_id":"tgw-rtb-d","propagation_default_route_table_id":"tgw-rtb-d"}))
        if net: o.append(res('aws_ec2_transit_gateway_route_table.t',{"id":"tgw-rtb-t","transit_gateway_id":"tgw-1"}))
        for v in w['tgw']['on']:
            o.append(res('aws_ec2_transit_gateway_vpc_attachment.'+v,{"id":"tgw-attach-"+v,"transit_gateway_id":"tgw-1","vpc_id":"vpc-"+v,"subnet_ids":["subnet-"+v+"p"],"transit_gateway_default_route_table_association":not net,"transit_gateway_default_route_table_propagation":not net,"appliance_mode_support":"disable"}))
            if net: o+=[res(f'aws_ec2_transit_gateway_route_table_{k}.{v}',{"id":f"{k}-{v}","transit_gateway_attachment_id":"tgw-attach-"+v,"transit_gateway_route_table_id":"tgw-rtb-t"}) for k in('association','propagation')]
    if w['vgw']:
        o+=[res('aws_vpn_gateway.g',{"id":"vgw-a","vpc_id":"vpc-a"})]+[res('aws_customer_gateway.'+c,{"id":"cgw-"+c,"ip_address":"198.51.100.20","type":"ipsec.1"}) for c in sorted({c for c,_ in w['vpn'].values()})]
        o+=[res('aws_vpn_connection.'+n,{"id":"vpn-"+n,"customer_gateway_id":"cgw-"+c,"vpn_gateway_id":"vgw-a","static_routes_only":z is not None,"type":"ipsec.1","routes":[{"destination_cidr_block":x,"source":"Static","state":"available"} for x in z or []]}) for n,(c,z) in w['vpn'].items()]
    return o
def eff(w,s):
    'The table with what the gateway propagates: an equal route of the table wins, and the local one over all in it.'
    t=dict(w['tab'][s])
    if s in w['prop']:
        for n,(_,z) in w['vpn'].items():
            for c in z or w['adv'][n]:
                if not N(c).subnet_of(N('10.1.0.0/16')): t.setdefault(c,'vgw')
    return t
def carriers(w,ip):
    'The connections that carry it: those with a static route that has it, or BGP where that is the only one.'
    out=[n for n,(_,z) in w['vpn'].items() if any(ip in N(x) for x in z or w['adv'][n])]
    return out or [n for n,(_,z) in w['vpn'].items() if z is None and len(w['vpn'])==1]
def unsure(w,ip): return (w['prop'] or not carriers(w,ip)) and any(z is None for _,z in w['vpn'].values())
def walk(w,s,dst,at_nat=None,seen=()):
    """Whether a packet to `dst` (an address, or 'inet') that is in subnet s arrives; at_nat is the kind of NAT it is in."""
    if (s,at_nat) in seen: return False
    seen+=((s,at_nat),); v=s[0]; ip=A('8.8.8.8') if dst=='inet' else A(dst)
    if ip in N(f'10.{VP[v]}.0.0/16'): return any(ip in n for n in w['sub'].values())
    m=[(N(d).prefixlen,t) for d,t in eff(w,s).items() if ip in N(d)]
    if not m: return False
    t=max(m)[1]; vpc_of=lambda ip: next((x for x in VP if ip in N(f'10.{VP[x]}.0.0/16')),None)
    if t=='igw': return dst=='inet' and at_nat!='private'
    if t=='vgw': return dst!='inet' and vpc_of(ip) is None and bool(carriers(w,ip))
    if t=='tgw': return vpc_of(ip) in w['tgw']['on']
    if t[:3]=='pcx': return vpc_of(ip) in w['pcx'][t]
    on,k=w['nat'][t]; return walk(w,on,dst,k,seen)
def reaches(w,s,n,ip):
    # by its private address, or from the Internet where its own table gives it a public one
    if walk(w,s,ip): return True
    d=next((x for x,y in w['sub'].items() if ip!='inet' and A(ip) in y),None)
    return d is not None and d!=s and w['tab'][d].get('0.0.0.0/0')=='igw' and walk(w,s,'inet')
CUT=sys.argv[4] if len(sys.argv)>4 else ''
BAD={}
def part(w,r):
    o=state(w)
    if not CUT: return o
    may=[x for x in o if re.match({'table':'aws_route_table$','assoc':'aws_route_table_assoc','nat':'aws_nat','natsub':'aws_subnet','vpc':'aws_vpc$','pcx':'aws_vpc_peer','att':'aws_ec2_transit_gateway_vpc','vpn':'aws_vpn_connection$','cgw':'aws_customer'}[CUT],x['type'])]
    if CUT=='natsub': may=[x for x in may if x['name'][1]=='n']
    gone={x['address'] for x in may[:] if x in r.sample(may,min(1,len(may)))}
    return [x for x in o if x['address'] not in gone]
def look(b,d,w,r):
    os.makedirs(d,exist_ok=True); st=d+'/state.json'; json.dump({"format_version":"1.0","terraform_version":"1.9.0","values":{"root_module":{"resources":part(w,r)}}},open(st,'w'))
    sh=lambda *a:(lambda x:x.stdout+x.stderr)(subprocess.run([b,*a],capture_output=True,text=True,timeout=60))
    g=subprocess.run([b,'import','terraform',st],capture_output=True,text=True); assert g.returncode==0,g.stderr
    g=g.stdout; open(d+'/g.infra','w').write(g)
    name=lambda s:'Subnet'+s[0].upper()+s[1]
    dst={name(s):str(n[9]) for s,n in w['sub'].items() if f'const {name(s)}:' in g}; dst['Internet']='inet'
    REP={'192.168.0.0/16':'192.168.200.5','192.168.0.0/17':'192.168.77.5','192.168.1.0/24':'192.168.1.5','192.0.0.0/8':'192.5.5.5','172.16.0.0/12':'172.16.5.5'}
    for c,ip in REP.items():
        k='Cidr'+c.replace('.','_').replace('/','_')
        if f'const {k}:' in g: dst[k]=ip
    inet='' if 'const Internet:' in g else 'const Internet: Network = { label: "i" }\n'
    T=''.join(f'const T{n}: Component = {{ label: "t{n}", type: "vm", scope: "global", attaches: [{n}] }}\n' for n in dst)
    src=[name(s) for s in w['sub'] if f'const {name(s)}:' in g]
    open(d+'/c.infra','w').write('extends "./g.infra"\n'+inet+T+''.join(f'resistsCompromise(T{n}, 0).from({s})\n' for n in dst for s in src))
    open(d+'/f.infra','w').write('extends "./g.infra"\n'+inet+T+''.join(f'const F{s}Z{n}: Flow = {{ label: "f", from: {s}, to: T{n} }}\n' for n in dst for s in src))
    c=sh('compromise',d+'/c.infra'); f=sh('check',d+'/f.infra'); dr=sh('drift',d+'/g.infra',st)
    got={(s,n):z for n,s,z in re.findall(r'^resistsCompromise\(T(\w+), 0\) from (\w+): (\w+)',c,re.M)}
    dead=set(re.findall(r'error\[Unreachable\][^\n]*?`F(\w+)Z(\w+)`',f)); other=set(re.findall(r'error\[(\w+)\]',f))-{'Unreachable'}
    bad=[]
    for s_ in w['sub']:
        l=next((l for l in g.split('\n') if l.startswith(f'const {name(s_)}:')),''); m=[(N(x).prefixlen,y) for x,y in w['tab'][s_].items()]
        for k,ip in dst.items():
            if k[:4]!='Cidr': continue
            m=[(N(x).prefixlen,y) for x,y in eff(w,s_).items() if A(ip) in N(x)]
            if not m or max(m)[1]!='vgw' : continue
            f_=re.search(rf'\b{k}: (\[[^\]]*\]|[\w()]+)',l); have=set(re.findall(r'(?<!uncertain\()VpnConnection(\w+)',f_[1])) if f_ else set()
            if have!={n.upper() for n in carriers(w,A(ip))}: bad.append((name(s_),k,sorted(have),carriers(w,A(ip))))
    BAD[d]=bad
    return dst,src,got,dead,other,c[-300:],'error[' in dr or 'DriftMismatch' in dr or 'DriftMissing' in dr
def one(a):
    b,seed,i=a; r=random.Random(f'{seed}/{i}'); w=world(r); d=f'{S}/run/{os.path.basename(b)}-{seed}-{CUT}/{i}'
    dst,src,got,dead,other,tail,dr=look(b,d,w,r); e=collections.Counter()
    if other: e['ERR '+str(other)]+=1; return i,e
    if dr: e['drift of its own state']+=1
    if BAD[d] and not BGP: e['other hops than those that carry it']+=len(BAD[d])
    sub={('Subnet'+s[0].upper()+s[1]):s for s in w['sub']}
    for s in src:
        for n,ip in dst.items():
            t=reaches(w,sub[s],n,ip); k=(s,n); g=got.get(k)
            if g is None: e['ERR no verdict '+tail]+=1; continue
            e['pairs']+=1; via=(lambda m:max(m)[1][:3] if m else 'none')([(N(x).prefixlen,y) for x,y in eff(w,sub[s]).items() if (A('8.8.8.8') if ip=='inet' else A(ip)) in N(x)])
            if via=='nat':
                via='nat '+w['nat'][max((N(x).prefixlen,y) for x,y in eff(w,sub[s]).items() if (A('8.8.8.8') if ip=='inet' else A(ip)) in N(x))[1]][1]
            to='Internet' if ip=='inet' else 'on-premises' if ip[:3] in('192','172') else 'VPC'
            if to=='on-premises' and not t and unsure(w,A(ip)): continue
            if BGP and not t: continue
            if t and g=='met': e[f'FALSE met, by {via} to {to}']+=1
            if not t and g!='met': e[f'too wide, by {via} to {to}']+=1
            if t and k in dead: e[f'flow missing, by {via} to {to}']+=1
            if not t and k not in dead: e[f'FALSE flow, by {via} to {to}']+=1
    return i,e
if __name__=='__main__':
    b,n,seed=os.path.abspath(sys.argv[1]),int(sys.argv[2]),sys.argv[3]
    with cf.ThreadPoolExecutor(8) as x: rs=list(x.map(one,[(b,seed,i) for i in range(n)]))
    tot=sum((e for _,e in rs),collections.Counter()); first={}
    for i,e in rs:
        for k in e: first.setdefault(k,i)
    for k,c in sorted(tot.items()): print(c,k,'e.g.',first[k])
