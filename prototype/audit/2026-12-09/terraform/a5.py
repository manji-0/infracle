from lib import *; from short import short
P='prototype/terraform/patterns/'
d=load(P+'aws-multiregion-dr/state.json')
dint='''
const Db: Service = { label: "db", slo: 99.9, requires: [DbInstancePrimary] }
const LoseTokyo: Scenario = { label: "tokyo", fails: [ApNortheast1] }
const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }
const LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }
survives(Db, LoseTokyo)
survives(Db, LoseA)
'''
def m(s):
    for a in ('module.osaka.aws_db_subnet_group.this','module.tokyo.aws_db_subnet_group.this'): V(s,a)['name']='app'; 
    for a in ('aws_db_instance.primary','aws_db_instance.replica'): V(s,a)['db_subnet_group_name']='app'
print('#M1 same subnet group name in two regions')
short(case('m1-subnetgroup-name',d,m,dint,quiet=True))
s=load('prototype/terraform/secure.tfstate.json')
print(json.dumps(V(s,'aws_route_table.private["a"]'),indent=0)[:500]); print(json.dumps(V(s,'aws_route.private_default["a"]'),indent=0)[:900])
print(V(s,'aws_vpc.shop')['cidr_block'],[ (r['address'],r['values'].get('cidr_block')) for r in res(s) if r['type']=='aws_subnet'])
print(json.dumps(V(s,'aws_security_group.db'),indent=0)[:1500])
pay='''
const PayGw: Component = { label: "payment gateway", type: "external", scope: "external", attaches: [Internet] }
const PayA: Flow = { label: "pay", from: InstanceAppA, to: PayGw }
const LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }
survives(PayA, LoseC)
'''
def m(s):
    v=V(s,'aws_route.private_default["a"]'); v['nat_gateway_id']=None; v['vpc_endpoint_id']='vpce-0123'
print('#R1 default route to GWLB endpoint'); o=case('r1-vpce-route',s,m,pay,quiet=True); short(o)
def m(s):
    v=V(s,'aws_route.private_default["a"]')
    V(s,'aws_route_table.private["a"]')['route']=[{'cidr_block':'0.0.0.0/0','nat_gateway_id':v['nat_gateway_id'],'gateway_id':'','transit_gateway_id':'','vpc_peering_connection_id':'','network_interface_id':'','ipv6_cidr_block':'','destination_prefix_list_id':'','egress_only_gateway_id':'','vpc_endpoint_id':'','carrier_gateway_id':'','core_network_arn':'','local_gateway_id':''}]
print('#R2 refreshed route table lists the aws_route too'); o=case('r2-dup-route',s,m,pay,quiet=True); short(o)
