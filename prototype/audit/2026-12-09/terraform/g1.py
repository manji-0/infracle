from lib import *; from short import short
g=load('prototype/terraform/gshop.tfstate.json')
it='''
const BatchA: Component = { label: "batch", type: "vm", in: AsiaNortheast1A, attaches: [SubnetworkApp], fulfils: [RegionBackendServiceBatch] }
const Shop: Service = { label: "shop", slo: 99.9, requires: [GlobalForwardingRuleAppEntry] }
const Db: Service = { label: "db", slo: 99.9, requires: [SqlDatabaseInstanceOrders] }
const PayGw: Component = { label: "payment gateway", type: "external", scope: "external", attaches: [Internet] }
const PayA: Flow = { label: "pay", from: InstanceAppA, to: PayGw }
const LoseA: Scenario = { label: "a", fails: [AsiaNortheast1A] }
const LoseB: Scenario = { label: "b", fails: [AsiaNortheast1B] }
const LoseR: Scenario = { label: "region", fails: [AsiaNortheast1] }
survives(Shop, LoseA)
survives(Shop, LoseB)
survives(Db, LoseA)
survives(Db, LoseR)
'''
def go(name,m,extra='',diff=6,cmds=('verify',)):
    print('#',name); o=case(name,g,m,it+extra,quiet=True,cmds=cmds); short(o,diff=diff); return o
go('g-base',lambda s:None)
def m(s): V(s,'google_compute_instance.app["b"]').update(desired_status='TERMINATED',current_status='TERMINATED')
go('g-terminated',m)
def m(s): V(s,'google_compute_backend_service.app')['backend'][1]['capacity_scaler']=0
go('g-capacity0',m)
def m(s): V(s,'google_compute_router_nat.nat')['type']='PRIVATE'
o=go('g-nat-private',m,cmds=('verify','paths')); print(o['paths_new'][1][-200:])
def m(s):
    lp=V(s,'google_sql_database_instance.orders')['settings'][0]['location_preference'][0]; lp['secondary_zone']=None; lp['zone']=None
go('g-sql-noloc',m,diff=8)
def m(s):
    V(s,'google_sql_database_instance.orders')['settings'][0]['location_preference']=[]
go('g-sql-noloc2',m,diff=0)
def m(s):
    ni=V(s,'google_compute_instance.app["a"]')['network_interface']; n2=copy.deepcopy(ni[0]); n2['subnetwork']=n2['subnetwork'].replace('/app','/web'); n2['access_config']=[{'nat_ip':'34.1.2.3','network_tier':'PREMIUM','public_ptr_domain_name':''}]; ni.append(n2)
go('g-multinic',m,diff=6)
