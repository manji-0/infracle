from lib import *; from short import short
P='prototype/terraform/patterns/'
s=load('prototype/terraform/secure.tfstate.json')
base_int='''
const Shop: Service = { label: "shop", slo: 99.9, requires: [LbAlbEntry, DbInstanceOrders] }
const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }
const LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }
survives(Shop, LoseA)
survives(Shop, LoseC)
'''
# P1 pinned requires
def m(s):
    V(s,'aws_lb_listener.https')['default_action'][0]['target_group_arn']=V(s,'aws_lb_target_group.batch')['arn']
print('#P1 pinned requires; listener now forwards to batch (zone c only)')
short(case('p1-pinned-requires',s,m,'override LbAlb { requires: [LbTargetGroupApp] }\n'+base_int,quiet=True))
print('#P1b same, no override')
short(case('p1b-no-override',s,m,base_int,quiet=True))
# P2 pinned fulfils
def m(s): delete(s,'aws_lb_target_group_attachment.app["a"]')
print('#P2 pinned fulfils; attachment a removed')
short(case('p2-pinned-fulfils',s,m,'const Workers: Role = { label: "workers", needs: 1 }\noverride InstanceAppA { fulfils: [LbTargetGroupApp, Workers] }\n'+base_int,quiet=True))
print('#P2b no override')
short(case('p2b-no-override',s,m,base_int,quiet=True))
# A6 private NAT evidence
pay='''
const PayGw: Component = { label: "payment gateway", type: "external", scope: "external", attaches: [Internet] }
const PayA: Flow = { label: "pay", from: InstanceAppA, to: PayGw }
const Pay: Service = { label: "pay", slo: 99.9, requires: [PayA] }
const LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }
survives(Pay, LoseC)
'''
def m(s): V(s,'aws_nat_gateway.nat["a"]')['connectivity_type']='private'
print('#A6 private NAT'); o=case('a6-nat-private',s,m,pay,cmds=('verify','paths'),quiet=True); short(o); print(o['paths_new'][1][-400:])
# N1 name swap
b=copy.deepcopy(s)
r=find(b,'aws_instance.metrics'); r['address']='aws_instance.web_a'; r['name']='web_a'
def m(s):
    rs=s['values']['root_module']['resources']
    i=[k for k,r in enumerate(rs) if r['address']=='aws_instance.web_a'][0]
    n=copy.deepcopy(find(s,'aws_instance.app["c"]')); n['address']='aws_instance.web["a"]'; n['name']='web'; n['index']='a'; n['values']['id']='instance-web-new'; n['values']['private_ip']='10.0.17.99'
    rs.insert(i,n)
print('#N1 name swap')
short(case('n1-name-swap',b,m,'override InstanceWebA { estimate: 99.0 }\nconst W: Role = { label: "w", needs: 1 }\noverride InstanceWebA { fulfils: [W] }\nconst Web: Service = { label: "web", slo: 99.9, requires: [W] }\n'+base_int+'survives(Web, LoseC)\n',quiet=True))
