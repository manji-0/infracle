from lib import *; from short import short
P='prototype/terraform/patterns/'
s=load('prototype/terraform/secure.tfstate.json')
b=copy.deepcopy(s)
r=find(b,'aws_instance.metrics'); r['address']='aws_instance.web_a'; r['name']='web_a'
def m(s):
    rs=s['values']['root_module']['resources']
    i=[k for k,r in enumerate(rs) if r['address']=='aws_instance.web_a'][0]
    n=copy.deepcopy(find(s,'aws_instance.app["c"]')); n['address']='aws_instance.web["a"]'; n['name']='web'; n['index']='a'; n['values']['id']='instance-web-new'; n['values']['private_ip']='10.0.17.99'
    rs.insert(i,n)
print('#N1 name swap')
short(case('n1-name-swap',b,m,'''const W: Role = { label: "w", needs: 1 }
override InstanceWebA { estimate: 99.0, fulfils: [W] }
const Web: Service = { label: "web", slo: 99.9, requires: [W] }
const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }
const LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }
survives(Web, LoseA)
survives(Web, LoseC)
''',quiet=True))
# M1 same-named db subnet groups in two regions
d=load(P+'aws-multiregion-dr/state.json')
dint='''
const Db: Service = { label: "db", slo: 99.9, requires: [DbInstancePrimary] }
const LoseTokyo: Scenario = { label: "tokyo", fails: [ApNortheast1] }
const LoseOsaka: Scenario = { label: "osaka", fails: [ApNortheast3] }
const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }
const ToDb: Flow = { label: "app->db", from: TokyoInstanceAppA, to: DbInstancePrimaryPrimary }
survives(Db, LoseOsaka)
survives(Db, LoseA)
survives(ToDb, LoseOsaka)
'''
def m(s):
    for a in ('module.osaka.aws_db_subnet_group.this','module.tokyo.aws_db_subnet_group.this'): V(s,a)['name']='app'; 
    for a in ('aws_db_instance.primary','aws_db_instance.replica'): V(s,a)['db_subnet_group_name']='app'
print('#M1 same subnet group name in two regions')
o=case('m1-subnetgroup-name',d,m,dint,cmds=('verify','paths'),quiet=True); short(o)
print(o['import_new'])
