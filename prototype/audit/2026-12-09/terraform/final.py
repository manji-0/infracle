from lib import *; from short import vl
import re
P='prototype/terraform/patterns/'
def F(name,base,m,intent,truth=None,cmd='verify',head=''):
    """CI flow on the regenerated model: import --check, drift, verify. truth: intent of a correct hand model on the new generated file."""
    d=ROOT+'/cases/'+name
    o=case(name,base,m,intent,cmds=(cmd,),quiet=True)
    if head:
        for v in ('old','new'):
            open(f'{d}/{v}/intent.infra','w').write(head+'extends "./generated.infra"\n'+intent)
        for k,a in ((cmd+'_old',[cmd,'old/intent.infra']),(cmd+'_new',[cmd,'new/intent.infra']),('drift_newmodel_newstate',['drift','new/intent.infra','mut.state.json'])): o[k]=run(a,cwd=d)
    o['ci_check']=run(['import','terraform','mut.state.json','-o','new/generated.infra','--check'],cwd=d)
    lines=[f'# {name}']
    lines.append(f'  before change      {cmd} exit {o[cmd+"_old"][0]}: '+' | '.join(vl(o[cmd+'_old'][1])))
    lines.append(f'  after regeneration {cmd} exit {o[cmd+"_new"][0]}: '+' | '.join(vl(o[cmd+'_new'][1])))
    dr=o['drift_newmodel_newstate']; lines.append(f'  after regeneration import --check exit {o["ci_check"][0]}; drift exit {dr[0]}: '+(' | '.join(re.sub(r"^\S+ ","",l)[:200] for l in dr[1].splitlines() if 'Drift' in l) or dr[1].strip().splitlines()[-1]))
    if truth is not None:
        open(d+'/new/truth.infra','w').write(head+'extends "./generated.infra"\n'+truth)
        t=run([cmd,'new/truth.infra'],cwd=d); o['truth']=t
        lines.append(f'  correct hand model {cmd} exit {t[0]}: '+' | '.join(vl(t[1])))
    open(d+'/summary.txt','w').write('\n'.join(lines)+'\n'); open(d+'/intent.txt','w').write(intent+'\n--- truth ---\n'+(truth or ''))
    print('\n'.join(l[:560] for l in lines)); return o
s=load('prototype/terraform/secure.tfstate.json')
SC='const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }\nconst LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }\nconst LoseR: Scenario = { label: "region", fails: [ApNortheast1] }\n'
# F1 module key
def modinst(k,src,iid):
    r=copy.deepcopy(find(s,src)); addr=f'module.app["{k}"]'; r['address']=addr+'.aws_instance.web'; r['name']='web'; r.pop('index',None); r['values']['id']=iid
    return {'address':addr,'resources':[r]}
b=copy.deepcopy(s); b['values']['root_module']['child_modules']=[modinst('b','aws_instance.app["c"]','i-web-b'),modinst('c','aws_instance.app["c"]','i-web-c')]
def m(st): st['values']['root_module']['child_modules'].insert(0,modinst('a','aws_instance.app["a"]','i-web-a'))
adm='const Admin: Role = { label: "admin", needs: 1 }\noverride %s { fulfils: [Admin] }\nconst AdminSvc: Service = { label: "admin", requires: [Admin] }\n'+SC+'survives(AdminSvc, LoseC)\n'
F('F1-module-key-rebind',b,m,adm%'AppInstanceWeb',adm%'AppInstanceWeb2')
shop='const Shop: Service = { label: "shop", requires: [LbAlbEntry] }\n'+SC
def m(s): V(s,'aws_lb_listener.https')['default_action'][0]['target_group_arn']=V(s,'aws_lb_target_group.batch')['arn']
F('F2-pinned-requires',s,m,'override LbAlb { requires: [LbTargetGroupApp] }\n'+shop+'survives(Shop, LoseC)\n',shop+'survives(Shop, LoseC)\n')
def m(s): delete(s,'aws_lb_target_group_attachment.app["a"]')
w='const Workers: Role = { label: "workers", needs: 1 }\n'
F('F3-pinned-fulfils',s,m,w+'override InstanceAppA { fulfils: [LbTargetGroupApp, Workers] }\n'+shop+'survives(Shop, LoseC)\n',w+'override InstanceAppA { fulfils: [Workers] }\n'+shop+'survives(Shop, LoseC)\n')
def m(s): V(s,'aws_instance.app["c"]')['instance_state']='stopped'
F('F8-aws-stopped-instance',s,m,shop+'survives(Shop, LoseA)\n',w+'override InstanceAppC { fulfils: [Workers] }\n'+shop+'survives(Shop, LoseA)\n')
pay='const PayGw: Component = { label: "payment gateway", type: "external", scope: "external", attaches: [Internet] }\nconst PayA: Flow = { label: "pay", from: InstanceAppA, to: PayGw }\n'+SC+'survives(PayA, LoseC)\n'
def m(s): V(s,'aws_nat_gateway.nat["a"]')['connectivity_type']='private'
F('F9-private-nat',s,m,pay,'override SubnetPrivateA { routes: { Cidr192_168_0_0_16: VpnConnectionOnprem } }\n'+pay)
batch='const Batch: Service = { label: "batch", requires: [LbNlbEntry] }\n'+SC
def m(s): V(s,"aws_lb.nlb")["subnets"]=["subnet-public-a"]
F("F10-nlb-one-zone",s,m,batch+"survives(Batch, LoseA)\n","override LbNlb { in: ApNortheast1a }\n"+batch+"survives(Batch, LoseA)\n")
def m(s): V(s,'aws_lb.nlb')['subnets']=['subnet-public-a']
F('F10b-nlb-zone-without-target',s,m,batch+'survives(Batch, LoseA)\n')
db='const Db: Service = { label: "db", requires: [DbInstanceOrders] }\n'+SC+'survives(Db, LoseR)\n'
def m(s):
    clone(s,'aws_subnet.private["c"]','aws_subnet.private["d"]',index='d',id='subnet-private-d',availability_zone='ap-northeast-1d',cidr_block='10.0.12.0/24')
    V(s,'aws_db_subnet_group.db')['subnet_ids'].append('subnet-private-d')
F('F11-rds-3zone-region-loss',s,m,db,'override DbInstanceOrdersStandby { in: ApNortheast1 }\n'+db)
