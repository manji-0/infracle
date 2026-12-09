from lib import *
s=load('prototype/terraform/secure.tfstate.json')
intent='''
const Shop: Service = { label: "shop", slo: 99.9, requires: [LbAlbEntry, DbInstanceOrders] }
const Batch: Service = { label: "batch", slo: 99.9, requires: [LbNlbEntry] }
const UserNlb: Flow = { label: "user->nlb", from: Internet, to: LbNlb }
const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }
const LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }
survives(Shop, LoseA)
survives(Shop, LoseC)
survives(Batch, LoseA)
survives(Batch, LoseC)
survives(UserNlb, LoseA)
'''
def short(o,keys=('verify_old','verify_new')):
    for k in keys:
        rc,t=o[k]; print(k,rc,[l for l in t.splitlines() if l.startswith(('survives','tolerates','meets','error')) or 'error' in l or 'warning' in l])
    for k in ('drift_oldmodel_newstate','importcheck_old_vs_newstate'):
        rc,t=o[k]; print(k,rc,[l for l in t.splitlines() if l.strip() and not l.startswith('bounds') and 'OrphanComponent' not in l])
    print('diff:',o['diff'][:1800])
# A1: NLB in one zone only (subnet a); target batch in zone c
def m(s): V(s,'aws_lb.nlb')['subnets']=['subnet-public-a']
print('#A1'); short(case('a1-nlb-one-zone',s,m,intent,quiet=True))
# A2: ALB target c removed, and ALB subnet only a,c; app a only target => fine. Instead: targets only in zone c, LB subnets only a (NLB, cross-zone off)
def m(s): V(s,'aws_lb.nlb')['subnets']=['subnet-public-a']; V(s,'aws_lb.nlb')['enable_cross_zone_load_balancing']=False
print('#A2'); short(case('a2-nlb-zone-mismatch',s,m,intent,quiet=True))
# A3: target_type ip, attachment by private IP
def m(s):
    V(s,'aws_lb_target_group.app')['target_type']='ip'
    V(s,'aws_lb_target_group_attachment.app["a"]')['target_id']=V(s,'aws_instance.app["a"]').get('private_ip','10.0.16.10')
    V(s,'aws_lb_target_group_attachment.app["c"]')['target_id']=V(s,'aws_instance.app["c"]').get('private_ip','10.0.17.10')
print('#A3'); short(case('a3-tg-ip',s,m,intent,quiet=True))
# A4: RDS read replica same region (clone orders as replica, single AZ zone c)
def m(s):
    clone(s,'aws_db_instance.orders','aws_db_instance.replica',id='db_instance-replica',identifier='replica',multi_az=False,availability_zone='ap-northeast-1c',replicate_source_db='orders',arn='arn:aws:synthetic:db_instance-replica')
print('#A4'); short(case('a4-rds-replica',s,m,intent,quiet=True))
# A5: instance stopped
def m(s): V(s,'aws_instance.app["c"]')['instance_state']='stopped'
print('#A5'); short(case('a5-stopped',s,m,intent,quiet=True))
# A6: NAT private connectivity
def m(s): V(s,'aws_nat_gateway.nat["a"]')['connectivity_type']='private'
print('#A6'); short(case('a6-nat-private',s,m,intent,quiet=True))
# A7: ALB internal
def m(s): V(s,'aws_lb.nlb')['internal']=True
print('#A7'); short(case('a7-nlb-internal',s,m,intent,quiet=True))
# A8: listener default action fixed-response instead of forward
print(json.dumps(V(s,'aws_lb_listener.https'),indent=0)[:1500])
