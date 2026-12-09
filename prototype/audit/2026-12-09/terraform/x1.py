from lib import *; from short import vl
import subprocess
s=load('prototype/terraform/secure.tfstate.json')
def gen(st):
    return subprocess.run([B,'import','terraform','-'],input=json.dumps(st),capture_output=True,text=True).stdout
base=gen(s)
def d(st,label):
    import difflib
    n=gen(st); df=[l[:260] for l in difflib.unified_diff(base.splitlines(),n.splitlines(),lineterm='',n=0) if l[:1] in '+-' and l[:2] not in ('++','--')]
    print('#',label,'|',len(df),'diff lines'); [print('   ',l) for l in df[:6]]
# SG rule-form equivalence: move db_from_app (aws_security_group_rule) into inline only / standalone only
t=copy.deepcopy(s); delete(t,'aws_security_group_rule.db_from_app'); d(t,'sg: rule resource removed, inline ingress kept (refreshed form)')
t=copy.deepcopy(s); V(t,'aws_security_group.db')['ingress']=[]; d(t,'sg: inline ingress emptied, rule resources kept')
t=copy.deepcopy(s); V(t,'aws_vpc_security_group_ingress_rule.db_from_bastion'); print(json.dumps({k:v for k,v in V(t,'aws_vpc_security_group_ingress_rule.db_from_bastion').items() if v})[:300])
# cross-zone NAT
t=copy.deepcopy(s); V(t,'aws_route.private_default["c"]')['nat_gateway_id']='nat_gateway-nat-a'; d(t,'private c routed to NAT a')
# multi-ENI
t=copy.deepcopy(s); add(t,'aws_network_interface.app_a_2',{'id':'eni-2','subnet_id':'subnet-public-a','security_groups':['security_group-reports'],'private_ips':['10.0.0.77'],'region':'ap-northeast-1','attachment':[{'instance':'instance-app-a','device_index':1,'attachment_id':'x'}]}); d(t,'second ENI on app a in public subnet with open SG')
# Cloud SQL read replica
g=load('prototype/terraform/gshop.tfstate.json'); base=gen(g)
t=copy.deepcopy(g); clone(t,'google_sql_database_instance.orders','google_sql_database_instance.replica',id='replica',name='replica',master_instance_name='orders'); d(t,'cloud sql read replica')
# S3 literals
import re
for f in ('pubsub.rs','iam.rs','messaging.rs'):
    tx=open(REPO+'/crates/infracle-core/src/terraform/'+f).read().split('#[cfg(test)]')[0]; print(f, ' '.join(sorted(set(re.findall(r'"([A-Za-z][A-Za-z0-9_:*]{2,})"',tx))))[:900])
q=load('prototype/terraform/qsecure.tfstate.json'); print([r['address'] for r in res(q) if 'sqs' in r['type'] or 'sns' in r['type'] or 'lambda' in r['type']])
print(open(REPO+'/samples/terraform-queue-secure/intent.infra').read()[-600:])
