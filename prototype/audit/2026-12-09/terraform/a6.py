from lib import *; from short import short
P='prototype/terraform/patterns/'
s=load('prototype/terraform/secure.tfstate.json')
# RDS 3-zone subnet group -> region loss
def m(s):
    clone(s,'aws_subnet.private["c"]','aws_subnet.private["d"]',index='d',id='subnet-private-d',availability_zone='ap-northeast-1d',cidr_block='10.0.12.0/24')
    V(s,'aws_db_subnet_group.db')['subnet_ids'].append('subnet-private-d')
it='''
const Db: Service = { label: "db", slo: 99.9, requires: [DbInstanceOrders] }
const LoseRegion: Scenario = { label: "tokyo", fails: [ApNortheast1] }
survives(Db, LoseRegion)
'''
print('#RDS3 3-zone subnet group'); short(case('rds3-region',s,m,it,quiet=True))
# SG CIDR wide
comp='''
resistsCompromise(DbInstanceOrders, 1) from Internet
'''
def mk(cidr):
    def m(s):
        V(s,'aws_security_group.db')['ingress'].append({"cidr_blocks":[cidr],"description":"","from_port":5432,"ipv6_cidr_blocks":[],"prefix_list_ids":[],"protocol":"tcp","security_groups":[],"self":False,"to_port":5432})
    return m
for name,c in (('sg-slash1','0.0.0.0/1'),('sg-10-8','10.0.0.0/8'),('sg-pub8','8.0.0.0/5')):
    print('#',name,c); o=case(name,s,mk(c),comp,cmds=('compromise',),quiet=True); short(o,keys=('compromise_old','compromise_new'))
    print('   notes:',[l for l in open(ROOT+'/cases/'+name+'/new/generated.infra').read().splitlines() if 'note' in l and ('security' in l or 'cidr' in l.lower())])
a=load(P+'aws-ecs-aurora-redis/state.json')
for r in res(a):
    if any(k in r['type'] for k in ('rds','elasticache','db_subnet')): print(r['address'], {k:v for k,v in r['values'].items() if k in ('id','region','cluster_identifier','availability_zone','writer','promotion_tier','db_subnet_group_name','name','subnet_group_name','num_cache_clusters','automatic_failover_enabled','multi_az_enabled','preferred_cache_cluster_azs','num_node_groups','engine','engine_mode','global_replication_group_id','replicas_per_node_group','cluster_mode','availability_zones','member_clusters')})
rc,o=run(['import','terraform',REPO+'/'+P+'aws-ecs-aurora-redis/state.json']); print('\n'.join(l for l in o.splitlines() if 'Rds' in l or 'Elasticache' in l or 'note' in l))
