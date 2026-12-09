from lib import *; from short import short
P='prototype/terraform/patterns/'
a=load(P+'aws-ecs-aurora-redis/state.json')
it='''import { EcsTask } from "aws"
override ElasticacheReplicationGroupMain { switchover: 30s }
const TaskA: EcsTask = { label: "orders task (1a)", in: ApNortheast1a, attaches: [SubnetPrivateA], fulfils: [LbTargetGroupApp], requires: [RdsClusterMain, ElasticacheReplicationGroupMain] }
const TaskC: EcsTask = { label: "orders task (1c)", in: ApNortheast1c, attaches: [SubnetPrivateC], fulfils: [LbTargetGroupApp], requires: [RdsClusterMain, ElasticacheReplicationGroupMain] }
const Orders: Service = { label: "orders", rpo: 5m, requires: [LbAppEntry] }
const LoseA: Scenario = { label: "lose a", fails: [ApNortheast1a] }
const LoseC: Scenario = { label: "lose c", fails: [ApNortheast1c] }
const LoseR: Scenario = { label: "lose region", fails: [ApNortheast1] }
survives(Orders, LoseA)
survives(Orders, LoseC)
'''
import lib
_case=lib.case
def case2(name,base,m,intent,**k):
    # import must precede extends
    o=_case(name,base,m,'',**k)
    return o
def go(name,m,extra='',diff=6):
    print('#',name)
    d=ROOT+'/cases/'+name
    o=case(name,a,m,'PLACEHOLDER',quiet=True)
    for v in ('old','new'): open(f'{d}/{v}/intent.infra','w').write('import { EcsTask } from "aws"\nextends "./generated.infra"\n'+it.split('\n',1)[1]+extra)
    for k,args in (('verify_old',['verify','old/intent.infra']),('verify_new',['verify','new/intent.infra']),('drift_oldmodel_newstate',['drift','old/intent.infra','mut.state.json']),('drift_newmodel_newstate',['drift','new/intent.infra','mut.state.json'])):
        o[k]=run(args,cwd=d)
    open(d+'/log2.txt','w').write('\n'.join(f'$ {k}\n[exit {o[k][0]}]\n{o[k][1]}' for k in o if k!='diff'))
    short(o,diff=diff)
go('t5-base',lambda s:None)
def m(s): V(s,'aws_elasticache_replication_group.main')['global_replication_group_id']='global-ds-1'
go('t5-ec-global-secondary',m)
def m(s): V(s,'aws_elasticache_replication_group.main')['automatic_failover_enabled']=False
go('t5-ec-nofailover',m)
def m(s): V(s,'aws_elasticache_replication_group.main').update(preferred_cache_cluster_azs=None)
go('t5-ec-noazs-region',m,'survives(Orders, LoseR)\n',diff=0)
def m(s): V(s,'aws_elasticache_replication_group.main').update(preferred_cache_cluster_azs=['ap-northeast-1a','ap-northeast-1a'])
go('t5-ec-samezone-multiaz',m,diff=0)
def m(s):
    V(s,'aws_rds_cluster.main')['db_subnet_group_name']='nope'
go('t5-aurora-nosubnetgroup',m,'survives(Orders, LoseR)\n',diff=4)
def m(s):
    # Aurora: reader removed, replaced by serverless? cluster with writer stopped ... instances in 3 zones but only zones a,c in subnet group
    V(s,'aws_rds_cluster_instance.main["reader"]')['availability_zone']='ap-northeast-1d'
go('t5-aurora-zone-outside-subnets',m,'survives(Orders, LoseR)\n',diff=6)
