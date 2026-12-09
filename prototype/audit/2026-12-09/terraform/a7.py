from lib import *; from short import short
s=load('prototype/terraform/secure.tfstate.json')
comp='''
resistsCompromise(DbInstanceOrders, 0)
'''
def mk(cidr):
    def m(s):
        for a in ('aws_security_group_rule.db_from_app','aws_vpc_security_group_ingress_rule.db_from_bastion'): delete(s,a)
        V(s,'aws_security_group.db')['ingress']=[{"cidr_blocks":[cidr],"description":"","from_port":5432,"ipv6_cidr_blocks":[],"prefix_list_ids":[],"protocol":"tcp","security_groups":[],"self":False,"to_port":5432}]
        # make the DB internet-facing: put db subnet group in public subnets
        V(s,'aws_db_subnet_group.db')['subnet_ids']=['subnet-public-a','subnet-public-c']
    return m
for name,c in (('sg-pub5','8.0.0.0/5'),('sg-pub-ext','8.8.8.0/24'),('sg-all','0.0.0.0/0')):
    print('#',name,c); o=case(name,s,mk(c),comp,cmds=('compromise',),quiet=True)
    print(o['compromise_new'][1][-600:])
    print([l for l in open(ROOT+'/cases/'+name+'/new/generated.infra').read().splitlines() if 'SecurityGroupDb:' in l or 'External8' in l])
