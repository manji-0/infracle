from lib import *; from short import vl
s=load('prototype/terraform/secure.tfstate.json')
print({k:V(s,'aws_instance.bastion').get(k) for k in ('public_ip','associate_public_ip_address','private_ip','subnet_id')})
print(json.dumps(V(s,'aws_security_group_rule.bastion_ssh'))[:400]); print(json.dumps(V(s,'aws_security_group.bastion')['ingress'])[:400])
def mk(cidr):
    def m(s):
        V(s,'aws_security_group_rule.bastion_ssh')['cidr_blocks']=[cidr]
        for i in V(s,'aws_security_group.bastion')['ingress']: i['cidr_blocks']=[cidr]
        V(s,'aws_instance.bastion').update(public_ip='54.0.0.9',associate_public_ip_address=True)
    return m
for name,c in (('F15-sg-wide-public-cidr','8.0.0.0/5'),('F15-truth-narrow-external-cidr','8.8.8.0/24'),('F15b-sg-10-8','10.0.0.0/8')):
    o=case(name,s,mk(c),'resistsCompromise(InstanceBastion, 1)\n',cmds=('compromise',),quiet=True)
    t=o['compromise_new'][1]; print('#',name,c,'exit',o['compromise_new'][0]); print('   '+' / '.join(l.strip() for l in t.splitlines()[t.splitlines().index(next(l for l in t.splitlines() if l.startswith('resists'))):]))
    print('   ',[l[:200] for l in open(ROOT+'/cases/'+name+'/new/generated.infra').read().splitlines() if 'SecurityGroupBastion:' in l or ('note' in l and 'bastion' in l)])
