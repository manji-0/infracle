from lib import *; from short import short
s=load('prototype/terraform/secure.tfstate.json')
def modinst(k,src,iid):
    r=copy.deepcopy(find(s,src)); addr=f'module.app["{k}"]'
    r['address']=addr+'.aws_instance.web'; r['name']='web'; r.pop('index',None); r['values']['id']=iid
    return {'address':addr,'resources':[r]}
b=copy.deepcopy(s); b['values']['root_module']['child_modules']=[modinst('b','aws_instance.app["c"]','i-web-b'),modinst('c','aws_instance.app["c"]','i-web-c')]
def m(st): st['values']['root_module']['child_modules'].insert(0,modinst('a','aws_instance.app["a"]','i-web-a'))
it='''
// written against module.app["b"] (zone 1c): the one web server the admin service runs on
const Admin: Role = { label: "admin", needs: 1 }
override AppInstanceWeb { fulfils: [LbTargetGroupApp, Admin] }
const AdminSvc: Service = { label: "admin", slo: 99.9, requires: [Admin] }
const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }
const LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }
survives(AdminSvc, LoseA)
survives(AdminSvc, LoseC)
'''
print('#N3 module for_each key dropped from names'); o=case('n3-module-index-rebind',b,m,it,quiet=True); short(o,diff=10)
# aws_alb alias types
def m(st):
    for r in res(st):
        if r['type']=='aws_lb': r['type']='aws_alb'; r['address']=r['address'].replace('aws_lb.','aws_alb.')
        if r['type']=='aws_lb_listener': r['type']='aws_alb_listener'; r['address']=r['address'].replace('aws_lb_listener.','aws_alb_listener.')
it2='''
const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }
'''
print('#aws_alb alias'); o=case('alias-aws-alb',s,m,it2,quiet=True); print([l[:140] for l in o['diff'].splitlines() if l.startswith('>')][:8])
