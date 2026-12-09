from lib import *
s=load('prototype/terraform/secure.tfstate.json')
for r in res(s): print(r['address'])
intent='''
const Shop: Service = { label: "shop", slo: 99.9, requires: [LbAlbEntry, DbInstanceOrders] }
const LoseA: Scenario = { label: "1a", fails: [ApNortheast1a] }
const LoseC: Scenario = { label: "1c", fails: [ApNortheast1c] }
survives(Shop, LoseA)
survives(Shop, LoseC)
'''
case('t0-baseline',s,lambda s:None,intent)
print(open(ROOT+'/cases/t0-baseline/old/generated.infra').read())
print(json.dumps(V(s,'aws_lb.alb'),indent=0)[:1500])
print(json.dumps(V(s,'aws_lb_target_group.app'),indent=0)[:1500])
print(json.dumps(V(s,'aws_lb_target_group_attachment.app["a"]'),indent=0)[:600])
print(json.dumps(V(s,'aws_db_instance.orders'),indent=0)[:3000])
