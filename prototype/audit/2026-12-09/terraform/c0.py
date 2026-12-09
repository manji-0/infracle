from lib import *
e=load('prototype/terraform/edge.tfstate.json')
for r in res(e):
    if r['type'].startswith('cloudflare'):
        v=r['values']; print(r['address'], json.dumps({k:v[k] for k in v if k in('zone_id','name','enabled','default_pools','fallback_pool','region_pools','pop_pools','country_pools','minimum_origins','monitor','origins','proxied','content','type','plan','steering_policy','rules','session_affinity','adaptive_routing','paused','status','origin_steering','load_shedding','id','random_steering','location_strategy')})[:1100])
print(open(REPO+'/samples/terraform-edge/intent.infra').read()[-900:])
g=load('prototype/terraform/gshop.tfstate.json')
print(json.dumps(V(g,'google_compute_target_http_proxy.app'))[:600]); print(json.dumps({k:v for k,v in V(g,'google_compute_global_forwarding_rule.app').items() if v not in (None,[],'')})[:700])
