from lib import *; from short import short
e=load('prototype/terraform/edge.tfstate.json')
it='''
const BatchA: Component = { label: "batch", type: "vm", in: AsiaNortheast1A, attaches: [SubnetworkApp], fulfils: [RegionBackendServiceBatch] }
const Www: Service = { label: "www", slo: 99.9, requires: [CfLoadBalancerWww] }
const Api: Service = { label: "api", slo: 99.9, requires: [CfDnsRecordApi] }
const LoseGcp: Scenario = { label: "gcp region", fails: [AsiaNortheast1] }
const LoseAlb: Scenario = { label: "aws alb", fails: [CfOriginShopAlb123ApNortheast1ElbAmazonawsCom] }
const LoseBoth: Scenario = { label: "both", fails: [AsiaNortheast1, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom] }
survives(Www, LoseGcp)
survives(Www, LoseAlb)
survives(Api, LoseGcp)
'''
def go(name,m,extra='',diff=8,itx=None):
    print('#',name); o=case(name,e,m,(itx or it)+extra,quiet=True); short(o,diff=diff)
    print('   notes+:',[l[:260] for l in o['diff'].splitlines() if l.startswith('> // note')])
    return o
go('c-base',lambda s:None)
def m(s): V(s,'cloudflare_load_balancer.www')['rules']=[{'name':'maint','condition':'true','disabled':False,'priority':0,'terminates':True,'fixed_response':{'status_code':503,'message_body':'maintenance','content_type':'text/plain','location':None},'overrides':None}]
go('c-rules-fixed503',m)
def m(s): V(s,'cloudflare_load_balancer.www')['rules']=[{'name':'only-aws','condition':'true','disabled':False,'priority':0,'terminates':False,'fixed_response':None,'overrides':{'default_pools':['00000000000000000000000000000105'],'fallback_pool':'00000000000000000000000000000105'}}]
go('c-rules-override-pools',m)
def m(s): delete(s,'cloudflare_load_balancer_pool.gcp')
go('c-pool-not-in-state',m)
def m(s):
    V(s,'cloudflare_dns_record.api')['content']='origin.shop.example'; V(s,'cloudflare_dns_record.api')['type']='CNAME'
    clone(s,'cloudflare_dns_record.api','cloudflare_dns_record.origin',id='000000000000000000000000000001ff',name='origin.shop.example',content='198.51.100.7',type='A',proxied=False)
go('c-cname-chain',m)
def m(s): V(s,'cloudflare_load_balancer_pool.gcp')['origins'][0]['weight']=0.0
go('c-weight-float0',m)
def m(s): V(s,'cloudflare_zone.shop')['paused']=True
go('c-zone-paused',m)
