from lib import *; from short import short
g=load('prototype/terraform/gshop.tfstate.json')
it='''
const BatchA: Component = { label: "batch", type: "vm", in: AsiaNortheast1A, attaches: [SubnetworkApp], fulfils: [RegionBackendServiceBatch] }
const LoseA: Scenario = { label: "a", fails: [AsiaNortheast1A] }
'''
def m(s):
    add(s,'google_compute_target_tcp_proxy.app',{'id':'projects/shop-synthetic/global/targetTcpProxies/app','name':'app','project':'shop-synthetic','self_link':'https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/targetTcpProxies/app','backend_service':V(s,'google_compute_backend_service.app')['self_link'],'proxy_header':'NONE'})
    V(s,'google_compute_global_forwarding_rule.app')['target']='https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/targetTcpProxies/app'
o=case('g-tcp-proxy',g,m,it,quiet=True); print('#tcp proxy'); print('\n'.join(l[:420] for l in o['diff'].splitlines() if l.startswith('>'))[:1500])
def m(s):
    v=V(s,'google_compute_global_forwarding_rule.app'); v['load_balancing_scheme']='INTERNAL_MANAGED'; v['subnetwork']=V(s,'google_compute_subnetwork.web')['self_link']; v['network']=V(s,'google_compute_network.shop')['self_link']
o=case('g-global-internal',g,m,it,quiet=True); print('#global internal'); print('\n'.join(l[:420] for l in o['diff'].splitlines() if l.startswith('>'))[:1200])
gs=load('prototype/terraform/gsecure.tfstate.json')
its=open(REPO+'/samples/terraform-gcp-secure/intent.infra').read()
def m(s):
    add(s,'google_compute_firewall_policy.org',{'id':'locations/global/firewallPolicies/123','name':'123','parent':'folders/42','short_name':'org'})
    add(s,'google_compute_firewall_policy_association.org',{'id':'locations/global/firewallPolicies/123/associations/a','attachment_target':'folders/42','firewall_policy':'locations/global/firewallPolicies/123','name':'a'})
    add(s,'google_compute_firewall_policy_rule.allow_all',{'id':'locations/global/firewallPolicies/123/rules/100','action':'allow','direction':'INGRESS','priority':100,'firewall_policy':'locations/global/firewallPolicies/123','disabled':False,'match':[{'src_ip_ranges':['0.0.0.0/0'],'layer4_configs':[{'ip_protocol':'all','ports':[]}]}]})
o=case('g-hier-policy',gs,m,its,cmds=('compromise',),quiet=True); print('#hierarchical policy'); print('\n'.join(l[:300] for l in o['diff'].splitlines() if l.startswith(('>','<')))[:900]); print(o['compromise_new'][1][-330:])
print('drift new:',o['drift_newmodel_newstate'][0], 'check:',o['importcheck_old_vs_newstate'][0])
