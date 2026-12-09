from lib import *; from short import short
gs=load('prototype/terraform/gsecure.tfstate.json')
print([r['address'] for r in res(gs) if 'firewall' in r['type']])
v=V(gs,'google_compute_firewall.allow_ssh'); print(json.dumps({k:x for k,x in v.items() if x not in (None,[],'')})[:700])
print(open(REPO+'/samples/terraform-gcp-secure/intent.infra').read()[-700:])
rc,o=run(['compromise',REPO+'/samples/terraform-gcp-secure']); print(o[-900:])
