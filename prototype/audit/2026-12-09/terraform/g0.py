from lib import *
g=load('prototype/terraform/gshop.tfstate.json')
print([r['address'] for r in res(g)])
rc,o=run(['import','terraform',REPO+'/prototype/terraform/gshop.tfstate.json']); print('\n'.join(l[:360] for l in o.splitlines() if l.startswith('const') and not 'Zone =' in l or 'note' in l))
print(json.dumps(V(g,'google_compute_backend_service.app')['backend'])[:900])
v=V(g,'google_sql_database_instance.orders'); print(json.dumps({k:v[k] for k in ('region','settings','master_instance_name','instance_type') if k in v})[:1200])
v=V(g,'google_compute_instance.app["a"]'); print(json.dumps({k:v.get(k) for k in ('zone','network_interface','desired_status','current_status','tags')})[:1200])
print(open(REPO+'/samples/terraform-gcp/intent.infra').read()[-1500:])
