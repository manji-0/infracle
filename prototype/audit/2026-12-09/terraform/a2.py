from lib import *
P='prototype/terraform/patterns/'
s=load(P+'aws-multiregion-dr/state.json')
for r in res(s):
    v=r['values']; print(r['address'], v.get('region'), v.get('id'), v.get('name') if r['type'] in('aws_db_subnet_group',) else '', v.get('db_subnet_group_name',''), v.get('availability_zone',''))
rc,o=run(['import','terraform',REPO+'/'+P+'aws-multiregion-dr/state.json']); print(o)
