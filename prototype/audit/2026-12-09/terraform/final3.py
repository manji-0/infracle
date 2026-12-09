from final import *
g=load('prototype/terraform/gshop.tfstate.json')
GB='const BatchA: Component = { label: "batch", type: "vm", in: AsiaNortheast1A, attaches: [SubnetworkApp], fulfils: [RegionBackendServiceBatch] }\nconst LoseA: Scenario = { label: "a", fails: [AsiaNortheast1A] }\nconst LoseR: Scenario = { label: "region", fails: [AsiaNortheast1] }\nconst Spare: Role = { label: "spare", needs: 1 }\nconst SpareM: Component = { label: "spare", type: "vm", scope: "external", fulfils: [Spare] }\n'
shop=GB+'const Shop: Service = { label: "shop", requires: [GlobalForwardingRuleAppEntry] }\nsurvives(Shop, LoseA)\n'
def m(s): V(s,'google_compute_backend_service.app')['backend'][1]['capacity_scaler']=0
F('F6-gcp-capacity-scaler-0',g,m,shop,'override InstanceAppB { fulfils: [Spare] }\n'+shop)
def m(s): V(s,'google_compute_instance.app["b"]').update(desired_status='TERMINATED',current_status='TERMINATED')
F('F7-gcp-terminated-instance',g,m,shop,'override InstanceAppB { fulfils: [Spare] }\n'+shop)
db=GB+'const Db: Service = { label: "db", requires: [SqlDatabaseInstanceOrders] }\nsurvives(Db, LoseR)\n'
def m(s): V(s,'google_sql_database_instance.orders')['settings'][0]['location_preference']=[]
F('F12-cloudsql-no-zones-region-loss',g,m,db,'override SqlDatabaseInstanceOrdersPrimary { in: AsiaNortheast1 }\noverride SqlDatabaseInstanceOrdersStandby { in: AsiaNortheast1 }\n'+db)
pay=GB+'const PayGw: Component = { label: "payment gateway", type: "external", scope: "external", attaches: [Internet] }\nconst PayA: Flow = { label: "pay", from: InstanceAppA, to: PayGw }\nsurvives(PayA, LoseA)\n'
def m(s): V(s,'google_compute_router_nat.nat')['type']='PRIVATE'
F('F9b-gcp-private-nat',g,m,pay)
e=load('prototype/terraform/edge.tfstate.json')
cf=GB+'const Www: Service = { label: "www", requires: [CfLoadBalancerWww] }\nconst LoseAlb: Scenario = { label: "aws alb", fails: [CfOriginShopAlb123ApNortheast1ElbAmazonawsCom] }\nsurvives(Www, LoseAlb)\n'
def m(s): V(s,'cloudflare_load_balancer.www')['rules']=[{'name':'only-aws','condition':'true','disabled':False,'priority':0,'terminates':False,'fixed_response':None,'overrides':{'default_pools':['00000000000000000000000000000105'],'fallback_pool':'00000000000000000000000000000105'}}]
F('F5-cloudflare-lb-rules-override',e,m,cf,'override GlobalForwardingRuleApp { fulfils: [CfDnsRecordApi, GlobalForwardingRuleAppEntry] }\n'+cf)
def m(s): V(s,'cloudflare_load_balancer.www')['rules']=[{'name':'maint','condition':'true','disabled':False,'priority':0,'terminates':True,'fixed_response':{'status_code':503,'message_body':'maintenance','content_type':'text/plain','location':None},'overrides':None}]
F('F5b-cloudflare-lb-rules-fixed-503',e,m,cf)
api=GB+'const Api: Service = { label: "api", requires: [CfDnsRecordApi] }\nsurvives(Api, LoseR)\n'
def m(s):
    V(s,'cloudflare_dns_record.api').update(content='origin.shop.example',type='CNAME')
    clone(s,'cloudflare_dns_record.api','cloudflare_dns_record.origin',id='000000000000000000000000000001ff',name='origin.shop.example',content='198.51.100.7',type='A',proxied=False)
F('F14-cloudflare-cname-to-own-dns-only-record',e,m,api)
# M1 for RDS / Aurora / ElastiCache
d=load(P+'aws-multiregion-dr/state.json')
def m(s):
    for a in ('module.osaka.aws_db_subnet_group.this','module.tokyo.aws_db_subnet_group.this'): V(s,a)['name']='app'
    for a in ('aws_db_instance.primary','aws_db_instance.replica'): V(s,a)['db_subnet_group_name']='app'
F('F13-rds-subnet-group-same-name-two-regions',d,m,'const Db: Service = { label: "db", requires: [DbInstancePrimary] }\nconst LoseTokyo: Scenario = { label: "tokyo", fails: [ApNortheast1] }\nsurvives(Db, LoseTokyo)\n')
a=load(P+'aws-ecs-aurora-redis/state.json')
def m(s):
    # a second region's subnet groups with the same names, earlier in the state
    rs=s['values']['root_module']['resources']
    for t,nm in (('aws_db_subnet_group','orders-db'),('aws_elasticache_subnet_group','orders-cache')):
        src=[r for r in rs if r['type']==t][0]; n=copy.deepcopy(src); n['address']=t+'.dr'; n['name']='dr'; n['values'].update(id='dr-'+nm,region='ap-northeast-3',subnet_ids=['subnet-dr-1','subnet-dr-2']); n['values']['name']=nm
        rs.insert(0,n)
it='override ElasticacheReplicationGroupMain { switchover: 30s }\nconst S: Service = { label: "s", requires: [RdsClusterMain, ElasticacheReplicationGroupMain] }\nconst ToDb: Flow = { label: "to db", from: NatGatewayThisA, to: RdsClusterInstanceMainWriter }\nconst LoseA: Scenario = { label: "a", fails: [ApNortheast1a] }\nsurvives(S, LoseA)\nsurvives(ToDb, LoseA)\n'
o=F('F13b-aurora-elasticache-subnet-group-same-name',a,m,it)
print('\n'.join(l[:330] for l in o['diff'].splitlines() if l.startswith('>') and ('Rds' in l or 'Elasticache' in l or 'note' in l))[:1600])
