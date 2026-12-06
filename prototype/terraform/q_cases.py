"""S3b rewrites (docs/compromise.md, S3b): the cases of crates/infracle-cli/tests/terraform_qsecure.rs.

Each case edits qsecure.tfstate.json. For each, this script runs q_import.py on the output of the
generator before S3b (PRE, a build of commit 1fabc35) and compares it with the output of the
generator under test (NEW). It writes, per case, the lines the prototype's output loses and gains
against its output for the unedited state; q_cases_rust.py turns them into the test's table.

usage: python3 q_cases.py PRE NEW OUT_JSON   (from the repository root)
"""
import copy, json, os, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASE = json.load(open(ROOT + '/prototype/terraform/qsecure.tfstate.json'))
ACCT = '111122223333'

def res(state):
    return state['values']['root_module']['resources']

def get(state, addr):
    for r in res(state):
        if r['address'] == addr:
            return r['values']
    raise KeyError(addr)

def remove(state, addr):
    n = len(res(state))
    state['values']['root_module']['resources'] = [r for r in res(state) if r['address'] != addr]
    assert len(res(state)) == n - 1, addr

def set_policy(state, role, name, doc):
    """The policy `name` of `role`, in the role's `inline_policy` and in its aws_iam_role_policy."""
    text = json.dumps(doc, separators=(',', ':'))
    r = get(state, f'aws_iam_role.{role}')
    hit = [p for p in r['inline_policy'] if p['name'] == name]
    assert len(hit) == 1
    hit[0]['policy'] = text
    for x in res(state):
        if x['type'] == 'aws_iam_role_policy' and x['values']['role'] == role and x['values']['name'] == name:
            x['values']['policy'] = text
            return
    raise KeyError(name)

def queue_policy(state, queue, doc):
    """The policy of a queue, in the queue and in its aws_sqs_queue_policy when it has one."""
    text = json.dumps(doc, separators=(',', ':')) if doc is not None else ''
    get(state, f'aws_sqs_queue.{queue}')['policy'] = text
    for x in res(state):
        if x['address'] == f'aws_sqs_queue_policy.{queue}':
            x['values']['policy'] = text

def queue_arn(q):
    return f'arn:aws:sqs:ap-northeast-1:{ACCT}:{q}'

def st(effect, action, resource=None, **more):
    d = {'Effect': effect, 'Action': action}
    if resource is not None:
        d['Resource'] = resource
    d.update(more)
    return d

def doc(*statements):
    return {'Version': '2012-10-17', 'Statement': list(statements)}

CASES = []
def case(name):
    def deco(f):
        CASES.append((name, f))
        return f
    return deco

JOBS, RESULTS, ORDERS = queue_arn('jobs'), queue_arn('results'), f'arn:aws:sns:ap-northeast-1:{ACCT}:orders'

@case('deny')
def _(s):
    set_policy(s, 'app', 'send-jobs', doc(st('Allow', 'sqs:SendMessage', JOBS), st('Deny', 'sqs:Send*', 'arn:aws:sqs:*:*:jo*')))

@case('deny that names another queue')
def _(s):
    set_policy(s, 'app', 'send-jobs', doc(st('Allow', 'sqs:SendMessage', JOBS), st('Deny', 'sqs:SendMessage', RESULTS)))

@case('action prefix')
def _(s):
    set_policy(s, 'app', 'send-jobs', doc(st('Allow', 'sqs:Send*', JOBS)))

@case('action prefix that does not reach the send')
def _(s):
    set_policy(s, 'worker', 'send-results', doc(st('Allow', 'sqs:Receive*', 'arn:aws:sqs:ap-northeast-1:111122223333:result*')))

@case('resource prefix that does not match')
def _(s):
    set_policy(s, 'worker', 'send-results', doc(st('Allow', 'sqs:Send*', 'arn:aws:sqs:ap-northeast-1:111122223333:resul')))

@case('action in capitals')
def _(s):
    get(s, 'aws_iam_policy.publish_orders')['policy'] = json.dumps(doc(st('Allow', ['SNS:PUBLISH'], [ORDERS])), separators=(',', ':'))

@case('resource in another case')
def _(s):
    get(s, 'aws_iam_policy.publish_orders')['policy'] = json.dumps(doc(st('Allow', ['sns:Publish'], [ORDERS.replace(':orders', ':Orders')])), separators=(',', ':'))

@case('not action and not resource')
def _(s):
    set_policy(s, 'app', 'send-jobs', doc({'Effect': 'Allow', 'NotAction': ['sqs:Receive*', 'sqs:Delete*'], 'NotResource': RESULTS}))

@case('statement an object, action a string')
def _(s):
    set_policy(s, 'app', 'send-jobs', {'Version': '2012-10-17', 'Statement': st('Allow', 'sqs:SendMessage', JOBS)})

@case('condition on an allow')
def _(s):
    set_policy(s, 'app', 'send-jobs', doc(st('Allow', 'sqs:SendMessage', JOBS, Condition={'StringEquals': {'aws:PrincipalTag/team': 'app'}})))

@case('condition on a deny')
def _(s):
    set_policy(s, 'app', 'send-jobs', doc(st('Allow', 'sqs:SendMessage', JOBS), st('Deny', 'sqs:SendMessage', JOBS, Condition={'Bool': {'aws:SecureTransport': 'false'}})))

def audit(s, statement):
    queue_policy(s, 'audit', doc(statement))

@case('star with another condition key')
def _(s):
    audit(s, st('Allow', 'sqs:SendMessage', queue_arn('audit'), Principal='*', Condition={'IpAddress': {'aws:SourceIp': '203.0.113.0/24'}}))

@case('star with a source key and another')
def _(s):
    audit(s, st('Allow', 'sqs:SendMessage', queue_arn('audit'), Principal='*', Condition={'ArnEquals': {'aws:SourceArn': ORDERS}, 'IpAddress': {'aws:SourceIp': '203.0.113.0/24'}}))

@case('star with source keys only')
def _(s):
    audit(s, st('Allow', 'sqs:SendMessage', queue_arn('audit'), Principal={'AWS': '*'}, Condition={'StringEquals': {'AWS:SourceOwner': ACCT, 'aws:SourceAccount': ACCT}}))

@case('star with no condition')
def _(s):
    audit(s, st('Allow', 'sqs:SendMessage', queue_arn('audit'), Principal='*'))

@case('star with an empty condition')
def _(s):
    audit(s, st('Allow', 'sqs:SendMessage', queue_arn('audit'), Principal='*', Condition={}))

@case('star denied')
def _(s):
    audit(s, st('Deny', 'sqs:SendMessage', queue_arn('audit'), Principal='*'))

@case('star for another action')
def _(s):
    audit(s, st('Allow', 'sqs:ReceiveMessage', queue_arn('audit'), Principal='*'))

@case('a service')
def _(s):
    audit(s, st('Allow', 'sqs:SendMessage', queue_arn('audit'), Principal={'Service': 'sns.amazonaws.com'}))

def partner(s, principal):
    queue_policy(s, 'partner_in', doc(st('Allow', 'sqs:SendMessage', queue_arn('partner-in'), Principal=principal)))

@case('another account by role')
def _(s):
    partner(s, {'AWS': 'arn:aws:iam::999988887777:role/ci'})

@case('two other accounts, one by id')
def _(s):
    partner(s, {'AWS': ['999988887777', 'arn:aws:iam::444455556666:root']})

@case('the same account root')
def _(s):
    partner(s, {'AWS': f'arn:aws:iam::{ACCT}:root'})

@case('the same account role that a part takes')
def _(s):
    queue_policy(s, 'jobs', doc(st('Allow', 'sqs:SendMessage', JOBS, Principal={'AWS': [f'arn:aws:iam::{ACCT}:role/batch']})))

@case('the same account role that no part takes')
def _(s):
    get(s, 'aws_sqs_queue.jobs')['policy'] = json.dumps(doc(st('Allow', 'sqs:SendMessage', JOBS, Principal={'AWS': f'arn:aws:iam::{ACCT}:role/ci'})))

@case('a resource policy of the topic')
def _(s):
    s['values']['root_module']['resources'].append({'address': 'aws_sns_topic_policy.orders', 'mode': 'managed', 'type': 'aws_sns_topic_policy', 'name': 'orders', 'provider_name': 'registry.terraform.io/hashicorp/aws', 'schema_version': 0, 'values': {'arn': ORDERS, 'id': ORDERS, 'owner': ACCT, 'policy': json.dumps(doc(st('Allow', 'sns:Publish', ORDERS, Principal={'AWS': f'arn:aws:iam::{ACCT}:role/app'}))), 'region': 'ap-northeast-1'}})

@case('an unknown managed policy')
def _(s):
    arn = 'arn:aws:iam::aws:policy/AWSLambdaSQSQueueExecutionRole2'
    get(s, 'aws_iam_role.worker')['managed_policy_arns'].append(arn)
    s['values']['root_module']['resources'].append({'address': 'aws_iam_role_policy_attachment.worker_extra', 'mode': 'managed', 'type': 'aws_iam_role_policy_attachment', 'name': 'worker_extra', 'provider_name': 'registry.terraform.io/hashicorp/aws', 'schema_version': 0, 'values': {'id': 'worker/' + arn, 'policy_arn': arn, 'role': 'worker'}})

@case('a known managed policy that sends')
def _(s):
    arn = 'arn:aws:iam::aws:policy/AmazonSNSFullAccess'
    get(s, 'aws_iam_role.worker')['managed_policy_arns'].append(arn)

@case('the managed policies blanked in the role')
def _(s):
    get(s, 'aws_iam_role.worker')['managed_policy_arns'] = []
    get(s, 'aws_iam_role.reporter')['managed_policy_arns'] = []

@case('the attachments removed')
def _(s):
    for a in ['worker_sqs', 'reporter_sqs', 'reporter_insights']:
        remove(s, f'aws_iam_role_policy_attachment.{a}')

@case('the inline policies blanked in the roles')
def _(s):
    for r in ['app', 'ci', 'notifier', 'reports', 'worker']:
        get(s, f'aws_iam_role.{r}')['inline_policy'] = []

@case('the role policies removed')
def _(s):
    for a in ['app_send', 'ci_publish', 'notifier_results', 'reports_sqs', 'worker_results']:
        remove(s, f'aws_iam_role_policy.{a}')

@case('the policy of the queue blanked in the queue')
def _(s):
    get(s, 'aws_sqs_queue.open')['policy'] = ''
    get(s, 'aws_sqs_queue.partner_in')['policy'] = ''

@case('the policy of the queue blanked in the policy resource')
def _(s):
    remove(s, 'aws_sqs_queue_policy.open')
    remove(s, 'aws_sqs_queue_policy.partner_in')

@case('a mapping disabled')
def _(s):
    get(s, 'aws_lambda_event_source_mapping.worker_jobs')['enabled'] = False

@case('every mapping of a queue disabled and removed')
def _(s):
    remove(s, 'aws_lambda_event_source_mapping.reporter_results')

@case('a subnet that is not in the state')
def _(s):
    get(s, 'aws_lambda_function.worker')['vpc_config'][0]['subnet_ids'] = ['subnet-private-a', 'subnet-gone']

@case('a group that is not in the state')
def _(s):
    get(s, 'aws_lambda_function.worker')['vpc_config'][0]['security_group_ids'] = ['sg-worker', 'sg-gone']

@case('a function with no vpc_config')
def _(s):
    get(s, 'aws_lambda_function.worker')['vpc_config'] = []

@case('a subscription to a queue that is not in the state')
def _(s):
    get(s, 'aws_sns_topic_subscription.orders_audit')['endpoint'] = queue_arn('gone')

@case('a topic subscribed by a queue')
def _(s):
    get(s, 'aws_sns_topic_subscription.orders_partner').update({'protocol': 'sqs', 'endpoint': JOBS})

def run(binary, state, name):
    d = tempfile.mkdtemp()
    p = os.path.join(d, name)
    json.dump(state, open(p, 'w'), indent=2)
    out = subprocess.run([binary, 'import', 'terraform', p], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return out.stdout, p

def oracle(state, name):
    today, p = run(PRE, state, name)
    t = p + '.today'
    open(t, 'w').write(today)
    r = subprocess.run(['python3', '-I', '-B', ROOT + '/prototype/terraform/q_import.py', p, t], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout

def diff(base, new):
    from collections import Counter
    b, n = Counter(base.split('\n')), Counter(new.split('\n'))
    removed = sorted((b - n).elements(), key=base.split('\n').index)
    added = sorted((n - b).elements(), key=new.split('\n').index)
    return removed, added

if __name__ == '__main__':
    PRE, NEW, OUT = sys.argv[1:4]
    fname = 'qsecure.tfstate.json'
    base = oracle(BASE, fname)
    ok = True
    out = {}
    for name, f in CASES:
        s = copy.deepcopy(BASE)
        f(s)
        assert s != BASE, name
        want = oracle(s, fname)
        got, _ = run(NEW, s, fname)
        same = want == got
        ok &= same
        r, a = diff(base, want)
        out[name] = (r, a)
        print(('OK  ' if same else 'DIFF'), name, f'-{len(r)} +{len(a)}')
        if not same:
            import difflib
            print('\n'.join(difflib.unified_diff(want.split('\n'), got.split('\n'), 'oracle', 'rust', lineterm='', n=0)))
    json.dump(out, open(OUT, 'w'), indent=1, ensure_ascii=False)
    sys.exit(0 if ok else 1)
