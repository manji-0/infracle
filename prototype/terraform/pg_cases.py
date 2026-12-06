"""S3c rewrites (docs/compromise.md, S3c): the cases of crates/infracle-cli/tests/terraform_pgsecure.rs.

Each case edits pgsecure.tfstate.json. For each, this script runs pg_import.py on the output of the
generator before S3c (PRE, a build of commit 9530ebf) and compares it with the output of the
generator under test (NEW). It writes, per case, the lines the prototype's output loses and gains
against its output for the unedited state; pg_cases_rust.py turns them into the test's table.

An edit is a list of operations, so that pg_cases_rust.py writes the same edit in Rust:

  ("set", ADDRESS, PATH, VALUE)  sets the value at PATH (keys and indices) in the resource's values,
                                 the last key added if need be; it must change it
  ("remove", ADDRESS)            removes the resource
  ("add", ADDRESS, VALUES)       adds a managed resource

usage: python3 pg_cases.py PRE NEW OUT_JSON   (from the repository root)
"""
import copy, json, os, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASE = json.load(open(ROOT + '/prototype/terraform/pgsecure.tfstate.json'))
P = 'shop-synthetic'


def sa(name, project=P):
    return f'serviceAccount:{name}@{project}.iam.gserviceaccount.com'


def topic_member(topic, member, role='roles/pubsub.publisher', condition=None):
    """The values of a `google_pubsub_topic_iam_member`."""
    return {'condition': [condition] if condition else [], 'etag': 'BwYAAAAAAAA=', 'id': f'projects/{P}/topics/{topic}/{role}/{member}',
            'member': member, 'project': P, 'role': role, 'topic': topic}


CASES = []


def case(name, *ops):
    CASES.append((name, list(ops)))


# ---- who may publish ------------------------------------------------------------------------------
case('a user and a group of the same name',
     ('add', 'google_pubsub_topic_iam_member.jobs_ops_group', topic_member('jobs', 'group:ops@example.com')))
case('a member outside the state of a topic anyone may publish to',
     ('add', 'google_pubsub_topic_iam_member.open_someone', topic_member('open', 'user:someone@example.com')))
case('an account of another project on a topic anyone may publish to',
     ('add', 'google_pubsub_topic_iam_member.open_partner',
      topic_member('open', 'serviceAccount:sync@partner-project.iam.gserviceaccount.com')))
case('allAuthenticatedUsers', ('set', 'google_pubsub_topic_iam_member.orders_app', ['member'], 'allAuthenticatedUsers'))
case('a domain', ('set', 'google_pubsub_topic_iam_member.orders_app', ['member'], 'domain:example.com'))
case('a member kind that is not read',
     ('add', 'google_pubsub_topic_iam_member.results_pool',
      topic_member('results', 'principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/ci/subject/build')))
case('a Compute Engine default account no part runs as',
     ('add', 'google_pubsub_topic_iam_member.orphan_default',
      topic_member('orphan', 'serviceAccount:999999999999-compute@developer.gserviceaccount.com')))
case('the Compute Engine default account the parts run as',
     ('add', 'google_pubsub_topic_iam_member.orphan_default',
      topic_member('orphan', 'serviceAccount:123456789012-compute@developer.gserviceaccount.com')))
case('an account of the project that is not in the state',
     ('add', 'google_pubsub_topic_iam_member.orphan_batch', topic_member('orphan', sa('shop-batch'))))
case('a log sink writer on another topic',
     ('set', 'google_pubsub_topic_iam_member.audit_sink', ['topic'], 'orders'))
case('a service agent of Pub/Sub on a topic',
     ('add', 'google_pubsub_topic_iam_member.orders_agent',
      topic_member('orders', 'serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com')))
case('a conditional grant',
     ('set', 'google_pubsub_topic_iam_member.orders_app', ['condition'],
      [{'description': None, 'expression': 'request.time.getDayOfWeek() < 5', 'title': 'weekdays'}]))
case('a conditional binding of a topic policy',
     ('set', 'google_pubsub_topic_iam_policy.jobs_dead', ['policy_data'], json.dumps({'bindings': [
         {'members': [sa('shop-app')], 'role': 'roles/pubsub.publisher',
          'condition': {'title': 'drain', 'expression': 'true'}}]}, separators=(',', ':'))))
case('a topic policy that names a part',
     ('set', 'google_pubsub_topic_iam_policy.jobs_dead', ['policy_data'], json.dumps({'bindings': [
         {'members': ['serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com'], 'role': 'roles/pubsub.publisher'},
         {'members': [sa('shop-worker'), sa('shop-notifier')], 'role': 'roles/pubsub.editor'}]}, separators=(',', ':'))))

# ---- roles ----------------------------------------------------------------------------------------
case('a predefined role that does not publish',
     ('set', 'google_pubsub_topic_iam_member.orders_app', ['role'], 'roles/pubsub.viewer'))
case('a predefined role of the table',
     ('set', 'google_pubsub_topic_iam_member.orders_app', ['role'], 'roles/iam.devOps'))
case('a service agent role',
     ('set', 'google_pubsub_topic_iam_member.orders_app', ['role'], 'roles/pubsub.serviceAgent'))
case('a role not in the table that ends in agent',
     ('set', 'google_pubsub_topic_iam_member.orders_app', ['role'], 'roles/run.serviceAgentViewer'))
case('a custom role that is not in the state',
     ('add', 'google_pubsub_topic_iam_member.orphan_custom',
      topic_member('orphan', sa('shop-app'), role='projects/other-project/roles/mystery')))
case('a custom role of an organization that is not in the state',
     ('add', 'google_pubsub_topic_iam_member.orphan_custom',
      topic_member('orphan', sa('shop-app'), role='organizations/123/roles/mystery')))
case('a custom role without the publish',
     ('set', 'google_project_iam_custom_role.audit_writer', ['permissions'], ['pubsub.topics.get']))

# ---- projects and names ---------------------------------------------------------------------------
case('a project grant in the project of the topics',
     ('set', 'google_project_iam_member.app_metrics', ['role'], 'roles/editor'))
case('a project grant in another project',
     ('set', 'google_project_iam_member.app_metrics', ['role'], 'roles/editor'),
     ('set', 'google_project_iam_member.app_metrics', ['project'], 'other-project'))
case('a project binding in another project',
     ('set', 'google_project_iam_binding.ci_editor', ['project'], 'other-project'))
case('a topic named in full',
     ('set', 'google_pubsub_topic_iam_binding.jobs_publishers', ['topic'], f'projects/{P}/topics/jobs'))
case('a topic named short',
     ('set', 'google_pubsub_topic_iam_member.orders_app', ['topic'], 'orders'))
case('a topic named in full in another project',
     ('set', 'google_pubsub_topic_iam_member.orders_app', ['topic'], 'projects/other-project/topics/orders'))
case('a short topic name in another project',
     ('set', 'google_pubsub_topic_iam_member.orders_app', ['project'], 'other-project'))
case('a subscription to a short topic name in another project',
     ('set', 'google_pubsub_subscription.open_intake', ['project'], 'other-project'))

# ---- readers ----------------------------------------------------------------------------------------
case('a Cloud Storage subscription',
     ('set', 'google_pubsub_subscription.orders_bq', ['bigquery_config'], []),
     ('set', 'google_pubsub_subscription.orders_bq', ['cloud_storage_config'],
      [{'avro_config': [], 'bucket': 'shop-archive', 'filename_prefix': None, 'max_duration': '300s'}]))
case('a push to a URL outside the state',
     ('set', 'google_pubsub_subscription.jobs_worker', ['push_config', 0, 'push_endpoint'], 'https://hooks.example.com/jobs'))
case('a push to a path under a function',
     ('set', 'google_pubsub_subscription.open_intake', ['push_config', 0, 'push_endpoint'],
      'https://notifier-a1b2c3d4e5-an.a.run.app/open'))
case('a push to the URL of a function',
     ('set', 'google_pubsub_subscription.open_intake', ['push_config', 0, 'push_endpoint'],
      'https://asia-northeast1-shop-synthetic.cloudfunctions.net/notifier'))
case('a push to a URL that starts like a service',
     ('set', 'google_pubsub_subscription.open_intake', ['push_config', 0, 'push_endpoint'],
      'https://intake-a1b2c3d4e5-an.a.run.app.example.com'))
case('a dead-letter topic outside the state',
     ('set', 'google_pubsub_subscription.jobs_worker', ['dead_letter_policy', 0, 'dead_letter_topic'],
      f'projects/{P}/topics/gone'))
case('no dead-letter policy',
     ('set', 'google_pubsub_subscription.jobs_worker', ['dead_letter_policy'], []))
case('a subscription to a topic outside the state',
     ('set', 'google_pubsub_subscription.orders_bq', ['topic'], 'projects/other-project/topics/orders'))
case('a pull subscription a part may consume by a binding',
     ('add', 'google_pubsub_subscription_iam_binding.audit_readers', {
         'condition': [], 'etag': 'BwYAAAAAAAA=', 'id': f'projects/{P}/subscriptions/audit-pull/roles/pubsub.subscriber',
         'members': [sa('shop-worker'), 'user:ops@example.com'], 'project': P, 'role': 'roles/pubsub.subscriber',
         'subscription': 'audit-pull'}))
case('a pull subscription granted with a role that does not consume',
     ('set', 'google_pubsub_subscription_iam_member.results_reports', ['role'], 'roles/pubsub.viewer'))
case('a pull subscription granted with a role that publishes only',
     ('set', 'google_pubsub_subscription_iam_member.results_reports', ['role'], 'roles/pubsub.publisher'))
case('a pull subscription granted in full name',
     ('set', 'google_pubsub_subscription_iam_member.results_reports', ['subscription'], f'projects/{P}/subscriptions/results-reports'))
case('the project grant of consume removed',
     ('remove', 'google_project_iam_member.worker_subscriber'))
case('a trigger on a topic outside the state',
     ('set', 'google_cloudfunctions2_function.partner_sync', ['event_trigger', 0, 'pubsub_topic'], f'projects/{P}/topics/gone'))
case('a trigger on a short topic name',
     ('set', 'google_cloudfunctions2_function.partner_sync', ['event_trigger', 0, 'pubsub_topic'], 'partner-in'))

# ---- services and functions --------------------------------------------------------------------------
case('a service in another region',
     ('set', 'google_cloud_run_v2_service.worker', ['location'], 'us-central1'))
case('a service only internal traffic reaches',
     ('set', 'google_cloud_run_v2_service.intake', ['ingress'], 'INGRESS_TRAFFIC_INTERNAL_AND_CLOUD_LOAD_BALANCING'))
case('a function every call reaches',
     ('set', 'google_cloudfunctions2_function.partner_sync', ['service_config', 0, 'ingress_settings'], 'ALLOW_ALL'))
case('an instance with no service account',
     ('set', 'google_compute_instance.reports', ['service_account'], []))
case('a service as another account',
     ('set', 'google_cloud_run_v2_service.worker', ['template', 0, 'service_account'], sa('shop-pusher')))


def res(state):
    return state['values']['root_module']['resources']


def get(state, addr):
    for r in res(state):
        if r['address'] == addr:
            return r['values']
    raise KeyError(addr)


def apply(state, ops):
    for op in ops:
        if op[0] == 'set':
            _, addr, path, value = op
            target = get(state, addr)
            for k in path[:-1]:
                target = target[k]
            last = path[-1]
            assert (target.get(last) if isinstance(target, dict) else target[last]) != value, op
            target[path[-1]] = value
        elif op[0] == 'remove':
            n = len(res(state))
            state['values']['root_module']['resources'] = [r for r in res(state) if r['address'] != op[1]]
            assert len(res(state)) == n - 1, op
        elif op[0] == 'add':
            _, addr, values = op
            ty, name = addr.split('.', 1)
            assert all(r['address'] != addr for r in res(state)), op
            res(state).append({'address': addr, 'mode': 'managed', 'type': ty, 'name': name,
                               'provider_name': 'registry.terraform.io/hashicorp/google',
                               'schema_version': 0, 'values': values})
        else:
            raise ValueError(op)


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
    r = subprocess.run(['python3', '-I', '-B', ROOT + '/prototype/terraform/pg_import.py', p, t], capture_output=True, text=True)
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
    fname = 'pgsecure.tfstate.json'
    base = oracle(BASE, fname)
    ok = True
    out = {}
    for name, ops in CASES:
        s = copy.deepcopy(BASE)
        apply(s, ops)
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
