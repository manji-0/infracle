"""The rule of the findings on every tracked state with a function of AWS (docs/callers.md, Implemented (P54b)), or with a
service, a function or a topic of Google Cloud (Implemented (P54d)): one more URL, permission or right never moves a
verdict toward `met`.

Each state is imported as it is and with one thing more, and both are asked the same: how far each function is from an
attacker, with permissions and without, who may write or delete it, and the checks of its intent. Every question is asked
twice, the second time
with `noUnseenCallers: true` on each account, since an unseen caller hides what a channel adds. Fails on a move toward
`met`, and when some kind of addition never moved a verdict away from it: it would have asked nothing.

usage: python3 prototype/callers/tracked.py INFRACLE_BINARY [--jobs N] [--aws | --google]
"""
import collections
import concurrent.futures as cf
import copy
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
# A URL that asks for a right lets nobody in by itself, and no tracked state gives one for it to a part of the state.
QUIET = ("URL AWS_IAM",)
RANK = {"unmet": 0, "not decided": 1, "met": 2}
INTENT = {"qsecure.tfstate.json": "prototype/terraform/qsecure.intent.infra",
          "pgsecure.tfstate.json": "prototype/terraform/pgsecure.intent.infra"}
CALLED = ("google_cloud_run_v2_service", "google_cloudfunctions2_function")
GOOGLE = {*CALLED, "google_pubsub_topic"}


def run(binary, *args):
    r = subprocess.run([binary, *args], capture_output=True, text=True)
    return r.stdout, r.stderr


def res(kind, name, /, **values):
    return {"address": f"{kind}.{name}", "mode": "managed", "type": kind, "name": name, "schema_version": 0,
            "provider_name": f"registry.terraform.io/hashicorp/{kind.split('_')[0]}", "sensitive_values": {}, "values": values}


def doc(action, on, **more):
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": on, **more}]})


def additions(resources):
    """(kind, resource) of each thing that is added alone."""
    functions = [r["values"] for r in resources if r["type"] == "aws_lambda_function"]
    roles = [r["values"] for r in resources if r["type"] == "aws_iam_role"]
    account = functions[0]["arn"].split(":")[4]
    for v in functions:
        name, arn = v["function_name"], v["arn"]
        at = {"function_name": name, "region": arn.split(":")[3]}
        for auth in ("NONE", "AWS_IAM"):
            yield f"URL {auth}", res("aws_lambda_function_url", "added", function_arn=arn, authorization_type=auth, **at)
        for kind, values in {"anyone": {"principal": "*"}, "an account": {"principal": "444455556666"},
                             "a role": {"principal": roles[0]["arn"]} if roles else {"principal": account},
                             "a service": {"principal": "events.amazonaws.com"},
                             "a bucket": {"principal": "s3.amazonaws.com", "source_arn": "arn:aws:s3:::in", "source_account": account},
                             "a URL": {"principal": "*", "function_url_auth_type": "NONE", "action": "lambda:InvokeFunctionUrl"},
                             "an alias": {"principal": "*", "qualifier": "live"}}.items():
            yield f"permission {kind}", res("aws_lambda_permission", "added", **{"action": "lambda:InvokeFunction", "statement_id": "added", **at, **values})
        for r in roles:
            for action in ("lambda:InvokeFunction", "lambda:AddPermission", "lambda:*"):
                yield f"right {action}", res("aws_iam_role_policy", "added", name="added", role=r["name"], policy=doc(action, arn))
        yield "right of nobody", res("aws_iam_role", "added", name="added", id="added", arn=f"arn:aws:iam::{account}:role/added", inline_policy=[
            {"name": "p", "policy": doc("lambda:InvokeFunction", arn)}], managed_policy_arns=[], permissions_boundary="",
            assume_role_policy=json.dumps({"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "scheduler.amazonaws.com"}}]}))


def google_additions(resources):
    """The same for Google Cloud. A thing is some resources where one alone says nothing."""
    accounts = [r["values"] for r in resources if r["type"] == "google_service_account" and r["values"].get("email")]
    outside = "serviceAccount:sync@another-project.iam.gserviceaccount.com"
    agent = "serviceAccount:service-123456789012@gcp-sa-cloudscheduler.iam.gserviceaccount.com"
    own = accounts[0]["email"] if accounts else None
    who = {"anyone": "allUsers", "a user": "user:added@example.com", "another project": outside, "an agent": agent}
    who |= {"an account": f"serviceAccount:{own}"} if own else {}

    def member(kind, role="roles/run.invoker", by="allUsers", name="added", **on):
        return res(kind, name, role=role, member=by, condition=[], **on)

    def own_role(permission):
        return res("google_project_iam_custom_role", "added", id="projects/x/roles/added", name="projects/x/roles/added",
                   permissions=[permission], stage="GA", deleted=False)

    for r in resources:
        v, project = r["values"], r["values"].get("project")
        if r["type"] == "google_pubsub_topic":
            on = {"topic": v["name"], "project": project}
            for kind, by in who.items():
                yield f"publisher {kind}", member("google_pubsub_topic_iam_member", "roles/pubsub.publisher", by, **on)
            yield "right to change the policy of a topic", member("google_pubsub_topic_iam_member", "roles/pubsub.admin", "user:added@example.com", **on)
            yield "right to publish in the project", member("google_project_iam_member", "roles/pubsub.publisher", "user:added@example.com", project=project)
            sub = [r["values"] for r in resources if r["type"] == "google_pubsub_subscription" and v["name"] in (r["values"].get("topic") or "")]
            for s in sub[:1]:
                yield "right to change a subscription", [own_role("pubsub.subscriptions.update"), member(
                    "google_pubsub_subscription_iam_member", "projects/x/roles/added", "user:added@example.com", subscription=s["name"], project=project)]
            yield "right to change a topic", [own_role("pubsub.topics.update"), member(
                "google_pubsub_topic_iam_member", "projects/x/roles/added", "user:added@example.com", **on)]
            yield "log sink", res("google_logging_project_sink", "added", name="added", project=project,
                                  destination=f"pubsub.googleapis.com/projects/{project}/topics/{v['name']}")
        if r["type"] not in CALLED:
            continue
        below = r["type"] == CALLED[1]
        uri = (v["service_config"][0] if below else v).get("uri")
        at = {"location": v["location"], "project": project}
        for kind, by in who.items():
            yield f"grant to {kind}", member("google_cloud_run_v2_service_iam_member", by=by, name=v["name"], **at) | {"name": "added"}
        yield "older grant to anyone", member("google_cloud_run_service_iam_member", service=v["name"], **at)
        if below:
            yield "grant on the function", member("google_cloudfunctions2_function_iam_member", cloud_function=v["name"], **at)
        for role in ("run.invoker", "run.admin", "editor"):
            yield f"grant of {role} in the project", member("google_project_iam_member", "roles/" + role, "user:added@example.com", project=project)
        yield "right to set the policy of the project", member("google_project_iam_member", "roles/resourcemanager.projectIamAdmin", "user:added@example.com", project=project)
        yield "entitlement", res("google_privileged_access_manager_entitlement", "added", parent=f"projects/{project}", privileged_access=[
            {"gcp_iam_access": [{"role_bindings": [{"role": "roles/run.invoker"}]}]}])
        yield "event", res("google_eventarc_trigger", "added", name="added", service_account=own, matching_criteria=[
            {"attribute": "type", "value": "google.cloud.storage.object.v1.finalized"}], transport=[], destination=[
                {"cloud_run_service": [{"service": v["name"], "region": v["location"], "path": None}]}], **at)
        if uri:
            yield "scheduler job", res("google_cloud_scheduler_job", "added", name="added", region=v["location"], project=project,
                                       http_target=[{"uri": uri + "/run", "http_method": "POST"}])
            topic = f"projects/{project}/topics/added"
            yield "push of an open topic", [
                res("google_pubsub_topic", "added", name="added", id=topic, project=project),
                member("google_pubsub_topic_iam_member", "roles/pubsub.publisher", topic=topic, project=project),
                res("google_pubsub_subscription", "added", name="added", topic=topic, project=project, push_config=[
                    {"push_endpoint": uri, "oidc_token": []}], dead_letter_policy=[])]
    for v in accounts:
        name = f"projects/{v['project']}/serviceAccounts/{v['email']}"
        # An account that may call or publish, as which somebody else may act.
        yield "key of an account", res("google_service_account_key", "added", service_account_id=name)
        yield "right to make ID tokens of an account", member("google_service_account_iam_member", "roles/iam.serviceAccountOpenIdTokenCreator",
                                                               "user:added@example.com", service_account_id=name)
        yield "right to act as an account", member("google_service_account_iam_member", "roles/iam.serviceAccountTokenCreator",
                                                   "user:added@example.com", service_account_id=name)


def asked(binary, state, intent, folder):
    path = os.path.join(folder, "s.json")
    json.dump(state, open(path, "w"))
    model, err = run(binary, "import", "terraform", path)
    assert model, err
    functions = re.findall(r"^const (\w+): (?:Lambda|CloudRun|CloudFunctions) = |^const (PubsubTopic\w+): Component = ", model, re.M)
    functions = [a or b for a, b in functions if not (a or b).endswith("Added")]
    sets = re.findall(r"^const ((?:IamRole|ServiceAccount)\w+): PermissionSet = ", model, re.M)
    if not re.search(r"^const Internet: ", model, re.M):
        model += '\nconst Internet: Network = { label: "internet" }\n'
    if "\nconst Edge: " not in model:
        model += 'const Edge: Component = { label: "edge", type: "vm", attaches: [Internet], compromisable: false }\n'
    asks = [f"resistsCompromise({f}, {n}){p}" for f in functions for n in (0, 1) for p in ("", ".withPermissions()")]
    asks += [f'cannot({s}, "{d}", {f}){w}' for f in functions for s in sets if s != "IamRoleAdded" for d in ("write", "delete")
             for w in ("", ".withFootholds(1)")]
    out = {}
    said = re.sub(r"(const (?:AwsAccount|GcpProject)\w+: Account = \{ )", r"\1noUnseenCallers: true, ", model)
    for which, text in (("as it is", model), ("no unseen callers", said)):
        path = os.path.join(folder, "m.infra")
        open(path, "w").write(text + "\n" + intent + "\n" + "\n".join(asks) + "\n")
        for command in ("compromise", "verify"):
            got, err = run(binary, command, path)
            assert "error[" not in got + err, got + err
            for check, verdict in re.findall(r"^((?:resistsCompromise|cannot|can)\(.*?): (met|unmet|not decided)", got, re.M):
                out[which, check] = verdict
    return out


def one(job):
    binary, path, state, intent, kind, more = job
    with tempfile.TemporaryDirectory() as folder:
        state = copy.deepcopy(state)
        state["values"]["root_module"]["resources"] += more
        return path, kind, more, asked(binary, state, intent, folder)


def main():
    args = sys.argv[1:]
    jobs = int(args.pop(args.index("--jobs") + 1)) if "--jobs" in args else 6
    clouds = [c for c in ("--aws", "--google") if c in args] or ["--aws", "--google"]
    binary = os.path.abspath(args[0])
    work, states = [], 0
    for path in sorted(glob.glob(ROOT + "/prototype/terraform/*.tfstate.json") + glob.glob(ROOT + "/prototype/**/state.json", recursive=True)):
        if "/out/" in path:  # the copies of mutants.py
            continue
        state = json.load(open(path))
        resources = state["values"]["root_module"].get("resources", [])
        types = {r["type"] for r in resources}
        aws, google = "--aws" in clouds and "aws_lambda_function" in types, "--google" in clouds and types & GOOGLE
        if not aws and not google:
            continue
        # The state with every form has so many functions that some of each kind are asked.
        intent = INTENT.get(os.path.basename(path))
        intent = open(os.path.join(ROOT, intent)).read() if intent else ""
        states += 1
        found = list(additions(resources) if aws else []) + list(google_additions(resources) if google else [])
        if "aws-function-calls" in path:
            found = found[::7]
        found = [(kind, more if isinstance(more, list) else [more]) for kind, more in found]
        work += [(binary, path, state, intent, kind, more) for kind, more in [("as it is", [])] + found]
    before, wrong, moves, count = {}, [], collections.Counter(), collections.Counter()
    with cf.ThreadPoolExecutor(jobs) as pool:
        done = list(pool.map(one, work))
    for path, kind, _, got in done:
        if kind == "as it is":
            before[path] = got
    for path, kind, more, got in done:
        if kind == "as it is":
            continue
        for check, was in before[path].items():
            assert check in got, (path, kind, check)
            now = got[check]
            count[kind] += 1
            moves[kind] += RANK[now] < RANK[was]
            if RANK[now] > RANK[was]:
                wrong.append(f"{os.path.relpath(path, ROOT)}: {kind}: {check}: {was} -> {now}\n    {json.dumps([m['values'] for m in more])[:300]}")
    print("\n".join(wrong[:10]))
    for kind in sorted(count):
        print(f"  {kind:32} asked {count[kind]:6} moved away from met {moves[kind]:5}")
    still = [k for k in count if not moves[k] and k not in QUIET]
    print(f"tracked.py: {states} states, {len(work) - states} additions, {sum(count.values())} verdicts, toward met {len(wrong)}"
          + (f"; no move at all: {', '.join(still)}" if still else ""))
    return 1 if wrong or still or not count else 0


if __name__ == "__main__":
    sys.exit(main())
