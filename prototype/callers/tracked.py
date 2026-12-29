"""The rule of the findings on every tracked state with a function of AWS (docs/callers.md, Implemented (P54b)): one more
URL, permission or right never moves a verdict toward `met`.

Each state is imported as it is and with one resource more, and both are asked the same: how far each function is from an
attacker, with permissions and without, who may write or delete it, and the checks of its intent. Every question is asked
twice, the second time
with `noUnseenCallers: true` on each account, since an unseen caller hides what a channel adds. Fails on a move toward
`met`, and when some kind of addition never moved a verdict away from it: it would have asked nothing.

usage: python3 prototype/callers/tracked.py INFRACLE_BINARY [--jobs N]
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
INTENT = {"qsecure.tfstate.json": "prototype/terraform/qsecure.intent.infra"}


def run(binary, *args):
    r = subprocess.run([binary, *args], capture_output=True, text=True)
    return r.stdout, r.stderr


def res(kind, name, /, **values):
    return {"address": f"{kind}.{name}", "mode": "managed", "type": kind, "name": name, "schema_version": 0,
            "provider_name": "registry.terraform.io/hashicorp/aws", "sensitive_values": {}, "values": values}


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


def asked(binary, state, intent, folder):
    path = os.path.join(folder, "s.json")
    json.dump(state, open(path, "w"))
    model, err = run(binary, "import", "terraform", path)
    assert model, err
    functions = re.findall(r"^const (\w+): Lambda = ", model, re.M)
    sets = re.findall(r"^const (IamRole\w+): PermissionSet = ", model, re.M)
    if not re.search(r"^const Internet: ", model, re.M):
        model += '\nconst Internet: Network = { label: "internet" }\nconst Edge: Component = { label: "edge", type: "vm", attaches: [Internet], compromisable: false }\n'
    asks = [f"resistsCompromise({f}, {n}){p}" for f in functions for n in (0, 1) for p in ("", ".withPermissions()")]
    asks += [f'cannot({s}, "{d}", {f}){w}' for f in functions for s in sets if s != "IamRoleAdded" for d in ("write", "delete")
             for w in ("", ".withFootholds(1)")]
    out = {}
    said = re.sub(r"(const AwsAccount\w+: Account = \{ )", r"\1noUnseenCallers: true, ", model)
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
        state["values"]["root_module"]["resources"] += [more] if more else []
        return path, kind, more, asked(binary, state, intent, folder)


def main():
    args = sys.argv[1:]
    jobs = int(args.pop(args.index("--jobs") + 1)) if "--jobs" in args else 6
    binary = os.path.abspath(args[0])
    work, states = [], 0
    for path in sorted(glob.glob(ROOT + "/prototype/terraform/*.tfstate.json") + glob.glob(ROOT + "/prototype/**/state.json", recursive=True)):
        if "/out/" in path:  # the copies of mutants.py
            continue
        state = json.load(open(path))
        resources = state["values"]["root_module"].get("resources", [])
        if not any(r["type"] == "aws_lambda_function" for r in resources):
            continue
        # The state with every form has so many functions that some of each kind are asked.
        intent = INTENT.get(os.path.basename(path))
        intent = open(os.path.join(ROOT, intent)).read() if intent else ""
        states += 1
        found = list(additions(resources))
        if "aws-function-calls" in path:
            found = found[::7]
        work += [(binary, path, state, intent, kind, more) for kind, more in [("as it is", None)] + found]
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
                wrong.append(f"{os.path.relpath(path, ROOT)}: {kind}: {check}: {was} -> {now}\n    {json.dumps(more['values'])[:300]}")
    print("\n".join(wrong[:10]))
    for kind in sorted(count):
        print(f"  {kind:32} asked {count[kind]:6} moved away from met {moves[kind]:5}")
    still = [k for k in count if not moves[k] and k not in QUIET]
    print(f"tracked.py: {states} states, {len(work) - states} additions, {sum(count.values())} verdicts, toward met {len(wrong)}"
          + (f"; no move at all: {', '.join(still)}" if still else ""))
    return 1 if wrong or still or not count else 0


if __name__ == "__main__":
    sys.exit(main())
