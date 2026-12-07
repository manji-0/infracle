"""Writes a `terraform show -json` state for a Terraform configuration, without a cloud account.

`terraform test` with `mock_provider` blocks applies the configuration against providers that
make up every computed value, so each reference resolves to the value of the instance it names,
as a real apply would. With `-json -verbose` it prints the plan or state of each run block; this
script takes the state and wraps it in the shape `terraform show -json` gives a state.

It writes the test file itself, under DIR/.mocktest/:
- one `mock_provider` per provider the configuration's `required_providers` names;
- a first run (`command = plan`) that lists the resource instances;
- a second run (`command = apply`) that gives every AWS instance an ARN of the right shape and the
  region ap-northeast-1 with `override_resource`, and every Google instance the id and self link
  of its collection (projects/P/<scope>/<collection>/<name>). The providers check the shape of
  ARNs and self links and give every resource its region; a mock makes up random strings.

A computed value the cloud would derive (an instance's zone from its subnet, an RDS primary's
zone, a GCP instance's network, Cloud SQL's public IP) is made up under a mock, and this script
sets it to null: write it in the configuration.

usage: python3 -I mockstate.py DIR > state.json
"""
import json
import os
import re
import subprocess
import sys

d = sys.argv[1]
REGION = "ap-northeast-1"
ACCOUNT = "111111111111"
PROJECT = "patterns-synthetic"
GOOGLE_REGION = "asia-northeast1"
COMPUTE = "https://www.googleapis.com/compute/v1/"

# The scope and collection of a Google Compute type's id: projects/P/<scope>/<collection>/<name>.
# The Google provider checks that references have this shape, and a mock makes up random strings.
COLLECTION = {
    "google_compute_network": ("global", "networks"),
    "google_compute_subnetwork": ("region", "subnetworks"),
    "google_compute_router": ("region", "routers"),
    "google_compute_instance": ("zone", "instances"),
    "google_compute_instance_group": ("zone", "instanceGroups"),
    "google_compute_instance_template": ("global", "instanceTemplates"),
    "google_compute_region_instance_template": ("region", "instanceTemplates"),
    "google_compute_instance_group_manager": ("zone", "instanceGroupManagers"),
    "google_compute_region_instance_group_manager": ("region", "instanceGroupManagers"),
    "google_compute_health_check": ("global", "healthChecks"),
    "google_compute_region_health_check": ("region", "healthChecks"),
    "google_compute_backend_service": ("global", "backendServices"),
    "google_compute_region_backend_service": ("region", "backendServices"),
    "google_compute_backend_bucket": ("global", "backendBuckets"),
    "google_compute_url_map": ("global", "urlMaps"),
    "google_compute_region_url_map": ("region", "urlMaps"),
    "google_compute_target_http_proxy": ("global", "targetHttpProxies"),
    "google_compute_target_https_proxy": ("global", "targetHttpsProxies"),
    "google_compute_region_target_http_proxy": ("region", "targetHttpProxies"),
    "google_compute_global_forwarding_rule": ("global", "forwardingRules"),
    "google_compute_forwarding_rule": ("region", "forwardingRules"),
    "google_compute_global_address": ("global", "addresses"),
    "google_compute_address": ("region", "addresses"),
    "google_compute_route": ("global", "routes"),
    "google_compute_firewall": ("global", "firewalls"),
    "google_compute_ha_vpn_gateway": ("region", "vpnGateways"),
    "google_compute_vpn_tunnel": ("region", "vpnTunnels"),
    "google_compute_network_endpoint_group": ("zone", "networkEndpointGroups"),
    "google_compute_region_network_endpoint_group": ("region", "networkEndpointGroups"),
    "google_compute_managed_ssl_certificate": ("global", "sslCertificates"),
}


def google_values(r):
    """The id, self link, project, and region or zone a Google instance gets on apply."""
    after = r["change"]["after"] or {}
    tf_type = r["type"]
    name = after.get("name") or re.sub(r"[^a-z0-9-]", "-", r["address"].lower()).strip("-")
    region = after.get("region") or GOOGLE_REGION
    values = {"project": PROJECT}
    if tf_type in COLLECTION:
        scope, coll = COLLECTION[tf_type]
        if scope == "zone" and not after.get("zone"):
            sys.exit(f"{d}: {r['address']}: write its zone in the configuration")
        where = {"global": "global", "region": f"regions/{region}",
                 "zone": f"zones/{after.get('zone')}"}[scope]
        values["id"] = f"projects/{PROJECT}/{where}/{coll}/{name}"
        values["self_link"] = COMPUTE + values["id"]
        if scope == "region" and not after.get("region"):
            values["region"] = region
    elif tf_type == "google_sql_database_instance":
        values["id"] = name
        values["self_link"] = (
            f"https://sqladmin.googleapis.com/sql/v1beta4/projects/{PROJECT}/instances/{name}")
        if not after.get("region"):
            values["region"] = region
    return values

PROVIDERS = {
    "aws": "hashicorp/aws",
    "google": "hashicorp/google",
    "cloudflare": "cloudflare/cloudflare",
}

# The ARN service of a type, by its longest matching front. The rest takes the word after `aws_`.
SERVICE = {
    "aws_lb": "elasticloadbalancing",
    "aws_alb": "elasticloadbalancing",
    "aws_db_": "rds",
    "aws_rds_": "rds",
    "aws_iam_": "iam",
    "aws_instance": "ec2",
    "aws_vpc": "ec2",
    "aws_subnet": "ec2",
    "aws_nat_": "ec2",
    "aws_internet_": "ec2",
    "aws_route": "ec2",
    "aws_security_group": "ec2",
    "aws_vpn": "ec2",
    "aws_customer_gateway": "ec2",
    "aws_ec2_": "ec2",
    "aws_eip": "ec2",
    "aws_launch_template": "ec2",
    "aws_autoscaling_": "autoscaling",
    "aws_lambda_": "lambda",
    "aws_elasticache_": "elasticache",
    "aws_ecs_": "ecs",
    "aws_eks_": "eks",
    "aws_cloudfront_": "cloudfront",
    "aws_s3_": "s3",
    "aws_dynamodb_": "dynamodb",
    "aws_apigatewayv2_": "apigateway",
    "aws_api_gateway_": "apigateway",
    "aws_route53_": "route53",
    "aws_dx_": "directconnect",
}
GLOBAL = {"iam", "cloudfront", "route53", "s3"}


def service(tf_type):
    fronts = [f for f in SERVICE if tf_type.startswith(f)]
    if fronts:
        return SERVICE[max(fronts, key=len)]
    return tf_type.split("_")[1]


def arn(r):
    svc = service(r["type"])
    name = re.sub(r"[^A-Za-z0-9-]", "-", r["address"]).strip("-")
    if svc in ("sqs", "sns"):
        return f"arn:aws:{svc}:{REGION}:{ACCOUNT}:{name}"
    if svc == "s3":
        return f"arn:aws:s3:::{name}"
    region = "" if svc in GLOBAL else REGION
    return f"arn:aws:{svc}:{region}:{ACCOUNT}:{r['type'][4:]}/{name}"


def hcl_address(address):
    return address  # `aws_x.y["k"]` and `aws_x.y[0]` are already HCL traversals


def run_test(body):
    tdir = os.path.join(d, ".mocktest")
    os.makedirs(tdir, exist_ok=True)
    with open(os.path.join(tdir, "mock.tftest.hcl"), "w") as f:
        f.write(body)
    out = subprocess.run(
        ["terraform", "test", "-json", "-verbose", "-no-color", "-test-directory=.mocktest"],
        cwd=d, capture_output=True, text=True)
    msgs = [json.loads(line) for line in out.stdout.splitlines() if line.startswith("{")]
    for m in msgs:
        if m.get("@level") == "error":
            sys.exit(f"{d}: {m.get('@message')}\n{json.dumps(m.get('diagnostic', {}), indent=1)}")
    return msgs


config = "".join(open(os.path.join(d, f)).read() for f in sorted(os.listdir(d)) if f.endswith(".tf"))
mocks = "".join(f'mock_provider "{p}" {{}}\n' for p, src in PROVIDERS.items() if f'"{src}"' in config)
# CHANGED (aliases): each `provider "aws" { alias = X  region = R }` gets its own mock, and the
# resources it creates get region R in their ARN and `region` attribute.
ALIASES = {}
for block in re.findall(r'provider\s+"aws"\s*\{(.*?)\n\}', config, re.S):
    a = re.search(r'alias\s*=\s*"([^"]+)"', block)
    g = re.search(r'region\s*=\s*"([^"]+)"', block)
    if a and g:
        ALIASES["aws." + a.group(1)] = g.group(1)
    elif g:
        ALIASES["aws"] = g.group(1)
mocks += "".join(f'mock_provider "aws" {{\n  alias = "{k[4:]}"\n}}\n' for k in ALIASES if k != "aws")

if not mocks:
    sys.exit(f"{d}: no provider this script mocks is in required_providers")

subprocess.run(["terraform", "init", "-input=false", "-no-color"], cwd=d, check=True,
               stdout=subprocess.DEVNULL)

# CHANGED (ACM): under a mock, domain_validation_options is a made-up set whose domain names match
# nothing in the configuration, and the certificate ARN the validation passes on is made up too.
ACM = ""
for name in re.findall(r'resource\s+"aws_acm_certificate"\s+"(\w+)"', config):
    opts = ", ".join(
        f'{{ domain_name = "{dn}", resource_record_name = "_v.{dn}.", '
        f'resource_record_type = "CNAME", resource_record_value = "_v.acm-validations.aws." }}'
        for dn in ["example.jp", "www.example.jp"])
    cert_arn = f"arn:aws:acm:us-east-1:{ACCOUNT}:certificate/{name}"
    ACM += (f'  override_resource {{\n    target = aws_acm_certificate.{name}\n'
            f'    values = {{ id = "{cert_arn}", arn = "{cert_arn}", region = "us-east-1", '
            f'domain_validation_options = [{opts}] }}\n  }}\n')
    ACM += (f'  override_resource {{\n    target = aws_acm_certificate_validation.{name}\n'
            f'    values = {{ id = "validation", certificate_arn = "{cert_arn}", region = "us-east-1" }}\n  }}\n')
plan = run_test(mocks + 'run "plan" {\n  command = plan\n}\n')
planned = next((m["test_plan"] for m in plan if m.get("type") == "test_plan"), None)
if planned is None:
    sys.exit(f"{d}: terraform test printed no plan")
schemas = {
    t: s["block"].get("attributes", {})
    for p in planned.get("provider_schemas", {}).values()
    for t, s in p.get("resource_schemas", {}).items()
}
# The test plan carries no configuration, so the provider of a resource is read from the text:
# `provider = aws.X` in a root resource, `providers = { aws = aws.X }` in a module call.
KEY = {}
for typ, name, body in re.findall(r'resource\s+"(aws_\w+)"\s+"(\w+)"\s*\{(.*?)\n\}', config, re.S):
    m = re.search(r'^\s*provider\s*=\s*(aws\.\w+)', body, re.M)
    KEY[f"{typ}.{name}"] = m.group(1) if m else "aws"
for name, body in re.findall(r'module\s+"(\w+)"\s*\{(.*?)\n\}', config, re.S):
    m = re.search(r'aws\s*=\s*(aws\.\w+)', body)
    KEY["module." + name] = m.group(1) if m else "aws"
print("mockstate_alias: provider keys", sorted(set(KEY.values())), file=sys.stderr)

def region_of(r):
    base = re.sub(r"\[[^\]]*\]", "", r["address"])
    key = KEY.get(base) or KEY.get(".".join(base.split(".")[:2]), "aws")
    return ALIASES.get(key, REGION)

overrides = []
for r in planned["resource_changes"]:
    if r["mode"] != "managed" or not r["type"].startswith("aws_"):
        continue
    if r["type"] in ("aws_acm_certificate", "aws_acm_certificate_validation"):
        continue  # overridden in ACM
    attrs = schemas.get(r["type"], {})
    values = []
    reg = region_of(r)
    if "arn" in attrs:
        values.append(f'arn = "{arn(r).replace(REGION, reg)}"')
    # The AWS provider gives every resource its region; a mock makes one up.
    if "region" in attrs and not (r["change"]["after"] or {}).get("region"):
        values.append(f'region = "{reg}"')
    if values:
        overrides.append(
            f'  override_resource {{\n    target = {hcl_address(r["address"])}\n'
            f'    values = {{ {", ".join(values)} }}\n  }}\n')

for r in planned["resource_changes"]:
    if r["mode"] != "managed" or not r["type"].startswith("google_"):
        continue
    attrs = schemas.get(r["type"], {})
    values = {k: v for k, v in google_values(r).items() if k in attrs}
    if values:
        body = ", ".join(f'{k} = "{v}"' for k, v in values.items())
        overrides.append(
            f'  override_resource {{\n    target = {hcl_address(r["address"])}\n'
            f'    values = {{ {body} }}\n  }}\n')

applied = run_test(mocks + 'run "apply" {\n  command = apply\n' + ACM + "".join(overrides) + "}\n")
state = next((m["test_state"] for m in reversed(applied) if m.get("type") == "test_state"), None)
if state is None:
    sys.exit(f"{d}: terraform test printed no state")
# A computed attribute the configuration does not write gets a made-up string of 8 letters and
# digits under a mock. The cloud would fill some of them (an instance's network from its
# subnetwork, a replica's primary); a made-up one names nothing and reads as something it is not.
# Such a value becomes null: unknown at plan, a made-up string after apply, and found once in the
# state. A value found twice is a reference (a backend's group is its manager's instance_group),
# and an id is kept as it is.
MADE_UP = re.compile(r"^[a-z0-9]{8}$")
unknown = {r["address"]: r["change"].get("after_unknown") or {} for r in planned["resource_changes"]}


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)


seen = {}
for text in strings(state["root_module"]):
    seen[text] = seen.get(text, 0) + 1
known = {text for text, n in seen.items() if n > 1}
nulled = []


def clean(value, unk, path):
    if isinstance(value, dict) and isinstance(unk, dict):
        for k in value:
            if k != "id":
                value[k] = clean(value[k], unk.get(k, False), f"{path}.{k}")
    elif isinstance(value, list) and isinstance(unk, list):
        for i, v in enumerate(value):
            value[i] = clean(v, unk[i] if i < len(unk) else False, f"{path}[{i}]")
    elif isinstance(value, list) and unk is True:
        return [clean(v, True, f"{path}[{i}]") for i, v in enumerate(value)]
    elif isinstance(value, dict) and unk is True:
        return {k: clean(v, True, f"{path}.{k}") for k, v in value.items()}
    elif unk is True and isinstance(value, str) and MADE_UP.match(value) and value not in known:
        nulled.append(path)
        return None
    return value


def walk(module):
    for r in module.get("resources", []):
        clean(r["values"], unknown.get(r["address"], {}), r["address"])
    for child in module.get("child_modules", []):
        walk(child)


walk(state["root_module"])
print(f"mockstate: {len(nulled)} made-up computed values set to null", file=sys.stderr)

version = subprocess.run(["terraform", "version", "-json"], capture_output=True, text=True)
json.dump({
    "format_version": "1.0",
    "terraform_version": json.loads(version.stdout)["terraform_version"],
    "values": {"root_module": state["root_module"]},
}, sys.stdout, indent=1)
print()
