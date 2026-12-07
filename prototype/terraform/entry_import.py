"""Adds the entry of each load balancer to a generated model (docs/terraform.md, 入口と転送先).

A load balancer or forwarding rule that the generator gave `forwardsTo` (AWS `aws_lb`, Google
Cloud forwarding rules; not a Cloudflare zone) gets:
- `requires` on the roles it forwards to, after `forwardsTo`, `keepsSource` and `passthrough`;
- a role `<Name>Entry` (`label: "<address> (entry)"`, `needs: 1`), written on the line after it,
  whose member it is: `fulfils` gains the role at its end, or is added before `terraform`.
- when it forwards to more than one role, a note after every other note.

usage: python3 -I entry_import.py GENERATED.infra > OUT.infra
"""
import re
import sys

RELAY = re.compile(
    r'terraform: "(?:module\.[^"]*\.)?(aws_lb|aws_alb|google_compute_forwarding_rule'
    r'|google_compute_global_forwarding_rule)\.')
DECL = re.compile(r'^const (\w+): \w+ = \{ (.*) \}$')

lines = open(sys.argv[1]).read().split("\n")
names = {m.group(1) for m in (DECL.match(l) for l in lines) if m}


def claim(base):
    name, n = base, 2
    while name in names:
        name, n = f"{base}{n}", n + 1
    names.add(name)
    return name


def fields_of(body):
    """The fields of a declaration's body, split on the commas between them."""
    out, depth, cur, quoted = [], 0, "", False
    i = 0
    while i < len(body):
        c = body[i]
        if quoted:
            cur += c
            if c == "\\":
                cur += body[i + 1]
                i += 1
            elif c == '"':
                quoted = False
        elif c == '"':
            quoted, cur = True, cur + c
        elif c in "[{":
            depth, cur = depth + 1, cur + c
        elif c in "]}":
            depth, cur = depth - 1, cur + c
        elif c == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    if cur.strip():
        out.append(cur.strip())
    return out


out, notes = [], []
for line in lines:
    m = DECL.match(line)
    if not m or not RELAY.search(line) or "forwardsTo: [" not in line:
        out.append(line)
        continue
    name, fields = m.group(1), fields_of(m.group(2))
    label = next(f for f in fields if f.startswith("label: "))[len("label: "):]
    address = next(f for f in fields if f.startswith("terraform: "))[len("terraform: "):]
    roles = next(f for f in fields if f.startswith("forwardsTo: "))[len("forwardsTo: "):]
    entry = claim(f"{name}Entry")
    at = max(i for i, f in enumerate(fields)
             if f.split(":")[0] in ("forwardsTo", "keepsSource", "passthrough")) + 1
    fields.insert(at, f"requires: {roles}")
    fulfils = [i for i, f in enumerate(fields) if f.startswith("fulfils: ")]
    if fulfils:
        i = fulfils[0]
        fields[i] = fields[i][:-1] + f", {entry}]"
    else:
        fields.insert(len(fields) - 1, f"fulfils: [{entry}]")
    head = line[: line.index("{ ")]
    out.append(f"{head}{{ {', '.join(fields)} }}")
    out.append(f'const {entry}: Role = {{ label: "{address[1:-1]} (entry)", needs: 1 }}')
    listed = [r.strip() for r in roles[1:-1].split(",")]
    if len(listed) > 1:
        notes.append(
            f"// note: {address[1:-1].replace(chr(92) + chr(34), chr(34))}: it forwards to {', '.join(listed)}, and which of them a "
            f"request needs is not in the state; it requires all of them, so override it to "
            f"require only those a service needs")

if notes:
    # After the last note, or where the notes begin when there are none.
    last = max((i for i, l in enumerate(out) if l.startswith("// note: ")), default=None)
    if last is None:
        first = next((i for i, l in enumerate(out) if l.startswith("// not modeled: ")), None)
        if first is None:
            while out and out[-1] == "":
                out.pop()
            out += [""] + notes + [""]
        else:
            out[first:first] = notes
    else:
        out[last + 1:last + 1] = notes
sys.stdout.write("\n".join(out))
