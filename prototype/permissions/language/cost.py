"""What `can` costs (docs/permission-questions.md, Implemented (P52c)).

Run from the repository root: python3 prototype/permissions/language/cost.py BINARY

- The models of ../perf/gen.py, whose five `cannot` give way to five `can`, with every fifth statement marked and a
  guardrail of marks over everybody, as an import writes them.
- A login to a database from every one of many networks.
- A component of unknown account among a growing number of accounts, and of growing length of the way to it.
- The largest tracked states, with a `can` of every set of a resource on every component of a resource.
- The search for the attacker that the answer of an `unmet` prints: the same questions as `cannot`.

Times are user CPU seconds of `infracle compromise`, less those of `infracle check` on the same file.
"""
import os
import re
import resource
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "perf")]
import gen  # noqa: E402
import load as N  # noqa: E402


def cpu(*cmd):
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime
    r = subprocess.run(cmd, capture_output=True, text=True)
    return resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime - before, r.stdout


def ask(binary, d, name, body, checks, note=""):
    path = os.path.join(d, name + ".infra")
    with open(path, "w") as f:
        f.write(body + "\n".join(checks) + "\n")
    base, _ = cpu(binary, "check", path)
    # `verify` reads no set block: the checks alone.
    all_, out = cpu(binary, "verify", path)
    with open(path, "w") as f:
        f.write(body)
    none, _ = cpu(binary, "verify", path)
    said = re.findall(r"^(?:can|cannot)\(.*: (met|unmet|not decided)", out, re.M)
    assert len(said) == len(checks), out[:500]
    rests = out.count("rests on ")
    count = ", ".join(f"{k} {said.count(k)}" for k in ("met", "unmet", "not decided") if said.count(k))
    print(f"  {name}: {len(checks)} checks in {max(0, all_ - none):.2f} s ({count}; {rests} lines of what it rests on){note}", flush=True)


def login(n):
    """N networks that reach the network of a database through a hub, and an operator who reads its password."""
    hub = ", ".join(["Db0: Gate"] + [f"N{i}: Gate{i}" for i in range(n)])
    out = ['const Z: Region = { label: "z" }', f'const Hub: Network = {{ label: "hub", routes: {{ {hub} }} }}', 'const Db0: Network = { label: "db", routes: { default: Gate } }',
           'const Gate: Component = { label: "g", type: "router", in: Z, attaches: [Hub, Db0] }', 'const Fw: Firewall = { label: "f", allows: [Hub, Db0, ' + ", ".join(f"N{i}" for i in range(n)) + "] }",
           'const Db: Component = { label: "d", type: "rdbms", in: Z, attaches: [Db0], guardedBy: [Fw] }', 'const Sec: Component = { label: "s", type: "secret", in: Z, unlocks: [L] }',
           'const L: PermissionSet = { label: "l", allow: [read(Db)], trusts: [] }', 'const Op: PermissionSet = { label: "o", allow: [read(Sec)], trusts: [] }']
    out += [f'const N{i}: Network = {{ label: "n", routes: {{ default: Gate{i} }} }}\nconst Gate{i}: Component = {{ label: "g", type: "router", in: Z, attaches: [N{i}, Hub] }}' for i in range(n)]
    return "\n".join(out) + "\n"


def marked(text):
    """Every fifth statement of an allow marked, and a guardrail as `UnreadGuardrails`."""
    i = [0]

    def mark(m):
        i[0] += 1
        return m[0] + (".uncertain()" if i[0] % 5 == 0 else "")
    lines = []
    for line in text.splitlines():
        if ": PermissionSet = " in line:
            head, sep, rest = line.partition("allow: [")
            body, end, tail = rest.partition("]")
            body = re.sub(r"\w+\([^()]*\)(?:\.(?:from|notFrom)\([^()]*\))*", mark, body)
            line = head + sep + body + end + tail
        lines.append(line)
    return "\n".join(lines) + '\nconst Unread: Guardrail = { label: "u", deny: [any("*").uncertain()], bounds: ["*"] }\n'


def main():
    binary = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="p52c-cost") as d:
        print("models of ../perf/gen.py")
        for shape in ("chain", "sparse", "dense", "guarded"):
            for n in (50, 100, 200, 400):
                text = gen.gen(n, shape, 1)
                text = text if isinstance(text, str) else "\n".join(text)
                text = "\n".join(x for x in text.splitlines() if not x.startswith("cannot(")) + "\n"
                last = f"S{n - 1:04}"
                pairs = [("S0000", "delete", "C0000"), ("S0001", "hold", last), ("C0000", "write", "C0001"), (f"S{n // 2:04}", "read", "C0001"), ("S0002", "read", '"C000*"')]
                form = lambda kind: [f'{kind}({s}, "{a}", {t})' for s, a, t in pairs]
                ask(binary, d, f"{shape}-{n} can", text, form("can"))
                ask(binary, d, f"{shape}-{n} can, marked", marked(text), form("can"))
                ask(binary, d, f"{shape}-{n} cannot, the attacker alone", marked(text), form("cannot"))
        print("a component of unknown account; each of N accounts has a guardrail over it that denies a delete from one network")
        for accounts in (2, 10, 50, 200):
            for places in (4, 20):
                body = ['const Z: Region = { label: "z" }']
                body += [f'const N{i}: Network = {{ label: "n" }}' for i in range(places)]
                body += [f'const A{i}: Account = {{ label: "a" }}\nconst G{i}: Guardrail = {{ label: "g", deny: [delete(Db).from(N{i % places})], bounds: ["*"], over: [A{i}] }}' for i in range(accounts)]
                body += ['const Db: Component = { label: "d", type: "s3", in: Z, marked: true }', 'const Op: PermissionSet = { label: "o", allow: [delete(Db)], trusts: [], account: A0 }']
                ask(binary, d, f"accounts {accounts}, networks {places}", "\n".join(body) + "\n", ['can(Op, "delete", Db)'])
        print("ways through K secrets of unknown account, 20 accounts")
        for k in (1, 4, 16, 64):
            body = ['const Z: Region = { label: "z" }'] + [f'const A{i}: Account = {{ label: "a" }}\nconst G{i}: Guardrail = {{ label: "g", deny: [read(Sec{i % k})], bounds: ["*"], over: [A{i}] }}' for i in range(20)]
            body += [f'const Sec{i}: Component = {{ label: "s", type: "secret", in: Z, unlocks: [L{i}], marked: true }}\nconst L{i}: PermissionSet = {{ label: "l", allow: [read(Sec{i + 1})], trusts: [], account: A0 }}' for i in range(k)]
            body += [f'const Sec{k}: Component = {{ label: "s", type: "s3", in: Z, account: A0 }}', 'const Op: PermissionSet = { label: "o", allow: [read(Sec0)], trusts: [], account: A0 }']
            ask(binary, d, f"secrets {k}", "\n".join(body) + "\n", [f'can(Op, "read", Sec{k})'])
        print("a login to a database, from each of N networks on a hub, by a router of each")
        for n in (50, 200, 500):
            ask(binary, d, f"networks {n}", login(n), ['can(Op, "read", Db)'])
        print("tracked states, every set on every component, three deeds")
        for name in ("pgsecure", "qsecure"):
            out = os.path.join(d, name + ".base")
            subprocess.run([binary, "import", "terraform", os.path.join(ROOT, f"prototype/terraform/{name}.tfstate.json"), "-o", out], check=True, capture_output=True)
            text = open(out).read()
            text = N.filled(text)
            sets = re.findall(r"^const (\w+): PermissionSet = .*terraform:", text, re.M)
            links = set(re.findall(r"^const (\w+): \w+ = \{.* between: \[", text, re.M))
            things = [c for c in re.findall(r"^const (\w+): (?!PermissionSet|Policy|Guardrail)\w+ = \{.*account: .*terraform:", text, re.M) if c not in links]
            claimed = re.sub(r"(^const \w+: Account = \{)", r"\1 noUnseenDenials: true,", text, flags=re.M)
            for kind, text in (("can", text), ("can, claimed", claimed), ("cannot", text)):
                ask(binary, d, f"{name} {kind}", text, [f'{kind.split(",")[0]}({s}, "{a}", {c})' for s in sets for c in things for a in ("read", "write", "delete")])


if __name__ == "__main__":
    main()
