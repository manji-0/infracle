"""What each `// note:` of the Terraform import means for `cannot` and for `can`
(docs/permission-questions.md, Decision 2).

A note is a comment, so the evaluator never sees it. This table says which way each kind errs, and so
where the import has to write a mark.

  gives   reads a set as able to do more than the state proves: a mark on the allow, trust, `runsAs`
          or `unlocks`
  denies  a Deny, a ceiling or a boundary is left out or read as less: a marked deny
  beside  either of the two, on a step that `can` never takes (Decision 4): `pass`, `grant`, `revoke`,
          a takeover, `codeFrom`, a sender. No mark
  place   the account of a component is not known: it needs no mark, since the missing `account` shows it
  key     the reader may need a key: `uncertain(caller(K))`
  less    reads a set as able to do less: wrong for `cannot`, harmless for `can`
  other   says nothing of what a set may do (networks, availability, what code runs, where a part is)

Run: python3 prototype/permissions/language/notes.py [FILE.infra ...]
Without files it reads data/notes.txt, one note of each shape that the binary printed on 2026-12-26 for
the states of ../audit, ../datastores, ../compute, ../guardrails and the tracked generated models, and since P54b of
samples/terraform-function-calls.
Fails on a note that no row knows, and, without files, on a row that no note uses.
"""
import os
import re
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROWS = [
    # Who calls a function (docs/callers.md, P54b).
    ("beside", r": the state does not show everyone who calls it, so its channel has sendersUnread: "),
    ("beside", r"; read as open to anyone$"),
    ("beside", r"; read as letting anyone call "),
    ("beside", r"a Deny denies no (pass|grant|revoke) "),
    ("beside", r" is read as (pass|grant)$"),
    ("beside", r"LeaveOrganization is read as possible|every member account may be a delegated administrator"),
    ("beside", r"whoever writes it is read as holding each"),
    ("beside", r"is read as taking over its service account without|gives its instances any role that EC2 may take"),
    ("beside", r"it is read as taking code from each bucket"),
    ("beside", r"is read as a sender of"),
    ("place", r"its ARN names no account, so it is read as in every account"),
    # what takes a right away and is not read
    ("denies", r"a Deny .*(is dropped|is not read)"),
    ("denies", r"a Deny denies no .* also give it"),
    ("denies", r"rule \d+ (denies no|excepts|has a denial condition)"),
    ("denies", r"the permissions boundary .* no ceiling is written"),
    ("denies", r"does not list every SCP|it binds none"),
    ("denies", r"its resource policy is not in the state; who else"),  # it may hold a Deny
    # the key
    ("key", r"its reader needs the key too, object by object"),
    # what gives a right that may not be there
    ("gives", r"the condition .* is not read"),
    ("gives", r"a condition is not read; read as allowing"),
    ("gives", r"the content of .* read as (any|holding|allowing)"),
    ("gives", r" is read as assume$"),
    ("gives", r"is matched against any (id|volume)|matched against every ARN"),
    ("gives", r"is read as on the whole of"),
    ("gives", r"it is read with roles/|it is read as holding it"),
    ("gives", r"read as on every project of the state whose number"),
    ("gives", r"is read as above it$"),
    ("gives", r"every bucket is read as granted"),
    ("gives", r"its objects are read as open to anyone|read as off$"),
    ("gives", r"whoever may create a grant on it is read as reading"),
    ("gives", r"a set that may reset the password of one or connect to one is read as"),
    ("gives", r"read as having one for rds-data"),
    ("gives", r"what it (unlocks|is given) is not proved"),
    ("gives", r"it is read as running as|it is read that they hold every role|may be a host of ECS tasks|tasks run, or may run"),
    ("gives", r"so whoever holds that is read as writing it"),
    # what leaves a right out
    ("less", r"read as (not )?(giving|passing|writing|holding|unlocking) (nothing|it|none)|read as not"),
    ("less", r"also holds \d+ actions that are not read|not read of its .* actions"),
    ("less", r"names nothing the import declares|NotResource is read over the generated"),
    ("less", r"an authoritative binding of .* leaves it out"),
    ("less", r"members also get what BigQuery"),
    ("less", r"who (holds it|may is|reaches it only|may change its code|may use a role)[^;]* not read"),
    ("less", r"runs in it, are not in the state; a set that can only connect"),
    ("less", r"whom it lets in is not read|the state does not say who that is"),
    ("less", r"only such a version holds is not read|what that role may do is not read|not all read|holds none that it may be"),
    ("less", r"the trust names .* not in the state|no role of the state trusts"),
    ("less", r"nothing the state grants may change the deny policy"),
    ("less", r"may run code as the role; that is not modeled|act on .* that is not modeled"),
    ("less", r"no action writes a key"),
    ("less", r"which they do not get themselves|what variables and secrets that gives it are not read"),
    # the rest
    ("other", r"of the table of managed policies fetched"),
    ("other", r"some of its nodes name no service account"),
    ("other", r"keeps the service account of the older one"),
    ("other", r"(may send|may publish) to"),
    ("other", r"messages? out of it|event source mapping|subscription|delivers"),
    ("other", r"load balancer|expose|ingress|endpoint|web server|connects? to it|not proxied|forwards? "),
    ("other", r"route|firewall|security group|network|subnet|attaches|SSH|external address|Cloudflare|IP ranges|front ends"),
    ("other", r"Transit Gateway|VPC|customer gateway|virtual interface|BGP|Identity-Aware"),
    ("other", r"switchover|replica|zone|origin|default_pools|backend|target group|instances of|region"),
]


def kind(note):
    body = re.sub(r"^// note: ", "", note.strip())
    return next(((i, k) for i, (k, rx) in enumerate(ROWS) if re.search(rx, body)), (None, None))


def main():
    files = sys.argv[1:]
    if files:
        notes = [x for f in files for x in open(f) if x.startswith("// note:")]
    else:
        notes = open(os.path.join(HERE, "data", "notes.txt")).read().splitlines()
    count, used, unknown = Counter(), set(), []
    for n in sorted(set(notes)):
        i, k = kind(n)
        if k is None:
            unknown.append(n)
            continue
        used.add(i)
        count[k] += 1
        if "-v" in os.environ.get("NOTES", ""):
            print(k, i, n[:200])
    idle = [] if files else [ROWS[i][1] for i in range(len(ROWS)) if i not in used]
    for n in unknown:
        print(f"  FAIL no row knows: {n.strip()[:300]}")
    for r in idle:
        print(f"  FAIL no note uses the row: {r}")
    print(f"notes.py: {sum(count.values())} notes, {', '.join(f'{k} {count[k]}' for k in ('gives', 'denies', 'key', 'place', 'beside', 'less', 'other'))}; "
          f"rows {len(ROWS)}, failures {len(unknown) + len(idle)}")
    sys.exit(1 if unknown or idle else 0)


if __name__ == "__main__":
    main()
