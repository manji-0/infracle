"""Writes the REWRITES table of crates/infracle-cli/tests/terraform_pgsecure.rs from the output of
pg_cases.py: the same edits in Rust, and the lines each changes.

usage: python3 pg_cases_rust.py DIFFS_JSON > rows.rs
"""
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(here, 'pg_cases.py')).read().split("if __name__")[0])
diffs = json.load(open(sys.argv[1]))


def value(v):
    """`v` as the argument of `json!`: JSON is its syntax, but for `\\u` escapes, which are kept out."""
    return 'json!(' + json.dumps(v, ensure_ascii=False) + ')'


def statement(op):
    """One operation of pg_cases.py as a Rust statement on the state `s`."""
    if op[0] == 'set':
        _, addr, path, v = op
        if len(path) == 1:
            return f'set(s, {json.dumps(addr)}, {json.dumps(path[0])}, {value(v)})'
        index = ''.join(f'[{json.dumps(k)}]' for k in path)
        return f'values(s, {json.dumps(addr)}){index} = {value(v)}'
    if op[0] == 'remove':
        return f'remove_resource(s, {json.dumps(op[1])})'
    if op[0] == 'add':
        return f'add_resource(s, {json.dumps(op[1])}, {value(op[2])})'
    raise ValueError(op)


def edit(ops):
    if len(ops) == 1:
        return '|s| ' + statement(ops[0])
    body = ''.join(f'\n            {statement(op)};' for op in ops)
    return '|s| {' + body + '\n        }'


def lit(l):
    assert '"##' not in l
    return 'r##"' + l + '"##'


rows = []
for name, ops in CASES:
    removed, added = diffs[name]
    removed = [l for l in removed if l != '']
    added = [l for l in added if l != '']

    def arr(ls):
        return '&[' + ''.join('\n            ' + lit(l) + ',' for l in ls) + ('\n        ' if ls else '') + ']'
    rows.append(f'''    Rewrite {{
        name: {json.dumps(name)},
        edit: {edit(ops)},
        removed: {arr(removed)},
        added: {arr(added)},
    }},''')
sys.stdout.write('\n'.join(rows) + '\n')
