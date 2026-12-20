import sys
n=int(sys.argv[1]); shape=sys.argv[2]; m=int(sys.argv[3]) if len(sys.argv)>3 else n
out=['const R: Region = { label: "r" }','const Z: Zone = { label: "z", in: R }','const Vpc: Network = { label: "vpc" }','const Data: Role = { label: "data", needs: 1 }']
for j in range(m):
    out.append(f'const C{j:04}: Component = {{ label: "c{j}", type: "vm", in: Z, fulfils: [Data], runsAs: [S{j%n:04}] }}')
for i in range(n):
    if shape=='chain':
        allow=[f'read(C{i%m:04})'] + ([f'assume(S{i+1:04})'] if i+1<n else ['delete(C0000)'])
    elif shape=='sparse':   # realistic: a few named rights, no grant, one conditional
        allow=[f'read(C{i%m:04})', f'write(C{(i*7)%m:04}).from(Vpc)'] + ([f'assume(S{(i*13+1)%n:04})'] if i%3==0 else [])
    elif shape=='chaingrant':  # chain plus one grant somewhere: every set becomes grantable
        allow=[f'read(C{i%m:04})'] + ([f'assume(S{i+1:04})'] if i+1<n else ['grant(S0000)'])
    elif shape=='pattern':
        allow=['read("C*")', 'assume("S*")'] if i%2==0 else [f'write(C{i%m:04})']
    out.append(f'const S{i:04}: PermissionSet = {{ label: "s{i}", allow: [{", ".join(allow)}] }}')
out.append('cannot(S0000, "delete", C0000)')
print("\n".join(out))
