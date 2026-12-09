import subprocess,sys
I='/private/tmp/claude-501/s/197959600708/scratchpad/audit/infracle'
gens={
 'paren':lambda n:'const R: Role = { label: "r" }\nconst P: Property = { label: "p", holds: always(' + '('*n + 'up(R)' + ')'*n + ') }\n',
 'list':lambda n:'const R: Role = { label: "r", requires: ' + '['*n + ']'*n + ' }\n',
 'ifcrev':lambda m:f'const V: I{m-1} = {{ label: "v" }}\n'+''.join(f'interface I{i} extends I{i-1} {{ }}\n' for i in range(m-1,0,-1))+'interface I0 extends Component { }\n',
 'req':lambda m:''.join(f'const R{i}: Role = {{ label: "r", requires: [R{i+1}] }}\n' for i in range(m)) + f'const R{m}: Role = {{ label: "r" }}\nconst S: Service = {{ label: "s", requires: [R0] }}\n',
 'dom':lambda m:''.join(f'const D{i}: Domain = {{ label: "r", estimate: 99.9, in: D{i+1} }}\n' for i in range(m)) + f'const D{m}: Domain = {{ label: "r" }}\n',
}
for k,g in gens.items():
    lo,hi=1,50000
    while hi-lo>max(1,lo//20):
        mid=(lo+hi)//2; open('t.infra','w').write(g(mid))
        r=subprocess.run([I,sys.argv[1] if len(sys.argv)>1 else 'check','t.infra'],capture_output=True)
        if r.returncode==134 or r.returncode<0: hi=mid
        else: lo=mid
    print(k,'ok at',lo,'crash at',hi)
