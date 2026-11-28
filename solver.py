import re, json, base64
t = open('a.txt').read().replace('\f','').replace('\n',' ')
parts = [p.strip() for p in re.split(r'(?=\{"timestamp")', t) if p.strip()]
alerts = [json.loads(p) for p in parts]
norm = lambda s: s.replace(' ','')
chain = sorted((a for a in alerts if norm(a.get('chain_id','')) == 'ATTACK-ALPHA'),
               key=lambda a: norm(a['timestamp']))
pats = [r'--stage (\w+)', r'--beacon (\w+)', r'beacon data: (\w+)',
        r'\.systemd-(\w+)', r'\.cache_(\w+)']
frag = []
for a in chain:
    for p in pats:
        m = re.search(p, a['full_log'])
        if m:
            frag.append(m.group(1)); break
print(frag)
print(base64.b64decode(''.join(frag)).decode())
