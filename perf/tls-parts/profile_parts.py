import json,re,collections,sys
d=json.load(open(sys.argv[1]+'/v0.17.0.json'))
F={'TLS, full handshakes':'TLS-full-handshakes','TLS, full handshakes, ECDSA':'TLS-full-handshakes-ECDSA','TLS, resumed handshakes':'TLS-resumed-handshakes','TLS, static 1m':'TLS-static-1m'}
def part(o,s):
    if re.search(r'__bn_|_bn_|mulx4x_internal|bn_power|rsa|nistz256|ecdsa|p256|bigint|limbs|LIMBS',s): return 'signature'
    if re.search(r'25519|^fe|fe4_|fe_|agreement|ec::curve',s): return 'key exchange'
    if re.search(r'sha512|sha256|hkdf|hmac|digest|key_schedule|hash',s): return 'key schedule and hashes'
    if re.search(r'aes|gcm|ghash|aead|MessageEncrypter|MessageDecrypter|record_layer',s): return 'record encryption'
    if 'libc' in o:
        if re.search(r'free|malloc|realloc|calloc|0x0000000000(09|08)',s): return 'libc: malloc and other'
        if re.search(r'0x000000000017|mem',s): return 'libc: copying (guess, 0x17....)'
        return 'libc: malloc and other'
    if 'rustls' in s: return 'rustls, other'
    if 'twinx' in o: return 'twinx, tokio, std'
    return 'vdso and other'
for q in d['scenarios']:
    q=q if isinstance(q,dict) else d['scenarios'][q]
    n=q['name']; m=q['servers']['twinx']['median']; g=q['servers']['nginx']['median']
    c=collections.Counter(); left=[]
    for l in open(f'{sys.argv[1]}/profile/{F[n]}.txt'):
        x=re.match(r'\s+([\d.]+)%\s+(\S+)\s+\[.\]\s+(.*\S)',l)
        if x: c[part(x[2],x[3])]+=float(x[1])
    per=lambda m,k: m[k]*1e6/m['requests']
    u=per(m,'user_seconds'); k=per(m,'system_seconds')
    print(f"\n{n}: twinx {u+k:.0f} us (user {u:.0f}, system {k:.0f}); nginx {per(g,'cpu_seconds'):.0f} (user {per(g,'user_seconds'):.0f}, system {per(g,'system_seconds'):.0f}); listed {sum(c.values()):.1f}%")
    for p,v in c.most_common(): print(f"  {p:34}{v:6.1f}% of user {v/100*u:7.1f} us {v*u/(u+k):5.1f}% of all")
    print(f"  {'kernel':34}{'':15}{k:7.1f} us {100*k/(u+k):5.1f}% of all")
