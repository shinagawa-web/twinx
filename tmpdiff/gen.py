import ctypes, ctypes.util, random, subprocess, sys, collections
L = ctypes.CDLL(sys.argv[1]); seed = int(sys.argv[2]); N = int(sys.argv[3]); cmd = sys.argv[4:]
P = ctypes.c_void_p; S = ctypes.c_size_t
L.pcre2_compile_8.restype = P; L.pcre2_compile_8.argtypes = [ctypes.c_char_p, S, ctypes.c_uint32, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(S), P]
L.pcre2_match_data_create_from_pattern_8.restype = P; L.pcre2_match_data_create_from_pattern_8.argtypes = [P, P]
L.pcre2_match_8.argtypes = [P, ctypes.c_char_p, S, S, ctypes.c_uint32, P, P]
L.pcre2_get_ovector_pointer_8.restype = ctypes.POINTER(S); L.pcre2_get_ovector_pointer_8.argtypes = [P]
L.pcre2_get_ovector_count_8.argtypes = [P]; L.pcre2_code_free_8.argtypes = [P]; L.pcre2_match_data_free_8.argtypes = [P]
L.pcre2_get_error_message_8.argtypes = [ctypes.c_int, ctypes.c_char_p, S]; L.pcre2_config_8.argtypes = [ctypes.c_uint32, P]
v = ctypes.create_string_buffer(64); L.pcre2_config_8(11, v); print("PCRE2", v.value.decode())
R = random.Random(seed)
class G:
    def __init__(s): s.n = 0; s.names = []
    def alt(s, d): return b'|'.join(s.seq(d) for _ in range(R.choice([1, 1, 1, 2, 2, 3])))
    def seq(s, d): return b''.join(s.item(d) for _ in range(R.choice([0, 1, 1, 2, 2, 3])))
    def item(s, d):
        a, q = s.atom(d)
        if q and R.random() < .38: a += R.choice([b'*', b'+', b'?', b'{2}', b'{1,2}', b'{0,2}', b'{2,}', b'*', b'+', b'{0}', b'{,2}', b'{x}']) + R.choice([b'', b'', b'', b'?', b'?', b'+'])
        return a
    def fixed(s): return b'|'.join(b''.join(R.choice([b'a', b'b', b'.', b'[ab]', b'\\w', b'\\n', b'(?:a|b)', b'a{2}', b'^', b'\\b', b'(?=a)', b'(?!b)', b'A', b'\xa9']) for _ in range(R.randint(0, 3))) for _ in range(R.choice([1, 1, 2])))
    def atom(s, d):
        r = R.random()
        if d <= 0 or r < .5:
            return R.choice([b'a', b'a', b'b', b'b', b'c', b'A', b'.', b'\\n', b'\xc3', b'\xa9', b'[ab]', b'[^a]', b'[^b\\n]', b'[a-c]', b'[^\\W_]', b'[[:upper:]]', b'[\\w-]', b'[a-c-]', b'[[:^alpha:]c]', b'[\\xa0-\\xff]', b'\\w', b'\\W', b'\\d', b'\\s', b'\\S', b'\\N', b'\\R', b'\\h', b'\\v', b'\\x61', b'1', b'\\Qab\\E', b'(?:ab|a|abc)', b'(?:ab|aab|b)', b'(?:a|b)*+', b'(?:ab|a)++', b'(?>(?:a|b)*)', b'(?!(?:a|ab)*c)', b'(?i:aB|Ab1|ab)', b'(?=(?:a|b)+c)', b'(?>(?:a?b?)*)']), True
        if r < .58: return R.choice([b'^', b'$', b'\\A', b'\\z', b'\\Z', b'\\b', b'\\B', b'\\G', b'(?i)', b'(?s)', b'(?m)', b'(?-i)', b'(?x) ', b'\\K', b'(?#c)']), R.random() < .02
        if r < .68 and s.n: return b'\\' + str(R.randint(1, min(9, s.n + (R.random() < .1)))).encode(), True
        if r < .70 and s.names: return R.choice([b'\\k<%s>', b'(?P=%s)', b'\\g{%s}', b"\\k'%s'"]) % R.choice(s.names), True
        if r < .71 and s.n: return R.choice([b'\\g{-1}', b'\\g1']), True
        if r < .81: s.n += 1; return b'(' + s.alt(d - 1) + b')', True
        if r < .84:
            s.n += 1; n = b'n%d' % s.n; x = R.choice([b'(?<%s>', b'(?P<%s>', b"(?'%s'"]) % n; s.names.append(n); return x + s.alt(d - 1) + b')', True
        if r < .88: return b'(?:' + s.alt(d - 1) + b')', True
        if r < .91: return b'(?>' + s.alt(d - 1) + b')', True
        if r < .94: return R.choice([b'(?=', b'(?!']) + s.alt(d - 1) + b')', R.random() < .2
        if r < .97: return R.choice([b'(?<=', b'(?<!']) + s.fixed() + b')', R.random() < .1
        if r < .98: return b'(?|(a)|(b)|' + s.seq(0) + b')', True
        return R.choice([b'(?i:', b'(?s:', b'(?m:', b'(?^:', b'(?-i:']) + s.alt(d - 1) + b')', True
def subject():
    if R.random() < .15: return b''.join(R.choice([b'a', b'b', b'ab', b'aab', b'c', b'\n']) * R.choice([1, 2, 20, 45, 70]) for _ in range(R.randint(1, 4)))
    return bytes(R.choice(b'aaaabbbccAB\n\n1 \xc3\xa9_') for _ in range(R.choice([0, 1, 2, 3, 3, 4, 4, 5, 6, 8])))
jobs = []; lines = []
for _ in range(N):
    g = G(); p = g.alt(3)
    if not p or len(p) > 60: continue
    c = R.random() < .25; subs = [subject() for _ in range(12)]
    jobs.append((c, p, subs)); lines.append(('i' if c else '-') + ' ' + p.hex() + ' ' + ' '.join(s.hex() for s in subs))
def pcre(c, p, subs, o2=0):
    e, o = ctypes.c_int(), S(); code = L.pcre2_compile_8(p, len(p), (8 if c else 0) | o2, e, o, None)
    if not code:
        b = ctypes.create_string_buffer(200); L.pcre2_get_error_message_8(e.value, b, 200); return 'refused ' + b.value.decode()
    md = L.pcre2_match_data_create_from_pattern_8(code, None); ov = L.pcre2_get_ovector_pointer_8(md); n = L.pcre2_get_ovector_count_8(md); out = []
    for s in subs:
        rc = L.pcre2_match_8(code, s, len(s), 0, 0, md, mc)
        if rc == -1: out.append('none')
        elif rc < 0: out.append('error%d' % rc)
        else: out.append(','.join('-' if ov[2*i] == 2**64-1 else '%d:%d' % (ov[2*i], ov[2*i+1]) for i in range(n)))
    L.pcre2_match_data_free_8(md); L.pcre2_code_free_8(code); return 'ok ' + ' '.join(out)
L.pcre2_match_context_create_8.restype = P; L.pcre2_match_context_create_8.argtypes = [P]; L.pcre2_set_match_limit_8.argtypes = [P, ctypes.c_uint32]
mc = L.pcre2_match_context_create_8(None); L.pcre2_set_match_limit_8(mc, 100000)
theirs = [pcre(*j) for j in jobs]
print('patterns', len(jobs), 'refused by PCRE2', sum(t.startswith('refused') for t in theirs), 'matches', sum(x not in ('none', 'ok') for t in theirs if t[0] == 'o' for x in t.split(' ')))
if not cmd: sys.exit()
ours = subprocess.run(cmd, input='\n'.join(lines) + '\n', capture_output=True, text=True).stdout.split('\n')
only_ours, only_theirs, bad, pairs, matched, limits, start, ourlimit = collections.defaultdict(list), collections.defaultdict(list), [], 0, 0, 0, 0, 0
for (c, p, subs), o, t in zip(jobs, ours, theirs, ):
    if o[0] != t[0]: (only_theirs[o] if o[0] == 'r' else only_ours[t]).append(p); continue
    if o[0] == 'r': continue
    for s, x, y in zip(subs, o[3:].split(' '), t[3:].split(' ')):
        if x == 'limit' or y[0] == 'e':
            limits += 1; ourlimit += x == 'limit' and y[0] != 'e'; continue
        pairs += 1; matched += y != 'none'
        if x != y:
            if pcre(c, p, [s], 0x10000)[3:] == x: start += 1
            else: bad.append((len(p) + len(s), c, p, s, x, y))
print('DIFF compared pairs', pairs, 'of them matching', matched, 'limits', limits, 'only ours', ourlimit, 'equal only without start optimization', start, 'different', len(bad), 'patterns', len({b[2] for b in bad}))
for name, d in (('REFUSED ONLY BY OURS', only_theirs), ('REFUSED ONLY BY PCRE2', only_ours)):
    for k, l in sorted(d.items(), key=lambda x: -len(x[1])): print('DIFF', name, len(l), k, sorted(l, key=len)[:4])
seen = set()
for _, c, p, s, x, y in sorted(bad, key=lambda b: b[0]):
    if p in seen: continue
    seen.add(p); print('DIFF', 'i' if c else '-', p, 'on', s, 'ours', x, 'pcre2', y)
    if len(seen) >= 45: break
