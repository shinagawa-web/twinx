import json, signal, socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, 35, 1)
s.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)
s.bind(("lo", 0))
seen = []


def end(*_):
    first, conns = {}, []
    for t, a, b, n in seen:
        if (a, b) in first:
            first[a, b].append((t, "c", n))
        elif (b, a) in first:
            first[b, a].append((t, "s", n))
        else:
            first[a, b] = [(t, "c", n)]
            conns.append((a, b))
    for a, b in conns:
        k = first[a, b]
        print("CONN", b, "%.4f" % k[0][0], json.dumps([[d, n, round((t - k[0][0]) * 1000, 3)] for t, d, n in k]))
    print("END", len(seen))
    sys.exit(0)


for sig in (signal.SIGTERM, signal.SIGQUIT):
    signal.signal(sig, end)
while True:
    data, anc, _, addr = s.recvmsg(64, 64)
    if addr[2] == 4 or data[9] != 17:
        continue
    sec, ns = struct.unpack("qq", anc[0][2][:16])
    h = (data[0] & 15) * 4
    a, b, n = struct.unpack("!HHH", data[h:h + 6])
    seen.append((sec + ns / 1e9, a, b, n - 8))
