import collections
import fcntl
import json
import signal
import socket
import struct
import sys

SOL_PACKET, PACKET_STATISTICS, PACKET_VNET_HDR, PACKET_OUTGOING, SO_RCVBUFFORCE = 263, 6, 15, 4, 33
SIOCGIFMTU = 0x8921
VNET, ETHERNET, UDP = 10, 14, 17


def read(data):
    gso = struct.unpack_from("=H", data, 4)[0] if data[1] else 0
    ip = data[VNET + ETHERNET:]
    if len(ip) < 28 or ip[0] >> 4 != 4 or ip[9] != UDP:
        return None
    port, _, length = struct.unpack_from("!HHH", ip, (ip[0] & 15) * 4)
    return port, length - 8, gso


def main(names):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    mtu = struct.unpack_from("=i", fcntl.ioctl(sock, SIOCGIFMTU, struct.pack("16s16x", b"lo")), 16)[0]
    sock.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 128 << 20)
    sock.bind(("lo", 0))
    sock.settimeout(0.5)
    going = [True]
    signal.signal(signal.SIGTERM, lambda *_: going.clear())
    print("listening", file=sys.stderr, flush=True)
    sizes, sends = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    while going:
        try:
            data, where = sock.recvfrom(128)
        except TimeoutError:
            continue
        if where[2] != PACKET_OUTGOING or not (found := read(data)):
            continue
        port, length, gso = found
        if port not in names:
            continue
        whole, rest = divmod(length, gso) if gso else (0, length)
        if whole:
            sizes[port][gso] += whole
        if rest:
            sizes[port][rest] += 1
        sends[port][whole + bool(rest)] += 1
    seen, dropped = struct.unpack("=II", sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    servers = {}
    for port, name in names.items():
        total = sum(n * size for size, n in sizes[port].items())
        servers[name] = {
            "packets": sum(sizes[port].values()), "sends": sum(sends[port].values()),
            "sizes": [{"udp_payload": size, "ip_packet": size + 28, "packets": n, "percent_of_bytes": round(size * n * 100 / total, 2)}
                      for size, n in sorted(sizes[port].items(), key=lambda kv: -kv[0] * kv[1])[:12]],
            "packets_in_one_send": [{"packets": k, "sends": n} for k, n in sends[port].most_common(6)]}
    json.dump({"note": "Read from the loopback interface with the segment size the kernel was given, in a run of its own that gives no speed. "
                       "The sizes are the 12 with the most bytes.",
               "mtu": mtu, "seen": seen, "dropped": dropped, "servers": servers}, sys.stdout, indent=1)


if __name__ == "__main__":
    main({int(port): name for name, _, port in (a.partition("=") for a in sys.argv[1:])})
