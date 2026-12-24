import re
import sys

LEAST = 1000
PATHS = {
    "HTTP/1.1 connections": "5twinx4http10connection",
    "HTTP/1.1 answers": "5twinx4http8exchange",
    "the proxy": "5twinx4http5proxy",
    "the proxy cache": "5twinx5cache",
    "gzip": "4Gzip4code",
    "gunzip": "11miniz_oxide7inflate",
    "HTTP/2": "5twinx2h2",
    "HTTP/3": "5twinx2h3",
    "TLS": "_6rustls",
}


def main(path):
    highest = dict.fromkeys(PATHS, 0)
    functions = 0
    name = ""
    with open(path, errors="replace") as lines:
        for line in lines:
            if re.match(r"  \S.*:$", line):
                name = line.strip()
                functions += 1
            elif line.startswith("    Block counts:"):
                count = max((int(n) for n in re.findall(r"\d+", line)), default=0)
                for label, part in PATHS.items():
                    if part in name:
                        highest[label] = max(highest[label], count)
    print(f"pgo: {functions} functions in the profile")
    for label, count in highest.items():
        print(f"pgo: {label}: highest count {count}")
    missing = [label for label, count in highest.items() if count < LEAST]
    if missing:
        sys.exit(f"pgo: fewer than {LEAST} counts in the profile for: {', '.join(missing)}")


main(sys.argv[1])
