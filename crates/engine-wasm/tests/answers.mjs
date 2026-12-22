import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { gzipSync } from "node:zlib";
import * as engine from "@shinagawa-web/twinx-engine";

const wasm = readFileSync(new URL(import.meta.resolve("@shinagawa-web/twinx-engine/twinx_engine_wasm_bg.wasm")));
engine.initSync({ module: wasm });
const main = "/t/nginx.conf";
const [commands, ...natives] = readFileSync(process.argv[2], "utf8").trimEnd().split("\n").map((line) => JSON.parse(line));

const failed = [];
const standIn = /(^|[^0-9.])0\.(?!0\.0\.0)\d+\.\d+\.\d+/;
const call = (text, from, ask) => {
  let answer;
  try {
    answer = ask(text);
  } catch (error) {
    failed.push(`${from}: ${error}\n${text.slice(0, 500)}`);
  }
  if (answer && standIn.test(JSON.stringify(answer)) && !standIn.test(text)) failed.push(`${from}: shows a stand-in address\n${JSON.stringify(answer)}`);
  return answer;
};
const check = (text, from) => call(text, from, () => engine.check({ [main]: text }, main));
const explain = (text, from, request) => call(text, from, () => engine.explain({ [main]: text }, main, request));
const root = { scheme: "http", host: "localhost", method: "GET", path: "/" };
const report = (what) => assert.equal(failed.length, 0, `${failed.length} ${what}\n${failed.slice(0, 20).join("\n\n")}`);
const seconds = (from) => ((performance.now() - from) / 1000).toFixed(1);

let start = performance.now();
let refused = 0;
const explained = { requests: 0, chosen: 0, located: 0 };
for (const [path, text, native, requests] of natives) {
  const answer = check(text, path);
  refused += answer?.refused ? 1 : 0;
  if (answer && !isDeepStrictEqual(answer, native)) failed.push(`${path}\nwasm:   ${JSON.stringify(answer)}\nnative: ${JSON.stringify(native)}\n${text.slice(0, 500)}`);
  for (const [request, expected] of requests) {
    const got = explain(text, path, request);
    explained.requests++;
    explained.chosen += got?.server ? 1 : 0;
    explained.located += got?.location ? 1 : 0;
    if (got && !isDeepStrictEqual(got, expected)) failed.push(`${path} ${JSON.stringify(request)}\nwasm:   ${JSON.stringify(got)}\nnative: ${JSON.stringify(expected)}\n${text.slice(0, 500)}`);
  }
}
report("configurations of the test files are answered differently");
assert.ok(explained.chosen > 5000 && explained.located > 2500, JSON.stringify(explained));
assert.ok(natives.length > 2000 && refused > 50, `${natives.length} configurations, ${refused} refused`);
console.log(`answers: ${natives.length} configurations of the test files, ${refused} refused, ${explained.requests} requests explained, ${explained.chosen} with a server, ${explained.located} with a location, the same as native, in ${seconds(start)} s`);

const around = {
  Main: [],
  Any: [],
  Events: ["events"],
  Http: ["http"],
  HttpServer: ["http", "server"],
  HttpLocation: ["http", "server", "location /"],
  HttpUpstream: ["http", "upstream u"],
  HttpServerIf: ["http", "server", "if ($uri)"],
  HttpLocationIf: ["http", "server", "location /", "if ($uri)"],
  HttpLimitExcept: ["http", "server", "location /", "limit_except GET"],
  Stream: ["stream"],
  StreamServer: ["stream", "server"],
  StreamUpstream: ["stream", "upstream u"],
  Mail: ["mail"],
  MailServer: ["mail", "server"],
};
const odd = ["", "$", "あ", "-1", "${", "18446744073709551615", "4294967296", "213503982334602d", "@あ", "あ=あ", "[あ]:1", "~(", "unix:あ:あ", "http://あああ", "zone=a:99999999999999m", "shared:a:99999999999999m", "syslog:server=あ", "a.example:80", "x".repeat(4000)];
const quote = (word) => `"${word.replace(/[\\"]/g, "\\$&")}"`;
const placed = (context, text) => `${context === "Events" ? "" : "events { }\n"}${around[context].map((b) => `${b} {\n`).join("")}${text}\n${"}".repeat(around[context].length)}\n`;
start = performance.now();
let count = 0;
const seen = new Set();
for (const [name, context, most, block] of commands) {
  if (name === "include" || seen.has(`${name} ${context}`)) continue;
  seen.add(`${name} ${context}`);
  for (let n = 0; n <= Math.min(most, 4) + 1; n++) {
    for (const [i, value] of (n === 0 ? [""] : n > most ? odd.slice(0, 2) : odd).entries()) {
      const args = Array.from({ length: n }, (_, k) => quote(k + 1 < n && i > 2 ? ["$a", "1"][i % 2] : value)).join(" ");
      const end = block ? (i % 2 ? `{ ${quote(value)} ${quote(value)}; }` : "{ }") : ";";
      const text = placed(context, `${name} ${args}${end}`);
      check(text, `${name} in ${context}`);
      explain(text, `explain ${name} in ${context}`, root);
      count++;
    }
  }
}
report("odd arguments fail");
assert.ok(count > 10000, `${count}`);
console.log(`answers: ${count} odd arguments without a trap in ${seconds(start)} s`);

const nest = (open) => `events { }\n${open.map((b) => `${b} {\n`).join("")}${"}\n".repeat(open.length)}`;
const full = (head, inner) => nest([...head, ...Array(32 - head.length).fill(inner)]);
const bytes = 4_000_000;
const deep = {
  locations: full(["http", "server"], "location /"),
  "blocks of unknown directives": full([], "a"),
  "ifs in a location": full(["http", "server", "location /"], "if ($uri)"),
  "blocks without an end": "a {\n".repeat(bytes / 4),
  "groups in a regular expression": placed("HttpServer", `location ~ ${"(".repeat(1900)}a${")".repeat(1900)} { }`),
  "groups up to the limit of regex": placed("HttpServer", `location ~ ${"(".repeat(240)}a${")".repeat(240)} { }`),
  "a large repetition": placed("HttpServer", "location ~ \"(\\\\w{1000}){1000}\" { }"),
  "a large hash": placed("Http", "server_names_hash_max_size 9223372036854775807;\nserver { server_name a b; }\nserver { server_name c; }"),
  "unread includes in blocks with long names": `events { }\n${`${"a".repeat(4000)} {\n`.repeat(30)}${"include x;\n".repeat(17000)}${"}\n".repeat(30)}`,
  "a large weight in stream": placed("StreamUpstream", "hash $remote_addr consistent;\nserver 127.0.0.1:1 weight=100000000;"),
  "a large weight in http": placed("HttpUpstream", "hash $remote_addr consistent;\nserver 127.0.0.1:1 weight=100000000;"),
};
for (const [what, text] of Object.entries(deep)) {
  check(text, what);
  explain(text, `explain ${what}`, root);
}
let files = { [main]: "events { }\ninclude nginx.conf;\n" };
assert.equal(engine.check(files, main).error.message, '"events" directive is duplicate');
files = { [main]: "include nginx.conf;\n" };
assert.match(engine.check(files, main).error.message, /Too many open files/);
files = Object.fromEntries(Array.from({ length: 60 }, (_, i) => [i ? `/t/f${i}` : main, i < 59 ? `include f${i + 1};\n`.repeat(2) : "a;"]));
assert.match(engine.check(files, main).error.message, /is too large to be read here/);
report("deep or large configurations fail");
assert.deepEqual(engine.check({ [main]: "events { }\n" }, main), { error: null, notes: [], warnings: [], ignored: [], conflicts: [], advice: [], start: ["using the \"epoll\" event method", "nginx/1.30.6", "start worker processes", "start worker process <pid>"].map((message) => ({ message, file: null, line: null })), refused: false, wrapped: false });

const typical = `worker_processes auto;
events { worker_connections 1024; }
http {
    include mime.types;
    log_format main '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent';
    access_log /var/log/nginx/access.log main;
    sendfile on;
    gzip on;
    gzip_types text/css application/json application/javascript;
    map $http_upgrade $connection_upgrade { default upgrade; "" close; }
    limit_req_zone $binary_remote_addr zone=login:10m rate=5r/s;
    upstream app { server 10.0.0.1:8080; server 10.0.0.2:8080 backup; keepalive 16; }
    server { listen 80; server_name example.com www.example.com; return 301 https://example.com$request_uri; }
    server {
        listen 443 ssl;
        http2 on;
        server_name example.com;
        ssl_certificate /etc/ssl/example.com.pem;
        ssl_certificate_key /etc/ssl/example.com.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        root /srv/www;
        location / { try_files $uri $uri/ @app; }
        location @app { proxy_pass http://app; proxy_set_header Host $host; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade; }
        location /login { limit_req zone=login burst=10 nodelay; proxy_pass http://app; }
        location ~* \\.(css|js|png|jpg|svg)$ { expires 30d; add_header Cache-Control public; }
        location ~ /\\.git { deny all; }
        location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; }
    }
}
`;
assert.equal(engine.check({ [main]: typical }, main).error, null);
start = performance.now();
for (let i = 0; i < 200; i++) engine.check({ [main]: typical }, main);
console.log(`answers: ${((performance.now() - start) / 200).toFixed(2)} ms for a typical configuration, ${wasm.length} bytes of wasm, ${gzipSync(wasm, { level: 9 }).length} gzipped`);

const site = `events { }
http {
    server { listen 80; listen [::]:80; listen a.example:80; listen unix:/t/s; server_name ~^(?<n>.+)\\.example$ *.b "";
        location / { } location = / { } location /p/ { proxy_pass http://127.0.0.1:1; } location ~ ^/(.*)\\.php$ { } location ~* \u00e9 { } }
}
`;
const long = "x".repeat(1_000_000);
const texts = ["", " ", "/", "a", "a b", "/\0", "\0", "\r\n", "/\r\nHost: b", "/..", "/../..", "/a/../../b", "/a/./../b/", "//", "/%", "/%0", "/%zz", "/%00", "/%ff%fe", "/%c3%a9", "/\u00e9", "/\u3042", "\u3042", "\ud800", "/\ud800", "/?", "/#", "/?#", "?", "#", "*", "http://", "http://a", "http://[/", "http://a?b", "[", "]", "[]", "[::1]", "::1", "[::1", "a:b", "a:", ":", "a:99999", ".", "..", "a..b", "*.b", "/p", "/x.php", long, `/${long}`, "/a".repeat(500_000), "/..".repeat(300_000), "/%41".repeat(250_000)];
const requests = [undefined, null, 0, 1n, "", "x", true, [], {}, () => 1, Symbol("a"), new Map(), [[[[]]]], JSON.parse("[".repeat(5000) + "]".repeat(5000)), { ...root, more: JSON.parse("[".repeat(5000) + "]".repeat(5000)) }];
const loop = { ...root };
loop.headers = loop;
requests.push(loop);
for (const key of ["scheme", "host", "method", "path"]) for (const value of [...texts, undefined, null, 1, 1n, {}, []]) requests.push({ ...root, [key]: value });
for (const port of [undefined, null, 0, 80, 81, 65535, 65536, -1, 0.5, 1e21, NaN, Infinity, "80", "", {}, []]) requests.push({ ...root, port });
for (const value of texts) requests.push({ ...root, headers: { [value]: "a" } }, { ...root, headers: { Host: value } }, { ...root, headers: { "X-A": value } });
for (const headers of [null, 1, "", [], ["a"], { a: 1 }, { a: null }, { a: {} }, { Host: "a", host: "b" }, Object.fromEntries(Array.from({ length: 20000 }, (_, i) => [`x-${i}`, "a"]))]) requests.push({ ...root, headers });
start = performance.now();
const outcomes = { error: 0, status: 0, server: 0 };
for (const [i, request] of requests.entries()) {
  const answer = explain(site, `odd request ${i}`, request);
  const given = ["error", "status", "server"].filter((key) => answer?.[key]);
  if (given.length === 1) outcomes[given[0]]++;
  else failed.push(`odd request ${i}: ${JSON.stringify(answer)?.slice(0, 500)}`);
}
report("odd requests fail");
assert.ok(Object.values(outcomes).every((n) => n > 10), JSON.stringify(outcomes));
console.log(`answers: ${requests.length} odd requests without a trap in ${seconds(start)} s, ${JSON.stringify(outcomes)}`);
