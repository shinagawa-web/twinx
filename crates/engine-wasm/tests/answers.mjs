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
const check = (text, from) => {
  let answer;
  try {
    answer = engine.check({ [main]: text }, main);
  } catch (error) {
    failed.push(`${from}: ${error}\n${text.slice(0, 500)}`);
  }
  if (answer && standIn.test(JSON.stringify(answer)) && !standIn.test(text)) failed.push(`${from}: shows a stand-in address\n${JSON.stringify(answer)}`);
  return answer;
};
const report = (what) => assert.equal(failed.length, 0, `${failed.length} ${what}\n${failed.slice(0, 20).join("\n\n")}`);
const seconds = (from) => ((performance.now() - from) / 1000).toFixed(1);

let start = performance.now();
let refused = 0;
for (const [path, text, native] of natives) {
  const answer = check(text, path);
  refused += answer?.refused ? 1 : 0;
  if (answer && !isDeepStrictEqual(answer, native)) failed.push(`${path}\nwasm:   ${JSON.stringify(answer)}\nnative: ${JSON.stringify(native)}\n${text.slice(0, 500)}`);
}
report("configurations of the test files are answered differently");
assert.ok(natives.length > 2000 && refused > 50, `${natives.length} configurations, ${refused} refused`);
const tally = {};
for (const [, , n] of natives) { const m = n.error ? n.error.message.replace(/"[^"]*"/g, "Q").slice(0, 90) : n.refused ? "refused by a note" : "accepted"; tally[m] = (tally[m] ?? 0) + 1; }
for (const [m, c] of Object.entries(tally).sort((a, b) => b[1] - a[1]).slice(0, 14)) console.log(`TRIAL ${c} ${m}`);
for (const [p, , n] of natives.slice(0, 96)) if (n.error) console.log(`TRIAL ${p} ${JSON.stringify(n.error.message.slice(-160))}`);
console.log(`answers: ${natives.length} configurations of the test files, ${refused} refused, the same as native, in ${seconds(start)} s`);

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
      check(placed(context, `${name} ${args}${end}`), `${name} in ${context}`);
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
  "a large weight in stream": placed("StreamUpstream", "hash $remote_addr consistent;\nserver 127.0.0.1:1 weight=100000000;"),
  "a large weight in http": placed("HttpUpstream", "hash $remote_addr consistent;\nserver 127.0.0.1:1 weight=100000000;"),
};
for (const [what, text] of Object.entries(deep)) check(text, what);
let files = { [main]: "events { }\ninclude nginx.conf;\n" };
assert.match(engine.check(files, main).error.message, /Too many open files/);
files = Object.fromEntries(Array.from({ length: 60 }, (_, i) => [i ? `/t/f${i}` : main, i < 59 ? `include f${i + 1};\n`.repeat(2) : "a;"]));
assert.match(engine.check(files, main).error.message, /is too large to be read here/);
report("deep or large configurations fail");
assert.deepEqual(engine.check({ [main]: "events { }\n" }, main), { error: null, notes: [], warnings: [], ignored: [], conflicts: [], refused: false, wrapped: false });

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
