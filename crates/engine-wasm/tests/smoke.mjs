import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import * as engine from "@shinagawa-web/twinx-engine";

const manifest = new URL(import.meta.resolve("@shinagawa-web/twinx-engine/package.json"));
const meta = JSON.parse(readFileSync(manifest, "utf8"));
assert.equal(meta.name, "@shinagawa-web/twinx-engine");
assert.equal(meta.type, "module", "package.json must say \"type\": \"module\"");
const installed = readdirSync(new URL(".", manifest)).sort();
assert.deepEqual(installed, [
  "README.md",
  "package.json",
  "twinx_engine_wasm.d.ts",
  "twinx_engine_wasm.js",
  "twinx_engine_wasm_bg.wasm",
  "twinx_engine_wasm_bg.wasm.d.ts",
]);
for (const path of [meta.main, meta.types, meta.exports["."].types]) assert.ok(installed.includes(path.replace("./", "")), `${path} is not in the package`);

const wasm = import.meta.resolve("@shinagawa-web/twinx-engine/twinx_engine_wasm_bg.wasm");
engine.initSync({ module: readFileSync(new URL(wasm)) });
const version = engine.version();
assert.deepEqual({ engine: version.engine, nginx: version.nginx, default: version.default }, { engine: meta.version, nginx: "1.30.6", default: "1.30" });
assert.deepEqual(version.versions[0], { minor: "1.18", tag: "release-1.18.0" });
assert.ok(!engine.directives("1.18").some((d) => d.name === "early_hints") && engine.directives().some((d) => d.name === "early_hints"));

const tree = engine.parse(
  {
    "nginx.conf": "events {}\nhttp {\n    include conf.d/*.conf;\n}\n",
    "conf.d/site.conf": "# site\nserver {\n    listen 8080;\n    location / { return 200 \"ok\"; }\n}\n",
  },
  "nginx.conf",
);
assert.deepEqual(tree, {
  directives: [
    { name: "events", args: [], block: [], at: { file: "nginx.conf", line: 1 } },
    {
      name: "http",
      args: [],
      block: [
        {
          name: "server",
          args: [],
          block: [
            { name: "listen", args: ["8080"], block: null, at: { file: "conf.d/site.conf", line: 3 } },
            {
              name: "location",
              args: ["/"],
              block: [{ name: "return", args: ["200", "ok"], block: null, at: { file: "conf.d/site.conf", line: 4 } }],
              at: { file: "conf.d/site.conf", line: 4 },
            },
          ],
          at: { file: "conf.d/site.conf", line: 2 },
        },
      ],
      at: { file: "nginx.conf", line: 2 },
    },
  ],
});

assert.deepEqual(engine.parse({ "nginx.conf": "http {\n" }, "nginx.conf").error, {
  message: "unexpected end of file, expecting \"}\"",
  file: "nginx.conf",
  line: 2,
});

const clean = { error: null, notes: [], warnings: [], ignored: [], conflicts: [], advice: [], start: ["using the \"epoll\" event method", "nginx/1.30.6", "start worker processes", "start worker process <pid>"].map((message) => ({ message, file: null, line: null })), refused: false, wrapped: false };
assert.deepEqual(engine.check({ "t.conf": "events { }\nhttp {\nproxy_timeout 1s;\n}" }, "t.conf"), {
  ...clean,
  error: { message: "\"proxy_timeout\" directive is not allowed here", file: "t.conf", line: 3 },
  start: [],
  refused: true,
});
assert.deepEqual(
  engine.check(
    {
      "nginx.conf": "events {} http {\n    include conf.d/*.conf;\n}\n",
      "conf.d/site.conf": "more_set_headers \"X: y\";\nserver {\n    listen 127.0.0.1:8080;\n    location / {\n        access_by_lua_file x.lua;\n    }\n}\n",
    },
    "nginx.conf",
  ),
  {
    ...clean,
    error: { message: "unknown directive \"more_set_headers\"", file: "conf.d/site.conf", line: 1 },
    start: [],
    refused: true,
    notes: [
      { message: "unknown directive \"more_set_headers\", perhaps from a third-party module", file: "conf.d/site.conf", line: 1 },
      { message: "\"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run", file: "conf.d/site.conf", line: 5 },
    ],
  },
);

const noCertificate = { message: "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive", file: "nginx.conf", line: 3 };
const tls = { "nginx.conf": "events { }\nhttp {\n    server {\n        listen 443 ssl;\n    }\n}\n" };
assert.deepEqual(engine.check(tls, "nginx.conf"), { ...clean, error: noCertificate, start: [], refused: true });
const explained = engine.explain(tls, "nginx.conf", { scheme: "https", host: "example.com", method: "GET", path: "/" });
assert.deepEqual([explained.error, explained.notes, explained.server?.line], [null, [noCertificate], 3]);
const partly = engine.check({ "nginx.conf": "events { }\nhttp {\n    server {\n        listen 443 ssl;\n        include tls.conf;\n    }\n}\n" }, "nginx.conf");
assert.deepEqual([partly.error, partly.refused, partly.notes.at(-1)], [null, false, noCertificate]);
const wrapped = engine.check({ "site.conf": "server {\n    listen 443 ssl;\n}\n" }, "site.conf");
assert.deepEqual(wrapped, { ...clean, notes: [{ ...noCertificate, file: "site.conf", line: 1 }], wrapped: true });
const quic = engine.check({ "nginx.conf": "events { }\nhttp {\n    server {\n        listen 443 ssl;\n        listen 443 quic;\n    }\n}\n" }, "nginx.conf");
assert.deepEqual([quic.error, quic.refused], [noCertificate, true]);
const serverless = engine.check({ "nginx.conf": "events { }\nhttp {\n    upstream u {\n        include servers.conf;\n    }\n}\n" }, "nginx.conf");
assert.deepEqual([serverless.error, serverless.refused, serverless.notes.some((n) => n.message === "no servers are inside upstream")], [null, false, true]);
const cached = engine.check({ "site.conf": "server {\n    listen 80;\n    proxy_cache one;\n}\n" }, "site.conf");
assert.deepEqual([cached.error, cached.refused, cached.notes], [null, false, [{ message: "\"proxy_cache\" zone \"one\" is unknown", file: "site.conf", line: 3 }]]);
const lateFormat = engine.check({ "nginx.conf": "events { }\nhttp {\n    server {\n        listen 127.0.0.1:8080;\n        access_log a.log m;\n    }\n    log_format m \"$status\";\n}\n" }, "nginx.conf");
assert.deepEqual([lateFormat.error, lateFormat.refused], [{ message: "unknown log format \"m\"", file: "nginx.conf", line: 5 }, true]);
const lateStreamFormat = engine.check({ "nginx.conf": "events { } stream {\n    server {\n        listen 9000;\n        return a;\n        access_log a.log m;\n    }\n    log_format m \"$status\";\n}\n" }, "nginx.conf");
assert.deepEqual([lateStreamFormat.error, lateStreamFormat.refused], [{ message: "unknown log format \"m\"", file: "nginx.conf", line: 5 }, true]);
const lateSiteFormat = engine.check({ "site.conf": "server {\n    listen 80;\n    access_log a.log m;\n}\nlog_format m \"$status\";\n" }, "site.conf");
assert.deepEqual([lateSiteFormat.error, lateSiteFormat.refused, lateSiteFormat.notes.find((n) => n.message.startsWith("unknown log format"))], [null, false, { message: "unknown log format \"m\", read as \"combined\"", file: "site.conf", line: 3 }]);

const site = { "nginx.conf": "events { }\nhttp {\n    include conf.d/*.conf;\n}\n", "conf.d/site.conf": "server {\n    listen 80 default_server;\n    root /srv;\n    location ~ \\.php$ {\n        return 403;\n    }\n}\n" };
const denied = { name: "return", value: "403", file: "conf.d/site.conf", line: 5 };
assert.deepEqual(engine.explain(site, "nginx.conf", { scheme: "http", host: "example.com", method: "GET", path: "/a.php?b" }), {
  error: null,
  notes: [],
  handshake: null,
  status: null,
  server: { file: "conf.d/site.conf", line: 1, reason: "default_server", name: null, address: "0.0.0.0:80", default_at: { file: "conf.d/site.conf", line: 2 } },
  location: { file: "conf.d/site.conf", line: 4, reason: "regex", args: ["~", "\\.php$"], adds_slash: false },
  settings: [
    { name: "root", value: "/srv", file: "conf.d/site.conf", line: 3 },
    { name: "index", value: "index.html", file: null, line: null },
  ],
  not_evaluated: [denied],
  steps: ["location \\.php$", "return conf.d/site.conf:5 403"],
  answer: { status: 403, text: "", location: null },
  may_differ: true,
});

const numbers = readFileSync("numbers.tsv", "utf8").trimEnd().split("\n").map((row) => row.split("\t"));
assert.ok(numbers.length > 400, `${numbers.length} rows of numbers.tsv`);
for (const [text, error] of numbers) assert.equal(engine.check({ "t.conf": text }, "t.conf").error?.message ?? "", error, text);

const looping = { "nginx.conf": "\ninclude nginx.conf;\ninclude nginx.conf;\n" };
const tooMany = { message: "open() \"nginx.conf\" failed (24: Too many open files)", file: "nginx.conf", line: 2 };
assert.deepEqual(engine.parse(looping, "nginx.conf"), { error: tooMany });
assert.deepEqual(engine.check(looping, "nginx.conf"), { ...clean, error: tooMany, start: [], refused: true });
assert.deepEqual(engine.check({ "nginx.conf": "events { }\n" }, "nginx.conf"), clean);

const geo = { "nginx.conf": "events { }\nhttp { geo $g { ranges; include r.conf; } }\n", "r.conf": "10.0.0.0-10.0.0.255 a;\n", "r.conf.bin": "" };
const timed = (mtimes) => JSON.stringify(engine.check(geo, "nginx.conf", undefined, true, { mtimes }));
assert.equal(timed(null), JSON.stringify(engine.check(geo, "nginx.conf", undefined, true)));
assert.ok(timed({ "r.conf": 1000, "r.conf.bin": 999 }).includes("stale binary geo range base"));
assert.ok(timed({ "r.conf": 1000, "r.conf.bin": 1001 }).includes("incompatible binary geo range base"));
assert.match(timed({ "r.conf": 1.5 }), /host must be an object/);
const located = (host) => engine.explain(geo, "nginx.conf", { scheme: "http", host: "a", method: "GET", path: "/" }, undefined, host).error?.message ?? "";
assert.equal(located({ mtimes: { "r.conf": 1000, "r.conf.bin": 1001 } }), located());
assert.match(located({ mtimes: { "r.conf": 1.5 } }), /host must be an object/);
const controlled = (control_api) => engine.check({ "nginx.conf": "master_process off;\nevents { }\n" }, "nginx.conf", "1.31", true, { control_api }).start.map((s) => s.message);
assert.equal(controlled(true)[2], "control API unavailable in single process mode");
assert.equal(controlled(false).length, 2);

const directives = engine.directives();
const contexts = (name, module) => directives.find((d) => d.name === name && d.module === module).contexts;
assert.deepEqual(contexts("proxy_pass", "ngx_http_proxy_module"), ["location", "if in location", "limit_except"]);
assert.deepEqual(contexts("proxy_pass", "ngx_stream_proxy_module"), ["server"]);
assert.deepEqual(contexts("worker_connections", "ngx_event_core_module"), ["events"]);
assert.deepEqual(contexts("worker_processes", "ngx_core_module"), ["main"]);
assert.deepEqual(contexts("keepalive", "ngx_http_upstream_keepalive_module"), ["upstream"]);
assert.ok(engine.variables().some((v) => v.name === "remote_addr" && v.protocol === "http"));
console.log(`smoke: ${directives.length} directives, ${engine.variables().length} variables, ${numbers.length} numbers, engine ${meta.version}`);
