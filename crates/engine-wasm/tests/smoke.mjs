import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const pkg = new URL("../pkg/", import.meta.url);
const engine = createRequire(pkg)("./twinx_engine_wasm.js");
const meta = JSON.parse(readFileSync(new URL("package.json", pkg), "utf8"));

assert.equal(meta.name, "@shinagawa-web/twinx-engine");
assert.deepEqual(engine.version(), { engine: meta.version, nginx: "1.30.6" });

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
  message: "unexpected end of file, expecting \";\" or \"}\"",
  file: "nginx.conf",
  line: 1,
});

const directives = engine.directives();
assert.ok(directives.some((d) => d.name === "proxy_pass" && d.module === "ngx_http_proxy_module"));
assert.ok(engine.variables().some((v) => v.name === "remote_addr" && v.protocol === "http"));
console.log(`smoke: ${directives.length} directives, ${engine.variables().length} variables, engine ${meta.version}`);
