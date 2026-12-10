import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const name = "@shinagawa-web/twinx-engine";
const manifest = new URL(import.meta.resolve(`${name}/package.json`));
const { exports } = JSON.parse(readFileSync(manifest, "utf8"));
const script = exports?.["."]?.default;
const wasm = exports?.["./twinx_engine_wasm_bg.wasm"];
assert.ok(script, "package.json does not export the package's script");
assert.ok(wasm, "package.json does not export twinx_engine_wasm_bg.wasm");
const served = (path) => new URL(path, "http://127.0.0.1/pkg/").pathname;
const chrome =
  process.env.CHROME ??
  (process.platform === "darwin" ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "google-chrome");
const timeoutMs = 60_000;

const calls = (engine) => {
  const good = {
    "nginx.conf": "events {}\nhttp {\n    include conf.d/*.conf;\n}\n",
    "conf.d/site.conf": "server {\n    listen 8080;\n    location / { return 200 \"ok\"; }\n}\n",
  };
  return {
    version: engine.version(),
    include: engine.parse(good, "nginx.conf"),
    syntaxError: engine.parse({ "nginx.conf": "http {\n" }, "nginx.conf"),
    includeLoop: engine.parse({ "nginx.conf": "include nginx.conf;\ninclude nginx.conf;\n" }, "nginx.conf"),
    afterIncludeLoop: engine.parse(good, "nginx.conf"),
    check: engine.check({ "t.conf": "events { }\nhttp {\nproxy_timeout 1s;\n}" }, "t.conf"),
    nested: engine.check({ "t.conf": `events { }\nhttp {\nserver {\n${"location / {\n".repeat(30)}${"}".repeat(32)}` }, "t.conf"),
    tooNested: engine.check({ "t.conf": "a {\n".repeat(100000) }, "t.conf"),
    explain: engine.explain({ "t.conf": "events { }\nhttp {\nserver {\nlisten 80;\nlocation / { }\n}\n}" }, "t.conf", { scheme: "http", host: "a", method: "GET", path: "/x" }),
    directives: engine.directives(),
    variables: engine.variables(),
  };
};

const page = `<!doctype html>
<title>twinx-engine</title>
<script>
const report = (body) => fetch("/report", { method: "POST", body: JSON.stringify(body) });
addEventListener("error", (e) => report({ error: e.message ? e.message + " at " + e.filename + ":" + e.lineno : "cannot load " + (e.target.src || "the module script") }), true);
addEventListener("unhandledrejection", (e) => report({ error: String(e.reason) }));
</script>
<script type="importmap">${JSON.stringify({ imports: { [name]: served(script) } })}</script>
<script type="module">
import init, * as engine from "${name}";
await init();
report({ result: (${calls})(engine) });
</script>
`;

const files = {
  "/": ["text/html; charset=utf-8", () => page],
  [served(script)]: ["text/javascript", () => readFileSync(new URL(script, manifest))],
  [served(wasm)]: ["application/wasm", () => readFileSync(new URL(wasm, manifest))],
};

const reported = Promise.withResolvers();
const server = createServer(async (req, res) => {
  try {
    if (req.method === "POST" && req.url === "/report") {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      res.writeHead(204).end();
      reported.resolve({ ...JSON.parse(Buffer.concat(chunks)), agent: req.headers["user-agent"] });
      return;
    }
    const file = files[req.url];
    if (!file) {
      res.writeHead(404).end();
      return;
    }
    const body = file[1]();
    res.writeHead(200, { "content-type": file[0] }).end(body);
  } catch (error) {
    reported.reject(error);
    res.destroy();
  }
});
await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));

const profile = mkdtempSync(join(tmpdir(), "twinx-engine-chrome-"));
const browser = spawn(
  chrome,
  [
    "--headless=new",
    `--user-data-dir=${profile}`,
    "--remote-debugging-port=0",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--use-mock-keychain",
    `http://127.0.0.1:${server.address().port}/`,
  ],
  { stdio: ["ignore", "ignore", "pipe"], detached: true },
);
let groupKilled = false;
const killGroup = () => {
  if (groupKilled || browser.pid === undefined) return;
  groupKilled = true;
  try {
    process.kill(-browser.pid, "SIGKILL");
  } catch (error) {
    if (error.code !== "ESRCH" && error.code !== "EPERM") throw error;
  }
};
process.once("exit", killGroup);
for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => process.exit(1));
let stderr = "";
browser.stderr.on("data", (data) => (stderr += data));
const exited = new Promise((resolve) => {
  browser.once("error", (error) => {
    reported.reject(new Error(`cannot start Chrome: ${error.message}`));
    resolve();
  });
  browser.once("exit", (code, signal) => {
    killGroup();
    reported.reject(new Error(`Chrome ended (${code ?? signal}) before the page reported\n${stderr}`));
    resolve();
  });
});
const timer = setTimeout(
  () => reported.reject(new Error(`the page reported nothing in ${timeoutMs / 1000} seconds\n${stderr}`)),
  timeoutMs,
);

const removeProfile = async () => {
  for (let attempt = 1; ; attempt++) {
    try {
      rmSync(profile, { recursive: true, force: true });
      return;
    } catch (error) {
      if (attempt === 50) {
        console.warn(`browser: cannot remove the Chrome profile: ${error.message}`);
        return;
      }
      await sleep(100);
    }
  }
};

let report;
try {
  report = await reported.promise;
} finally {
  clearTimeout(timer);
  killGroup();
  await exited;
  browser.stderr.destroy();
  server.closeAllConnections();
  server.close();
  await removeProfile();
}
assert.equal(report.error, undefined, `the page failed to load the package: ${report.error}`);

const engine = await import(name);
engine.initSync({ module: readFileSync(new URL(import.meta.resolve(`${name}/twinx_engine_wasm_bg.wasm`))) });
const expected = JSON.parse(JSON.stringify(calls(engine)));
assert.deepEqual(report.result, expected);
assert.deepEqual(report.result.afterIncludeLoop, report.result.include);
console.log(
  `browser: ${report.result.directives.length} directives, ${report.result.variables.length} variables, engine ${report.result.version.engine}, the same as node in ${report.agent}`,
);
