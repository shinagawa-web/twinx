import { readFileSync } from "node:fs";
const dir = process.argv[2];
const js = readFileSync(`${dir}/twinx_engine_wasm.js`, "utf8");
const bytes = readFileSync(`${dir}/twinx_engine_wasm_bg.wasm`);
let k = 0;
const fresh = async () => {
  const m = await import(`data:text/javascript;base64,${Buffer.from(`${js}\n//${k++}`).toString("base64")}`);
  m.initSync({ module: bytes });
  return m;
};
const kinds = { location: [["http", "server"], "location /"], unknown: [[], "a"], server: [["http"], "server"], iff: [["http", "server", "location /"], "if ($uri)"] };
for (const [name, [head, inner]] of Object.entries(kinds)) {
  let lo = 4, hi = 20000, why = "";
  while (hi - lo > 1) {
    const n = (lo + hi) >> 1;
    const open = [...head, ...Array(n - head.length).fill(inner)];
    const m = await fresh();
    try { m.check({ t: `events { }\n${open.map((b) => `${b} {\n`).join("")}${"}\n".repeat(n)}` }, "t"); lo = n; } catch (e) { hi = n; why = String(e); }
  }
  console.log(`TRIAL depth ${name}: ${lo} works, ${hi} fails with ${why}`);
}
for (const [name, unit] of [["locations", (i) => `location /${i} { }\n`], ["servers", (i) => `server { listen 127.0.0.1:${i % 60000 + 1}; server_name s${i}; }\n`]]) {
  for (const size of [100_000, 1_000_000, 4_000_000]) {
    let text = "events { worker_connections 100000; }\nhttp {\n" + (name === "locations" ? "server {\n" : "");
    for (let i = 0; text.length < size; i++) text += unit(i);
    text += name === "locations" ? "}}\n" : "}\n";
    const m = await fresh();
    const t = performance.now();
    let got;
    try { got = JSON.stringify(m.check({ t: text }, "t")).slice(0, 120); } catch (e) { got = String(e); }
    const s = (performance.now() - t) / 1000;
    console.log(`TRIAL size ${name} ${size}: ${s.toFixed(1)} s ${got}`);
    if (s > 15) break;
  }
}
