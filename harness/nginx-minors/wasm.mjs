import { existsSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";

const [pkg, command, minor, dir, ...paths] = process.argv.slice(2);
if (!["check", "explain"].includes(command) || paths.length === 0) {
  console.error("usage: node wasm.mjs <package dir> check|explain <minor> <cases dir> <name.json>...");
  process.exit(1);
}
const engine = await import(pathToFileURL(join(pkg, "twinx_engine_wasm.js")).href);
engine.initSync({ module: readFileSync(join(pkg, "twinx_engine_wasm_bg.wasm")) });
const controlled = (path) => {
  if (!existsSync(path)) return false;
  const args = readFileSync(path, "utf8").split("\n").filter(Boolean);
  if (args.length !== 2 || args[0] !== "-l") throw new Error(`${path}: only -l and its address are read`);
  return true;
};
for (const path of paths) {
  const files = JSON.parse(readFileSync(path, "utf8"));
  const conf = `${dir}/${basename(path, ".json")}/nginx.conf`;
  const timed = path.replace(/\.json$/, ".mtime");
  const lines = existsSync(timed) ? readFileSync(timed, "utf8").split("\n").filter(Boolean) : [];
  const mtimes = Object.fromEntries(lines.map((line) => line.split("\t")).map(([file, seconds]) => [file, Number(seconds)]));
  const called = path.replace(/\.json$/, ".hostname");
  const hostname = existsSync(called) ? readFileSync(called, "utf8") : null;
  if (command === "explain") {
    for (const kind of ["request", "connect"]) {
      for (let i = 0; ; i++) {
        const asked = path.replace(/\.json$/, `.${kind}${i}.json`);
        if (!existsSync(asked)) break;
        console.log(`${asked}\t${JSON.stringify(engine.explain(files, conf, JSON.parse(readFileSync(asked, "utf8")), minor, { mtimes, hostname }))}`);
      }
    }
    continue;
  }
  const given = path.replace(/\.json$/, ".globals");
  const globals = existsSync(given) ? readFileSync(given, "utf8") : null;
  const held = path.replace(/\.json$/, ".taken");
  const taken = existsSync(held) ? readFileSync(held, "utf8").split("\n").filter(Boolean).map(Number) : [];
  const missing = path.replace(/\.json$/, ".unresolved");
  const unresolved = existsSync(missing) ? readFileSync(missing, "utf8").split("\n").filter(Boolean) : [];
  const absent = path.replace(/\.json$/, ".missing_dirs");
  const missing_dirs = existsSync(absent) ? readFileSync(absent, "utf8").split("\n").filter(Boolean) : [];
  console.log(`${path}\t${JSON.stringify(engine.check(files, conf, minor, true, { mtimes, bpf: false, taken, unresolved, missing_dirs, hostname, control_api: controlled(path.replace(/\.json$/, `.${minor}.args`)), globals }))}`);
}
