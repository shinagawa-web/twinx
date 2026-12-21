import { existsSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";

const [pkg, command, minor, dir, ...paths] = process.argv.slice(2);
if (command !== "check" || paths.length === 0) {
  console.error("usage: node wasm.mjs <package dir> check <minor> <cases dir> <name.json>...");
  process.exit(1);
}
const engine = await import(pathToFileURL(join(pkg, "twinx_engine_wasm.js")).href);
engine.initSync({ module: readFileSync(join(pkg, "twinx_engine_wasm_bg.wasm")) });
for (const path of paths) {
  const files = JSON.parse(readFileSync(path, "utf8"));
  const conf = `${dir}/${basename(path, ".json")}/nginx.conf`;
  const timed = path.replace(/\.json$/, ".mtime");
  const lines = existsSync(timed) ? readFileSync(timed, "utf8").split("\n").filter(Boolean) : [];
  const mtimes = Object.fromEntries(lines.map((line) => line.split("\t")).map(([file, seconds]) => [file, Number(seconds)]));
  console.log(`${path}\t${JSON.stringify(engine.check(files, conf, minor, true, { mtimes }))}`);
}
