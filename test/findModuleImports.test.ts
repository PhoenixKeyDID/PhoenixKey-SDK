/** The release check that the browser module is self-contained (scripts/find-module-imports.cjs). */

import { spawnSync } from "child_process";
import { mkdtempSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const SCRIPT = join(__dirname, "../scripts/find-module-imports.cjs");
let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "module-imports-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function run(source: string): { status: number | null; stderr: string } {
  const file = join(dir, "bundle.mjs");
  writeFileSync(file, source);
  const r = spawnSync(process.execPath, [SCRIPT, file], { encoding: "utf8" });
  return { status: r.status, stderr: r.stderr };
}

describe("find-module-imports", () => {
  it.each([
    ["static import", 'import{a}from"pkg";a();'],
    ["side-effect import", "import'pkg';"],
    ["re-export", 'export*from"pkg";'],
    ["dynamic import", 'import("pkg");'],
    ["template-literal import", "import(`pkg`);"],
    ["computed import", "const n='pkg';import(n);"],
    ["require", 'const a=require("pkg");'],
    ["require behind a comma", 'const a=(0,require)("pkg");'],
    ["require in parentheses", 'const a=(require)("pkg");'],
    ["require under another name", 'const r=require;r("pkg");'],
    ["module.require", 'module.require("pkg");'],
    ["globalThis.require", 'globalThis.require("pkg");'],
    ["a require made from createRequire", 'mod.createRequire(import.meta.url)("pkg");'],
    ["import.meta.resolve", 'import.meta.resolve("pkg");'],
    ["worker file next to the module", 'new Worker(new URL("./w.js",import.meta.url));'],
    ["URL next to the module through globalThis", 'fetch(new globalThis.URL("./w.wasm",import.meta.url));'],
    ["worker from a plain path", 'new Worker("/w.js");'],
    ["worker through globalThis", 'new globalThis.Worker("/w.js");'],
    ["shared worker", 'new SharedWorker("/w.js");'],
    ["service worker", 'navigator.serviceWorker.register("/sw.js");'],
    ["audio worklet module", 'ctx.audioWorklet.addModule("/p.js");'],
    ["importScripts", 'importScripts("w.js");'],
    ["worker in parentheses", 'new (Worker)("/w.js");'],
    ["worker under another name", 'const W=Worker;new W("/w.js");'],
    ["worker taken out of globalThis", 'const{Worker:W}=globalThis;new W("/w.js");'],
    ["worker taken out by a string key", 'const{"Worker":W}=globalThis;new W("/w.js");'],
    ["worker taken out by a computed constant key", 'const{["Worker"]:W}=globalThis;new W("/w.js");'],
    ["service worker under another name", 'const sw=navigator.serviceWorker;sw.register("/sw.js");'],
    ["service worker through a string key", 'navigator.serviceWorker["register"]("/sw.js");'],
    ["service worker container through a string key", 'navigator["serviceWorker"].register("/sw.js");'],
    ["audio worklet module through a string key", 'ctx.audioWorklet["addModule"]("/p.js");'],
    ["require through a string key", 'globalThis["require"]("pkg");'],
    ["require through a template key", "globalThis[`require`](\"pkg\");"],
    ["URL next to the module in parentheses", 'fetch(new (URL)("./w.wasm",import.meta.url));'],
    ["URL next to the module under another name", 'const U=URL;fetch(new U("./w.wasm",import.meta.url));'],
    ["URL.parse next to the module", 'fetch(URL.parse("./w.wasm",import.meta.url));'],
    ["URL next to the module through a string key", 'fetch(new URL("./w.wasm",import.meta["url"]));'],
    ["URL next to the module, base in a template", 'fetch(new URL("./w.wasm",`${import.meta.url}`));'],
    ["URL next to the module, base in String()", 'fetch(new URL("./w.wasm",String(import.meta.url)));'],
    ["URL next to the module, base concatenated", 'fetch(new URL("./w.wasm",import.meta.url+""));'],
    ["URL next to the module, arguments spread", 'fetch(new URL(...["./w.wasm",import.meta.url]));'],
    ["URL next to the module, import.meta behind a comma", 'fetch(new URL("./w.wasm",(0,import.meta).url));'],
    ["import.meta.resolve through a string key", 'import.meta["resolve"]("pkg");'],
    ["import.meta.resolve in parentheses", '(import.meta).resolve("pkg");'],
    ["relative import: only one file is published", 'import"./chunk.js";'],
    ["esbuild helper of an unbundled require", "var r=x=>{throw Error('Dynamic require of \"'+x+'\" is not supported')};r(\"pkg\");"],
  ])("reports %s", (_name, source) => {
    const r = run(source);
    expect(r.stderr).toContain("still loads other modules");
    expect(r.status).toBe(1);
  });

  it("accepts a self-contained module, including the words inside strings and comments", () => {
    const r = run("/* import 'pkg' */const s=\"from 'pkg'\",t=`require(\"pkg\")`;console.log(import.meta.url,new URL(\"https://a.example\"));export{s,t};");
    expect(r).toEqual({ status: 0, stderr: "" });
  });

  it("does not mistake another `register` for the service worker", () => {
    expect(run('registry.register("/a");export{};')).toEqual({ status: 0, stderr: "" });
  });

  it("accepts `import.meta.url` as a first argument and loader names as plain string values", () => {
    expect(run('console.log(import.meta.url);const names=["require","Worker"],o={kind:"Worker"};export{names,o};')).toEqual({
      status: 0,
      stderr: "",
    });
  });

  it("exits 2, not 1, on a file it cannot parse or read", () => {
    const r = run("const = ;");
    expect(r.stderr).toContain("could not be checked");
    expect(r.status).toBe(2);
    expect(spawnSync(process.execPath, [SCRIPT, join(dir, "absent.mjs")]).status).toBe(2);
  });
});
