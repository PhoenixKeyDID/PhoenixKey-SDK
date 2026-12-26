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
    ["relative import: only one file is published", 'import"./chunk.js";'],
    ["esbuild helper of an unbundled require", "var r=x=>{throw Error('Dynamic require of \"'+x+'\" is not supported')};r(\"pkg\");"],
  ])("reports %s", (_name, source) => {
    const r = run(source);
    expect(r.stderr).toContain("still loads other modules");
    expect(r.status).toBe(1);
  });

  it("accepts a self-contained module, including the words inside strings and comments", () => {
    const r = run("/* import 'pkg' */const s=\"from 'pkg'\",t=`require(\"pkg\")`;console.log(import.meta.url);export{s,t};");
    expect(r).toEqual({ status: 0, stderr: "" });
  });

  it("fails on a file it cannot parse instead of reporting nothing", () => {
    expect(run("const = ;").status).not.toBe(0);
  });
});
