/**
 * Siêu dữ liệu của kho: giấy phép khai ở `package.json` và README phải có tệp
 * `LICENSE` đúng giấy phép đó, và không còn tên tổ chức đã chết trong mã nguồn.
 */

import { readFileSync, readdirSync, statSync } from "fs";
import { join } from "path";

const ROOT = join(__dirname, "..");
const read = (p: string): string => readFileSync(join(ROOT, p), "utf8");

function sourceFiles(dir: string): string[] {
  return readdirSync(join(ROOT, dir)).flatMap((name) => {
    const rel = join(dir, name);
    return statSync(join(ROOT, rel)).isDirectory() ? sourceFiles(rel) : [rel];
  });
}

describe("giấy phép", () => {
  it("package.json khai MIT và LICENSE là văn bản MIT", () => {
    expect(JSON.parse(read("package.json")).license).toBe("MIT");
    const text = read("LICENSE");
    expect(text.startsWith("MIT License\n")).toBe(true);
    expect(text).toMatch(/^Copyright \(c\) \d{4} MagicLampEco$/m);
    expect(text).toContain("Permission is hereby granted, free of charge");
  });

  it("package.json đứng tên cùng chủ bản quyền với LICENSE", () => {
    expect(JSON.parse(read("package.json")).author).toBe("MagicLampEco");
  });

  it("README khai cùng giấy phép", () => {
    expect(read("README.md")).toMatch(/^License: MIT\.$/m);
  });
});

describe("tên tổ chức cũ và liên kết đã chết", () => {
  it("không còn MagicLampNetwork trong src/", () => {
    const hits = sourceFiles("src").filter((f) => read(f).includes("MagicLampNetwork"));
    expect(hits).toEqual([]);
  });

  it("README không trỏ PhoenixKey_Interface.md (tệp không có ở kho nào công khai)", () => {
    expect(read("README.md")).not.toContain("PhoenixKey_Interface.md");
  });

  it("src/ không trỏ PhoenixKey_Interface.md hay docs.phoenixkey.me (chú thích đi vào .d.ts)", () => {
    const hits = sourceFiles("src").filter((f) => {
      const s = read(f);
      return s.includes("PhoenixKey_Interface.md") || s.includes("docs.phoenixkey.me");
    });
    expect(hits).toEqual([]);
  });

  it("package.json homepage không trỏ docs.phoenixkey.me (không có bản ghi DNS)", () => {
    expect(JSON.parse(read("package.json")).homepage).not.toContain("docs.phoenixkey.me");
  });
});

const PUBLISHES_TO_NPM =
  /\b(npm|pnpm|yarn|bun)\b[^\n|;&]*\s(publish|pub)\b|npm-publish|NODE_AUTH_TOKEN|NPM_TOKEN|registry\.npmjs\.org|npm\.pkg\.github\.com/i;

describe("kênh phát hành", () => {
  const workflows = sourceFiles(".github/workflows");

  it("không workflow nào đăng lên registry npm hay đọc khoá npm", () => {
    expect(workflows).toContain(join(".github/workflows", "release.yml"));
    const hits = workflows.filter((f) => PUBLISHES_TO_NPM.test(read(f)));
    expect(hits).toEqual([]);
  });

  it.each([
    "npm publish",
    "npm --registry=https://r.example publish",
    "npm publish release/a.tgz --provenance",
    "npm pub",
    "yarn npm publish",
    "uses: JS-DevTools/npm-publish@v3",
  ])("phép quét nhận ra `%s`", (line) => {
    expect(line).toMatch(PUBLISHES_TO_NPM);
  });

  it.each(["npm ci --ignore-scripts", "npm run build && gh release create v1", "npm pack"])("phép quét bỏ qua `%s`", (line) => {
    expect(line).not.toMatch(PUBLISHES_TO_NPM);
  });

  it("không workflow nào đọc secret của kho", () => {
    expect(workflows.filter((f) => /\bsecrets\s*(\.|\[)|secrets:\s*inherit/.test(read(f)))).toEqual([]);
  });

  it("kho không mang .npmrc trỏ registry riêng", () => {
    expect(readdirSync(ROOT)).not.toContain(".npmrc");
  });

  it("chỉ có một lockfile, đúng cái mà `npm ci` của CI đọc", () => {
    const lockfiles = ["package-lock.json", "npm-shrinkwrap.json", "bun.lock", "bun.lockb", "yarn.lock", "pnpm-lock.yaml"];
    const names = readdirSync(ROOT);
    expect(lockfiles.filter((f) => names.includes(f))).toEqual(["package-lock.json"]);
  });
});
