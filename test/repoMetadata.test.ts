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

const PUBLISHES_TO_NPM = new RegExp(
  [
    // `npm publish`, `npm run release`, `yarn npm publish`, `lerna publish`…
    String.raw`\b(npm|npx|pnpm|yarn|bun|bunx|lerna|changeset)\b[^\n|;&]*\s(publish|pub|release)(?![\w/])`,
    "semantic-release|release-it|changesets/action|npm-publish",
    String.raw`NODE_AUTH_TOKEN|NPM_TOKEN|registry\.npmjs\.org|npm\.pkg\.github\.com`,
  ].join("|"),
  "i",
);

/** Nối các dòng shell ngắt bằng `\` ở cuối, để `npm \⏎ publish` đọc như một dòng. */
const joinContinuations = (s: string) => s.replace(/\\\r?\n\s*/g, " ");
const publishesToNpm = (s: string) => PUBLISHES_TO_NPM.test(joinContinuations(s));

/** `secrets.X`, `secrets['X']`, `toJSON(secrets)` và `secrets: inherit`. */
const readsSecrets = (s: string) => /\$\{\{(?:(?!\}\})[\s\S])*\bsecrets\b|\bsecrets\s*(\.|\[)|\bsecrets\s*:\s*inherit/i.test(s);

/** `id-token: write` cho phép đăng gói bằng danh tính của workflow, không cần khoá lưu sẵn. */
const requestsIdToken = (s: string) => /\bid-token\b|\bpermissions\s*:\s*["']?write-all/i.test(s);

describe("kênh phát hành", () => {
  const workflows = sourceFiles(".github/workflows");

  it("không workflow nào đăng lên registry npm hay đọc khoá npm", () => {
    expect(workflows).toContain(join(".github/workflows", "release.yml"));
    const hits = workflows.filter((f) => publishesToNpm(read(f)));
    expect(hits).toEqual([]);
  });

  it.each([
    "npm publish",
    "npm --registry=https://r.example publish",
    "npm publish release/a.tgz --provenance",
    "npm pub",
    "yarn npm publish",
    "uses: JS-DevTools/npm-publish@v3",
    "npm \\\n            publish",
    "npm run release",
    "npx semantic-release",
    "npx lerna publish from-package",
    "npx changeset publish",
    "uses: changesets/action@v1",
  ])("phép quét nhận ra `%s`", (line) => {
    expect(publishesToNpm(line)).toBe(true);
  });

  it.each(["npm ci --ignore-scripts", "npm run build && gh release create v1", "npm pack"])("phép quét bỏ qua `%s`", (line) => {
    expect(publishesToNpm(line)).toBe(false);
  });

  it("không workflow nào đọc secret của kho hay xin danh tính OIDC", () => {
    expect(workflows.filter((f) => readsSecrets(read(f)))).toEqual([]);
    expect(workflows.filter((f) => requestsIdToken(read(f)))).toEqual([]);
  });

  it.each(["${{ secrets.X }}", "${{ secrets['X'] }}", "${{ toJSON(secrets) }}", "${{ format('{0}', toJSON(secrets)) }}", "secrets: inherit"])("nhận ra chỗ đọc secret `%s`", (line) => {
    expect(readsSecrets(line)).toBe(true);
  });

  it("chữ `secrets` nằm ngoài biểu thức thì không tính", () => {
    expect(readsSecrets("run: echo ${{ github.sha }} # no secrets here")).toBe(false);
  });

  it.each(["id-token: write", "permissions: write-all"])("nhận ra quyền `%s`", (line) => {
    expect(requestsIdToken(line)).toBe(true);
  });

  it("package.json mang `private: true`, để `npm publish` gõ tay bị npm từ chối", () => {
    expect(JSON.parse(read("package.json")).private).toBe(true);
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
