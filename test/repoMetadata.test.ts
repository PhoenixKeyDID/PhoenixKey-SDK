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
    // Công cụ `np`: qua trình chạy gói (`npx np`, `npm exec -- np`), hoặc đứng đầu một lệnh.
    String.raw`\b(npx|bunx|npm\s+(exec|x)|pnpm\s+(dlx|exec)|yarn(\s+(dlx|run|exec))?|bun\s+x)(\s+-\S+)*\s+np(@\S+)?(?=\s|$)`,
    String.raw`(^|[\n|;&(])\s*np(@\S+)?(?=\s|$)`,
    "semantic-release|release-it|changesets/action|npm-publish",
    String.raw`NODE_AUTH_TOKEN|NPM_TOKEN|registry\.npmjs\.org|npm\.pkg\.github\.com`,
  ].join("|"),
  "i",
);

/** Nối các dòng shell ngắt bằng `\` ở cuối, để `npm \⏎ publish` đọc như một dòng. */
const joinContinuations = (s: string) => s.replace(/\\\r?\n\s*/g, " ");
const publishesToNpm = (s: string) => PUBLISHES_TO_NPM.test(joinContinuations(s));

/** Tên các script trong `package.json` đăng gói; `npm run <tên>` trong workflow không để lộ điều đó. */
const publishingScripts = (manifest: { scripts?: Record<string, string> }) =>
  Object.entries(manifest.scripts ?? {})
    .filter(([, command]) => publishesToNpm(command))
    .map(([name]) => name);

// Đi theo cây của jest (istanbul), ghim bởi package-lock.json; chỉ bài kiểm dùng.
const { safeLoad } = require("js-yaml") as { safeLoad(text: string): unknown };

/**
 * Mọi cặp khoá và giá trị vô hướng trong workflow, sau khi YAML đã gộp khối `>`
 * và bỏ chú thích. Phần tử của danh sách mang khoá `""`.
 */
function yamlScalars(text: string): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = [];
  const walk = (key: string, node: unknown): void => {
    if (Array.isArray(node)) node.forEach((item) => walk("", item));
    else if (node !== null && typeof node === "object") Object.entries(node).forEach(([k, v]) => walk(k, v));
    else out.push({ key, value: String(node) });
  };
  walk("", safeLoad(text));
  return out;
}

const workflowPublishes = (text: string) => yamlScalars(text).some(({ key, value }) => publishesToNpm(value) || publishesToNpm(key));

/**
 * Có biểu thức `${{ … }}` nào nhắc tên `secrets` ngoài chuỗi hằng không. Đọc một
 * lượt từ trái sang: chuỗi `'…'` được nhảy qua, nên `}}` nằm trong chuỗi không
 * đóng biểu thức (`''` là hai chuỗi liền nhau, kết quả như nhau).
 */
function expressionReadsSecrets(s: string): boolean {
  const word = /[A-Za-z_][\w-]*/y;
  let i = s.indexOf("${{");
  while (i !== -1) {
    i += 3;
    while (i < s.length && !s.startsWith("}}", i)) {
      word.lastIndex = i;
      const name = word.exec(s)?.[0];
      if (name?.toLowerCase() === "secrets") return true;
      const closing = s[i] === "'" ? s.indexOf("'", i + 1) : -1;
      i = closing !== -1 ? closing + 1 : i + (name?.length ?? 1);
    }
    i = s.indexOf("${{", i);
  }
  return false;
}

/** `secrets.X`, `secrets['X']`, `toJSON(secrets)` và `secrets: inherit`. */
const readsSecrets = (text: string) =>
  yamlScalars(text).some(
    ({ key, value }) =>
      expressionReadsSecrets(value) || /\bsecrets\s*[.[]/i.test(value) || (key === "secrets" && value === "inherit"),
  );

/** `id-token: write` cho phép đăng gói bằng danh tính của workflow, không cần khoá lưu sẵn. `none` thì không cấp gì. */
const requestsIdToken = (text: string) =>
  yamlScalars(text).some(
    ({ key, value }) => (key === "id-token" && value !== "none") || (key === "permissions" && value === "write-all"),
  );

describe("kênh phát hành", () => {
  const workflows = sourceFiles(".github/workflows");

  it("không workflow nào đăng lên registry npm hay đọc khoá npm", () => {
    expect(workflows).toContain(join(".github/workflows", "release.yml"));
    const hits = workflows.filter((f) => workflowPublishes(read(f)));
    expect(hits).toEqual([]);
  });

  it("không script nào của package.json hay tệp nào trong scripts/ đăng gói", () => {
    expect(publishingScripts(JSON.parse(read("package.json")))).toEqual([]);
    expect(sourceFiles("scripts").filter((f) => publishesToNpm(read(f)))).toEqual([]);
  });

  it("nhận ra lệnh đăng gói giấu sau `npm run <script>`", () => {
    expect(workflowPublishes("run: npm run ship")).toBe(false);
    expect(publishingScripts({ scripts: { build: "tsup", ship: "npm run build && npm publish", cut: "np minor" } })).toEqual(["ship", "cut"]);
  });

  it.each([
    ["khối gộp `>`", "run: >\n  npm\n  publish --access public\n"],
    ["khối gộp `>-` trong danh sách bước", "steps:\n  - name: x\n    run: >-\n      npm\n      publish\n"],
    ["khối giữ dòng `|`", "run: |\n  npm ci\n  npm publish\n"],
    ["khoá npm ở tên biến môi trường", "env:\n  NODE_AUTH_TOKEN: x\n"],
  ])("nhận ra workflow đăng gói: %s", (_name, text) => {
    expect(workflowPublishes(text)).toBe(true);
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
    "npx np",
    "npx --yes np@10 minor",
    "npm exec -- np",
    "npm ci && np patch",
  ])("phép quét nhận ra `%s`", (line) => {
    expect(publishesToNpm(line)).toBe(true);
  });

  it.each(["npm ci --ignore-scripts", "npm run build && gh release create v1", "npm pack", "npx npm-check", "echo np"])("phép quét bỏ qua `%s`", (line) => {
    expect(publishesToNpm(line)).toBe(false);
  });

  it("không workflow nào đọc secret của kho hay xin danh tính OIDC", () => {
    expect(workflows.filter((f) => readsSecrets(read(f)))).toEqual([]);
    expect(workflows.filter((f) => requestsIdToken(read(f)))).toEqual([]);
  });

  it.each(["${{ secrets.X }}", "${{ secrets['X'] }}", "${{ toJSON(secrets) }}", "${{ format('{0}', toJSON(secrets)) }}", "${{ format('}} {0}', toJSON(secrets)) }}", "${{ format('it''s }} {0}', toJSON(secrets)) }}", "${{ github.sha }} ${{ toJSON(secrets) }}", "secrets: inherit"])("nhận ra chỗ đọc secret `%s`", (line) => {
    expect(readsSecrets(line)).toBe(true);
  });

  it.each([
    "run: echo ${{ github.sha }} # no secrets here",
    "run: echo ${{ github.sha }} no secrets here",
    "run: echo ${{ 'secrets' }}",
  ])("chữ `secrets` ngoài biểu thức hoặc trong chuỗi hằng thì không tính: `%s`", (line) => {
    expect(readsSecrets(line)).toBe(false);
  });

  it("thời gian quét tăng tuyến tính theo số `${{` không đóng", () => {
    const start = performance.now();
    expect(expressionReadsSecrets("${{ ".repeat(50_000))).toBe(false);
    expect(expressionReadsSecrets("${{ '".repeat(50_001))).toBe(false);
    // Tuyến tính: vài chục ms. Bậc hai trên 200 KB: hàng chục giây.
    expect(performance.now() - start).toBeLessThan(2_000);
  });

  it.each(["id-token: write", "permissions:\n  id-token: write", "permissions: write-all"])("nhận ra quyền `%s`", (line) => {
    expect(requestsIdToken(line)).toBe(true);
  });

  it.each(["permissions:\n  id-token: none", "permissions: read-all"])("quyền không cấp danh tính thì không tính: `%s`", (line) => {
    expect(requestsIdToken(line)).toBe(false);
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
