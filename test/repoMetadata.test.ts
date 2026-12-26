/**
 * Siêu dữ liệu của kho: giấy phép khai ở `package.json` và README phải có tệp
 * `LICENSE` đúng giấy phép đó, và không còn tên tổ chức đã chết trong mã nguồn.
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { basename, dirname, isAbsolute, join, relative } from "path";

const ROOT = join(__dirname, "..");
const read = (p: string): string => readFileSync(join(ROOT, p), "utf8");

function sourceFiles(dir: string, root = ROOT): string[] {
  return readdirSync(join(root, dir)).flatMap((name) => {
    const rel = join(dir, name);
    return statSync(join(root, rel)).isDirectory() ? sourceFiles(rel, root) : [rel];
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

/**
 * Chỗ một lệnh shell bắt đầu: đầu dòng, sau `;`, `|`, `&`, `(` hay backtick, kể cả sau nhánh `case`,
 * phần mở hàm, từ khoá shell và phép gán biến.
 */
const COMMAND_START = String.raw`(^|[\n|;&(\x60])\s*([^\s()]+\)\s+|[\w-]+\(\)\s*\{\s+)?((if|then|elif|else|while|until|do|!|\{)\s+|[A-Za-z_]\w*=("[^"\n]*"|'[^'\n]*'|[^\s"'])*\s+)*`;
/** Chính lệnh `np`, kể cả gọi qua `node_modules/.bin/`. */
const NP = String.raw`(\S*\/\.bin\/)?np(@[^\s)&;|\x60"']+)?(?=[\s)&;|\x60"']|$)`;

/** Lưới bắt lệnh đăng gói viết theo lối thường gặp; `"private": true` mới là thứ chặn việc đăng. */
const PUBLISHES_TO_NPM = new RegExp(
  [
    // `npm publish`, `npm run release`, `yarn npm publish`, `lerna publish`…
    String.raw`\b(npm|npx|pnpm|pnpx|yarn|bun|bunx|lerna|changeset)\b[^\n|;&]*\s(publish|pub|release)(?![\w/])`,
    // Công cụ `np`: qua trình chạy gói (`npx np`, `npm exec -- np`), hoặc đứng đầu một lệnh.
    String.raw`\b(npx|pnpx|bunx|npm\s+(exec|x)|pnpm\s+(dlx|exec)|yarn(\s+(dlx|run|exec))?|bun\s+x)(\s+-\S+)*\s+np(@[^\s)&;|]+)?(?=[\s)&;|\x60]|$)`,
    COMMAND_START + NP,
    // Sau lệnh chạy hộ: `sudo -u ci np`, `env CI=1 np minor`. `command -v np` chỉ dò xem có `np` không.
    COMMAND_START + String.raw`(sudo|doas|env|command(?!\s+-v)|exec|eval|time|timeout|nice|nohup|xargs)\s([^\n|;&]*\s)?` + NP,
    COMMAND_START + String.raw`\w*sh\s+-\w*c\s+["']\s*` + NP,
    String.raw`\bnode_modules\/np\/`,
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

const { safeLoad } = require("js-yaml") as { safeLoad(text: string): unknown };

/**
 * Mọi cặp khoá và giá trị trong workflow, sau khi YAML đã gộp khối `>` và bỏ
 * chú thích. Phần tử của danh sách mang khoá `""`; khoá có giá trị là danh sách
 * hay khối con mang giá trị `""`, để tên job cũng được đọc.
 */
function yamlEntries(text: string): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = [];
  const walk = (key: string, node: unknown): void => {
    const nested = node !== null && typeof node === "object";
    out.push({ key, value: nested ? "" : String(node) });
    if (Array.isArray(node)) node.forEach((item) => walk("", item));
    else if (nested) Object.entries(node as object).forEach(([k, v]) => walk(k, v));
  };
  walk("", safeLoad(text));
  return out;
}

const workflowPublishes = (text: string) => yamlEntries(text).some(({ key, value }) => publishesToNpm(value) || publishesToNpm(key));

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
  yamlEntries(text).some(
    ({ key, value }) =>
      [key, value].some((s) => expressionReadsSecrets(s) || /\bsecrets\s*[.[]/i.test(s) || s.includes(UNREADABLE_KEY)) ||
      (key.toLowerCase() === "secrets" && value.toLowerCase() === "inherit"),
  );

/** `id-token: write` cho phép đăng gói bằng danh tính của workflow, không cần khoá lưu sẵn. `none` thì không cấp gì. */
const requestsIdToken = (text: string) =>
  yamlEntries(text).some(
    ({ key, value }) => (key === "id-token" && value !== "none") || (key === "permissions" && value === "write-all"),
  );

/** `js-yaml` đổi khoá là khối con thành chuỗi này và bỏ mất nội dung: không đọc được thì coi như có đọc secret. */
const UNREADABLE_KEY = "[object Object]";

const isYaml = (file: string) => /\.ya?ml$/i.test(file);
/** Tệp YAML đọc theo cây; tệp khác (script của một action) đọc nguyên văn. */
const automationPublishes = (file: string, text: string) => (isYaml(file) ? workflowPublishes(text) : publishesToNpm(text));
const automationReadsSecrets = (file: string, text: string) =>
  isYaml(file) ? readsSecrets(text) : expressionReadsSecrets(text) || /\bsecrets\s*[.[]/i.test(text);

const automationRequestsIdToken = (file: string, text: string) => isYaml(file) && requestsIdToken(text);

/**
 * Mọi tệp mà CI của kho chạy tới: workflow, `.github/actions`, và action cục bộ
 * nằm chỗ khác được gọi bằng `uses: ./…` (kể cả gọi từ một action khác). Đường
 * `./` tính từ gốc kho. Action không có trong kho thì ném lỗi: không đọc được
 * thì không coi là sạch. Không đi theo tệp mà một lệnh `run:` gọi tới ngoài thư
 * mục của action; riêng `scripts/` có phép kiểm của nó.
 */
function automationFiles(root: string): string[] {
  const found = new Set<string>();
  const add = (files: string[]): void => {
    for (const file of files) {
      if (found.has(file)) continue;
      found.add(file);
      if (!isYaml(file)) continue;
      for (const { key, value } of yamlEntries(readFileSync(join(root, file), "utf8"))) {
        if (key === "uses" && value.startsWith("./")) add(localAction(value, root));
        if (/^action\.ya?ml$/i.test(basename(file)) && ENTRY_FILE_KEYS.has(key) && value && !value.startsWith("docker://")) {
          add([insideRepo(join(dirname(file), value), root)]);
        }
      }
    }
  };
  [".github/workflows", ".github/actions"].filter((d) => existsSync(join(root, d))).forEach((d) => add(sourceFiles(d, root)));
  return [...found];
}

/** Khoá trong tệp khai báo action trỏ tới tệp được chạy, tính từ thư mục của action. */
const ENTRY_FILE_KEYS = new Set(["main", "pre", "post", "image"]);

/** Đường tính từ gốc kho, hoặc lỗi khi đích không tồn tại hay nằm ngoài kho. */
function insideRepo(target: string, root: string): string {
  const path = relative(root, join(root, target));
  if (path.startsWith("..") || isAbsolute(path)) throw new Error(`action trỏ ra ngoài kho: ${target}`);
  if (!existsSync(join(root, path))) throw new Error(`action trỏ tới tệp không có trong kho: ${target}`);
  return path;
}

/** Các tệp của một đích `uses: ./…`. Action ở gốc kho chỉ lấy tệp khai báo, không quét cả kho. */
function localAction(target: string, root: string): string[] {
  const path = insideRepo(target, root);
  if (!statSync(join(root, path)).isDirectory()) return [path];
  const manifests = ["action.yml", "action.yaml"].map((f) => join(path, f)).filter((f) => existsSync(join(root, f)));
  if (manifests.length === 0) throw new Error(`action không có tệp khai báo: ${target}`);
  return path === "" ? manifests : sourceFiles(path, root);
}

/** Dựng cây tệp tạm, chạy phép kiểm trên đó rồi xoá. */
function withTree<T>(files: Record<string, string>, run: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), "repo-metadata-"));
  try {
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), text);
    }
    return run(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("kênh phát hành", () => {
  const workflows = automationFiles(ROOT);

  it("không workflow nào đăng lên registry npm hay đọc khoá npm", () => {
    expect(workflows).toContain(join(".github/workflows", "release.yml"));
    const hits = workflows.filter((f) => automationPublishes(f, read(f)));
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
    "pnpx np",
    "pnpx some-tool publish",
    "echo $(npx np)",
    "echo `np`",
    "echo `np minor`",
    "echo $(np)",
    "echo $(npx np@10)",
    "if true; then np minor; fi",
    "if np minor; then echo ok; fi",
    "for v in 1; do np $v; done",
    "./node_modules/.bin/np minor",
    "npm ci && node_modules/.bin/np",
    "sudo np minor",
    "sudo -u ci np minor",
    "env CI=1 np minor",
    "env CI=1 ./node_modules/.bin/np",
    "CI=1 np minor",
    "bash -c 'np minor'",
    'sh -ec "np"',
    "eval np minor",
    "a) np minor ;;",
    "release() { np minor; }",
    'FOO="a b" np minor',
    "timeout 600 np minor",
    "nice np minor",
    "if sudo np; then echo ok; fi",
    "node node_modules/np/source/cli.js minor",
  ])("phép quét nhận ra `%s`", (line) => {
    expect(publishesToNpm(line)).toBe(true);
  });

  it.each(["npm ci --ignore-scripts", "npm run build && gh release create v1", "npm pack", "npx npm-check", "echo np", "echo then np", "sudo npm ci", "env CI=1 npm ci", "./node_modules/.bin/npm-check", "pnpx npm-check", "echo `npm -v`", "command -v np", "echo time to bump np version", "npm ci # use env to configure np"])("phép quét bỏ qua `%s`", (line) => {
    expect(publishesToNpm(line)).toBe(false);
  });

  it.each([
    ["job chỉ mang tên", "jobs:\n  npm-publish:\n    runs-on: ubuntu-latest\n"],
    ["khoá có giá trị là danh sách", "npm-publish: [a, b]\n"],
  ])("đọc cả khoá có giá trị là khối con: %s", (_name, text) => {
    expect(workflowPublishes(text)).toBe(true);
  });

  it("tệp của action: YAML đọc theo cây, script đọc nguyên văn", () => {
    const action = "runs:\n  using: composite\n  steps:\n    - run: npm publish\n";
    expect(automationPublishes(".github/actions/x/action.yml", action)).toBe(true);
    expect(automationPublishes(".github/actions/x/action.yaml", "# npm publish\nname: x\n")).toBe(false);
    expect(automationPublishes(".github/actions/x/run.sh", "set -e\nnpm publish\n")).toBe(true);
    expect(automationPublishes(".github/actions/x/run.sh", "npm ci\n")).toBe(false);
    expect(automationReadsSecrets(".github/actions/x/run.sh", "echo ${{ toJSON(secrets) }}\n")).toBe(true);
    expect(automationReadsSecrets(".github/actions/x/run.sh", "npm ci\n")).toBe(false);
  });

  it("quét `.github/actions` và action cục bộ ở mọi chỗ mà `uses: ./…` trỏ tới", () => {
    const publish = "runs:\n  using: composite\n  steps:\n    - run: npm publish\n";
    const calls = (target: string) => `runs:\n  using: composite\n  steps:\n    - uses: ${target}\n`;
    const tree = {
      ".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./tools/outer\n      - uses: ./\n",
      ".github/actions/x/action.yml": publish,
      "tools/outer/action.yml": calls("./tools/inner/"),
      "tools/inner/action.yml": calls("./tools/outer"),
      "tools/inner/run.sh": "npm publish\n",
      "tools/unused/action.yml": publish,
      "action.yml": publish,
      "docs/note.md": "npm publish\n",
    };
    withTree(tree, (root) => {
      const files = automationFiles(root);
      expect([...files].sort()).toEqual(
        [".github/actions/x/action.yml", ".github/workflows/ci.yml", "action.yml", "tools/inner/action.yml", "tools/inner/run.sh", "tools/outer/action.yml"].map((f) => join(f)),
      );
      expect(files.filter((f) => automationPublishes(f, readFileSync(join(root, f), "utf8"))).sort()).toEqual(
        [".github/actions/x/action.yml", "action.yml", "tools/inner/run.sh"].map((f) => join(f)),
      );
    });
  });

  it.each([
    ["không có trong kho", "./missing", /không có trong kho: \.\/missing/],
    ["nằm ngoài kho", "./../outside", /ra ngoài kho/],
    ["là gốc kho mà không có tệp khai báo", "./", /không có tệp khai báo/],
    ["là thư mục không có tệp khai báo", "./docs", /không có tệp khai báo/],
  ])("`uses: ./…` trỏ tới action %s thì báo lỗi, không bỏ qua", (_name, target, message) => {
    withTree({ ".github/workflows/ci.yml": `steps:\n  - uses: ${target}\n`, "docs/note.md": "x" }, (root) => {
      expect(() => automationFiles(root)).toThrow(message);
    });
  });

  it("đọc cả tệp mà action khai ở `main`, `pre`, `post`, `image` ngoài thư mục của nó", () => {
    const tree = {
      ".github/workflows/ci.yml": "steps:\n  - uses: ./tools/js\n  - uses: ./\n  - uses: ./tools/remote\n",
      "tools/js/action.yml": "runs:\n  using: node20\n  pre: ../../dist/pre.js\n  main: ../../dist/main.js\n  post: ../../dist/post.js\n",
      "tools/remote/action.yml": "runs:\n  using: docker\n  image: docker://alpine:3\n",
      "action.yml": "runs:\n  using: docker\n  image: Dockerfile\n",
      "dist/pre.js": "",
      "dist/main.js": "",
      "dist/post.js": "",
      "dist/other.js": "",
      Dockerfile: "RUN npm publish\n",
    };
    withTree(tree, (root) => {
      expect(automationFiles(root)).toEqual(expect.arrayContaining(["dist/pre.js", "dist/main.js", "dist/post.js", "Dockerfile"].map((f) => join(f))));
      expect(automationFiles(root)).not.toContain(join("dist/other.js"));
    });
    withTree({ ".github/actions/x/action.yml": "runs:\n  main: gone.js\n" }, (root) => {
      expect(() => automationFiles(root)).toThrow(/gone\.js/);
    });
  });

  it("quyền danh tính chỉ có nghĩa trong YAML: script của action không bị phân tích như YAML", () => {
    expect(automationRequestsIdToken(".github/workflows/x.yml", "permissions: write-all")).toBe(true);
    expect(automationRequestsIdToken(".github/actions/x/run.sh", "permissions: write-all")).toBe(false);
    expect(automationRequestsIdToken(".github/actions/x/run.sh", "case $1 in\n  a) echo '{' ;;\nesac\n")).toBe(false);
  });

  it.each([
    ["viết hoa", "jobs:\n  a:\n    Secrets: INHERIT\n"],
    ["biểu thức nằm ở khoá", '? "${{ toJSON(secrets) }}"\n: x\n'],
    ["truy cập nằm ở khoá", '? "secrets.X"\n: x\n'],
    ["khoá là danh sách", '? ["${{ secrets.X }}", b]\n: x\n'],
    ["khoá là khối con, không đọc lại được", '? {a: "${{ secrets.X }}"}\n: x\n'],
  ])("nhận ra chỗ đọc secret ở dạng lạ: %s", (_name, text) => {
    expect(readsSecrets(text)).toBe(true);
  });

  it("khai báo `secrets:` của workflow dùng lại không phải là đọc secret", () => {
    expect(readsSecrets("on:\n  workflow_call:\n    secrets:\n      token:\n        required: false\n")).toBe(false);
  });

  it("không workflow nào đọc secret của kho hay xin danh tính OIDC", () => {
    expect(workflows.filter((f) => automationReadsSecrets(f, read(f)))).toEqual([]);
    expect(workflows.filter((f) => automationRequestsIdToken(f, read(f)))).toEqual([]);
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
