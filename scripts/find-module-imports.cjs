// Exit 1 when a JavaScript file still loads another module, exit 2 when it could
// not tell (no file, unreadable, not parseable). Used by
// scripts/release-assets.sh on the browser module, which ships as a single file.
//
//   node scripts/find-module-imports.cjs <file>
//
// Reads the syntax tree instead of matching text, so the same words inside
// strings and comments do not count. It reports:
//   - `import`, `export … from`, `import(…)` with any argument;
//   - any use of the names `require`, `createRequire`, `importScripts`, called
//     or not (`(0,require)("x")`, `module.require`, `const r=require`);
//   - `import.meta.resolve` and `new URL(…, import.meta.url)`, also as
//     `new globalThis.URL(…)`;
//   - `new Worker(…)`, `new SharedWorker(…)`, `serviceWorker.register(…)` and
//     `….addModule(…)` with any argument.
// It does not see a loader reached through a computed name (`m["req"+"uire"]`),
// `eval`, or a `<script>` element added to the page: it catches what a bundler
// leaves behind, not hidden code.
// It also reports the helper esbuild emits for a `require` it could not bundle:
// minifying renames that call, but its "Dynamic require of" message stays.
"use strict";

const { readFileSync } = require("fs");
const ts = require("typescript");

const LOADER_NAMES = new Set(["require", "createRequire", "importScripts"]);
const WORKER_NAMES = new Set(["Worker", "SharedWorker"]);

/** `X` and `anything.X` both give "X". */
function lastName(expression) {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) return expression.name.text;
  return "";
}

function loadsFileByCall(node) {
  if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return false;
  const { name, expression: receiver } = node.expression;
  return name.text === "addModule" || (name.text === "register" && lastName(receiver) === "serviceWorker");
}

function isImportMeta(node, property) {
  return (
    ts.isPropertyAccessExpression(node) &&
    node.name.text === property &&
    ts.isMetaProperty(node.expression) &&
    node.expression.keywordToken === ts.SyntaxKind.ImportKeyword
  );
}

function findModuleImports(source) {
  const file = ts.createSourceFile("bundle.mjs", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const { diagnostics } = ts.transpileModule(source, {
    fileName: "bundle.mjs",
    reportDiagnostics: true,
    compilerOptions: { allowJs: true, target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext },
  });
  if (diagnostics.length > 0) {
    throw new Error("not parseable as JavaScript: " + ts.flattenDiagnosticMessageText(diagnostics[0].messageText, " "));
  }
  const found = [];
  const report = (node) => {
    const { line } = file.getLineAndCharacterOfPosition(node.getStart(file));
    found.push(`line ${line + 1}: ${node.getText(file).slice(0, 120)}`);
  };
  const visit = (node) => {
    if (ts.isImportDeclaration(node) || (ts.isExportDeclaration(node) && node.moduleSpecifier)) {
      report(node);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      report(node);
    } else if (ts.isIdentifier(node) && LOADER_NAMES.has(node.text)) {
      report(node.parent);
    } else if (isImportMeta(node, "resolve")) {
      report(node.parent);
    } else if (
      ts.isNewExpression(node) &&
      (WORKER_NAMES.has(lastName(node.expression)) ||
        (lastName(node.expression) === "URL" && (node.arguments || []).slice(1).some((a) => isImportMeta(a, "url"))))
    ) {
      report(node);
    } else if (loadsFileByCall(node)) {
      report(node);
    } else if (
      (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node)) &&
      node.text.startsWith("Dynamic require of ")
    ) {
      report(node);
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return found;
}

const path = process.argv[2];
if (!path) {
  console.error("usage: node scripts/find-module-imports.cjs <file>");
  process.exit(2);
}
let found;
try {
  found = findModuleImports(readFileSync(path, "utf8"));
} catch (e) {
  console.error(`${path} could not be checked: ${e.message}`);
  process.exit(2);
}
if (found.length > 0) {
  console.error(`${path} still loads other modules:`);
  for (const f of found) console.error("  " + f);
  process.exit(1);
}
