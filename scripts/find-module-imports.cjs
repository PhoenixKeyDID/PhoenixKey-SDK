// Exit 1 when a JavaScript file still loads another module, exit 2 when it could
// not tell (no file, unreadable, not parseable). Used by
// scripts/release-assets.sh on the browser module, which ships as a single file.
//
//   node scripts/find-module-imports.cjs <file>
//
// Reads the syntax tree instead of matching text, so the same words inside
// strings and comments do not count. It reports:
//   - `import`, `export … from`, `import(…)` with any argument;
//   - any use, called or not, of the names `require`, `createRequire`,
//     `importScripts`, `Worker`, `SharedWorker`, `serviceWorker`, `addModule`:
//     as an identifier (`const W=Worker`, `new (Worker)("/w.js")`) or as a
//     constant key (`globalThis["require"]`, `const {"Worker":W}=globalThis`);
//   - `import.meta.resolve`, also as `import.meta["resolve"]`;
//   - any call or `new` with `import.meta.url` anywhere after the first argument
//     (`new URL("./x", import.meta.url)`, `new URL("./x", String(import.meta.url))`),
//     or inside a spread argument, whatever the callee is called.
// A property or method that merely shares one of those names is reported too: a
// false alarm stops a release, a missed loader breaks it for everyone.
// It does not see a loader reached through a computed name (`m["req"+"uire"]`),
// `import.meta` or its `url` kept in a variable first, `eval`, or a `<script>`
// element added to the page: it catches what a bundler leaves behind, not hidden code.
// It also reports the helper esbuild emits for a `require` it could not bundle:
// minifying renames that call, but its "Dynamic require of" message stays.
"use strict";

const { readFileSync } = require("fs");
const ts = require("typescript");

const LOADER_NAMES = new Set([
  "require",
  "createRequire",
  "importScripts",
  "Worker",
  "SharedWorker",
  "serviceWorker",
  "addModule",
]);

function unwrap(node) {
  while (ts.isParenthesizedExpression(node)) node = node.expression;
  return node;
}

/** A string written as a constant: `"x"`, `'x'` or a template without `${}`. */
function constantText(node) {
  const inner = unwrap(node);
  return ts.isStringLiteralLike(inner) ? inner.text : undefined;
}

/** The constant string that names a property: `a["x"]`, `{"x": …}`, `{["x"]: …}`. */
function constantKey(node) {
  if (ts.isElementAccessExpression(node)) return constantText(node.argumentExpression);
  if (ts.isComputedPropertyName(node)) return constantText(node.expression);
  if (ts.isBindingElement(node) && node.propertyName && ts.isStringLiteral(node.propertyName)) return node.propertyName.text;
  if (ts.isPropertyAssignment(node) && ts.isStringLiteral(node.name)) return node.name.text;
  return undefined;
}

/** `import.meta`, also as the last item of a comma: `(0, import.meta)`. */
function isMeta(node) {
  const inner = unwrap(node);
  if (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.CommaToken) return isMeta(inner.right);
  return ts.isMetaProperty(inner) && inner.keywordToken === ts.SyntaxKind.ImportKeyword;
}

function isImportMeta(node, property) {
  const access = unwrap(node);
  let name;
  if (ts.isPropertyAccessExpression(access)) name = access.name.text;
  else if (ts.isElementAccessExpression(access)) name = constantKey(access);
  if (name !== property) return false;
  return isMeta(access.expression);
}

/** `import.meta.url` anywhere inside an expression. */
function mentionsModuleUrl(node) {
  return isImportMeta(node, "url") || Boolean(ts.forEachChild(node, mentionsModuleUrl));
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
    } else if (LOADER_NAMES.has(constantKey(node))) {
      report(node);
    } else if (!ts.isParenthesizedExpression(node) && isImportMeta(node, "resolve")) {
      report(node.parent);
    } else if (
      (ts.isNewExpression(node) || ts.isCallExpression(node)) &&
      (node.arguments || []).some((a, i) => (i > 0 || ts.isSpreadElement(a)) && mentionsModuleUrl(a))
    ) {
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
