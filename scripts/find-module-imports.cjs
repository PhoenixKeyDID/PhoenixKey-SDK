// Fails (exit 1) when a JavaScript file still loads another module. Used by
// scripts/release-assets.sh on the browser module, which ships as a single file.
//
//   node scripts/find-module-imports.cjs <file>
//
// Reads the syntax tree instead of matching text, so it sees every spelling
// (`import`, `export … from`, `import("x")`, `import(`x`)`, `import(expr)`,
// `require("x")`) and ignores the same words inside strings and comments.
// It also reports the helper esbuild emits for a `require` it could not bundle:
// minifying renames that call, but its "Dynamic require of" message stays.
"use strict";

const { readFileSync } = require("fs");
const ts = require("typescript");

function findModuleImports(source) {
  const file = ts.createSourceFile("bundle.mjs", source, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
  if (file.parseDiagnostics.length > 0) {
    throw new Error("not parseable as JavaScript: " + ts.flattenDiagnosticMessageText(file.parseDiagnostics[0].messageText, " "));
  }
  const found = [];
  const report = (node) => {
    const { line } = file.getLineAndCharacterOfPosition(node.getStart(file));
    found.push(`line ${line + 1}: ${node.getText(file).slice(0, 120)}`);
  };
  const visit = (node) => {
    if (ts.isImportDeclaration(node) || (ts.isExportDeclaration(node) && node.moduleSpecifier)) {
      report(node);
    } else if (
      ts.isCallExpression(node) &&
      (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(node.expression) && node.expression.text === "require"))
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
const found = findModuleImports(readFileSync(path, "utf8"));
if (found.length > 0) {
  console.error(`${path} still loads other modules:`);
  for (const f of found) console.error("  " + f);
  process.exit(1);
}
