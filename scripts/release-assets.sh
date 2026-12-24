#!/usr/bin/env bash
# Builds the files a GitHub Release carries, into release/ :
#
#   phoenixkey-sdk.tgz          the npm package (`npm pack` of dist/), installable by URL
#   phoenixkey-sdk.browser.mjs  main entry point as one self-contained, minified ES module
#   integrity.txt               SRI (sha384) of phoenixkey-sdk.browser.mjs
#   SHA256SUMS                  sha256 of the three files above
#
# Asset names carry no version on purpose: `releases/latest/download/<name>`
# then always resolves, and `releases/download/v<version>/<name>` pins one.
#
# Expects `npm run build` to have run (dist/ present). Uses only tools the
# repo already has (tsup, npm) plus openssl and shasum/sha256sum.
set -euo pipefail

cd "$(dirname "$0")/.."
out=release
rm -rf "$out" dist/browser
mkdir -p "$out"
# dist/browser/ is scratch for step 2 only. `files` in package.json ships dist/,
# so leaving it behind would put it in any later `npm pack` / `npm publish`.
trap 'rm -rf dist/browser' EXIT

for f in dist/index.js dist/index.mjs dist/index.d.ts dist/verifier.js dist/verifier.mjs dist/verifier.d.ts; do
  test -s "$f" || { echo "missing or empty: $f (run npm run build first)" >&2; exit 1; }
done

# 1. npm package
tarball=$(npm pack --silent --pack-destination "$out")
mv "$out/$tarball" "$out/phoenixkey-sdk.tgz"

# 2. browser module: every dependency bundled, nothing left to resolve.
npx tsup --config scripts/tsup.browser.config.mjs >/dev/null
browser=$(ls dist/browser/index.*js)
# A bare import left in the bundle would fail in a browser without an import map.
# Catches `from "x"`, `import "x"`, `import("x")`, with double or single quotes.
bare_import="(from|import)[[:space:]]*\\(?[[:space:]]*[\"'][^./\"'][^\"']*[\"']"
if grep -Eq "$bare_import" "$browser"; then
  echo "browser bundle still imports a package:" >&2
  grep -Eo "$bare_import" "$browser" | sort -u >&2
  exit 1
fi
cp "$browser" "$out/phoenixkey-sdk.browser.mjs"
rm -rf dist/browser

# 3. checksums + SRI
if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
sri="$(openssl dgst -sha384 -binary "$out/phoenixkey-sdk.browser.mjs" | openssl base64 -A)"
test -n "$sri" || { echo "empty SRI for the browser module" >&2; exit 1; }
printf 'sha384-%s\n' "$sri" > "$out/integrity.txt"
(cd "$out" && $sum phoenixkey-sdk.tgz phoenixkey-sdk.browser.mjs integrity.txt > SHA256SUMS)

ls -l "$out"
cat "$out/SHA256SUMS" "$out/integrity.txt"
