#!/usr/bin/env bash
# Builds the files a GitHub Release carries, into release/ :
#
#   phoenixkey-sdk.tgz          the npm package (`npm pack` of dist/), installable by URL
#   phoenixkey-sdk.browser.mjs  main entry point as one self-contained, minified ES module
#   SHA256SUMS                  sha256 of every asset
#   integrity.txt               SRI (sha384) of phoenixkey-sdk.browser.mjs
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
if grep -Eq '(from|import)[[:space:]]*"[^./"][^"]*"' "$browser"; then
  echo "browser bundle still imports a package:" >&2
  grep -Eo '(from|import)[[:space:]]*"[^./"][^"]*"' "$browser" | sort -u >&2
  exit 1
fi
cp "$browser" "$out/phoenixkey-sdk.browser.mjs"

# 3. checksums + SRI
if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
(cd "$out" && $sum phoenixkey-sdk.tgz phoenixkey-sdk.browser.mjs > SHA256SUMS)
printf 'sha384-%s\n' "$(openssl dgst -sha384 -binary "$out/phoenixkey-sdk.browser.mjs" | openssl base64 -A)" > "$out/integrity.txt"

ls -l "$out"
cat "$out/SHA256SUMS" "$out/integrity.txt"
