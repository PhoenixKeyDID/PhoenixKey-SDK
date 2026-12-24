// Browser module for scripts/release-assets.sh: every dependency bundled, so a
// page can load it from a <script type="module"> with no import map.
// `noExternal` exists only in a config file, not as a tsup command-line flag.
import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm"],
  platform: "browser",
  target: "es2020",
  minify: true,
  dts: false,
  splitting: false,
  clean: true,
  outDir: "dist/browser",
  noExternal: ["@noble/curves", "@noble/hashes", "@microsoft/fetch-event-source"],
});
