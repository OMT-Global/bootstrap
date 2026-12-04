import { build } from "esbuild";
import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { isBuiltin } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const outfile = resolve(root, "dist/fleet-read-worker.cjs");
const result = await build({
  absWorkingDir: root,
  entryPoints: ["src/fleet-read-worker.ts"],
  outfile,
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node20",
  write: false,
  metafile: true,
  logOverride: { "unsupported-require-call": "error", "unsupported-dynamic-import": "error" },
  plugins: [{
    name: "embedded-worker-dependencies",
    setup(adapter) {
      adapter.onLoad({ filter: /[/\\]src[/\\]commonmark-runtime\.ts$/ }, () => ({
        contents: 'export const commonmark = require("commonmark");', resolveDir: resolve(root, "src")
      }));
      adapter.onLoad({ filter: /[/\\]src[/\\]issue-hygiene-source\.ts$/ }, async () => {
        const path = resolve(root, "scripts/ci/report-issue-hygiene.mjs");
        const contents = await readFile(path, "utf8");
        return { contents: "export function issueHygieneScript() { return " + JSON.stringify(contents) + "; }", watchFiles: [path] };
      });
    }
  }]
});
if (result.outputFiles.length !== 1 || Object.values(result.metafile.outputs).some((output) =>
  output.imports.some((dependency) => !isBuiltin(dependency.path)))) {
  throw new Error("The fleet read worker must be a single artifact with only Node built-in imports.");
}
await mkdir(dirname(outfile), { recursive: true });
const temporary = `${outfile}.${randomUUID()}.tmp`;
const target = await open(temporary, "wx");
try {
  try { await target.writeFile(result.outputFiles[0].contents); }
  finally { await target.close(); }
  await rename(temporary, outfile);
} finally {
  await rm(temporary, { force: true });
}
