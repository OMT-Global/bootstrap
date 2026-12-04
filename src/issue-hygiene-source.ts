import { readFileSync } from "node:fs";

export function issueHygieneScript(): string {
  return readFileSync(new URL("../scripts/ci/report-issue-hygiene.mjs", import.meta.url), "utf8");
}
