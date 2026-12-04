import { createRequire } from "node:module";

// CommonMark publishes its executable CommonJS build under the require condition.
export const commonmark: typeof import("commonmark") = createRequire(import.meta.url)("commonmark");
