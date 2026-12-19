import { expect, it } from "vitest";
import YAML from "yaml";
import { renderManagedFiles } from "../src/archetypes.js";
import { normalizeManifest } from "../src/manifest.js";

const repository = "OMT-Global/bootstrap";
const beforePin = "a".repeat(40);
const afterPin = "b".repeat(40);
const callers = [
  ["full-release-validation", "validate"],
  ["release-preflight", "preflight"],
  ["release-publish", "publish"],
  ["release-postpublish", "postpublish"]
] as const;

function render(pin: string, postpublishRequiresPreflight: boolean) {
  const manifest = normalizeManifest({
    project: { name: "caller-alignment", owner: "example" },
    archetype: { kind: "generic-empty" },
    release: { enabled: true, maturity: "governed", reusableWorkflowRepo: repository,
      reusableWorkflowRef: pin, postpublishRequiresPreflight }
  });
  const files = renderManagedFiles(manifest);
  return new Map(callers.map(([name]) => {
    const file = files.find((entry) => entry.path === `.github/workflows/${name}.yml`);
    expect(file, name).toBeDefined();
    return [name, YAML.parse(file!.contents)];
  }));
}

function assertAligned(workflows: ReturnType<typeof render>, pin: string) {
  expect(workflows.size).toBe(4);
  for (const [name, job] of callers) {
    const workflow = workflows.get(name);
    expect(Object.keys(workflow.jobs), name).toEqual([job]);
    expect(workflow.jobs[job].uses, name)
      .toBe(`${repository}/.github/workflows/${name}-reusable.yml@${pin}`);
  }
}

it.each([false, true])("moves all four governed callers together (postpublish preflight=%s)", (optIn) => {
  const before = render(beforePin, optIn);
  const after = render(afterPin, optIn);
  assertAligned(before, beforePin);
  assertAligned(after, afterPin);
  // Changing the selected SHA changes only each parsed caller's job-level uses.
  const restored = structuredClone(after);
  for (const [name, job] of callers) restored.get(name).jobs[job].uses = before.get(name).jobs[job].uses;
  expect(restored).toEqual(before);
  const postpublish = after.get("release-postpublish");
  if (optIn) {
    expect(postpublish.on.workflow_dispatch.inputs.preflight_run_id.required).toBe(true);
    expect(postpublish.jobs.postpublish.with.preflight_run_id).toBe("${{ inputs.preflight_run_id }}");
  } else {
    expect(postpublish.on.workflow_dispatch.inputs.preflight_run_id).toBeUndefined();
    expect(postpublish.jobs.postpublish.with.preflight_run_id).toBeUndefined();
  }
  for (const [name, job] of callers) {
    const stale = structuredClone(after);
    stale.get(name).jobs[job].uses = before.get(name).jobs[job].uses;
    expect(() => assertAligned(stale, afterPin), `${name} alone is stale`).toThrow();
  }
  assertAligned(after, afterPin);
});
