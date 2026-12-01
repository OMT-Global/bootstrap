import { z } from "zod";
import { controlCategory, controlId, controlText, parsePrivateControl, requireControl } from "./private-provenance-control.js";
import { PRIVATE_PROVENANCE_LIMITS } from "./private-provenance-codec.js";

const summarySchemas = {
  "decision-summary": z.object({ issue: controlText(2048), decision: controlText(4096), alternatives: z.array(controlText(4096)).max(4), reason: controlText(4096) }).strict(),
  "review-summary": z.object({ issue: controlText(2048), reviewerId: controlId, result: z.enum(["approved", "changes-requested", "commented"]), findings: z.array(controlText(512)).max(16) }).strict(),
  "validation-summary": z.object({ checkId: controlId, result: z.enum(["pass", "fail", "skipped"]), passed: z.number().int().min(0).max(1_000_000), failed: z.number().int().min(0).max(1_000_000), revision: z.string().regex(/^[0-9a-f]{40}$/) }).strict()
};
const summaryBundle = z.object({
  schemaVersion: z.literal(1),
  evidence: z.array(z.object({ category: controlCategory, text: controlText(PRIVATE_PROVENANCE_LIMITS.text) }).strict())
    .min(1).max(PRIVATE_PROVENANCE_LIMITS.entries)
}).strict();

interface SummaryRegistry {
  issueRefs: readonly string[];
  reviewerIds: readonly string[];
  checkIds: readonly string[];
}

type SummaryProducer = { readonly reviewerId?: string | undefined };
type SummaryScope = { readonly admittedRevision: string } & (
  { readonly producer: SummaryProducer; readonly registry?: SummaryRegistry } |
  { readonly registry: SummaryRegistry; readonly producer?: SummaryProducer }
);

/** Capture supplies the authenticated producer and revision. A registry can check membership independently. */
export function verifyPrivateSummaryShape(bytes: Uint8Array, scope?: SummaryScope) {
  const registry = scope?.registry;
  const bundle = summaryBundle.parse(parsePrivateControl(bytes, PRIVATE_PROVENANCE_LIMITS.input, 4));
  const categories = new Set<z.infer<typeof controlCategory>>();
  for (const evidence of bundle.evidence) {
    const inner = Buffer.from(evidence.text);
    try {
      const summary = summarySchemas[evidence.category].parse(parsePrivateControl(inner, PRIVATE_PROVENANCE_LIMITS.text, 4));
      if ("revision" in summary) {
        if (scope) requireControl(summary.revision === scope.admittedRevision);
        if (registry) requireControl(registry.checkIds.includes(summary.checkId));
      } else {
        if (registry) requireControl(registry.issueRefs.includes(summary.issue));
        if ("reviewerId" in summary) {
          if (registry) requireControl(registry.reviewerIds.includes(summary.reviewerId));
          if (scope?.producer) requireControl(scope.producer.reviewerId === summary.reviewerId);
        }
      }
    } finally { inner.fill(0); }
    categories.add(evidence.category);
  }
  return [...categories].sort();
}
