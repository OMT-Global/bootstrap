import type { BootstrapManifest } from "../types.js";
import type { GitHubClient } from "./client.js";

const defaultWorkflow = "dynamic/github-code-scanning/codeql";
const advancedAnalysisKey = ".github/workflows/security.yml:codeql";

interface Analysis {
  analysis_key?: string;
  category?: string;
  error?: string;
  ref?: string;
  commit_sha?: string;
  created_at?: string;
  tool?: { name?: string };
}

interface Setup {
  state?: string;
  languages?: string[];
  runner_type?: string;
  runner_label?: string;
}

interface WorkflowRun {
  id: number;
  run_attempt: number;
  path: string;
  event: string;
  head_branch: string;
  head_sha: string;
  status: string;
  conclusion: string;
  created_at: string;
  updated_at: string;
}

interface Job {
  id: number;
  name: string;
  run_id: number;
  run_attempt: number;
  head_sha: string;
  status: string;
  conclusion: string;
  runner_group_id: number;
  runner_group_name: string;
  runner_id: number;
  runner_name: string;
  labels: string[];
  started_at: string;
  completed_at: string;
}

function matchesAnalysis(row: Analysis, key: string, language: string) {
  const suffix = `/language:${language}`;
  if (row.analysis_key !== undefined && row.analysis_key !== key) return false;
  if (row.category === suffix) return row.analysis_key === key;
  // Older analyses can include the workflow key in their category.
  return typeof row.category === "string" && row.category.startsWith(`${key}/`) && row.category.endsWith(suffix);
}

function positiveInteger(value: number) {
  return Number.isSafeInteger(value) && value > 0;
}

// Runs are filtered by head, but GitHub orders them by creation even after a retry.
// Read the complete result so a rerun on a later page cannot be overlooked.
async function readActionsList<T extends { id: number }>(
  client: GitHubClient, endpoint: string, field: "workflow_runs" | "jobs"
): Promise<T[] | undefined> {
  let total: number | undefined;
  const rows = new Map<number, T>();
  for (let page = 1; page <= 10; page++) {
    const url = page === 1 ? endpoint : `${endpoint}&page=${page}`;
    const result = await client.tryApi<{ total_count: number } & Partial<Record<typeof field, T[]>>>("GET", url);
    const batch = result?.[field];
    if (!result || !Array.isArray(batch)) return;
    const count = result.total_count;
    if (!Number.isSafeInteger(count) || count < 0 || count > 1000 ||
        (total !== undefined && total !== count) || batch.length !== Math.min(100, count - rows.size)) return;
    total = count;
    for (const row of batch) {
      if (!row || !positiveInteger(row.id) || rows.has(row.id)) return;
      rows.set(row.id, row);
    }
    if (rows.size === count) return [...rows.values()];
  }
}

function hostedUpload(job: Job, analysis: Analysis, label?: string) {
  const upload = Date.parse(analysis.created_at ?? "");
  return job.status === "completed" && job.conclusion === "success" &&
    job.runner_group_id === 0 && job.runner_group_name === "GitHub Actions" &&
    positiveInteger(job.runner_id) && job.runner_name === `GitHub Actions ${job.runner_id}` &&
    Array.isArray(job.labels) && job.labels.length > 0 &&
    job.labels.every(entry => typeof entry === "string" && entry.toLowerCase() !== "self-hosted") &&
    (!label || job.labels.some(entry => entry.toLowerCase() === label.toLowerCase())) &&
    Date.parse(job.started_at) <= upload && upload <= Date.parse(job.completed_at);
}

async function verifyHostedDefaultRun(
  client: GitHubClient, repo: string, branch: string, head: string, analyses: Map<string, Analysis>, label?: string
) {
  const endpoint = `${repo}/actions/runs?event=dynamic&branch=${encodeURIComponent(branch)}&head_sha=${head}&per_page=100`;
  const listed = await readActionsList<WorkflowRun>(client, endpoint, "workflow_runs");
  if (!listed || listed.some(run => typeof run.path !== "string" || run.event !== "dynamic" ||
      run.head_branch !== branch || run.head_sha !== head)) return false;
  const runs = listed.filter(run => run.path === defaultWorkflow);
  if (runs.some(run => run.status !== "completed" ||
      !(Date.parse(run.created_at) <= Date.parse(run.updated_at)))) return false;
  runs.sort((left, right) => Date.parse(right.updated_at) - Date.parse(left.updated_at));
  const [run, previous] = runs;
  if (!run || run.conclusion !== "success" || !positiveInteger(run.run_attempt) ||
      (previous && Date.parse(previous.updated_at) === Date.parse(run.updated_at))) return false;

  const jobs = await readActionsList<Job>(client, `${repo}/actions/runs/${run.id}/jobs?filter=all&per_page=100`, "jobs");
  if (!jobs || jobs.some(job => job.run_id !== run.id || job.head_sha !== head ||
      typeof job.name !== "string" || !positiveInteger(job.run_attempt) || job.run_attempt > run.run_attempt)) return false;
  for (const [language, analysis] of analyses) {
    // The analyses endpoint has no run ID. When two run windows overlap an
    // upload, the timestamp cannot establish which runner produced it.
    const uploaded = Date.parse(analysis.created_at ?? "");
    if (!(Date.parse(run.created_at) <= uploaded && uploaded <= Date.parse(run.updated_at)) ||
        runs.slice(1).some(other => Date.parse(other.created_at) <= uploaded && uploaded <= Date.parse(other.updated_at))) return false;
    // "Re-run failed jobs" leaves unaffected languages in their original attempt.
    const matching = jobs.filter(job => job.name === `Analyze (${language})`)
      .sort((left, right) => right.run_attempt - left.run_attempt);
    const [latest, prior] = matching;
    if (!latest || latest.run_attempt === prior?.run_attempt || !hostedUpload(latest, analysis, label)) return false;
  }
  return true;
}

/** Report point-in-time evidence for the requested setup on the current default branch. */
export async function verifyPublicCodeScanning(manifest: BootstrapManifest, defaultBranch: string | undefined, client: GitHubClient) {
  const branch = manifest.project.defaultBranch;
  const languages = manifest.ci.codeqlLanguages;
  if (defaultBranch !== branch || languages.length === 0) return false;
  const repo = `/repos/${manifest.project.owner}/${manifest.project.name}`;
  const ref = `refs/heads/${branch}`;
  const readBranch = () => client.tryApi<{ name: string; commit: { sha: string } }>("GET", `${repo}/branches/${encodeURIComponent(branch)}`);
  const [current, rows, setup] = await Promise.all([
    readBranch(),
    client.tryApi<Analysis[]>("GET", `${repo}/code-scanning/analyses?ref=${encodeURIComponent(ref)}&tool_name=CodeQL&per_page=100`),
    client.tryApi<Setup>("GET", `${repo}/code-scanning/default-setup`)
  ]);
  const head = current?.commit?.sha;
  if (current?.name !== branch || !head || !/^[a-f0-9]{40}$/.test(head) || !Array.isArray(rows)) return false;
  const isDefault = manifest.ci.codeqlSetup === "default";
  if (isDefault) {
    const configuredLanguages = setup?.languages;
    if (setup?.state !== "configured" || !Array.isArray(configuredLanguages) ||
        !languages.every(language => configuredLanguages.includes(language))) return false;
    if (setup.runner_type === "labeled") {
      if (typeof setup.runner_label !== "string" || !setup.runner_label.trim()) return false;
    } else if (setup.runner_type !== undefined && setup.runner_type !== "standard") return false;
  } else if (setup !== undefined && setup?.state !== "not-configured") return false;

  const key = isDefault ? `${defaultWorkflow}:analyze` : advancedAnalysisKey;
  const analyses = new Map<string, Analysis>();
  for (const language of languages) {
    // The API returns the newest analysis first. Never fall back past a failed current result.
    const row = rows.find(item => item?.ref === ref && item.commit_sha === head && matchesAnalysis(item, key, language));
    if (!row || row.error !== "" || (row.tool && row.tool.name !== "CodeQL")) return false;
    analyses.set(language, row);
  }
  const label = setup?.runner_type === "labeled" ? setup.runner_label : undefined;
  if (isDefault && !await verifyHostedDefaultRun(client, repo, branch, head, analyses, label)) return false;
  const confirmed = await readBranch();
  return confirmed?.name === branch && confirmed.commit?.sha === head;
}
