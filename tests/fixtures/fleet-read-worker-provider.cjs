// Node preloads this fixture only in the packaged-worker integration test.
const assert = require("node:assert/strict");
const { verify } = require("node:crypto");
const { appendFileSync, readFileSync } = require("node:fs");

const org = { id: 500, login: "OMT-Global", type: "Organization" };
const repo = { id: 1194768990, full_name: "OMT-Global/bootstrap", name: "bootstrap", owner: org,
  private: false, visibility: "public", default_branch: "main", archived: false, disabled: false, fork: false };
const grant = { metadata: "read", contents: "read" };
const access = "fabricated-test-installation-token";
let minted = false;

function verifyAppJwt(jwt) {
  const parts = jwt.split(".");
  assert.equal(parts.length, 3);
  const [header, payload, signature] = parts;
  const decode = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  assert.deepEqual(decode(header), { alg: "RS256", typ: "JWT" });
  const { iss, exp, iat } = decode(payload), now = Date.now() / 1000;
  assert.ok(iss === "3" && iat <= now && now < exp && exp - iat <= 600);
  assert.ok(verify("RSA-SHA256", Buffer.from(header + "." + payload), readFileSync("app-public.pem"),
    Buffer.from(signature, "base64url")));
}

globalThis.fetch = async (input, init) => {
  const url = new URL(input);
  assert.equal(url.origin, "https://api.github.com");
  const route = init.method + " " + url.pathname + url.search;
  const auth = new Headers(init.headers).get("authorization");
  assert.ok(auth?.startsWith("Bearer "));
  if (url.pathname.startsWith("/app")) verifyAppJwt(auth.slice(7));
  else assert.ok(minted && auth === "Bearer " + access);
  let body, status = 200;
  switch (route) {
    case "GET /app":
      body = { id: 3, owner: org, permissions: grant }; break;
    case "GET /app/installations/4":
      body = { id: 4, app_id: 3, account: org, target_type: "Organization", target_id: org.id,
        suspended_at: null, repository_selection: "selected", permissions: grant }; break;
    case "POST /app/installations/4/access_tokens":
      assert.deepEqual(JSON.parse(init.body), { repository_ids: [repo.id], permissions: grant });
      assert.equal(minted, false);
      minted = true;
      body = { token: access, permissions: grant, repository_selection: "selected", repositories: [repo],
        expires_at: new Date(Date.now() + 120_000).toISOString().replace(/\.\d{3}Z$/, "Z") };
      status = 201; break;
    case "GET /installation/repositories?per_page=100&page=1":
      body = { total_count: 1, repositories: [repo] }; break;
    case "GET /repos/OMT-Global/bootstrap":
      body = { ...repo, temp_clone_token: access }; break;
    case "DELETE /installation/token":
      minted = false;
      status = 204; break;
    default: throw new Error("Unexpected fabricated provider route.");
  }
  appendFileSync("requests.log", route + "\n"); // Records verified routes only.
  const response = new Response(status === 204 ? null : JSON.stringify(body), { status,
    headers: { "content-type": "application/json" } });
  Object.defineProperty(response, "url", { value: url.href });
  return response;
};
