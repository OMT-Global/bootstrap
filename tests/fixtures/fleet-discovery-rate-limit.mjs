import assert from "node:assert/strict";

globalThis.fetch = async (input, init) => {
  const url = new URL(input);
  assert.equal(url.origin, "https://api.github.com");
  assert.equal(url.pathname, "/orgs/OMT-Global/repos");
  assert.equal(new Headers(init.headers).has("authorization"), false);
  const response = Response.json({ message: "fabricated provider detail" }, {
    status: 403, headers: { "retry-after": "60" }
  });
  return Object.defineProperty(response, "url", { value: url.href });
};
