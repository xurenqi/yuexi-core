import assert from "node:assert/strict";
import worker from "./worker/index.mjs";

async function rpc(method, params, headers = {}) {
  return await worker.fetch(new Request("https://example.invalid/mcp", {
    method: "POST", headers, body: JSON.stringify({jsonrpc: "2.0", id: 1, method, params})
  }), {});
}

const discovery = await (await rpc("server/discover")).json();
assert.deepEqual(discovery.result.supportedVersions, ["2026-07-28"]);
const records = await (await rpc("tools/list")).json();
assert.deepEqual(records.result.tools.map(tool => tool.name), ["yuexi_chat", "yuexi_status"]);
assert.equal((await rpc("tools/call", {name: "yuexi_status", arguments: {request_key: "smoke-test"}})).status, 403);
assert.equal((await worker.fetch(new Request("https://example.invalid/bridge/poll", {
  method: "POST", headers: {"oai-authenticated-user-id": "owner"}
}), {})).status, 403);
console.log("4 offline checks passed");
