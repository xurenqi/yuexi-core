const version = "2026-07-28";
const keyPattern = /^[a-zA-Z0-9_-]{8,80}$/;
const requestWindow = 24 * 60 * 60 * 1000;
const timeout = 24000;
const tools = [
  {
    name: "yuexi_chat",
    description: "向月汐发送消息。续聊使用相同的 conversation_id。重试使用相同的 request_key。",
    inputSchema: {
      type: "object", additionalProperties: false,
      required: ["message", "request_key", "conversation_id"],
      properties: {
        message: {type: "string", minLength: 1, maxLength: 2000},
        conversation_id: {type: "string", minLength: 8, maxLength: 80},
        request_key: {type: "string", minLength: 8, maxLength: 80}
      }
    }
  },
  {
    name: "yuexi_status",
    description: "实时检查腾讯云月汐核心的本机 MCP 响应。",
    inputSchema: {
      type: "object", additionalProperties: false, required: ["request_key"],
      properties: {request_key: {type: "string", minLength: 8, maxLength: 80}}
    }
  }
];

function toolResult(text, isError = false) {
  return {content: [{type: "text", text}], isError};
}

async function digest(text) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

async function call(db, owner, name, args) {
  if (!args || typeof args !== "object" || typeof args.request_key !== "string" ||
      !keyPattern.test(args.request_key)) return toolResult("无效的请求键。", true);
  const chat = name === "yuexi_chat";
  if (!chat && name !== "yuexi_status") return toolResult("未知工具。", true);
  if (Object.keys(args).some(key => !(chat ? ["message", "conversation_id", "request_key"] : ["request_key"]).includes(key))) {
    return toolResult("包含未支持的参数。", true);
  }
  if (chat && (typeof args.message !== "string" || !args.message.trim() ||
      args.message.length > 2000 || typeof args.conversation_id !== "string" ||
      !keyPattern.test(args.conversation_id))) return toolResult("无效的消息或会话标识。", true);

  const now = Date.now();
  const conversation = chat ? args.conversation_id : "";
  const body = chat ? args.message.trim() : "";
  const fingerprint = await digest(JSON.stringify([name, conversation, body]));
  const id = crypto.randomUUID();
  await db.batch([
    db.prepare("DELETE FROM requests WHERE submitted < ?").bind(now - requestWindow),
    db.prepare("UPDATE requests SET state='expired',body=NULL,answer=NULL WHERE expires <= ? AND state IN ('queued','leased')").bind(now),
    db.prepare(`
      INSERT INTO requests (id,owner,request_key,operation,conversation,digest,submitted,expires,state,body)
      SELECT ?,?,?,?,?,?,?,?,'queued',?
      WHERE (SELECT count(*) FROM requests WHERE owner=? AND submitted>?) < 8
        AND NOT EXISTS (SELECT 1 FROM requests WHERE owner=? AND operation=? AND conversation=?
                        AND state IN ('queued','leased'))
      ON CONFLICT(owner,request_key) DO NOTHING
    `).bind(id, owner, args.request_key, name, conversation, fingerprint, now, now + timeout,
      body, owner, now - 60000, owner, name, conversation)
  ]);
  const lookup = db.prepare("SELECT id,digest,expires,state,answer FROM requests WHERE owner=? AND request_key=?")
    .bind(owner, args.request_key);
  let row = await lookup.first();
  if (!row) return toolResult("请求过于频繁或同一会话已有请求在处理。", true);
  if (row.digest !== fingerprint) return toolResult("请求键已用于其他参数。", true);
  while (row && ["queued", "leased"].includes(row.state) && Date.now() < row.expires) {
    await new Promise(resolve => setTimeout(resolve, 650));
    row = await lookup.first();
  }
  if (row?.state === "done") return toolResult(row.answer);
  if (row?.state === "failed") return toolResult("腾讯云月汐核心调用失败。", true);
  return toolResult("未在限定时间内收到腾讯云响应。重试时请使用原请求键。", true);
}

const machinePublicKey = "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAnIDq6IK9gia3WNqY62Vgp2bNqvq0Jhx9+IeQuT+GjvaNFEsNYRfTpR5cUen3laP7hN0wSGfvdsmzCSvDxIsXcYxJFLbNI29y2GYjXBSNF62YvpmljHDLWdyPPCBP1ttAAvaD9PWzADvuvgyt2aYBXorQhqzXpRkqiUCOrYxfKjXQlJPcvtsH1zqLNAahMi8pUqqBNRrP56wyeW8KPWuZJ6wvvksRo9je5TvTHBUQDmwjBEPDgLc+dwI5MI6jGpglB0oW+Oh5ZC9VW9hVmcZKQrxkVKcMY/G3QYP8j0zBIfLGtsgpxblbNMOoMUYwU04pDd7P2aUQZA0bqefnai/mgdEfF+Plj7Aw8VIiLonSxC4dBspDJf5KxchUZKbggjIBxakeYMeQqlgUY5/G6Be988jVm+c+RljLRC3+/6tYJ0qe9IxSVqrYyVIC8QC7YDE4cUl9s9Dn/W7V11aGkv/qqaNGvZru/bpGqSRisTUBFizUGf0gkmgnQbTzXVWt2ljVAgMBAAE=";

async function authenticateBridge(request, text) {
  const timestamp = request.headers.get("x-yuexi-time");
  const signature = request.headers.get("x-yuexi-signature");
  if (!/^[0-9]{13}$/.test(timestamp ?? "") || Math.abs(Date.now() - Number(timestamp)) > 30000 ||
      !/^[A-Za-z0-9+/]{512}$/.test(signature ?? "")) return false;
  const decode = input => Uint8Array.from(atob(input), letter => letter.charCodeAt(0));
  const key = await crypto.subtle.importKey("spki", decode(machinePublicKey),
    {name: "RSASSA-PKCS1-v1_5", hash: "SHA-256"}, false, ["verify"]);
  const signed = [new URL(request.url).pathname, timestamp, await digest(text)].join("\n");
  return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, decode(signature), new TextEncoder().encode(signed));
}

async function bridge(request, db, path) {
  // Sites validates the dedicated machine credential at dispatch, without a visitor identity.
  if (request.headers.has("oai-authenticated-user-id")) return new Response(null, {status: 403});
  const length = request.headers.get("content-length");
  if (length === null || Number(length) > 16000) return new Response(null, {status: 400});
  const text = await request.text();
  if (!await authenticateBridge(request, text)) return new Response(null, {status: 403});
  const now = Date.now();
  if (path === "/bridge/poll") {
    await db.prepare("DELETE FROM requests WHERE submitted < ?").bind(now - requestWindow).run();
    const job = await db.prepare(`
      UPDATE requests SET state='leased' WHERE id=(
        SELECT id FROM requests WHERE state='queued' AND expires>? ORDER BY submitted LIMIT 1
      ) RETURNING id,owner,conversation,operation,body,expires
    `).bind(now + 3000).first();
    if (!job) return new Response(null, {status: 204});
    let history = [];
    if (job.operation === "yuexi_chat") {
      const result = await db.prepare(`
        SELECT body,answer FROM requests WHERE owner=? AND conversation=? AND operation='yuexi_chat'
        AND state='done' AND submitted>? ORDER BY submitted DESC LIMIT 4
      `).bind(job.owner, job.conversation, now - 3600000).all();
      history = result.results.reverse();
    }
    return Response.json({id: job.id, operation: job.operation, body: job.body, history, expires: job.expires});
  }
  if (path !== "/bridge/result") return new Response(null, {status: 404});
  let data;
  try { data = JSON.parse(text); } catch { return new Response(null, {status: 400}); }
  if (!data || typeof data.id !== "string" || !/^[a-f0-9-]{36}$/.test(data.id) ||
      typeof data.ok !== "boolean" || (data.ok && (typeof data.answer !== "string" ||
      data.answer.length < 1 || data.answer.length > 3000))) return new Response(null, {status: 400});
  const result = await db.prepare(`
    UPDATE requests SET state=?,answer=?,body=CASE WHEN ? THEN body ELSE NULL END
    WHERE id=? AND state='leased' AND expires>?
  `).bind(data.ok ? "done" : "failed", data.ok ? data.answer : null, data.ok, data.id, now).run();
  return new Response(null, {status: result.meta.changes ? 204 : 409});
}

async function readJson(request) {
  const reader = request.body?.getReader();
  if (!reader) return null;
  let size = 0;
  let value = "";
  const decoder = new TextDecoder();
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > 16000) {
        await reader.cancel();
        return null;
      }
      value += decoder.decode(chunk.value, {stream: true});
    }
    return JSON.parse(value + decoder.decode());
  } catch {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (request.method !== "POST") return new Response(null, {status: 404});
    try {
      if (path === "/bridge/poll" || path === "/bridge/result") return await bridge(request, env.DB, path);
      if (path !== "/mcp") return new Response(null, {status: 404});
      const rpc = await readJson(request);
      if (rpc?.jsonrpc !== "2.0" || !["string", "number"].includes(typeof rpc.id)) {
        return Response.json({jsonrpc: "2.0", id: null, error: {code: -32600, message: "Invalid Request"}});
      }
      const reply = result => Response.json({jsonrpc: "2.0", id: rpc.id, result});
      if (rpc.method === "server/discover") return reply({supportedVersions: [version], capabilities: {tools: {}}});
      if (rpc.method === "initialize") return reply({protocolVersion: version, capabilities: {tools: {}},
        serverInfo: {name: "Yuexi Core", version: "1.0.0"}});
      if (rpc.method === "tools/list") return reply({tools});
      if (rpc.method !== "tools/call") return Response.json({
        jsonrpc: "2.0", id: rpc.id, error: {code: -32601, message: "Method not found"}
      });
      const owner = request.headers.get("oai-authenticated-user-id");
      if (!owner) return new Response(null, {status: 403});
      return reply(await call(env.DB, owner, rpc.params?.name, rpc.params?.arguments));
    } catch {
      return new Response(null, {status: 503});
    }
  }
};

