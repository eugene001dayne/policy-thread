"use strict";
const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { PolicyThread, PolicyThreadError, dataDir } = require("..");

async function serve(t, status, body, headers = {}) {
  const seen = [];
  const server = http.createServer((request, response) => {
    let data = "";
    request.on("data", (chunk) => (data += chunk));
    request.on("end", () => {
      seen.push({ method: request.method, url: request.url, headers: request.headers, data });
      response.writeHead(status, headers);
      response.end(typeof body === "string" ? body : JSON.stringify(body));
    });
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => server.close());
  return { url: `http://127.0.0.1:${server.address().port}`, seen };
}

const client = (url, extra = {}) => new PolicyThread({ url, token: "abc", ...extra });

test("check sends the token and both texts", async (t) => {
  const { url, seen } = await serve(t, 200, { action: "block", results: [] });
  assert.strictEqual((await client(url).check("q", "a")).action, "block");
  assert.strictEqual(seen[0].url, "/v1/check");
  assert.strictEqual(seen[0].headers.authorization, "Bearer abc");
  assert.deepStrictEqual(JSON.parse(seen[0].data), { input: "q", output: "a" });
});

test("queries are built for verify and records", async (t) => {
  const { url, seen } = await serve(t, 200, { rules: [] });
  await client(url).verify({ head: "h", keyIds: ["a", "b"] });
  await client(url).records({ exchangeId: "x y", limit: 2 });
  assert.deepStrictEqual(await client(url).rules(), []);
  assert.deepStrictEqual(
    seen.map((request) => request.url),
    ["/v1/verify?head=h&key_id=a&key_id=b", "/v1/records?after=-1&limit=2&exchange_id=x+y", "/v1/rules"],
  );
});

for (const [name, status, body] of [
  ["an HTTP error", 409, { error: "there are no active rules to check" }],
  ["not JSON", 200, "<html>"],
  ["a list", 200, []],
  ["no action", 200, {}],
  ["an unknown action", 200, { action: "maybe" }],
]) {
  test(`${name} is never an answer`, async (t) => {
    const { url } = await serve(t, status, body);
    await assert.rejects(client(url).check("q", "a"), PolicyThreadError);
  });
}

test("the server's message and status are kept", async (t) => {
  const { url } = await serve(t, 409, { error: "no rules" });
  await assert.rejects(client(url).check("q", "a"), { message: "no rules", status: 409 });
});

test("a redirect is not followed", async (t) => {
  const { url, seen } = await serve(t, 307, "", { Location: "/elsewhere" });
  await assert.rejects(client(url).check("q", "a"), PolicyThreadError);
  assert.strictEqual(seen.length, 1);
});

test("a server that is not there is an error", async () => {
  await assert.rejects(client("http://127.0.0.1:1").health(), PolicyThreadError);
});

test("plain http to another machine is refused", () => {
  for (const url of ["http://example.com", "file:///x", "http://127.0.0.1.example.com"]) {
    assert.throws(() => new PolicyThread({ url }), TypeError);
  }
});

test("the token is read from the data folder", async (t) => {
  delete process.env.POLICYTHREAD_TOKEN;
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "pt-"));
  t.after(() => fs.rmSync(folder, { recursive: true }));
  const { url, seen } = await serve(t, 200, { rules: [] });
  await assert.rejects(new PolicyThread({ url, dataDir: folder }).rules(), /no token/);
  fs.writeFileSync(path.join(folder, "api-token"), "from-file\n");
  await new PolicyThread({ url, dataDir: folder }).rules();
  assert.strictEqual(seen[0].headers.authorization, "Bearer from-file");
});

test("the data folder matches the Python package", () => {
  assert.strictEqual(dataDir({ LOCALAPPDATA: "C:\\L" }, "win32", "C:\\H"), "C:\\L\\PolicyThread");
  assert.strictEqual(dataDir({}, "darwin", "/h"), "/h/Library/Application Support/PolicyThread");
  assert.strictEqual(dataDir({}, "linux", "/h"), "/h/.local/share/policythread");
  assert.strictEqual(dataDir({ XDG_DATA_HOME: "/x" }, "linux", "/h"), "/x/policythread");
  assert.strictEqual(dataDir({ POLICYTHREAD_HOME: "/p" }, "linux", "/h"), "/p");
});

test("a list is never a report", async (t) => {
  const { url } = await serve(t, 200, []);
  await assert.rejects(client(url).verify(), PolicyThreadError);
});
