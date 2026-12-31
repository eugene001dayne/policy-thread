"use strict";
// Call a PolicyThread server (decision 0013). Every failure throws.
// Treat a thrown error as a block.

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const DEFAULT_URL = "http://127.0.0.1:8787";
const ACTIONS = ["allow", "log", "alert", "block"];
const THIS_COMPUTER = ["localhost", "127.0.0.1", "[::1]"];

class PolicyThreadError extends Error {
  constructor(message, status, options) {
    super(message, options);
    this.name = "PolicyThreadError";
    this.status = status;
  }
}

// The same rules as the Python package (decision 0005).
function dataDir(env = process.env, platform = process.platform, home = os.homedir()) {
  const join = platform === "win32" ? path.win32.join : path.posix.join;
  if (env.POLICYTHREAD_HOME) return env.POLICYTHREAD_HOME;
  if (platform === "win32") {
    return join(env.LOCALAPPDATA || join(home, "AppData", "Local"), "PolicyThread");
  }
  if (platform === "darwin") {
    return join(home, "Library", "Application Support", "PolicyThread");
  }
  return join(env.XDG_DATA_HOME || join(home, ".local", "share"), "policythread");
}

class PolicyThread {
  #url;
  #token;
  #dataDir;
  #timeoutMs;

  constructor({ url = DEFAULT_URL, token, dataDir: folder, timeoutMs = 120000 } = {}) {
    const parts = new URL(url);
    const local = parts.protocol === "http:" && THIS_COMPUTER.includes(parts.hostname);
    if (parts.protocol !== "https:" && !local) {
      throw new TypeError("use https, or http to this computer");
    }
    this.#url = url.replace(/\/+$/, "");
    this.#token = token;
    this.#dataDir = folder;
    this.#timeoutMs = timeoutMs;
  }

  health() {
    return this.#call("/health", { authenticate: false });
  }

  async check(input, output) {
    const reply = await this.#call("/v1/check", { body: { input, output } });
    if (!ACTIONS.includes(reply.action)) {
      throw new PolicyThreadError("the server's answer has no known action");
    }
    return reply;
  }

  verify({ head, keyIds = [] } = {}) {
    const query = new URLSearchParams();
    if (head) query.append("head", head);
    for (const keyId of keyIds) query.append("key_id", keyId);
    return this.#call("/v1/verify", { query });
  }

  records({ exchangeId, after = -1, limit = 100 } = {}) {
    const query = new URLSearchParams({ after, limit });
    if (exchangeId !== undefined) query.append("exchange_id", exchangeId);
    return this.#call("/v1/records", { query });
  }

  async rules() {
    return (await this.#call("/v1/rules")).rules;
  }

  #findToken() {
    let token = this.#token || process.env.POLICYTHREAD_TOKEN;
    if (!token) {
      try {
        token = fs.readFileSync(path.join(this.#dataDir || dataDir(), "api-token"), "ascii");
      } catch (cause) {
        throw new PolicyThreadError("no token: start the server once, or pass token", undefined, { cause });
      }
    }
    token = token.trim();
    if (!/^[A-Za-z0-9_-]+$/.test(token)) {
      throw new PolicyThreadError("the token holds unexpected characters");
    }
    return token;
  }

  async #call(route, { body, query, authenticate = true } = {}) {
    const search = query && query.size ? `?${query}` : "";
    const headers = {};
    if (authenticate) headers.Authorization = `Bearer ${this.#findToken()}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";

    let response;
    let text;
    try {
      response = await fetch(`${this.#url}${route}${search}`, {
        method: body === undefined ? "GET" : "POST",
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
      text = await response.text();
    } catch (cause) {
      throw new PolicyThreadError(`could not reach ${this.#url}`, undefined, { cause });
    }

    let reply;
    try {
      reply = JSON.parse(text);
    } catch {
      reply = undefined;
    }
    if (!response.ok) {
      const message = reply?.error ?? `the server answered with HTTP ${response.status}`;
      throw new PolicyThreadError(String(message), response.status);
    }
    if (typeof reply !== "object" || reply === null || Array.isArray(reply)) {
      throw new PolicyThreadError("the server's answer was not expected");
    }
    return reply;
  }
}

module.exports = { PolicyThread, PolicyThreadError, dataDir };
