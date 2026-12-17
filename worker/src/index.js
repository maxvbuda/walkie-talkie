// Chirp relay.
//
//   POST /challenge  {keyId, username}              -> {challenge}
//   POST /register   {keyId, attestation, challenge, username} -> {token}
//   WebSocket /?user=NAME  with header X-Token      -> friends + clips
//   /admin/*  (Bearer ADMIN_TOKEN)                  -> reports, ban, unban
//
// Accounts can only be created by a genuine copy of the app (Apple App Attest),
// one username per attested key. Everything after that is gated by the
// per-account token returned at registration.
//
// WebSocket protocol, client -> server:
//   request{to} accept{from} decline{from} unfriend{who} block{who} unblock{who}
//   report{who,reason} clip{to,audio} key{key} getkeys{names} delete{}
// server -> client:
//   state{friends,incoming,outgoing,blocked} clip{from,audio} keys{keys} keychanged{who}
//   deleted{} error{message} info{message}
//
// Audio is end-to-end encrypted and signed by the clients (post-quantum hybrid: X-Wing + ML-DSA-65);
// the relay only ever sees ciphertext. It stores each user's public key bundle and hands it to
// their friends (and nobody else).

import { verifyAttestation, sha256, APPLE_ROOT_PEM } from "./attest.js";

const NAME = /^[a-z0-9_]{3,20}$/;
const KEY_ID = /^[A-Za-z0-9+/]{43}=$/; // base64 of a 32-byte hash
// A user's public key bundle: X-Wing KEM key (1216 bytes) + ML-DSA-65 signing key (1952 bytes), base64.
const PUBKEY = /^[A-Za-z0-9+/]{4224}$/;
const RESERVED = new Set(["admin", "administrator", "support", "chirp", "root", "system", "moderator", "staff", "apple", "help", "official"]);
const MAX_AUDIO = 1_000_000; // base64 chars, ~60s of speech at our bitrate
const HOUR = 3_600_000, DAY = 86_400_000;
const LIMITS = {
  friends: 100, outgoing: 30, incoming: 50, blocked: 200, requestsPerHour: 10, reportsPerHour: 5, redeclineDays: 7,
  // Brigading defenses (see the report handler): only reports from people the target contacted unasked count,
  // each reporter's counted reports are capped per day, and the penalty is a short pause, not a ban.
  restrictAt: 5, countedReportsPerDay: 3,
};

const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256hex = async (s) => hex(await sha256(new TextEncoder().encode(s)));
const validName = (n) => NAME.test(n) && !RESERVED.has(n) && !n.startsWith("chirp");

async function rateLimited(env, key, limit, windowMs) {
  const stub = env.LIMITER.get(env.LIMITER.idFromName(key));
  const r = await stub.fetch("https://do/hit", { method: "POST", body: JSON.stringify({ limit, windowMs }) });
  return r.status === 429;
}

// Cheap per-isolate throttle that runs before any Durable Object is touched, so a
// flood from one address can't burn the free-tier request quota. Best effort: each
// Cloudflare location/isolate counts separately, which is fine for blunting floods.
const localHits = new Map();
function floodLimited(key, limit, windowMs) {
  const now = Date.now();
  const hits = (localHits.get(key) || []).filter((t) => now - t < windowMs);
  hits.push(now);
  localHits.set(key, hits);
  if (localHits.size > 5000) for (const [k, v] of localHits) if (!v.length || now - v[v.length - 1] > windowMs) localHits.delete(k);
  return hits.length > limit;
}
const userStub = (env, name) => env.USER.get(env.USER.idFromName(name));

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    try {
      if (url.pathname.startsWith("/admin/")) return await admin(request, env, url);

      if (request.method === "POST" && (url.pathname === "/challenge" || url.pathname === "/register")) {
        // Kill switch: `wrangler secret put REGISTRATION_CLOSED` (any value) pauses sign-ups instantly.
        if (env.REGISTRATION_CLOSED) return json({ error: "Sign-ups are paused right now" }, 503);
        if (floodLimited(`reg:${ip}`, Number(env.LOCAL_REG_PER_MIN || 20), 60_000)) return json({ error: "Too many attempts" }, 429);
        const text = await request.text();
        if (text.length > 30_000) return json({ error: "Too large" }, 413);
        const body = JSON.parse(text);
        const dev = !!env.ALLOW_DEV_REGISTER && body.dev === true; // local testing only; never set in production
        const keyOk = typeof body.keyId === "string" && (dev ? body.keyId.length > 0 && body.keyId.length < 100 : KEY_ID.test(body.keyId));
        if (!keyOk) return json({ error: "Bad request" }, 400);
        const isRegister = url.pathname === "/register";
        const limit = isRegister ? Number(env.REG_PER_DAY) : Number(env.CHALLENGE_PER_HOUR);
        if (await rateLimited(env, `${url.pathname}:${ip}`, limit, isRegister ? DAY : HOUR)) {
          return json({ error: "Too many attempts. Try again later." }, 429);
        }
        return env.DEVICE.get(env.DEVICE.idFromName(body.keyId)).fetch(
          new Request(`https://do${url.pathname}`, { method: "POST", body: JSON.stringify({ ...body, dev }) }),
        );
      }

      if (env.ALLOW_DEV_REGISTER && url.pathname === "/dev/verify" && request.method === "POST") {
        const b = await request.json(); // exercises the verifier inside the Workers runtime (tests only)
        try {
          const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
          await verifyAttestation(fromB64(b.attestation), { clientDataHash: fromB64(b.clientDataHash), keyId: b.keyId, appId: b.appId, rootPem: b.rootPem || APPLE_ROOT_PEM });
          return json({ ok: true });
        } catch (e) { return json({ ok: false, error: e.message }, 400); }
      }

      if (request.headers.get("Upgrade") === "websocket") {
        if (floodLimited(`ws:${ip}`, Number(env.CONNECT_PER_MIN || 60), 60_000)) return new Response("slow down", { status: 429 });
        const user = (url.searchParams.get("user") || "").toLowerCase();
        const token = request.headers.get("X-Token") || "";
        if (!NAME.test(user) || token.length < 16 || token.length > 128) return new Response("bad request", { status: 400 });
        // Rebuild the request so callers can never choose the object's internal path.
        const headers = new Headers(request.headers);
        headers.set("X-Token", token);
        return userStub(env, user).fetch(new Request("https://do/connect", { headers }));
      }
      return new Response("chirp relay");
    } catch (e) {
      return json({ error: "Bad request" }, 400);
    }
  },
};

async function admin(request, env, url) {
  const supplied = request.headers.get("Authorization") || "";
  if (!env.ADMIN_TOKEN) return new Response("not found", { status: 404 });
  // Hash both sides so the constant-time compare sees equal lengths.
  const a = await sha256(new TextEncoder().encode(supplied));
  const b = await sha256(new TextEncoder().encode(`Bearer ${env.ADMIN_TOKEN}`));
  if (!crypto.subtle.timingSafeEqual(a, b)) return new Response("forbidden", { status: 403 });

  if (url.pathname === "/admin/reports") {
    return env.REPORTS.get(env.REPORTS.idFromName("all")).fetch("https://do/list");
  }
  const user = (url.searchParams.get("user") || "").toLowerCase();
  if (request.method === "POST" && NAME.test(user) && (url.pathname === "/admin/ban" || url.pathname === "/admin/unban")) {
    const type = url.pathname === "/admin/ban" ? "ban" : "unban";
    return userStub(env, user).fetch("https://do/internal", { method: "POST", body: JSON.stringify({ type }) });
  }
  return new Response("not found", { status: 404 });
}

// ---------------------------------------------------------------- Device
// One per App Attest key. Issues challenges and enforces "one username per key".
export class Device {
  constructor(state, env) { this.state = state; this.env = env; this.busy = false; }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/forget") { // called by User when an account is deleted, so the watch can register again
      await this.state.storage.deleteAll();
      return new Response("ok");
    }
    const b = await request.json();
    const name = String(b.username || "").toLowerCase();
    if (path === "/register" && (typeof b.publicKey !== "string" || !PUBKEY.test(b.publicKey))) return json({ error: "Bad request" }, 400);
    if (!validName(name)) return json({ error: "Use 3–20 letters, numbers or _" }, 400);
    if (await this.state.storage.get("account")) return json({ error: "This watch already has a username" }, 409);

    if (path === "/challenge") {
      const taken = await userStub(this.env, name).fetch("https://do/internal", { method: "POST", body: JSON.stringify({ type: "exists" }) });
      if (taken.status === 200) return json({ error: "That username is taken" }, 409);
      const value = hex(crypto.getRandomValues(new Uint8Array(32)));
      await this.state.storage.put("challenge", { value, exp: Date.now() + 5 * 60_000 });
      await this.state.storage.setAlarm(Date.now() + 6 * 60_000); // don't keep abandoned challenges around
      return json({ challenge: value });
    }

    if (this.busy) return json({ error: "Busy" }, 429);
    this.busy = true;
    try {
      if (!b.dev) {
        const ch = await this.state.storage.get("challenge");
        await this.state.storage.delete("challenge"); // single use
        if (!ch || ch.exp < Date.now() || ch.value !== b.challenge) return json({ error: "Challenge expired. Try again." }, 400);
        try {
          // The attestation also covers the public key, so only the genuine app can vouch for a key.
          const clientDataHash = await sha256(new TextEncoder().encode(`${ch.value}|${name}|${b.publicKey}`));
          const bytes = Uint8Array.from(atob(b.attestation), (c) => c.charCodeAt(0));
          await verifyAttestation(bytes, { clientDataHash, keyId: b.keyId, appId: this.env.APP_ID });
        } catch {
          return json({ error: "Couldn't verify this is the real app" }, 403);
        }
      }
      const token = hex(crypto.getRandomValues(new Uint8Array(32)));
      const claim = await userStub(this.env, name).fetch("https://do/internal", {
        method: "POST",
        body: JSON.stringify({ type: "claim", name, tokenHash: await sha256hex(token), pubKey: b.publicKey, deviceKey: b.keyId }),
      });
      if (claim.status === 409) return json({ error: "That username is taken" }, 409);
      await this.state.storage.put("account", { name, at: Date.now() });
      return json({ token });
    } finally {
      this.busy = false;
    }
  }

  async alarm() {
    if (!(await this.state.storage.get("account"))) await this.state.storage.deleteAll();
  }
}

// (Device.alarm below is defined inside the class.)

// --------------------------------------------------------------- Limiter
// Sliding-window counter for one key (e.g. "register:1.2.3.4"). Cleans itself up.
export class Limiter {
  constructor(state) { this.state = state; }
  async fetch(request) {
    const { limit, windowMs } = await request.json();
    const now = Date.now();
    const hits = ((await this.state.storage.get("hits")) || []).filter((t) => now - t < windowMs);
    const over = hits.length >= limit;
    if (!over) hits.push(now);
    await this.state.storage.put("hits", hits);
    await this.state.storage.setAlarm(now + windowMs);
    return new Response(over ? "limited" : "ok", { status: over ? 429 : 200 });
  }
  async alarm() { await this.state.storage.deleteAll(); }
}

// --------------------------------------------------------------- Reports
export class Reports {
  constructor(state) { this.state = state; }
  async fetch(request) {
    const reports = (await this.state.storage.get("reports")) || [];
    if (new URL(request.url).pathname === "/list") return json(reports.slice(-200).reverse());
    const r = await request.json();
    reports.push({ ...r, at: new Date().toISOString() });
    await this.state.storage.put("reports", reports.slice(-1000));
    // Only reports flagged `counted` by the reporter's own account (unsolicited contact, aged account,
    // under the daily cap) within the last week can trigger the automatic pause.
    const cutoff = Date.now() - 7 * DAY;
    const distinct = new Set(reports.filter((x) => x.who === r.who && x.counted && Date.parse(x.at) > cutoff).map((x) => x.reporter));
    return json({ distinct: distinct.size });
  }
}

// ------------------------------------------------------------------ User
const DEFAULTS = () => ({
  friends: [], incoming: [], outgoing: [], blocked: [], declined: {}, reqTimes: [], repTimes: [], countedTimes: [],
  restrictedUntil: 0, banned: false, pubKey: "", deviceKey: "", createdAt: 0,
});
const drop = (list, x) => list.filter((n) => n !== x);

export class User {
  constructor(state, env) { this.state = state; this.env = env; }

  async load() {
    const a = await this.state.storage.get("acct");
    return a ? { ...DEFAULTS(), ...a } : null;
  }
  save(a) { return this.state.storage.put("acct", a); }

  async fetch(request) {
    if (new URL(request.url).pathname === "/internal") return this.internal(await request.json());
    const d = await this.load();
    if (!d) return new Response("no account", { status: 401 });
    if (d.tokenHash !== (await sha256hex(request.headers.get("X-Token") || ""))) return new Response("bad token", { status: 403 });
    if (d.banned) return new Response("banned", { status: 403 });

    const sockets = this.state.getWebSockets();
    if (sockets.length >= 3) sockets[0].close(1008, "too many connections");
    const { 0: client, 1: server } = new WebSocketPair();
    this.state.acceptWebSocket(server);
    server.send(this.stateMsg(d));
    return new Response(null, { status: 101, webSocket: client });
  }

  stateMsg(d) {
    return JSON.stringify({ type: "state", friends: d.friends, incoming: d.incoming, outgoing: d.outgoing, blocked: d.blocked });
  }
  async sync() { this.push(this.stateMsg(await this.load())); }
  push(msg) { for (const ws of this.state.getWebSockets()) ws.send(msg); }

  peer(name, body) {
    return userStub(this.env, name).fetch("https://do/internal", { method: "POST", body: JSON.stringify(body) });
  }

  // Token bucket kept on the socket so it survives hibernation.
  take(ws, key, capacity, perSecond) {
    const a = ws.deserializeAttachment() || {};
    const now = Date.now();
    const b = a[key] || { tokens: capacity, ts: now };
    const tokens = Math.min(capacity, b.tokens + ((now - b.ts) / 1000) * perSecond);
    const ok = tokens >= 1;
    a[key] = { tokens: ok ? tokens - 1 : tokens, ts: now };
    ws.serializeAttachment(a);
    return ok;
  }

  // Calls from other users' objects (only reachable by Durable Objects, never by clients).
  async internal(m) {
    if (m.type === "claim") {
      if (await this.load()) return new Response("taken", { status: 409 });
      await this.save({ ...DEFAULTS(), name: m.name, tokenHash: m.tokenHash, pubKey: m.pubKey, deviceKey: m.deviceKey, createdAt: Date.now() });
      return new Response("ok");
    }
    const d = await this.load();
    if (!d) return new Response("no such user", { status: 404 });
    if (m.type === "exists") return new Response("ok");

    const befriend = (x) => {
      d.incoming = drop(d.incoming, x);
      d.outgoing = drop(d.outgoing, x);
      if (!d.friends.includes(x)) d.friends.push(x);
    };
    switch (m.type) {
      case "incoming": // silently ignored if blocked, recently declined, or inbox full
        if (d.friends.includes(m.from) || d.blocked.includes(m.from)) break;
        if ((d.declined[m.from] || 0) > Date.now() - LIMITS.redeclineDays * DAY) break;
        if (!d.incoming.includes(m.from) && d.incoming.length < LIMITS.incoming) d.incoming.push(m.from);
        break;
      case "accepted": if (d.outgoing.includes(m.from)) befriend(m.from); break;
      case "declined": d.outgoing = drop(d.outgoing, m.from); break;
      case "unfriended": d.friends = drop(d.friends, m.from); break;
      case "blocked": // they blocked us: disappear from their side without telling us why
        d.friends = drop(d.friends, m.from); d.incoming = drop(d.incoming, m.from); d.outgoing = drop(d.outgoing, m.from);
        break;
      case "restrict": d.restrictedUntil = Date.now() + Number(this.env.RESTRICT_MS || DAY); break;
      case "deleted": // they deleted their account
        d.friends = drop(d.friends, m.from); d.incoming = drop(d.incoming, m.from); d.outgoing = drop(d.outgoing, m.from);
        break;
      case "getkey": // only friends may fetch my public key
        if (!d.friends.includes(m.from)) return new Response("not friends", { status: 403 });
        return json({ key: d.pubKey });
      case "keychanged":
        if (d.friends.includes(m.from)) this.push(JSON.stringify({ type: "keychanged", who: m.from }));
        return new Response("ok");
      case "ban":
        d.banned = true;
        await this.save(d);
        for (const ws of this.state.getWebSockets()) ws.close(1008, "banned");
        return new Response("ok");
      case "unban": d.banned = false; d.restrictedUntil = 0; break;
      case "clip":
        if (!d.friends.includes(m.from)) return new Response("not friends", { status: 403 });
        this.push(JSON.stringify({ type: "clip", from: m.from, audio: m.audio }));
        return new Response("ok");
      default: return new Response("bad", { status: 400 });
    }
    await this.save(d);
    this.push(this.stateMsg(d));
    return new Response("ok");
  }

  async doBlock(d, who) {
    d.friends = drop(d.friends, who); d.incoming = drop(d.incoming, who); d.outgoing = drop(d.outgoing, who);
    if (!d.blocked.includes(who)) d.blocked.push(who);
    d.blocked = d.blocked.slice(-LIMITS.blocked);
    await this.save(d);
    await this.peer(who, { type: "blocked", from: d.name });
  }

  async webSocketMessage(ws, raw) {
    const err = (message) => ws.send(JSON.stringify({ type: "error", message }));
    const info = (message) => ws.send(JSON.stringify({ type: "info", message }));
    if (!this.take(ws, "msg", 20, 1)) return err("Slow down");
    // Drop binary or oversized frames before spending CPU parsing them.
    if (typeof raw !== "string" || raw.length > MAX_AUDIO + 2000) return;
    let m;
    try { m = JSON.parse(raw); } catch { return; }
    const d = await this.load();
    if (!d || d.banned) return ws.close(1008, "unavailable");
    const me = d.name;
    const norm = (s) => String(s || "").toLowerCase();
    const who = norm(m.who ?? m.to ?? m.from);

    switch (m.type) {
      case "request": {
        const to = who;
        if (!NAME.test(to) || to === me) return err("Invalid username");
        if (d.restrictedUntil > Date.now()) return err("Friend requests are paused for a while");
        if (d.blocked.includes(to)) return err(`Unblock ${to} first`);
        if (d.friends.includes(to)) return err(`Already friends with ${to}`);
        if (d.outgoing.includes(to)) return err("Request already sent");
        if (d.incoming.includes(to)) { // they already asked me, so this is an accept
          befriendNow(d, to);
          await this.save(d);
          await this.peer(to, { type: "accepted", from: me });
          return this.sync();
        }
        if (d.friends.length >= LIMITS.friends) return err("Friend limit reached");
        if (d.outgoing.length >= LIMITS.outgoing) return err("Too many pending requests");
        const now = Date.now();
        d.reqTimes = d.reqTimes.filter((t) => now - t < HOUR);
        if (d.reqTimes.length >= LIMITS.requestsPerHour) return err("Too many friend requests. Try again later.");
        d.reqTimes.push(now);
        d.outgoing.push(to); // reserve before the network call so quick repeats can't double up
        await this.save(d);
        const r = await this.peer(to, { type: "incoming", from: me });
        if (r.status === 404) {
          const fresh = await this.load();
          fresh.outgoing = drop(fresh.outgoing, to);
          fresh.reqTimes.pop();
          await this.save(fresh);
          err(`No user called ${to}`);
        }
        return this.sync();
      }
      case "accept": {
        if (!d.incoming.includes(who)) return;
        befriendNow(d, who);
        await this.save(d);
        await this.peer(who, { type: "accepted", from: me });
        return this.sync();
      }
      case "decline": {
        d.incoming = drop(d.incoming, who);
        d.declined[who] = Date.now();
        for (const [n, t] of Object.entries(d.declined)) if (t < Date.now() - LIMITS.redeclineDays * DAY) delete d.declined[n];
        await this.save(d);
        await this.peer(who, { type: "declined", from: me });
        return this.sync();
      }
      case "unfriend": {
        d.friends = drop(d.friends, who);
        await this.save(d);
        await this.peer(who, { type: "unfriended", from: me });
        return this.sync();
      }
      case "block": {
        if (!NAME.test(who) || who === me) return err("Invalid username");
        await this.doBlock(d, who);
        return this.sync();
      }
      case "unblock": {
        d.blocked = drop(d.blocked, who);
        await this.save(d);
        return this.sync();
      }
      case "report": {
        if (!NAME.test(who) || who === me) return err("Invalid username");
        const now = Date.now();
        d.repTimes = d.repTimes.filter((t) => now - t < HOUR);
        if (d.repTimes.length >= LIMITS.reportsPerHour) return err("Too many reports. Try again later.");
        d.repTimes.push(now);
        const reason = ["spam", "harassment", "other"].includes(m.reason) ? m.reason : "other";
        // Anti-brigading: a report only counts toward the automatic pause if (1) the target contacted this
        // account unasked (a request is or was waiting here), (2) this account isn't brand new, and (3) it
        // hasn't already used its counted reports today. Coordinated accounts that never heard from the
        // target can still report (you see everything via /admin/reports) but can't trigger anything.
        const unsolicited = d.incoming.includes(who) || !!d.declined[who];
        const aged = now - d.createdAt >= Number(this.env.MIN_REPORTER_AGE_MS ?? DAY);
        d.countedTimes = d.countedTimes.filter((t) => now - t < DAY);
        const counted = unsolicited && aged && d.countedTimes.length < LIMITS.countedReportsPerDay;
        if (counted) d.countedTimes.push(now);
        await this.doBlock(d, who); // saves d, including the counters above
        const r = await this.env.REPORTS.get(this.env.REPORTS.idFromName("all")).fetch("https://do/add", {
          method: "POST", body: JSON.stringify({ reporter: me, who, reason, counted }),
        });
        if ((await r.json()).distinct >= LIMITS.restrictAt) await this.peer(who, { type: "restrict" });
        info(`Reported ${who}. They've also been blocked.`);
        return this.sync();
      }
      case "key": { // set/rotate my public key (the client sends it on every connect)
        if (typeof m.key !== "string" || !PUBKEY.test(m.key)) return err("Bad key");
        if (m.key === d.pubKey) return;
        d.pubKey = m.key;
        await this.save(d);
        await Promise.all(d.friends.map((f) => this.peer(f, { type: "keychanged", from: me })));
        return;
      }
      case "getkeys": {
        if (!this.take(ws, "keys", 5, 0.1)) return err("Slow down");
        const names = (Array.isArray(m.names) ? m.names : []).map(norm).filter((n) => d.friends.includes(n)).slice(0, LIMITS.friends);
        const keys = {};
        await Promise.all(names.map(async (n) => {
          const r = await this.peer(n, { type: "getkey", from: me });
          if (r.status === 200) keys[n] = (await r.json()).key;
        }));
        return ws.send(JSON.stringify({ type: "keys", keys }));
      }
      case "delete": { // erase the account: tell everyone connected to it, then wipe all stored data
        const others = new Set([...d.friends, ...d.incoming, ...d.outgoing]);
        await Promise.all([...others].map((n) => this.peer(n, { type: "deleted", from: me })));
        if (d.deviceKey) {
          await this.env.DEVICE.get(this.env.DEVICE.idFromName(d.deviceKey)).fetch("https://do/forget", { method: "POST" });
        }
        const sockets = this.state.getWebSockets();
        ws.send(JSON.stringify({ type: "deleted" }));
        await this.state.storage.deleteAll();
        for (const sock of sockets) sock.close(1000, "deleted");
        return;
      }
      case "clip": {
        if (!this.take(ws, "clip", 10, 0.5)) return err("Slow down");
        if (!d.friends.includes(who)) return err("Not friends");
        if (typeof m.audio !== "string" || m.audio.length > MAX_AUDIO) return err("Clip too long");
        await this.peer(who, { type: "clip", from: me, audio: m.audio });
        return;
      }
    }
  }

  webSocketClose(ws, code) { ws.close(code); }
}

function befriendNow(d, x) {
  d.incoming = drop(d.incoming, x);
  d.outgoing = drop(d.outgoing, x);
  if (!d.friends.includes(x)) d.friends.push(x);
}
