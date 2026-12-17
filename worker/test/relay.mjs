// Integration test against a running relay with ALLOW_DEV_REGISTER=1 (wrangler dev).
//   node test/relay.mjs [ws://localhost:8787]
import WebSocket from "ws";
const WS = process.argv[2] || "ws://localhost:8787";
const HTTP = WS.replace(/^ws/, "http");
const sfx = Math.random().toString(36).slice(2, 7);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let fails = 0;
const check = (label, ok) => { console.log(ok ? "PASS" : "FAIL", label); if (!ok) fails++; };
const post = async (path, body, headers = {}) => {
  const r = await fetch(HTTP + path, { method: "POST", body: JSON.stringify(body), headers });
  return { status: r.status, body: await r.json().catch(() => ({})) };
};

const pk = () => Buffer.from(crypto.getRandomValues(new Uint8Array(3168))).toString("base64");
async function register(name, keyId = "key_" + name, publicKey = pk()) {
  return post("/register", { dev: true, keyId, username: name, publicKey });
}
function conn(name, token) {
  return new Promise((res) => {
    const ws = new WebSocket(`${WS}/?user=${name}`, { headers: { "X-Token": token } });
    ws.log = [];
    ws.on("message", (m) => ws.log.push(JSON.parse(m)));
    ws.on("open", () => res(ws));
    ws.on("unexpected-response", (_, r) => res({ status: r.statusCode }));
    ws.on("error", () => {});
  });
}
const last = (ws, t) => [...ws.log].reverse().find((m) => m.type === t);
const send = (ws, o) => ws.send(JSON.stringify(o));
async function user(tag) {
  const name = `${tag}_${sfx}`;
  const publicKey = pk();
  const r = await register(name, "key_" + name, publicKey);
  const ws = await conn(name, r.body.token);
  return { name, token: r.body.token, ws, publicKey };
}

// ---- registration
const n1 = `reg_${sfx}`;
const r1 = await register(n1);
check("register returns a token", r1.status === 200 && r1.body.token?.length === 64);
check("same key can't make a second username", (await register(`two_${sfx}`, "key_" + n1)).status === 409);
check("taken username rejected", (await register(n1, "key_other_" + sfx)).status === 409);
check("reserved username rejected", (await register("admin", "k_admin_" + sfx)).status === 400);
check("bad username rejected", (await register("a!", "k_bad_" + sfx)).status === 400);
check("registration without attestation rejected", (await post("/register", { keyId: "A".repeat(43) + "=", username: `x_${sfx}`, publicKey: pk() })).status !== 200);
check("garbage attestation rejected", (await post("/register", { keyId: "A".repeat(43) + "=", username: `x_${sfx}`, publicKey: pk(), challenge: "c", attestation: btoa("junk") })).status !== 200);
check("registration needs a valid public key", (await register(`nopk_${sfx}`, "k_nopk_" + sfx, "short")).status === 400);
const ch = await post("/challenge", { keyId: "B".repeat(43) + "=", username: n1 });
check("challenge refuses a taken username", ch.status === 409);
const ch2 = await post("/challenge", { keyId: "B".repeat(43) + "=", username: `free_${sfx}` });
check("challenge issued for free username", ch2.status === 200 && ch2.body.challenge?.length === 64);

// ---- connecting
check("wrong token rejected", (await conn(n1, "wrong".padEnd(64, "y"))).status === 403);
check("unregistered user rejected", (await conn(`nobody_${sfx}`, "x".repeat(64))).status === 401);

// ---- friends
const A = await user("alice"), B = await user("bob"), C = await user("carol"), D = await user("dave");
await sleep(300);
send(A.ws, { type: "request", to: B.name }); await sleep(400);
check("request arrives", last(B.ws, "state").incoming.includes(A.name) && last(A.ws, "state").outgoing.includes(B.name));
send(A.ws, { type: "clip", to: B.name, audio: "AAAA" }); await sleep(300);
check("no clip before accept", !last(B.ws, "clip"));
send(B.ws, { type: "accept", from: A.name }); await sleep(400);
send(A.ws, { type: "clip", to: B.name, audio: "AAAA" }); await sleep(300);
check("clip delivered between friends", last(B.ws, "clip")?.from === A.name);

send(B.ws, { type: "request", to: C.name }); await sleep(300);
send(C.ws, { type: "request", to: B.name }); await sleep(400);
check("mutual request becomes friendship", last(B.ws, "state").friends.includes(C.name) && last(C.ws, "state").friends.includes(B.name));

// ---- decline then re-request is silently ignored
send(D.ws, { type: "request", to: A.name }); await sleep(300);
send(A.ws, { type: "decline", from: D.name }); await sleep(300);
send(D.ws, { type: "request", to: A.name }); await sleep(400);
check("re-request after decline is ignored", last(A.ws, "state").incoming.length === 0);

// ---- block
send(B.ws, { type: "block", who: A.name }); await sleep(400);
check("block removes friendship both ways", !last(A.ws, "state").friends.includes(B.name) && !last(B.ws, "state").friends.includes(A.name));
check("blocked list updated", last(B.ws, "state").blocked.includes(A.name));
send(A.ws, { type: "request", to: B.name }); await sleep(400);
check("blocked user's request never arrives", !last(B.ws, "state").incoming.includes(A.name));
send(B.ws, { type: "request", to: A.name }); await sleep(300);
check("blocker must unblock first", last(B.ws, "error")?.message.startsWith("Unblock"));
send(B.ws, { type: "unblock", who: A.name }); await sleep(300);
check("unblock works", !last(B.ws, "state").blocked.includes(A.name));

// ---- reporting & brigading
const adminGet = async () => (await fetch(HTTP + "/admin/reports", { headers: { Authorization: "Bearer testadmin" } })).json();
const victim = await user("victim");
const sybils = [];
for (let i = 0; i < 6; i++) sybils.push(await user(`syb${i}`));
for (const sy of sybils) { send(sy.ws, { type: "report", who: victim.name, reason: "harassment" }); await sleep(350); }
send(victim.ws, { type: "request", to: A.name }); await sleep(500);
check("6 colluding reports from strangers can't restrict someone", !last(victim.ws, "error")?.message?.includes("paused"));
const allReports = await adminGet();
check("...but they are all logged for admin review", allReports.filter((x) => x.who === victim.name).length === 6
  && allReports.filter((x) => x.who === victim.name).every((x) => x.counted === false));

const spammer = await user("spam");
const targets5 = [];
for (let i = 0; i < 5; i++) targets5.push(await user(`tg${i}`));
for (const t of targets5) { send(spammer.ws, { type: "request", to: t.name }); await sleep(450); }
for (const t of targets5) { send(t.ws, { type: "report", who: spammer.name, reason: "spam" }); await sleep(450); }
check("reporter gets confirmation", last(targets5[0].ws, "info")?.message.includes("Reported"));
send(spammer.ws, { type: "request", to: A.name }); await sleep(400);
check("5 people who were spammed pause the spammer's new requests", last(spammer.ws, "error")?.message.includes("paused"));
await sleep(2800);
send(spammer.ws, { type: "request", to: A.name }); await sleep(500);
check("the pause expires on its own", last(spammer.ws, "state").outgoing.includes(A.name));

const capped = await user("capped");
const four = [];
for (let i = 0; i < 4; i++) four.push(await user(`sp${i}`));
for (const f of four) { send(f.ws, { type: "request", to: capped.name }); await sleep(450); }
for (const f of four) { send(capped.ws, { type: "report", who: f.name, reason: "spam" }); await sleep(450); }
const mine = (await adminGet()).filter((x) => x.reporter === capped.name);
check("a reporter's counted reports are capped at 3/day", mine.filter((x) => x.counted).length === 3 && mine.length === 4);

// ---- ban
const banned = await fetch(`${HTTP}/admin/ban?user=${spammer.name}`, { method: "POST", headers: { Authorization: "Bearer testadmin" } });
await sleep(300);
check("ban closes sockets and blocks reconnect", banned.status === 200 && (await conn(spammer.name, spammer.token)).status === 403);
await fetch(`${HTTP}/admin/unban?user=${spammer.name}`, { method: "POST", headers: { Authorization: "Bearer testadmin" } });
const back = await conn(spammer.name, spammer.token);
check("unban restores access", !!back.send);

// ---- rate limits
const flood = await user("flood");
for (let i = 0; i < 40; i++) send(flood.ws, { type: "unblock", who: "someone" });
await sleep(800);
check("message flood is throttled", flood.ws.log.filter((m) => m.type === "error" && m.message === "Slow down").length > 10);

const req = await user("req");
await sleep(1500);
const targets = [];
for (let i = 0; i < 12; i++) targets.push(await user(`t${i}`));
for (const t of targets) { send(req.ws, { type: "request", to: t.name }); await sleep(1100); }
check("friend requests limited to 10/hour", last(req.ws, "error")?.message.includes("Too many friend requests"));

const talker = await user("talker"), listener = await user("listener");
send(talker.ws, { type: "request", to: listener.name }); await sleep(400);
send(listener.ws, { type: "accept", from: talker.name }); await sleep(400);
for (let i = 0; i < 20; i++) send(talker.ws, { type: "clip", to: listener.name, audio: "AAAA" });
await sleep(1000);
const got = listener.ws.log.filter((m) => m.type === "clip").length;
check(`clip burst throttled (${got} of 20 delivered)`, got >= 5 && got < 20);

send(talker.ws, { type: "clip", to: listener.name, audio: "A".repeat(1_000_001) }); await sleep(500);
check("oversized clip rejected", last(talker.ws, "error")?.message === "Clip too long" || last(talker.ws, "error")?.message === "Slow down");

// ---- public key directory (for end-to-end encryption)
const K1 = await user("kone"), K2 = await user("ktwo"), K3 = await user("kthree");
send(K1.ws, { type: "request", to: K2.name }); await sleep(400);
send(K2.ws, { type: "accept", from: K1.name }); await sleep(400);
send(K1.ws, { type: "getkeys", names: [K2.name, K3.name] }); await sleep(500);
check("friends get each other's public key", last(K1.ws, "keys")?.keys[K2.name] === K2.publicKey);
check("non-friends' keys are never handed out", !(K3.name in last(K1.ws, "keys").keys));
send(K3.ws, { type: "getkeys", names: [K1.name] }); await sleep(400);
check("strangers can't fetch a key", Object.keys(last(K3.ws, "keys").keys).length === 0);
const newKey = pk();
send(K2.ws, { type: "key", key: newKey }); await sleep(500);
check("friends are told when a key changes", last(K1.ws, "keychanged")?.who === K2.name);
send(K1.ws, { type: "getkeys", names: [K2.name] }); await sleep(400);
check("friends see the new key", last(K1.ws, "keys").keys[K2.name] === newKey);
send(K2.ws, { type: "key", key: "not-a-key" }); await sleep(300);
check("invalid key rejected", last(K2.ws, "error")?.message === "Bad key");

// ---- account deletion
send(K1.ws, { type: "request", to: K3.name }); await sleep(400);
send(K2.ws, { type: "delete" }); await sleep(700);
check("server confirms deletion", !!last(K2.ws, "deleted"));
check("deleted account's token stops working", (await conn(K2.name, K2.token)).status === 401);
check("friends no longer list a deleted account", !last(K1.ws, "state").friends.includes(K2.name));
send(K3.ws, { type: "delete" }); await sleep(700);
check("pending requests to/from a deleted account vanish", !last(K1.ws, "state").outgoing.includes(K3.name));
const again = await register(K2.name, "key_" + K2.name);
check("a deleted username and its watch can register again", again.status === 200 && again.body.token !== K2.token);
const re = await conn(K2.name, again.body.token); await sleep(300);
check("re-registered account starts empty", last(re, "state").friends.length === 0);

console.log(fails ? `${fails} FAILED` : "ALL PASSED");
process.exit(fails ? 1 : 0);
