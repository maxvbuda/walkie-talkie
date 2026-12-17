// Runs the attestation verifier inside the Workers runtime via the dev-only /dev/verify route.
import { sha256 } from "../src/attest.js";
import { makeRoot, makeAttestation } from "./fixture.mjs";
const HTTP = process.argv[2] || "http://localhost:8787";
const APP = "TEAM123456.com.example.app";
const b64 = (u8) => Buffer.from(u8).toString("base64");
const hash = await sha256(new TextEncoder().encode("challenge|alice"));
const root = await makeRoot();
const call = async (a, over = {}) => {
  const r = await fetch(HTTP + "/dev/verify", { method: "POST", body: JSON.stringify({
    attestation: b64(a.attestation), clientDataHash: b64(hash), keyId: a.keyId, appId: APP, rootPem: root.cert.toString("pem"), ...over }) });
  return r.json();
};
let fails = 0;
const check = (l, ok, extra) => { console.log(ok ? "PASS" : "FAIL", l, ok ? "" : JSON.stringify(extra)); if (!ok) fails++; };
const good = await makeAttestation({ root, appId: APP, clientDataHash: hash });
const res = await call(good);
check("workerd: valid attestation accepted", res.ok === true, res);
check("workerd: wrong app rejected", (await call(good, { appId: "X.y.z" })).ok === false);
check("workerd: tampered nonce rejected", (await call(await makeAttestation({ root, appId: APP, clientDataHash: hash, tamperNonce: true }))).ok === false);
check("workerd: real Apple root rejects our fake chain", (await call(good, { rootPem: undefined })).ok === false);
process.exit(fails ? 1 : 0);
