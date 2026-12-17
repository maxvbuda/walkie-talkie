import assert from "node:assert/strict";
import { test } from "node:test";
import { verifyAttestation, sha256 } from "../src/attest.js";
import { makeRoot, makeAttestation } from "./fixture.mjs";

const APP = "TEAM123456.com.example.app";
const hash = await sha256(new TextEncoder().encode("challenge|alice"));
const root = await makeRoot();
const verify = (a, over = {}) =>
  verifyAttestation(a.attestation, { clientDataHash: hash, keyId: a.keyId, appId: APP, rootPem: root.cert.toString("pem"), ...over });

test("valid attestation passes", async () => verify(await makeAttestation({ root, appId: APP, clientDataHash: hash })));
test("production aaguid passes", async () =>
  verify(await makeAttestation({ root, appId: APP, clientDataHash: hash, aaguid: "appattest" })));
test("wrong app id fails", async () =>
  assert.rejects(verify(await makeAttestation({ root, appId: APP, clientDataHash: hash }), { appId: "OTHER.com.example.app" }), /wrong app/));
test("different client data (username/challenge) fails", async () =>
  assert.rejects(verify(await makeAttestation({ root, appId: APP, clientDataHash: hash }), { clientDataHash: await sha256(new Uint8Array([9])) }), /nonce/));
test("tampered nonce fails", async () =>
  assert.rejects(verify(await makeAttestation({ root, appId: APP, clientDataHash: hash, tamperNonce: true })), /nonce/));
test("nonzero counter fails", async () =>
  assert.rejects(verify(await makeAttestation({ root, appId: APP, clientDataHash: hash, counter: 1 })), /counter/));
test("bad aaguid fails", async () =>
  assert.rejects(verify(await makeAttestation({ root, appId: APP, clientDataHash: hash, aaguid: "notappattest" })), /aaguid/));
test("keyId from another key fails", async () => {
  const a = await makeAttestation({ root, appId: APP, clientDataHash: hash });
  const b = await makeAttestation({ root, appId: APP, clientDataHash: hash });
  await assert.rejects(verify({ attestation: a.attestation, keyId: b.keyId }), /keyId/);
});
test("chain from an untrusted root fails", async () => {
  const evil = await makeRoot();
  await assert.rejects(verify(await makeAttestation({ root, rootForIntermediate: evil, appId: APP, clientDataHash: hash })), /Apple|signed/);
});
test("the real Apple root pem parses", async () => {
  const { X509Certificate } = await import("@peculiar/x509");
  const { APPLE_ROOT_PEM } = await import("../src/attest.js");
  assert.match(new X509Certificate(APPLE_ROOT_PEM).subject, /Apple App Attestation Root CA/);
});
