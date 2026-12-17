// Builds attestation objects shaped like Apple's, signed by a throwaway root,
// so the verifier's logic can be tested without a real device.
import * as x509 from "@peculiar/x509";
import { encode } from "cbor-x";
import { sha256 } from "../src/attest.js";

const te = new TextEncoder();
const P384 = { name: "ECDSA", namedCurve: "P-384" };
const P256 = { name: "ECDSA", namedCurve: "P-256" };
const gen = (alg) => crypto.subtle.generateKey(alg, true, ["sign", "verify"]);

export async function makeRoot() {
  const keys = await gen(P384);
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01", name: "CN=Test Root", notBefore: new Date(Date.now() - 864e5),
    notAfter: new Date(Date.now() + 864e5), signingAlgorithm: { name: "ECDSA", hash: "SHA-384" }, keys,
  });
  return { keys, cert };
}

export async function makeAttestation({ root, appId, clientDataHash, counter = 0, aaguid = "appattestdevelop",
  tamperNonce = false, rootForIntermediate = root }) {
  const interKeys = await gen(P384);
  const inter = await x509.X509CertificateGenerator.create({
    serialNumber: "02", subject: "CN=Test Intermediate", issuer: rootForIntermediate.cert.subject,
    notBefore: new Date(Date.now() - 864e5), notAfter: new Date(Date.now() + 864e5),
    signingAlgorithm: { name: "ECDSA", hash: "SHA-384" }, publicKey: interKeys.publicKey, signingKey: rootForIntermediate.keys.privateKey,
  });
  const leafKeys = await gen(P256);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", leafKeys.publicKey));
  const keyIdBytes = await sha256(spki.slice(-65));

  const aaguidBytes = te.encode(aaguid.padEnd(16, "\0"));
  const authData = new Uint8Array([
    ...(await sha256(te.encode(appId))), 0x40, 0, 0, 0, counter, ...aaguidBytes, 0, keyIdBytes.length, ...keyIdBytes,
  ]);
  const nonce = await sha256(authData, clientDataHash);
  if (tamperNonce) nonce[0] ^= 1;
  const nonceExt = new x509.Extension("1.2.840.113635.100.8.2", false,
    new Uint8Array([0x30, 0x24, 0xa1, 0x22, 0x04, 0x20, ...nonce]));
  const leaf = await x509.X509CertificateGenerator.create({
    serialNumber: "03", subject: "CN=Test Leaf", issuer: inter.subject,
    notBefore: new Date(Date.now() - 6e4), notAfter: new Date(Date.now() + 864e5),
    signingAlgorithm: { name: "ECDSA", hash: "SHA-256" }, publicKey: leafKeys.publicKey,
    signingKey: interKeys.privateKey, extensions: [nonceExt],
  });
  const attestation = encode({
    fmt: "apple-appattest",
    attStmt: { x5c: [Buffer.from(leaf.rawData), Buffer.from(inter.rawData)], receipt: Buffer.from([1, 2, 3]) },
    authData: Buffer.from(authData),
  });
  return { attestation: new Uint8Array(attestation), keyId: Buffer.from(keyIdBytes).toString("base64") };
}
