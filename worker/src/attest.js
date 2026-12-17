// Verifies an Apple App Attest attestation object, following Apple's
// "Validating apps that connect to your server" steps.
import "reflect-metadata";
import { decode } from "cbor-x";
import { X509Certificate } from "@peculiar/x509";

// https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
export const APPLE_ROOT_PEM = `
-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----
`;

const NONCE_OID = "1.2.840.113635.100.8.2";
const te = new TextEncoder();

const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};
export const sha256 = async (...parts) => new Uint8Array(await crypto.subtle.digest("SHA-256", concat(...parts)));
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
export const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// Production vs. development App Attest environments.
const AAGUIDS = [te.encode("appattest\0\0\0\0\0\0\0"), te.encode("appattestdevelop")];

/**
 * Throws unless `attestation` proves that the key `keyId` lives in a genuine
 * copy of the app `appId` ("TEAMID.bundle.id") and was created for `clientDataHash`.
 */
export async function verifyAttestation(attestation, { clientDataHash, keyId, appId, rootPem = APPLE_ROOT_PEM }) {
  const obj = decode(attestation);
  if (obj.fmt !== "apple-appattest") throw new Error("unexpected format");
  const authData = new Uint8Array(obj.authData);
  const x5c = obj.attStmt?.x5c;
  if (!Array.isArray(x5c) || x5c.length !== 2) throw new Error("expected leaf + intermediate");

  // 1. Certificate chain: leaf <- intermediate <- pinned Apple root.
  const leaf = new X509Certificate(new Uint8Array(x5c[0]));
  const inter = new X509Certificate(new Uint8Array(x5c[1]));
  const root = new X509Certificate(rootPem);
  const now = new Date();
  if (!(await inter.verify({ publicKey: root.publicKey, date: now }))) throw new Error("intermediate not signed by Apple");
  if (!(await leaf.verify({ publicKey: inter.publicKey, date: now }))) throw new Error("leaf not signed by intermediate");

  // 2. The leaf's nonce extension must equal SHA256(authData || clientDataHash).
  const nonce = await sha256(authData, clientDataHash);
  const ext = leaf.getExtension(NONCE_OID);
  if (!ext) throw new Error("missing nonce extension");
  const v = new Uint8Array(ext.value); // SEQUENCE { [1] { OCTET STRING nonce } }
  if (v.length !== 38 || v[0] !== 0x30 || v[2] !== 0xa1 || v[4] !== 0x04 || v[5] !== 0x20 || !equal(v.slice(6), nonce)) {
    throw new Error("nonce mismatch");
  }

  // 3. keyId must be SHA256 of the leaf's public key (uncompressed EC point).
  const point = new Uint8Array(leaf.publicKey.rawData).slice(-65);
  const keyIdBytes = fromB64(keyId);
  if (point[0] !== 4 || !equal(await sha256(point), keyIdBytes)) throw new Error("keyId mismatch");

  // 4. authData: app identity, fresh counter, environment, credential id.
  if (authData.length < 55) throw new Error("short authData");
  if (!equal(authData.slice(0, 32), await sha256(te.encode(appId)))) throw new Error("wrong app");
  if (new DataView(authData.buffer, authData.byteOffset + 33, 4).getUint32(0) !== 0) throw new Error("counter not zero");
  const aaguid = authData.slice(37, 53);
  if (!AAGUIDS.some((a) => equal(a, aaguid))) throw new Error("bad aaguid");
  const credLen = (authData[53] << 8) | authData[54];
  if (!equal(authData.slice(55, 55 + credLen), keyIdBytes)) throw new Error("credential id mismatch");
}
