// node seal.mjs <in> <out> <recipient public key, base64>...   Same layout as seal.swift, for Linux runners.
import { createCipheriv, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [input, output, ...recipients] = process.argv.slice(2);
if (!recipients.length) throw new Error("usage");
const magic = Buffer.from("SEAL1");
const { privateKey } = generateKeyPairSync("x25519");
const ephemeral = Buffer.from(privateKey.export({ format: "jwk" }).x, "base64url");
const fileKey = randomBytes(32);
const box = (key, data) => {
  const nonce = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, nonce);
  return Buffer.concat([nonce, c.update(data), c.final(), c.getAuthTag()]);
};
const parts = [magic, ephemeral, Buffer.from([recipients.length])];
for (const text of recipients) {
  const raw = Buffer.from(text, "base64");
  const publicKey = createPublicKey({ key: { kty: "OKP", crv: "X25519", x: raw.toString("base64url") }, format: "jwk" });
  const shared = diffieHellman({ privateKey, publicKey });
  parts.push(box(Buffer.from(hkdfSync("sha256", shared, Buffer.concat([ephemeral, raw]), magic, 32)), fileKey));
}
parts.push(box(fileKey, readFileSync(input)));
writeFileSync(output, Buffer.concat(parts));
