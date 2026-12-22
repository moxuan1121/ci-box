// node open.mjs <key file> <in.sealed> <out.zip>   |   node open.mjs keygen <key file>
import { createDecipheriv, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const [first, second, third] = process.argv.slice(2);
if (first === "keygen") {
  if (existsSync(second)) throw new Error("key file exists");
  const jwk = generateKeyPairSync("x25519").privateKey.export({ format: "jwk" });
  writeFileSync(second, JSON.stringify(jwk));
  console.log(Buffer.from(jwk.x, "base64url").toString("base64"));
  process.exit(0);
}
const jwk = JSON.parse(readFileSync(first, "utf8"));
const mine = Buffer.from(jwk.x, "base64url");
const data = readFileSync(second);
if (data.subarray(0, 5).toString() !== "SEAL1") throw new Error("not a sealed file");
const ephemeral = data.subarray(5, 37);
const shared = diffieHellman({
  privateKey: createPrivateKey({ key: jwk, format: "jwk" }),
  publicKey: createPublicKey({ key: { kty: "OKP", crv: "X25519", x: ephemeral.toString("base64url") }, format: "jwk" }),
});
const wrapKey = Buffer.from(hkdfSync("sha256", shared, Buffer.concat([ephemeral, mine]), "SEAL1", 32));
const gcm = (key, box) => {
  const d = createDecipheriv("aes-256-gcm", key, box.subarray(0, 12));
  d.setAuthTag(box.subarray(-16));
  return Buffer.concat([d.update(box.subarray(12, -16)), d.final()]);
};
const body = 38 + data[37] * 60;
for (let at = 38; at < body; at += 60) {
  let fileKey;
  try { fileKey = gcm(wrapKey, data.subarray(at, at + 60)); } catch { continue; }
  writeFileSync(third, gcm(fileKey, data.subarray(body)));
  process.exit(0);
}
throw new Error("not sealed for this key");
