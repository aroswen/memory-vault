import { test } from "node:test";
import assert from "node:assert/strict";
import { hkdfSync } from "node:crypto";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { privateKeyToAddress } from "viem/accounts";
import { deriveKeys, fromBackupCode, newMaster, toBackupCode } from "../src/keys.ts";

test("a backup code brings back exactly the same key, 2,000 times", () => {
  for (let i = 0; i < 2000; i++) {
    const m = newMaster(), code = toBackupCode(m);
    assert.match(code, /^AROS(-[0-9A-HJKMNP-TV-Z]{4}){14}$/);
    assert.deepEqual(fromBackupCode(code), m);
  }
  for (const fill of [0, 255]) assert.deepEqual(fromBackupCode(toBackupCode(new Uint8Array(32).fill(fill))), new Uint8Array(32).fill(fill));
});

test("the code survives how people really type it", () => {
  const m = newMaster(), code = toBackupCode(m);
  for (const typed of [code.toLowerCase(), code.replaceAll("-", ""), code.replaceAll("-", " "), `  ${code}\n`, code.replaceAll("-", "\u2013"), code.replaceAll("0", "O").replaceAll("1", "l"), code.replace("AROS", "AR0S"), code.replaceAll("-", "."), code.replaceAll("-", "_")])
    assert.deepEqual(fromBackupCode(typed), m);
});

test("every single wrong character is caught", () => {
  const code = toBackupCode(newMaster());
  let tried = 0, missed = 0;
  for (let i = 5; i < code.length; i++) {
    if (code[i] === "-") continue;
    for (const ch of "0123456789ABCDEFGHJKMNPQRSTVWXYZ") {
      if (ch === code[i]) continue;
      tried++;
      try { fromBackupCode(code.slice(0, i) + ch + code.slice(i + 1)); missed++; } catch { /* caught */ }
    }
  }
  assert.equal(tried, 56 * 31);
  assert.equal(missed, 0); // chance of one slipping past a 24 bit checksum here: about 1 in 10,000
});

test("errors never repeat the code", () => {
  const code = toBackupCode(newMaster());
  for (const bad of [code.slice(0, -1), code.slice(0, -1) + "*", code.slice(5), "orbit lemon tunnel frost", ""])
    assert.throws(() => fromBackupCode(bad), (e: Error) => !e.message.includes(code.slice(5, 9)) && !/orbit/.test(e.message));
});

test("derivation matches Node's HKDF and viem's address, and stays fixed", () => {
  const n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
  for (let i = 0; i < 50; i++) {
    const m = newMaster(), k = deriveKeys(m);
    const h = (use: string, len: number) => Buffer.from(hkdfSync("sha256", m, "aroswen/v1", use, len)).toString("hex");
    assert.equal(bytesToHex(k.page), h("page-key", 32));
    assert.equal(bytesToHex(k.signer), ((BigInt("0x" + h("vault-signer", 48)) % (n - 1n)) + 1n).toString(16).padStart(64, "0"));
    assert.equal("0x" + bytesToHex(k.vault), privateKeyToAddress(`0x${bytesToHex(k.signer)}`).toLowerCase());
  }
  // If this line ever fails, existing backup codes would stop working. Never update it to make it pass.
  const fixed = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  assert.deepEqual([toBackupCode(fixed), bytesToHex(deriveKeys(fixed).vault)], VECTOR);
});
const VECTOR = ["AROS-000G-40R4-0M30-E209-185G-R38E-1W81-24GK-2GAH-C5RR-34D1-P70X-3RFT-CX9C", "1e7c6dd5a1767e3c7ca82e35f5b5eeea72473c84"];
