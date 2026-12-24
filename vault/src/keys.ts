// One random master key per person. Everything else is derived from it, so one backup code is enough.
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";

export type VaultKeys = {
  /** Locks and opens pages. */
  page: Uint8Array;
  /** Signs new pages. Knowing it does not reveal the page key or the master key. */
  signer: Uint8Array;
  /** The vault's address. Nothing on the chain links it to the user's wallet, but our server knows, because it bills. */
  vault: Uint8Array;
};

export const newMaster = (): Uint8Array => randomBytes(32);

const derive = (master: Uint8Array, use: string, length: number) =>
  hkdf(sha256, master, utf8ToBytes("aroswen/v1"), utf8ToBytes(use), length);

export function deriveKeys(master: Uint8Array): VaultKeys {
  if (master.length !== 32) throw new Error("The master key must be 32 bytes.");
  // 48 bytes reduced to the curve order, so the result has no measurable bias.
  let n = 0n;
  for (const b of derive(master, "vault-signer", 48)) n = (n << 8n) | BigInt(b);
  n = (n % (secp256k1.Point.Fn.ORDER - 1n)) + 1n;
  const signer = new Uint8Array(32);
  for (let i = 31; i >= 0; i--, n >>= 8n) signer[i] = Number(n & 255n);
  return {
    page: derive(master, "page-key", 32),
    signer,
    vault: keccak_256(secp256k1.getPublicKey(signer, false).slice(1)).slice(12),
  };
}

// Backup code: "AROS-" and 14 groups of 4. It holds the 32 key bytes and a 3 byte checksum.
// Letters and digits on purpose. It must never look like a wallet seed phrase.
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // no I, L, O or U
const checksum = (master: Uint8Array) => sha256(concatBytes(utf8ToBytes("aroswen/backup/v1"), master)).slice(0, 3);

export function toBackupCode(master: Uint8Array): string {
  if (master.length !== 32) throw new Error("The master key must be 32 bytes.");
  let bits = 0, held = 0, out = "";
  for (const b of concatBytes(master, checksum(master))) {
    held = (held << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += ALPHABET[(held >> bits) & 31];
    }
    held &= (1 << bits) - 1;
  }
  return "AROS-" + out.match(/.{4}/g)!.join("-");
}

/** Drops separators and reads look-alikes the same way everywhere: O as 0, I and L as 1. */
export const compactCode = (text: string) =>
  text.normalize("NFKC").toUpperCase().replace(/[^0-9A-Z]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");

export function isBackupBody(body: string) {
  try { return fromBackupCode("AROS" + body).length === 32; } catch { return false; }
}

/** Throws with a readable reason. Never puts any part of the code in the message. */
export function fromBackupCode(code: string): Uint8Array {
  const clean = compactCode(code);
  if (!clean.startsWith("AR0S")) throw new Error("A backup code starts with AROS. Never type a wallet seed phrase here.");
  const body = clean.slice(4);
  if (body.length !== 56) throw new Error(`The code has ${body.length} characters after AROS. It should have 56.`);
  const bytes = new Uint8Array(35);
  let bits = 0, held = 0, at = 0;
  for (const ch of body) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) throw new Error("The code has a character that is never used in a backup code.");
    held = (held << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[at++] = held >> bits;
      held &= (1 << bits) - 1;
    }
  }
  const master = bytes.slice(0, 32);
  if (checksum(master).some((b, i) => b !== bytes[32 + i])) throw new Error("The code has a typing mistake. Check it again.");
  return master;
}
