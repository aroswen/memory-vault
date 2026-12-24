// A page is one day of kept memories, locked in the browser before anything leaves it.
// The format is permanent. A change here must add a new version and keep opening version 1.
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { concatBytes, randomBytes, bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import type { VaultKeys } from "./keys.ts";

export type Memory = {
  id: string;
  /** Day the memory was kept, YYYY-MM-DD. */
  day: string;
  text: string;
  /** Id of an older memory this one corrects. */
  replaces?: string;
};

/** Where a page belongs. All of it is sealed into the lock. */
export type Place = { chainId: number; contract: Uint8Array; index: number };

export const MAX_TEXT = 500;
const VERSION = 1;
const BLOCK = 1024; // the length is padded, so the chain shows only a rough size
const MAX_PADDED = 23 * BLOCK; // 23,552 bytes and 41 of overhead fit in one 24,575 byte page

// Invisible characters can carry hidden instructions. Control characters can fake a line in a prompt
// or drive a terminal. The emoji selector U+FE0F stays, but only right after an emoji.
const clean = (s: string) => s
  .replace(/(?<!\p{Emoji})\uFE0F|(?!\uFE0F)\p{Default_Ignorable_Code_Point}/gu, "")
  .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]+/gu, " ").replace(/\s+/g, " ").trim();

export function newMemory(text: string, day: string, replaces?: string): Memory {
  const m: Memory = { id: bytesToHex(randomBytes(8)), day, text: clean(text), ...(replaces ? { replaces } : {}) };
  if (!isStrict(m)) throw new Error("This memory cannot be kept. Check its length and date.");
  return m;
}

const isId = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{16}$/.test(v);
const isDay = (v: unknown): v is string => typeof v === "string" && /^\d{4}-\d\d-\d\d$/.test(v);

/** Rules for writing. They may get stricter over time. */
const isStrict = (m: Memory) => isId(m.id) && isDay(m.day) && typeof m.text === "string" && m.text.length > 0
  && m.text.length <= MAX_TEXT && clean(m.text) === m.text && (m.replaces === undefined || isId(m.replaces));

/** Rules for reading. Only the shape counts, so stricter writing rules never lock out an old page. */
function read(entry: unknown): Memory | null {
  if (typeof entry !== "object" || entry === null) return null;
  const { id, day, text, replaces } = entry as Record<string, unknown>;
  if (!isId(id) || !isDay(day) || typeof text !== "string") return null;
  const shown = clean(text);
  return shown ? { id, day, text: shown, ...(isId(replaces) ? { replaces } : {}) } : null;
}

const u64 = (n: number) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
};
/** A page opens only on its own chain, in its own contract, vault and position. */
const context = (vault: Uint8Array, at: Place) =>
  concatBytes(utf8ToBytes("aroswen/page"), Uint8Array.of(VERSION), u64(at.chainId), at.contract, vault, u64(at.index));

export function lockPage(keys: VaultKeys, at: Place, memories: Memory[]): Uint8Array {
  if (memories.length === 0 || !memories.every(isStrict)) throw new Error("Nothing to lock, or a memory is not valid.");
  const body = utf8ToBytes(JSON.stringify(memories));
  const padded = new Uint8Array(Math.ceil((body.length + 4) / BLOCK) * BLOCK);
  if (padded.length > MAX_PADDED) throw new Error("Too much for one page. Split it over two.");
  new DataView(padded.buffer).setUint32(0, body.length);
  padded.set(body, 4);
  const nonce = randomBytes(24);
  const box = concatBytes(Uint8Array.of(VERSION), nonce, xchacha20poly1305(keys.page, nonce, context(keys.vault, at)).encrypt(padded));
  // A page can never be fixed once written, so prove that it opens first.
  const back = openPage(keys, at, box);
  if (!back || back.skipped || JSON.stringify(back.memories) !== JSON.stringify(memories)) throw new Error("The locked page did not open again.");
  return box;
}

/** Null when the page was changed, moved, belongs to someone else or the key is wrong. */
export function openPage(keys: VaultKeys, at: Place, box: Uint8Array): { memories: Memory[]; skipped: number } | null {
  try {
    if (box[0] !== VERSION) return null;
    const padded = xchacha20poly1305(keys.page, box.slice(1, 25), context(keys.vault, at)).decrypt(box.slice(25));
    const length = new DataView(padded.buffer, padded.byteOffset).getUint32(0);
    if (length > padded.length - 4) return null;
    const list: unknown = JSON.parse(new TextDecoder().decode(padded.subarray(4, 4 + length)));
    if (!Array.isArray(list)) return null;
    const memories = list.map(read).filter((m) => m !== null);
    return { memories, skipped: list.length - memories.length };
  } catch {
    return null;
  }
}

/** What is true now: a corrected memory gives way to a later one. Input is oldest first. */
export function current(memories: Memory[]): Memory[] {
  const seen = new Set<string>();
  const once = memories.filter((m) => !seen.has(m.id) && seen.add(m.id));
  const replaced = new Set<string>();
  const kept: Memory[] = [];
  for (const m of once.reverse()) {
    if (!replaced.has(m.id)) kept.push(m);
    if (m.replaces) replaced.add(m.replaces);
  }
  return kept.reverse();
}

/** Memories as data for a model. No memory can close the block or start a line of its own. */
export const forPrompt = (memories: Memory[]) =>
  "<memories>\n" + memories.map((m) => `[${m.day}] ${JSON.stringify(m.text).replace(/</g, "\\u003c")}`).join("\n") + "\n</memories>";
