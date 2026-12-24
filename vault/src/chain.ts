// Reads pages straight from Robinhood Chain nodes and prepares signed pages for writing.
// Small on purpose: this code runs next to the key, so it brings no wallet or chain library with it.
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import type { VaultKeys } from "./keys.ts";
import { current, lockPage, openPage, type Memory } from "./page.ts";
import { findSecret } from "./secrets.ts";

export type Chain = { id: number; contract: string; nodes: string[] };
/** All the writer ever receives. It holds no key and no readable memory. */
export type SignedPage = { vault: string; index: number; deadline: number; box: string; v: number; r: string; s: string };

const MAX_PAGES = 20_000; // about 54 years of daily pages
const MAX_ANSWER = 200_000; // characters. The largest honest answer is one full page, about 49,000
const DAYS_TO_WRITE = 3; // after this the writer can no longer publish a signed page
const hash = (s: string) => keccak_256(utf8ToBytes(s));
const word = (n: number | bigint) => hexToBytes(BigInt(n).toString(16).padStart(64, "0"));
const pad = (address: Uint8Array) => concatBytes(new Uint8Array(12), address);
const addressBytes = (a: string) => {
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error("Not a contract address.");
  return hexToBytes(a.slice(2));
};

const place = (chain: Chain, index: number) => ({ chainId: chain.id, contract: addressBytes(chain.contract), index });

function digest(chain: Chain, vault: Uint8Array, index: number, deadline: number, box: Uint8Array) {
  const domain = keccak_256(concatBytes(
    hash("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
    hash("Aroswen MemoryVault"), hash("1"), word(chain.id), pad(addressBytes(chain.contract)),
  ));
  const page = keccak_256(concatBytes(hash("Page(address vault,uint256 index,uint256 deadline,bytes32 boxHash)"), pad(vault), word(index), word(deadline), keccak_256(box)));
  return keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), domain, page));
}

export function signPage(keys: VaultKeys, chain: Chain, index: number, memories: Memory[], deadline = Math.floor(Date.now() / 1000) + DAYS_TO_WRITE * 86_400): SignedPage {
  // Last check before something becomes permanent.
  for (const m of memories) {
    const found = findSecret(m.text);
    if (found) throw new Error(`A memory looks like it holds a ${found.kind}. It was not saved.`);
  }
  const box = lockPage(keys, place(chain, index), memories);
  const sig = secp256k1.sign(digest(chain, keys.vault, index, deadline, box), keys.signer, { prehash: false, format: "recovered", lowS: true });
  return {
    vault: "0x" + bytesToHex(keys.vault), index, deadline, box: "0x" + bytesToHex(box),
    v: 27 + sig[0]!, r: "0x" + bytesToHex(sig.slice(1, 33)), s: "0x" + bytesToHex(sig.slice(33, 65)),
  };
}

class Slow extends Error {}
const wait = (ms: number) => new Promise((ok) => setTimeout(ok, ms));

/** Error text is always ours. A node's own words could carry terminal codes or fake messages. */
async function once(node: string, method: string, params: unknown[]): Promise<string> {
  const stop = AbortSignal.timeout(8_000);
  try {
    const r = await fetch(node, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      credentials: "omit", referrerPolicy: "no-referrer", redirect: "error", signal: stop,
    });
    let text = "";
    const reader = r.body!.pipeThrough(new TextDecoderStream()).getReader();
    for (let part = await reader.read(); !part.done; part = await reader.read()) {
      text += part.value;
      if (text.length > MAX_ANSWER) { void reader.cancel(); throw new Error(); }
    }
    const { result } = JSON.parse(text) as { result?: unknown };
    if (typeof result === "string" && /^0x[0-9a-f]*$/i.test(result)) return result;
  } catch { /* one plain sentence below */ }
  throw stop.aborted ? new Slow("The node took too long.") : new Error("The node gave no usable answer.");
}

/** Public nodes limit bursts, so a refused call gets two more tries. A slow one does not. */
async function rpc(node: string, method: string, params: unknown[]): Promise<string> {
  for (const pause of [250, 1000]) {
    try { return await once(node, method, params); } catch (e) { if (e instanceof Slow) throw e; }
    await wait(pause + Math.random() * 100);
  }
  return once(node, method, params);
}

const call = (node: string, chain: Chain, signature: string, ...args: Uint8Array[]) =>
  rpc(node, "eth_call", [{ to: chain.contract, data: "0x" + bytesToHex(concatBytes(hash(signature).slice(0, 4), ...args)) }, "latest"]);

async function countOn(node: string, chain: Chain, vault: Uint8Array) {
  if (Number(await rpc(node, "eth_chainId", [])) !== chain.id) throw new Error("The node is on another chain.");
  const answer = await call(node, chain, "pageCount(address)", pad(vault));
  if (answer.length !== 66) throw new Error("There is no memory contract at this address.");
  const n = Number(BigInt(answer));
  if (n > 10_000_000) throw new Error("The node reported an impossible page count.");
  return n;
}

/** Address list of a vault on one node. */
async function listOn(node: string, chain: Chain, vault: Uint8Array, count: number) {
  const out: string[] = [];
  while (out.length < count) {
    const want = Math.min(500, count - out.length);
    const hex = (await call(node, chain, "pages(address,uint256,uint256)", pad(vault), word(out.length), word(want))).slice(2);
    if (hex.length !== 64 * (2 + want)) throw new Error("The node returned a broken page list.");
    for (let i = 0; i < want; i++) out.push("0x" + hex.slice(64 * (2 + i) + 24, 64 * (3 + i)));
  }
  return out;
}

async function boxOn(node: string, address: string) {
  const code = hexToBytes((await rpc(node, "eth_getCode", [address, "latest"])).slice(2));
  if (code[0] !== 0 || code.length < 2) throw new Error("The node returned no page.");
  return code.slice(1);
}

export type Loaded = {
  /** What is true now, corrections applied. */
  memories: Memory[];
  /** Everything ever kept, oldest first. */
  history: Memory[];
  /** Pages in the vault, which is also the index of the next page. */
  pages: number;
  /** Plain sentences for the user. Empty when all is well. Always our own words. */
  problems: string[];
};

/**
 * Opens a vault from the chain. Nodes are not trusted: a page counts only if it opens with the user's key at
 * its own place, and a page that will not open is tried on every node.
 * What one lying node alone can still do is hide pages. Use two nodes from different operators, and pass the
 * number of pages this device last saw as `atLeast`. `most` stops early, for a sample vault anyone can add to.
 */
export async function loadVault(keys: VaultKeys, chain: Chain, atLeast = 0, most = MAX_PAGES): Promise<Loaded> {
  addressBytes(chain.contract);
  const problems: string[] = [];
  type Node = { url: string; count: number; slow: number; list?: Promise<string[]> | undefined };
  const nodes = (await Promise.all([...new Set(chain.nodes)].map((url) => countOn(url, chain, keys.vault).then(
    (count): Node => ({ url, count, slow: 0 }), (e: Error) => { problems.push(`${host(url)}: ${e.message}`); return null; })))).filter((n) => n !== null);
  if (nodes.length === 0) throw new Error("No node could be read. Your pages are still on the chain. " + problems.join(" "));
  if (new Set(nodes.map((n) => n.count)).size > 1) problems.push(`Nodes disagree on the number of pages (${nodes.map((n) => `${host(n.url)}: ${n.count}`).join(", ")}).`);

  const opened: Memory[][] = [];
  async function openAt(i: number) {
    let first: Uint8Array | null = null;
    for (const n of [...nodes].sort((a, b) => a.slow - b.slow)) {
      if (i >= n.count) continue;
      if (first && n.slow > 0) continue; // the cross-check is not worth waiting for a slow node on every page
      try {
        // A failed list is asked for again next time. One bad page is no reason to fetch the list again.
        n.list ??= listOn(n.url, chain, keys.vault, Math.min(n.count, most)).catch((e) => { n.list = undefined; throw e; });
        const box = await boxOn(n.url, (await n.list)[i]!);
        const page = openPage(keys, place(chain, i), box);
        if (!page) continue;
        if (first) {
          // Both open, so both came from the user's key. One may be a draft that was never written.
          if (bytesToHex(first) !== bytesToHex(box)) problems.push(`Nodes gave two versions of page ${i + 1}. Check it on a third node.`);
          return true;
        }
        first = box;
        opened[i] = page.memories;
        if (page.skipped) problems.push(`Page ${i + 1} holds ${page.skipped} entries this version cannot read.`);
      } catch (e) {
        if (e instanceof Slow) n.slow++;
      }
    }
    return first !== null;
  }

  // Up to the count that two nodes support, open everything. Past it, go on only while pages really open,
  // so one node with an invented count cannot send us after thousands of pages.
  const counts = nodes.map((n) => Math.min(n.count, most)).sort((a, b) => b - a);
  let pages = counts[1] ?? counts[0]!;
  let next = 0;
  const failed: number[] = [];
  await Promise.all(Array.from({ length: Math.min(6, pages) }, async () => {
    for (let i = next++; i < pages; i = next++) if (!(await openAt(i))) failed.push(i + 1);
  }));
  while (pages < counts[0]! && await openAt(pages)) pages++;
  if (failed.length) problems.push(`${failed.length} of ${pages} pages could not be opened (page ${failed.sort((a, b) => a - b).slice(0, 5).join(", ")}${failed.length > 5 ? " and more" : ""}). Try another node.`);
  if (pages === MAX_PAGES) problems.push(`Only the first ${MAX_PAGES} pages were read.`);
  if (pages < atLeast) problems.push(`This device has seen ${atLeast} pages before, and only ${pages} were found. Try another node.`);

  const history = Array.from({ length: pages }, (_, i) => opened[i] ?? []).flat();
  return { memories: current(history), history, pages, problems };
}

/** One locked page exactly as a node holds it, with no key involved. */
export async function lockedPage(node: string, chain: Chain, vault: Uint8Array, index: number) {
  if (await countOn(node, chain, vault) <= index) throw new Error("The node does not have this page.");
  const address = "0x" + (await call(node, chain, "pages(address,uint256,uint256)", pad(vault), word(index), word(1))).slice(-40);
  return { address, box: await boxOn(node, address) };
}

/**
 * How many pages the contract has ever stored, for everyone together. Each page is a contract created by this
 * one, and a contract's nonce starts at 1 and grows by one with each creation. So the chain keeps this count.
 */
export async function pagesEver(node: string, chain: Chain) {
  if (Number(await rpc(node, "eth_chainId", [])) !== chain.id) throw new Error("The node is on another chain.");
  const nonce = Number(await rpc(node, "eth_getTransactionCount", [chain.contract, "latest"]));
  const block = Number(await rpc(node, "eth_blockNumber", []));
  if (nonce < 1) throw new Error("There is no memory contract at this address.");
  return { pages: nonce - 1, block };
}

/**
 * What became of a signed page. Keep the memories on the device until this says "written".
 * "taken": another page landed on that index, for example from a second device. Load again and sign the same
 * memories, with the same ids, at the next index. "expired": it can never land any more, so sign again.
 */
export async function pageOutcome(chain: Chain, page: SignedPage): Promise<"written" | "taken" | "waiting" | "expired"> {
  const vault = hexToBytes(page.vault.slice(2));
  const answers = await Promise.all(chain.nodes.map(async (node) => {
    try {
      if (await countOn(node, chain, vault) <= page.index) return "missing";
      return "0x" + bytesToHex((await lockedPage(node, chain, vault, page.index)).box) === page.box ? "written" : "taken";
    } catch { return null; }
  }));
  const known = new Set(answers.filter((a) => a !== null));
  if (known.size === 0) throw new Error("No node could be read.");
  if (known.size > 1) return "waiting"; // nodes disagree, so ask again before deciding
  if (known.has("written")) return "written";
  if (known.has("taken")) return "taken";
  // Ten minutes of margin for a clock that runs fast.
  return Date.now() / 1000 > page.deadline + 600 ? "expired" : "waiting";
}

const host = (node: string) => { try { return new URL(node).host; } catch { return "a node"; } };
