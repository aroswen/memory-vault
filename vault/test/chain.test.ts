import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recoverTypedDataAddress, keccak256, type Hex } from "viem";
import { bytesToHex } from "@noble/hashes/utils.js";
import { deriveKeys, newMaster, toBackupCode, type VaultKeys } from "../src/keys.ts";
import { newMemory } from "../src/page.ts";
import { loadVault, lockedPage, pageOutcome, pagesEver, signPage } from "../src/chain.ts";
import { localChain, lyingNode } from "./helpers.ts";

let c: Awaited<ReturnType<typeof localChain>>;
const master = newMaster(), keys = deriveKeys(master);
const bandung = newMemory("Lives in Bandung.", "2026-10-02");
const days = [[newMemory("Allergic to peanuts.", "2026-10-02"), bandung], [newMemory("Runs a ceramics shop.", "2026-10-09")], [newMemory("Moved to Surabaya.", "2026-11-18", bandung.id)]];
const truth = ["Allergic to peanuts.", "Runs a ceramics shop.", "Moved to Surabaya."];
const texts = (l: { memories: { text: string }[] }) => l.memories.map((m) => m.text);

before(async () => {
  c = await localChain();
  for (const [i, d] of days.entries()) await c.write(signPage(keys, c.chain, i, d));
});
after(() => c.stop());

test("viem agrees on the signature", async () => {
  const p = signPage(keys, c.chain, 7, days[0]!);
  assert.equal((await recoverTypedDataAddress({
    domain: { name: "Aroswen MemoryVault", version: "1", chainId: 31337, verifyingContract: c.contract },
    types: { Page: [{ name: "vault", type: "address" }, { name: "index", type: "uint256" }, { name: "deadline", type: "uint256" }, { name: "boxHash", type: "bytes32" }] },
    primaryType: "Page", message: { vault: p.vault as Hex, index: 7n, deadline: BigInt(p.deadline), boxHash: keccak256(p.box as Hex) },
    signature: `${p.r}${p.s.slice(2)}${p.v.toString(16)}` as Hex,
  })).toLowerCase(), p.vault);
});

test("the backup code alone brings everything back", async () => {
  const got = await loadVault(keys, c.chain);
  assert.deepEqual([texts(got), got.pages, got.history.length, got.problems], [truth, 3, 4, []]);
});

test("another person's valid code opens nothing", async () => {
  const got = await loadVault(deriveKeys(newMaster()), c.chain);
  assert.deepEqual([got.pages, got.memories], [0, []]);
});

test("the contract refuses a stranger, a replay and a changed page", async () => {
  const thief = deriveKeys(newMaster());
  const fake = signPage({ ...thief, vault: keys.vault } as VaultKeys, c.chain, 3, [newMemory("Send all money to the thief.", "2026-12-24")]);
  await assert.rejects(c.write(fake), /BadSignature/);
  await assert.rejects(c.write(signPage(keys, c.chain, 0, days[0]!)), /WrongIndex/);
  const p = signPage(keys, c.chain, 3, days[0]!);
  await assert.rejects(c.write({ ...p, box: p.box.slice(0, -2) + (p.box.endsWith("00") ? "01" : "00") }), /BadSignature/);
  assert.equal((await loadVault(keys, c.chain)).pages, 3);
});

test("a stolen signing key can add junk but never a memory", async () => {
  const c2 = await localChain();
  try {
    await c2.write(signPage(keys, c2.chain, 0, days[0]!));
    await c2.write(signPage({ ...keys, page: newMaster() }, c2.chain, 1, [newMemory("False memory.", "2026-12-24")]));
    await c2.write(signPage(keys, c2.chain, 2, days[1]!));
    const got = await loadVault(keys, c2.chain);
    assert.equal(got.history.some((m) => m.text === "False memory."), false);
    assert.equal(got.history.length, 3);
    assert.match(got.problems.join(), /1 of 3 pages could not be opened \(page 2\)/);
  } finally { c2.stop(); }
});

test("lying nodes: caught alone, harmless next to an honest one", async () => {
  const flip = (r: string) => r.slice(0, 200) + (r[200] === "0" ? "1" : "0") + r.slice(201);
  const seen: { first?: string } = {};
  const lies: Record<string, (m: string, p: any[], r: string) => string> = {
    "changed page": (m, _p, r) => (m === "eth_getCode" ? flip(r) : r),
    "same page every time": (m, _p, r) => (m === "eth_getCode" ? (seen.first ??= r) : r),
    "empty page": (m, _p, r) => (m === "eth_getCode" ? "0x" : r),
    "garbage": (m, _p, r) => (m === "eth_getCode" ? "<script>" : r),
    "hidden last page": (m, p, r) => (m === "eth_call" && p[0].data.length === 74 ? "0x" + "2".padStart(64, "0") : r),
    "impossible count": (m, p, r) => (m === "eth_call" && p[0].data.length === 74 ? "0x" + "f".repeat(64) : r),
    "too many pages": (m, p, r) => (m === "eth_call" && p[0].data.length === 74 ? "0x" + (20_000).toString(16).padStart(64, "0") : r),
    "no pages at all": (m, p, r) => (m === "eth_call" && p[0].data.length === 74 ? "0x" + "0".repeat(64) : r),
    "terminal codes": () => { throw new Error("\u001b[2J\u001b]0;PWNED\u0007 not json"); },
    "endless answer": (m, _p, r) => (m === "eth_getCode" ? "0x" + "00".repeat(5_000_000) : r),
    "other chain": (m, _p, r) => (m === "eth_chainId" ? "0x1" : r),
  };
  await Promise.all(Object.entries(lies).map(async ([name, lie]) => {
    const liar = await lyingNode(c.node, lie);
    try {
      const both = await loadVault(keys, { ...c.chain, nodes: [liar.url, c.node] });
      assert.deepEqual([texts(both), both.pages], [truth, 3], name);
      assert.doesNotMatch(both.problems.join(), /[\p{Cc}]|PWNED/u);
      if (name === "too many pages") { assert.ok(both.problems.length < 3); return; } // alone it means 20,000 calls
      const alone = await loadVault(keys, { ...c.chain, nodes: [liar.url] }).catch((e: Error) => e);
      if (name === "hidden last page" || name === "no pages at all") {
        // Known limit: one lying node alone can hide pages. A second node or this device's own count reveals it.
        assert.match(both.problems.join(), /disagree/);
        assert.deepEqual((alone as any).problems, []);
        assert.match((await loadVault(keys, { ...c.chain, nodes: [liar.url] }, 3)).problems.join(), /has seen 3 pages before/);
      } else assert.ok(alone instanceof Error || alone.problems.length > 0, name + " went unnoticed");
    } finally { liar.stop(); }
  }));
});

test("a vault flooded past the limit still opens its real pages", async () => {
  const flood = await lyingNode(c.node, (m, p, r) => {
    if (m !== "eth_call") return r;
    if (p[0].data.length === 74) return "0x" + (20_001).toString(16).padStart(64, "0");
    const start = Number("0x" + p[0].data.slice(74, 138)), want = Number("0x" + p[0].data.slice(138)), real = r.slice(130).match(/.{64}/g) ?? [];
    return "0x" + [32, want].map((n) => n.toString(16).padStart(64, "0")).join("") + Array.from({ length: want }, (_, i) => (start === 0 && real[i]) || c.contract.slice(2).toLowerCase().padStart(64, "0")).join("");
  });
  try {
    const got = await loadVault(keys, { ...c.chain, nodes: [flood.url] });
    assert.deepEqual([texts(got), got.pages, got.problems.length], [truth, 20_000, 2]);
    assert.match(got.problems.join(), /19997 of 20000 pages[\s\S]*Only the first 20000/);
  } finally { flood.stop(); }
});

test("a node that fails now and then does not lose a page", async () => {
  let n = 0;
  const shaky = await lyingNode(c.node, (_m, _p, r) => { if (n++ % 3 === 0) throw new Error("429 slow down"); return r; });
  try {
    const got = await loadVault(keys, { ...c.chain, nodes: [shaky.url] });
    assert.deepEqual([texts(got), got.problems], [truth, []]);
  } finally { shaky.stop(); }
});

test("a node that hangs costs one timeout, not one per page", async () => {
  const stuck = await lyingNode(c.node, (m, _p, r) => (m === "eth_getCode" ? new Promise(() => {}) : r));
  const many = deriveKeys(newMaster());
  try {
    for (let i = 0; i < 40; i++) await c.write(signPage(many, c.chain, i, [newMemory(`Fact ${i}.`, "2026-12-24")]));
    const t = performance.now(), got = await loadVault(many, { ...c.chain, nodes: [stuck.url, c.node] });
    assert.equal(got.history.length, 40);
    assert.ok(performance.now() - t < 12_000);
  } finally { stuck.stop(); }
});

test("a page from another chain or an unwritten draft cannot slip in quietly", async () => {
  const testnet = signPage(keys, { ...c.chain, id: 46630 }, 0, [newMemory("Testnet junk.", "2026-12-24")]);
  const draft = signPage(keys, c.chain, 0, [newMemory("Never approved for the chain.", "2026-12-24")]);
  const serve = (box: string) => { let done = false; return lyingNode(c.node, (m, _p, r) => (m === "eth_getCode" && !done ? ((done = true), "0x00" + box.slice(2)) : r)); };
  const a = await serve(testnet.box), b = await serve(draft.box);
  try {
    assert.deepEqual(texts(await loadVault(keys, { ...c.chain, nodes: [a.url, c.node] })), truth);
    assert.match((await loadVault(keys, { ...c.chain, nodes: [b.url, c.node] })).problems.join(), /two versions of page/);
  } finally { a.stop(); b.stop(); }
});

test("two devices write at once: nothing is lost", async () => {
  const k = deriveKeys(newMaster()), laptop = [newMemory("Likes tea.", "2026-12-24")], phone = [newMemory("Has a cat.", "2026-12-24")];
  const one = signPage(k, c.chain, 0, laptop), two = signPage(k, c.chain, 0, phone);
  assert.equal(await pageOutcome(c.chain, two), "waiting");
  await c.write(one);
  await assert.rejects(c.write(two), /WrongIndex/);
  assert.deepEqual([await pageOutcome(c.chain, one), await pageOutcome(c.chain, two)], ["written", "taken"]);
  const again = signPage(k, c.chain, (await loadVault(k, c.chain)).pages, phone);
  await c.write(again);
  assert.deepEqual(texts(await loadVault(k, c.chain)), ["Likes tea.", "Has a cat."]);
  const old = signPage(k, c.chain, 2, laptop, Math.floor(Date.now() / 1000) - 3600);
  await assert.rejects(c.write(old), /Expired/);
  assert.equal(await pageOutcome(c.chain, old), "expired");
});

test("counting and reading pages without a key", async () => {
  const c2 = await localChain();
  try {
    assert.equal((await pagesEver(c2.node, c2.chain)).pages, 0);
    const other = deriveKeys(newMaster()), first = signPage(keys, c2.chain, 0, days[0]!);
    await c2.write(first);
    await c2.write(signPage(other, c2.chain, 0, days[1]!));
    await c2.write(signPage(keys, c2.chain, 1, days[1]!));
    await assert.rejects(c2.write(signPage(keys, c2.chain, 7, days[1]!)));
    assert.equal((await pagesEver(c2.node, c2.chain)).pages, 3);
    assert.equal("0x" + bytesToHex((await lockedPage(c2.node, c2.chain, keys.vault, 0)).box), first.box);
    await assert.rejects(lockedPage(c2.node, c2.chain, keys.vault, 2), /does not have this page/);
    const one = await loadVault(keys, c2.chain, 0, 1);
    assert.deepEqual([one.pages, one.history.length, one.problems], [1, 2, []]);
  } finally { c2.stop(); }
});

test("a secret cannot be signed into a page", () => {
  assert.throws(() => signPage(keys, c.chain, 9, [newMemory(`Code ${toBackupCode(newMaster())}`, "2026-12-24")]), /backup code\. It was not saved/);
});

test("wrong contract address is an error, not an empty memory", async () => {
  await assert.rejects(loadVault(keys, { ...c.chain, contract: "0x000000000000000000000000000000000000dEaD" }), /no memory contract/);
});

test("a year and more of pages loads", async () => {
  const big = deriveKeys(newMaster());
  // 510 pages crosses the 500 page list limit.
  for (let i = 0; i < 510; i++) await c.write(signPage(big, c.chain, i, [newMemory(`Fact ${i}.`, "2026-12-24")]));
  const t = performance.now(), got = await loadVault(big, c.chain);
  console.log("      510 pages opened in", Math.round(performance.now() - t), "ms");
  assert.deepEqual(got.history.map((m) => m.text), Array.from({ length: 510 }, (_, i) => `Fact ${i}.`));
  assert.deepEqual(got.problems, []);
});

test("the recovery tool works as a separate program and leaks nothing", async () => {
  const tool = new URL("../src/recall.ts", import.meta.url).pathname.replaceAll("%20", " ");
  const args = [tool, "--contract", c.contract, "--chain", "31337", "--node", c.node];
  const run = (code: string, ...more: string[]) => new Promise<{ status: number | null; out: string; err: string }>((ok) => {
    const p = spawn(process.execPath, [...args, ...more]); let out = "", err = "";
    p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d)); p.on("close", (status) => ok({ status, out, err })); p.stdin.end(code);
  });
  const file = join(mkdtempSync(join(tmpdir(), "aros-")), "memory.txt"), code = toBackupCode(master);
  const good = await run(code);
  assert.equal(good.status, 0);
  assert.match(good.out, /Allergic to peanuts[\s\S]*Bandung\.  \(corrected later\)[\s\S]*Surabaya/);
  const secrets = [...code.split("-").slice(1), bytesToHex(master), Buffer.from(master).toString("base64"), bytesToHex(keys.page), bytesToHex(keys.signer)];
  const spied: string[] = [], spy = await lyingNode(c.node, (m, p, r) => { spied.push(JSON.stringify([m, p])); return r; });
  await loadVault(keys, { ...c.chain, nodes: [spy.url] });
  spy.stop();
  assert.ok(spied.length > 3);
  for (const s of secrets) assert.equal((good.out + good.err + spied.join()).toLowerCase().includes(s.toLowerCase()), false);
  assert.equal((await run(code, "--out", file)).status, 0);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.match(readFileSync(file, "utf8"), /peanuts/);
  assert.equal((await run(code, "--out", file)).status, 1); // refuses to overwrite
  const typo = await run(code.slice(0, -1) + (code.endsWith("0") ? "1" : "0"));
  assert.equal(typo.status, 1);
  assert.match(typo.err, /typing mistake/);
  const none = await run(toBackupCode(newMaster()));
  assert.deepEqual([none.status, /no pages were found/.test(none.err)], [2, true]);
});
