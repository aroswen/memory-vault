import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { generatePrivateKey } from "viem/accounts";
import { fromBackupCode, newMaster, toBackupCode } from "../src/keys.ts";
import { findSecret, mentionsSecret } from "../src/secrets.ts";

const fake = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"; // made up

test("blocks seed phrases however they are pasted", () => {
  for (let i = 0; i < 300; i++) {
    const w = generateMnemonic(wordlist, i % 2 ? 128 : 256).split(" ");
    const forms = [w.join(" "), w.join("\n"), w.map((x, n) => `${n + 1}. ${x}`).join("\n"), w.join(", ").toUpperCase(), `is this valid? ${w.join(" ")} thanks`, w.with(4, "xqzzy").join(" "), w.map((x) => x[0] + "\u200b" + x.slice(1)).join(" "),
      w.map((x, n) => `kata ${n + 1}: ${x}`).join(", "), w.map((x, n) => `word ${n + 1} ${x}`).join("\n"), w.map((x, n) => `${n + 1}${["st", "nd", "rd"][n] ?? "th"} ${x}`).join(" ")];
    for (const f of forms) assert.deepEqual(findSecret(f), { kind: "seed phrase", sure: true }, f.length + "");
  }
});

test("blocks the first four letters of a phrase, the way metal backups store it", () => {
  let missed = 0;
  for (let i = 0; i < 300; i++) if (!findSecret(generateMnemonic(wordlist).split(" ").map((w) => w.slice(0, 4)).join(" "))?.sure) missed++;
  assert.ok(missed <= 1, `${missed} of 300 missed`);
});

test("blocks an Aroswen code in every form the app itself accepts", () => {
  for (let i = 0; i < 200; i++) {
    const code = toBackupCode(newMaster());
    for (const sep of ["-", "\u2013", "\u2011", ".", "_", " ", "", "\n"]) {
      const typed = code.replaceAll("-", sep);
      for (const t of [typed, typed.toLowerCase(), `is ${typed} right?`, typed.slice(4 + sep.length)]) {
        assert.doesNotThrow(() => fromBackupCode(typed));
        assert.equal(findSecret(t)?.sure, true, JSON.stringify(sep));
      }
    }
    assert.equal(findSecret(code.slice(0, -1) + (code.endsWith("0") ? "1" : "0"))?.sure, true, "with a typing mistake");
  }
});

test("random API keys are blocked, whatever characters they hold", () => {
  const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  for (let i = 0; i < 5000; i++) {
    const body = Array.from({ length: 48 }, () => abc[Math.floor(Math.random() * 64)]).join("");
    for (const p of ["sk-ant-api03-", "sk-proj-", "sk_live_"]) assert.equal(findSecret(`key ${p}${body}`)?.sure, true, p + body);
  }
});

test("blocks keys and codes", () => {
  const code = toBackupCode(newMaster());
  for (const [t, sure] of [
    [code, true], [code.replaceAll("-", " ").toLowerCase(), true], [`my code: ${code}`, true], [code.replaceAll("-", ""), true], [code.slice(5), true],
    [generatePrivateKey(), false], [generatePrivateKey().slice(2), false],
    [`sk-or-v1-${fake}${fake}`, true], [`sk-ant-api03-${fake}`, true], [`ghp_${fake}abcd`, true], ["AKIAABCDEFGHIJKLMNOP", true],
    ["-----BEGIN OPENSSH PRIVATE KEY-----", true], [`[${Array(64).fill(17).join(",")}]`, true],
    ["my password is hunter2!", false], ["passwordnya kucing123", false], ["password wifi rumah: mangga manis", false], ["pw: hunter22", false], ["pin atm saya 402817", false],
    [`xprv${"9s21ZrQH143K".repeat(9)}`.slice(0, 111), true], [`6P${"RVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg".slice(0, 56)}`, true],
    ["1234567890:AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQr", true], [`aws secret key ${"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`, true], ["kata sandi saya kucing123", false], ["4111 1111 1111 1111", false],
  ] as const) assert.equal(findSecret(t)?.sure, sure, t.slice(0, 20));
});

test("leaves normal messages alone", () => {
  for (const t of ["Allergic to peanuts.", "What is 17 times 23?", "My wallet is 0x52908400098527886E0F7030069857D2E4169EE7", "Call me at 0812 3456 7890", "Order 1234567890123 arrived", "see /docs/sk-internationalization-of-names", "id 550e8400-e29b-41d4-a716-446655440000", "I forgot my password, how do I reset it?", "gimana cara bikin sambal matah yang enak?"])
    assert.equal(findSecret(t), null, t);
  // Every paragraph of this repository's own documents.
  const root = new URL("../../", import.meta.url);
  const paragraphs = ["README.md", "SECURITY.md", "docs/FORMAT.md"].flatMap((f) => readFileSync(new URL(f, root), "utf8").split(/\n\s*\n/));
  const wrong = paragraphs.filter((p) => findSecret(p)?.sure);
  assert.ok(paragraphs.length > 40);
  // The only hit is the sample's public backup code in the README, as it should be.
  assert.deepEqual(wrong.map((p) => p.includes("AROS-R75C-Y4NS")), [true]);
});

test("a memory about a secret is dropped too", () => {
  for (const t of ["Uses a crypto wallet with a twelve-word seed phrase.", "Keeps a backup code in a drawer.", "Has a private key on a USB stick.", "Password is written on paper."]) assert.ok(mentionsSecret(t), t);
  for (const t of ["Primarily uses Robinhood Chain.", "Works as a night-shift nurse.", "Runs a seed library for gardeners.", "Plays keys in a band."]) assert.equal(mentionsSecret(t), false, t);
});

test("a huge paste does not freeze the tab", () => {
  for (const s of ["sk-", "eyJ-", "orbit ", "AROS-", "1A2B-", "password ", "4 ", "6P", "[1,"]) {
    const t = performance.now();
    findSecret(s.repeat(Math.ceil(100_000 / s.length)));
    assert.ok(performance.now() - t < 1500, s);
  }
});
