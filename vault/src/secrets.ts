// Runs in the browser before a message is sent and before a memory is kept.
// It lowers the chance of a leaked secret. It cannot promise to catch every one. Known gaps: a phrase
// split over several messages, and seed phrases in languages other than English.
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { compactCode, isBackupBody } from "./keys.ts";

/** `sure` means block. Otherwise ask first, because it may be harmless, like a transaction hash. */
export type Found = { kind: string; sure: boolean };

const WORDS = new Set(wordlist);
const SHORT = new Set(wordlist.map((w) => w.slice(0, 4))); // four letters identify a word
const B58 = "[1-9A-HJ-NP-Za-km-z]";
// Every repeat has an upper bound, so a long paste cannot freeze the tab.
const PATTERNS: [string, boolean, RegExp][] = [
  ["private key file", true, /-----BEGIN [A-Z ]{0,30}PRIVATE KEY/],
  ["API key", true, /(?<![A-Za-z0-9])(?:sk|rk|pk)[-_](?:or|ant|proj|live|test|svcacct|admin)[-_][\w-]{16,250}/],
  ["API key", true, /(?<![A-Za-z0-9])(?:sk|rk)[-_](?=[\w-]{0,99}\d)(?=[\w-]{0,99}[A-Z])[\w-]{20,250}/],
  ["API key", true, /\bgh[pousr]_[A-Za-z0-9]{30,255}|\bgithub_pat_\w{30,255}|\bglpat-[\w-]{20,99}|\bAKIA[A-Z0-9]{16}\b|\bAIza[\w-]{35}|\bxox[abprs]-[\w-]{10,250}|\bhf_[A-Za-z0-9]{30,99}/],
  ["API key", true, /\baws[^\n]{0,20}secret[^\n]{0,30}?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])/i],
  ["bot token", true, /(?<!\d)\d{8,10}:[\w-]{35}(?![\w-])/],
  ["access token", true, /\beyJ[\w-]{8,1500}\.eyJ[\w-]{8,3000}\.[\w-]{8,99}/],
  ["wallet private key", true, new RegExp(`(?<![0-9a-zA-Z])(?:[xyz]prv${B58}{100,112}|6P${B58}{56}|[5KL]${B58}{50,51})(?![0-9a-zA-Z])`)],
  ["Solana private key", true, /\[(?:\s{0,3}\d{1,3}\s{0,3},){63}\s{0,3}\d{1,3}\s{0,3}\]/],
  ["private key or transaction hash", false, /(?<![0-9a-zA-Z])(?:0x)?[0-9a-fA-F]{64}(?![0-9a-zA-Z])/],
  ["private key or signature", false, new RegExp(`(?<![0-9a-zA-Z])${B58}{86,88}(?![0-9a-zA-Z])`)],
  ["password", false, /\b(?:pass(?:word|wd|code)|kata ?sandi|sandi|pwd?|pin)(?:nya|ku|mu)?\b(?:[^\n]{0,30}?[:=]\s{0,3}\S{4}|\s{1,3}(?:is|are|adalah|itu)\s{1,3}\S{4}|[^\n]{0,30}?\s(?=\S{0,30}\d)\S{4})/i],
];

function hasSeedPhrase(text: string) {
  const tokens = (text.toLowerCase().match(/[a-z]+/g) ?? []).filter((w) => !/^(?:st|nd|rd|th)$/.test(w));
  if (run(tokens, (w) => WORDS.has(w), 11)) return true;
  if (tokens.length > 150) return false;
  // Lists like "word 1: orbit, word 2: lemon". The label repeats, the phrase does not.
  const times = new Map<string, number>();
  for (const w of tokens) times.set(w, (times.get(w) ?? 0) + 1);
  if (run(tokens.filter((w) => times.get(w)! < 6), (w) => WORDS.has(w), 11)) return true;
  // First four letters only, the way metal backups store it.
  return run(tokens, (w) => w.length <= 4 && SHORT.has(w), 12, (w) => !WORDS.has(w));
}

/** True when 12 words in a row hold at least `need` matches, and 3 of the odd ones when that is asked. */
function run(words: string[], match: (w: string) => boolean, need: number, odd?: (w: string) => boolean) {
  for (let i = 0; i + 12 <= words.length; i++) {
    const part = words.slice(i, i + 12);
    if (part.filter(match).length >= need && (!odd || part.filter(odd).length >= 3)) return true;
  }
  return false;
}

function hasBackupCode(text: string) {
  if (/(?<![0-9A-Z])AR[O0]S(?:[^0-9A-Z]{0,3}[0-9A-Z]{4}(?![0-9A-Z])){10}/i.test(text)) return true; // even with a typing mistake
  const run = compactCode(text);
  let digits = 0;
  for (let i = 0; i < run.length; i++) {
    if (/\d/.test(run[i]!)) digits++;
    if (i >= 56 && /\d/.test(run[i - 56]!)) digits--;
    // A real code has about 17 digits. The checksum settles it.
    if (i >= 55 && digits >= 5 && isBackupBody(run.slice(i - 55, i + 1))) return true;
  }
  return false;
}

export function findSecret(input: string): Found | null {
  const text = input.normalize("NFKC").replace(/\p{Default_Ignorable_Code_Point}/gu, "");
  if (hasBackupCode(text)) return { kind: "Aroswen backup code", sure: true };
  if (hasSeedPhrase(text)) return { kind: "seed phrase", sure: true };
  let maybe: Found | null = null;
  for (const [kind, sure, re] of PATTERNS) {
    if (!re.test(text)) continue;
    if (sure) return { kind, sure };
    maybe ??= { kind, sure };
  }
  for (const m of text.matchAll(/(?<![\w.])(?:\d[ -]?){12,18}\d(?![\w.])/g)) if (isCard(m[0].replace(/\D/g, ""))) maybe ??= { kind: "card number", sure: false };
  return maybe;
}

function isCard(d: string) {
  if (!/^(?:4|5[1-5]|2[2-7]|3[47]|6)/.test(d)) return false;
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2) n = n * 2 > 9 ? n * 2 - 9 : n * 2;
    sum += n;
  }
  return sum % 10 === 0;
}

/** For memories a model suggests. One that only mentions a secret still tells a thief whom to go after. */
export const mentionsSecret = (text: string) =>
  findSecret(text) !== null || /\b(?:seed|recovery|mnemonic|backup|secret)[\s-]*(?:phrase|words?|codes?|keys?)\b|\bprivate[\s-]*keys?\b|\bpasswords?\b|\bpasscodes?\b|\bpin (?:code|number)\b|\b(?:api|access)[\s-]*(?:keys?|tokens?)\b|\bmnemonic\b|\bkata sandi\b/i.test(text);
