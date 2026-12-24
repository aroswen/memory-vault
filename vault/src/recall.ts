#!/usr/bin/env node
// Recovery tool. Opens a memory from the chain with only the backup code. Never talks to an Aroswen server.
//   node src/recall.ts [--out memory.txt]
// Another contract or other nodes: --contract 0x... --chain 4663 --node https://... --node https://...
import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { deriveKeys, fromBackupCode } from "./keys.ts";
import { loadVault } from "./chain.ts";
import { MAINNET } from "./mainnet.ts";

/** The code is typed, not passed as an argument, so it stays out of the shell history and the process list. */
async function ask(prompt: string): Promise<string> {
  const { stdin, stderr } = process;
  if (!stdin.isTTY) {
    let piped = "";
    for await (const part of stdin.setEncoding("utf8")) piped += part;
    return piped.trim();
  }
  stderr.write(prompt);
  stdin.setRawMode(true).setEncoding("utf8").resume();
  let typed = "";
  try {
    for await (const part of stdin) {
      for (const ch of part as string) {
        if (ch === "\u0003") throw new Error("Stopped.");
        if (ch === "\r" || ch === "\n") return typed;
        typed = ch === "\u007f" ? typed.slice(0, -1) : typed + ch;
      }
    }
    return typed;
  } finally {
    stdin.setRawMode(false);
    stderr.write("\n");
  }
}

try {
  const { values: o } = parseArgs({ options: { contract: { type: "string" }, chain: { type: "string" }, node: { type: "string", multiple: true }, out: { type: "string" } } });
  if ((o.contract || o.chain) && !(o.contract && o.chain && o.node)) throw new Error("For another contract, give all three: --contract 0x... --chain 4663 --node https://...");
  const chain = { id: Number(o.chain ?? MAINNET.id), contract: o.contract ?? MAINNET.contract, nodes: o.node ?? MAINNET.nodes };
  const keys = deriveKeys(fromBackupCode(await ask("Backup code (hidden while you type): ")));
  const got = await loadVault(keys, chain);
  const now = new Set(got.memories.map((m) => m.id));
  const text = got.history.map((m) => `${m.day}  ${m.text}${now.has(m.id) ? "" : "  (corrected later)"}`).join("\n");
  for (const p of got.problems) console.error("Note: " + p);
  if (chain.nodes.length < 2) console.error("Note: only one node was asked, and one node can hide pages. Add a second --node from another operator to be sure.");
  console.error(got.pages === 0 ? "The code is valid, but no pages were found for it. Check the contract address, the chain and the node." : `Opened ${got.history.length} memories from ${got.pages} pages.`);
  if (o.out) {
    writeFileSync(o.out, text + "\n", { mode: 0o600, flag: "wx" }); // never overwrites a file
    console.error(`Saved to ${o.out}. That file is not locked.`);
  } else if (text) console.log(text);
  process.exitCode = got.problems.length > 0 || got.pages === 0 ? 2 : 0;
} catch (e) {
  console.error((e as Error).message);
  process.exitCode = 1;
}
