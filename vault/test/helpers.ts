import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { createPublicClient, createWalletClient, http, type Hex } from "viem";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { foundry } from "viem/chains";
import type { SignedPage } from "../src/chain.ts";

const built = JSON.parse(readFileSync(new URL("../../contracts/out/MemoryVault.sol/MemoryVault.json", import.meta.url), "utf8"));
export const abi = built.abi;

/** A local chain with the contract on it, and a writer that only pays gas. */
export async function localChain() {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const child = spawn("anvil", ["--port", String(port), "--silent"], { stdio: "ignore" });
  const node = `http://127.0.0.1:${port}`;
  const pub = createPublicClient({ chain: foundry, transport: http(node), pollingInterval: 20 });
  for (let i = 0; ; i++) {
    try { await pub.getChainId(); break; } catch (e) { if (i > 100) throw e; await new Promise((r) => setTimeout(r, 50)); }
  }
  const account = privateKeyToAccount(generatePrivateKey());
  await pub.request({ method: "anvil_setBalance" as never, params: [account.address, "0x56bc75e2d63100000"] as never });
  const wallet = createWalletClient({ account, chain: foundry, transport: http(node) });
  const deploy = await pub.waitForTransactionReceipt({ hash: await wallet.deployContract({ abi, bytecode: built.bytecode.object }) });
  const contract = deploy.contractAddress!;
  return {
    node, pub, contract, chain: { id: 31337, contract: contract as string, nodes: [node] },
    async write(p: SignedPage) {
      const { request } = await pub.simulateContract({ account, address: contract, abi, functionName: "writePage", args: [p.vault, BigInt(p.index), BigInt(p.deadline), p.box, p.v, p.r, p.s] });
      return pub.waitForTransactionReceipt({ hash: await wallet.writeContract(request as never) });
    },
    stop: () => child.kill(),
  };
}

/** A node that passes requests on and may lie in its answers. */
export async function lyingNode(real: string, lie: (method: string, params: any[], result: string) => string | Promise<string>) {
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    const q = JSON.parse(body);
    const a = await (await fetch(real, { method: "POST", headers: { "Content-Type": "application/json" }, body })).json();
    try { a.result = await lie(q.method, q.params, a.result); } catch (e) { return res.end((e as Error).message); } // thrown text is sent raw
    res.setHeader("Content-Type", "application/json").end(JSON.stringify(a));
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, stop: () => { server.closeAllConnections(); server.close(); } };
}
export type { Hex };
