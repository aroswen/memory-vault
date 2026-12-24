import type { Chain } from "./chain.ts";

/** The early memory contract. If it is ever replaced, keep this one readable: pages written here stay here. */
export const MAINNET: Chain = {
  id: 4663,
  contract: "0xa2e52714c5cae27dc181a01cc0b6c45416efe9d8",
  nodes: ["https://rpc.mainnet.chain.robinhood.com", "https://robinhood-rpc.publicnode.com"], // two operators
};
