# Aroswen memory vault

Locks a day of memories in the browser, writes the whole locked page to a contract on Robinhood Chain, and opens it again with only a backup code.

This is the part of [Aroswen](https://aroswen.com) you should not have to trust us on: the contract, the key and page format, and the recovery tool.

## Status

- An early contract is on Robinhood Chain (chain ID 4663) at [`0xa2e52714c5cae27dc181a01cc0b6c45416efe9d8`](https://robinhoodchain.blockscout.com/address/0xa2e52714c5cae27dc181a01cc0b6c45416efe9d8). It holds our sample, three pages about a made-up person.
- **It is a memory contract, not a token.** Please don't send anything to it. The $AROSWEN token is a separate contract, `0x539F603a2f979Fa4E5a57f2eF7a8bA5e5c83B565`, and nothing in this repository depends on it.
- **Nobody outside our team has reviewed this code yet.** The contract may be replaced before real people store anything in it.
- The Aroswen app does not write to the chain yet. That opens after an outside review.

## Open the sample yourself

You need [Node.js](https://nodejs.org) 24 or newer.

```
cd vault
npm ci --ignore-scripts
node src/recall.ts
```

Paste this backup code when it asks. It is public on purpose:

```
AROS-R75C-Y4NS-13FT-F0EN-PTP9-CAWQ-NXYK-2M0D-Z4SR-T9KN-497P-6165-33D5-SAY9
```

The tool asks two public nodes run by different operators. It never talks to a server of ours. Anyone can use this code to add pages to the sample vault, so you may see more than our three.

## How it works

1. The browser makes one random 32 byte master key. The page key, the signing key and the vault address all come from it.
2. The backup code is that master key plus a checksum. It starts with `AROS` and is not a wallet seed phrase.
3. A page is locked with XChaCha20-Poly1305 and tied to its chain, contract, vault and position.
4. The vault key signs the page. Anyone can send the transaction and pay the gas, and nobody else can add to the vault.
5. The contract stores the page as the code of a new, empty contract. It has no owner, no upgrade, no pause and no delete.

The exact bytes are in [docs/FORMAT.md](docs/FORMAT.md), so you can write your own reader.

## What is in here

| Path | What it is |
|---|---|
| `contracts/src/MemoryVault.sol` | the contract |
| `vault/src/keys.ts` | master key, derived keys, backup code |
| `vault/src/page.ts` | locking and opening a page |
| `vault/src/chain.ts` | reading from nodes that may lie, and signing pages |
| `vault/src/recall.ts` | the recovery tool |
| `vault/src/device.ts` | keeping the key in a browser |
| `vault/src/secrets.ts` | stops seed phrases and passwords before they are saved |

## Check the contract against this code

With [Foundry](https://getfoundry.sh) installed:

```
git clone --depth 1 --branch v1.18.0 https://github.com/foundry-rs/forge-std contracts/lib/forge-std
cd contracts
[ "$(forge inspect MemoryVault deployedBytecode)" = "$(cast code 0xa2e52714c5cae27dc181a01cc0b6c45416efe9d8 --rpc-url https://rpc.mainnet.chain.robinhood.com)" ] && echo same || echo different
```

The source is also on [Sourcify](https://repo.sourcify.dev/4663/0xa2e52714c5cae27dc181a01cc0b6c45416efe9d8) as an exact match.

## Run the tests

After the `git clone` above:

```
cd contracts && forge build && forge test
cd ../vault && npm ci --ignore-scripts && npm run check && npm test
```

The vault tests start a private chain with `anvil`, which comes with Foundry.

## Known limits

- **Lose the browser key and the backup code, and nobody can open the pages.** We can't reset either.
- **A page can't be deleted.** Destroying the key and the code is what makes it unreadable.
- Anyone can see how many pages a vault has, when they were written and roughly how big they are.
- A node you ask sees your internet address next to the vault address.
- One lying node can hide pages. That is why the tool asks two.
- A stolen browser key opens everything. Code injected into the app could take it.
- The secret filter is best effort. It can miss a seed phrase split over several messages, or phrases in languages other than English.
- The encryption covers what is stored. While a model answers in the app, the message passes through our server and the model's host.

## Found a problem?

Please read [SECURITY.md](SECURITY.md). For anything else, open an issue.

## License

[MIT](LICENSE). Aroswen is not affiliated with or endorsed by Robinhood.
