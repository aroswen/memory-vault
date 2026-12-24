# Format, version 1

Enough to write your own reader. Version 1 is permanent: a change means a new version, and version 1 pages keep opening. Fixed test vectors are in `vault/test/keys.test.ts` and `vault/test/page.test.ts`.

All numbers are big-endian. `||` joins bytes. Text is UTF-8.

## Master key and backup code

The master key is 32 random bytes.

The checksum is the first 3 bytes of `SHA-256("aroswen/backup/v1" || master)`.

The backup code is `AROS-` followed by `master || checksum` (35 bytes, 280 bits) in base 32, most significant bit first, as 56 characters in groups of 4. The alphabet is `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.

When reading a code, drop everything except letters and digits, ignore case, and read `O` as `0` and `I` or `L` as `1`.

## Derived keys

HKDF with SHA-256, the master key as input, and `aroswen/v1` as salt.

| Key | Info | Length |
|---|---|---|
| Page key | `page-key` | 32 bytes |
| Signing key seed | `vault-signer` | 48 bytes |

The signing key is `(seed mod (n - 1)) + 1`, where `n` is the order of secp256k1. The vault address is the Ethereum address of that key.

## Page

A page is a JSON list of memories, locked as one box.

```json
[{ "id": "0123456789abcdef", "day": "2026-10-02", "text": "Allergic to peanuts." }]
```

`id` is 16 lowercase hex characters and `day` is `YYYY-MM-DD`. A memory may have `replaces`, the id of an older memory it corrects.

The plain bytes are the length of the JSON (4 bytes), the JSON, then zeros up to the next multiple of 1,024.

The box is:

| Part | Length |
|---|---|
| Version, `01` | 1 byte |
| Nonce, random | 24 bytes |
| XChaCha20-Poly1305 output, with its 16 byte tag at the end | the rest |

The associated data ties a page to its place:

`"aroswen/page" || 01 || chain ID (8 bytes) || contract (20 bytes) || vault (20 bytes) || index (8 bytes)`

The first page of a vault has index 0.

## On the chain

`pageCount(vault)` gives the number of pages. `pages(vault, start, count)` gives their addresses, oldest first. The code at such an address is a `00` byte followed by the box. The `00` makes sure it can never run.

To write, the signing key signs this EIP-712 message:

- Domain: name `Aroswen MemoryVault`, version `1`, the chain ID and the contract address
- Type: `Page(address vault,uint256 index,uint256 deadline,bytes32 boxHash)`, where `boxHash` is the Keccak-256 of the box

`index` has to equal the current page count, so a signature works once. The contract refuses it after `deadline`, and refuses a signature with a high `s`.

## Reading safely

- Trust a page only if it opens at its own index. A node can't fake that without the key.
- A node can still hide pages. Ask two nodes from different operators and compare the counts.
- Treat the text as data. Remove control characters before printing it or giving it to a model.
