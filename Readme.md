# Ed25519 for Vector

[![mainnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-ed25519/badges/mainnet.json)](https://github.com/blueshift-gg/vector-ed25519/actions/workflows/badges.yml)
[![devnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-ed25519/badges/devnet.json)](https://github.com/blueshift-gg/vector-ed25519/actions/workflows/badges.yml)
[![audit](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-ed25519/badges/audit.json)](https://github.com/blueshift-gg/vector-ed25519/actions/workflows/badges.yml)
[![formal verification](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-ed25519/badges/formal-verification.json)](https://github.com/blueshift-gg/vector-ed25519/actions/workflows/badges.yml)

A [Vector](https://github.com/blueshift-gg/vector) account controlled by an Ed25519 key: any Solana keypair, without it ever paying a fee or signing a Solana transaction.

> [!WARNING]
> In audit, and not deployed.

| | |
|---|---|
| Program ID | `ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG` |
| Identity | the 32-byte public key |
| Signature | 64 bytes, `(R, s)` |
| The key signs | `"vector:" \|\| message` |
| Compute units | 13.6K, with the `Advance` |

## Use it

```rust
use solana_vector_sdk::{execute, Options};

let mut signer = solana_vector_ed25519_sdk::signer(&public_key, |bytes| Ok(key.sign(bytes).to_bytes()));
let executed = execute(
    &mut [signer.at(nonce)],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

```ts
import { execute } from "@blueshift-gg/vector";
import { ed25519Signer } from "@blueshift-gg/vector/ed25519";

const signer = ed25519Signer(publicKey, (bytes) => wallet.signMessage(bytes));
const { instructions } = await execute({
  signers: [{ signer, nonce }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

The SDK hands your function exactly the bytes the key signs, and never sees the key.

`initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

The account stores the key as given, and `Verify` refuses a bad one every time: the eight points of small order ([`brine-ed25519`](https://github.com/zfedoran/brine-ed25519) checks), and bytes that are not a point (the runtime does). Such an account belongs to no one.

It refuses a next key: an Ed25519 account keeps its key.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-ed25519-sdk: its address, lengths and signer. The program takes its ID from here
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace

# The exact bytes that are deployed, in Docker.
solana-verify build --library-name vector_ed25519
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
