# Ed25519 for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by an Ed25519 key: any Solana keypair, without it ever paying a fee or signing a Solana transaction.

> [!WARNING]
> In audit, and not deployed.

| | |
|---|---|
| Program ID | `ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG` |
| Identity | the 32-byte public key |
| Signature | 64 bytes, `(R, s)` |
| The key signs | `"vector:" \|\| message` |
| Compute units | 5.1K, with the `Advance` |

## Use it

```rust
use vector_ed25519::Ed25519;
use vector_signer::{execute, Account, Options};

let account = Account::new(Ed25519::new(public_key));
let executed = execute(
    &mut [account.at(nonce, ()).sign_with(|message| Ok(key.sign(message).to_bytes().to_vec()))],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

```ts
import { execute, vector } from "@blueshift-gg/vector";
import { ed25519 } from "@blueshift-gg/vector-ed25519";

const account = vector(ed25519(publicKey));
const { instructions } = await execute({
  signers: [{ ...account.at(nonce), sign: (message) => wallet.signMessage(message) }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

The SDK hands your function exactly the bytes the key signs, and never sees the key.

`account.initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

The account stores the key as given, and `Verify` refuses a bad one every time: the eight points of small order and second encodings of a point ([`brine-ed25519`](https://github.com/zfedoran/brine-ed25519) checks), and bytes that are not a point (the runtime does). Such an account belongs to no one.

It has no account of its own, so it refuses a `Verify` with any account after the digest.

## This repository

```text
program/    the verifier: one `verify` function on vector-interface
sdk/        vector-ed25519: its address, lengths and key. The program takes its ID from here
sdk/ts/     @blueshift-gg/vector-ed25519: the same key in TypeScript, checked against the Rust one by fixtures/sdk.json
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
