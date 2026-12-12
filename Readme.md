# Ed25519 for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by an Ed25519 key: any Solana keypair, without it ever paying a fee or signing a Solana transaction.

> [!WARNING]
> In audit, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `7x4nUXXKCHCfg6zCM2eHXcBYFVs7kJWkWqVX5EAR3sNf` |
| Identity | the 32-byte public key |
| Signature | 64 bytes, `(R, s)` |
| The key signs | `"vector:" \|\| message` |
| Compute units | 13.6K, with the `Advance` |

## Use it

```rust
use solana_vector_ed25519_sdk::ID as ED25519;

let advance = sign_advance_instructions(
    AdvanceSigner::new(&ED25519, &public_key),
    &nonce,
    |message| key.sign(&signed(message)).to_bytes(),
    &[],
    &[passthrough],
    None,
    None,
);
```

```ts
import { ED25519, signMessageEd25519 } from "@blueshift-gg/vector/ed25519";

const advance = signAdvanceInstructions(
  { verifier: ED25519, identity: publicKey, nonce },
  (message) => signMessageEd25519(key, message),
  [],
  [passthrough]
);
```

`passthrough` is what the account does. Creating an account, and everything else that is the same for every verifier, is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

The account stores the key as given, and `Verify` refuses a bad one every time: the eight points of small order ([`brine-ed25519`](https://github.com/zfedoran/brine-ed25519) checks), and bytes that are not a point (the runtime does). Such an account belongs to no one.

It refuses a next key: an Ed25519 account keeps its key.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-ed25519-sdk: its address and lengths, which the program uses too
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
