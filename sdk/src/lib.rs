//! The SDK of the Ed25519 verifier for Vector accounts.
//!
//! The identity is the 32-byte public key. A signature is the 64-byte
//! `(R, s)`, over `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;
#[cfg(feature = "client")]
use solana_address::Address;

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-ed25519");
declare_id!("ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG");

/// Length of the identity: the public key.
pub const IDENTITY_LEN: usize = 32;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 64;

/// An Ed25519 public key, for everything in `vector-signer`. Its private key
/// signs the message as any Ed25519 key or wallet does.
#[cfg(feature = "client")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519 {
    public_key: [u8; IDENTITY_LEN],
}

#[cfg(feature = "client")]
impl Ed25519 {
    /// The key of `public_key`.
    pub fn new(public_key: [u8; IDENTITY_LEN]) -> Self {
        Self { public_key }
    }
}

#[cfg(feature = "client")]
impl vector_signer::Key for Ed25519 {
    type Update = ();

    fn verifier(&self) -> Address {
        ID
    }

    fn identity(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    fn update(&self, _: &()) -> Result<Vec<u8>, vector_signer::SignError> {
        Ok(Vec::new())
    }

    fn signature_len(&self) -> usize {
        SIGNATURE_LEN
    }
}

/// `Verify`, the program's one instruction, as the IDL has it:
/// `vector_signer::execute` builds it. Check that the account's key signed
/// `digest`. Vector's `Advance`, later in the transaction, checks that the
/// digest is that transaction. The data is the signature alone: the key never
/// changes, so the account's `state_len` is 0 and it has no state.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(name = "vector", docs = "The vector account, which stores the key")),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there",
        display(skip = always)
    )),
    codama(display(
        intent = "Verify Ed25519 signature",
        interpolated_intent = "Verify Ed25519 signature by vector ${accounts.vector}"
    ))
)]
struct Verify {
    signature: [u8; 64],
}
const _: () = assert!(size_of::<Verify>() == SIGNATURE_LEN);
