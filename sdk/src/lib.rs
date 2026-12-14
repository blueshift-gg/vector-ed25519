//! The SDK of the Ed25519 verifier for Vector accounts.
//!
//! The identity is the 32-byte public key. A signature is the 64-byte
//! `(R, s)`, over `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;
#[cfg(feature = "client")]
use vector_signer::{signed, SignError, VectorSigner};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-ed25519");
declare_id!("ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG");

/// Length of the identity: the public key.
pub const IDENTITY_LEN: usize = 32;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 64;

/// The signer of a public key, for everything in `vector-signer`. `sign`
/// signs the bytes it is given, as any Ed25519 key or wallet does.
#[cfg(feature = "client")]
pub fn signer<'a>(
    public_key: &[u8; IDENTITY_LEN],
    mut sign: impl FnMut(&[u8]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(ID, public_key, SIGNATURE_LEN, move |digest| {
        Ok(sign(&signed(digest))?.to_vec())
    })
}

/// `Verify`, the program's one instruction, as the IDL has it:
/// `vector_signer::execute` builds it. Check that the account's key signed
/// `digest`. Vector's `Advance`, later in the transaction, checks that the
/// digest is that transaction. The data is the signature alone.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(name = "vector", docs = "The vector account, which stores the key")),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there"
    )),
    codama(account(name = "next", docs = "The vector account again: the key stays"))
)]
struct Verify {
    signature: [u8; 64],
}
const _: () = assert!(size_of::<Verify>() == SIGNATURE_LEN);
