//! The Ed25519 verifier for Vector accounts: its address and its lengths.
//!
//! The identity is the 32-byte public key. A signature is the 64-byte
//! `(R, s)`, over `"vector:" || message`.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;
#[cfg(feature = "client")]
use solana_vector_sdk::{signed, SignError, VectorSigner};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-ed25519");
declare_id!("ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG");

/// Length of the identity: the public key.
pub const IDENTITY_LEN: usize = 32;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 64;

/// The signer of a public key, for everything in `solana-vector-sdk`. `sign`
/// signs the bytes it is given, as any Ed25519 key or wallet does.
#[cfg(feature = "client")]
pub fn signer<'a>(
    public_key: &[u8; IDENTITY_LEN],
    mut sign: impl FnMut(&[u8]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(ID, public_key, move |message| {
        Ok(sign(&signed(message))?.to_vec())
    })
}

/// The instruction, as the IDL has it: `solana_vector_sdk::execute` builds it.
#[allow(dead_code)]
#[cfg_attr(feature = "idl", derive(codama::CodamaInstructions))]
#[repr(u8)]
enum Instruction {
    /// Check that the account's key signed `message`. Vector's `Advance`, later
    /// in the transaction, checks that the message is that transaction.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "vector", docs = "The vector account, which stores the key")),
        codama(account(
            name = "message",
            docs = "The message, as an address: no account is there"
        ))
    )]
    Verify { signature: [u8; 64] } = 0,
}
const _: () = assert!(size_of::<Instruction>() == 1 + SIGNATURE_LEN);
