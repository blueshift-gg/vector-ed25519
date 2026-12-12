//! The Ed25519 verifier for Vector accounts. See [`solana_vector_verifier`].
//!
//! The identity is the 32-byte public key. A signature is the 64-byte
//! `(R, s)`, over `"vector:" || message`. `Initialize` stores the key as
//! given. One that is not a point of large order in its one canonical
//! encoding never verifies: `brine-ed25519` refuses the eight points of
//! small order and any other encoding, and the runtime what is not a point.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_vector_verifier::{signed, Entry};

pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use solana_vector_ed25519_sdk::ID;
use solana_vector_ed25519_sdk::IDENTITY_LEN;

/// `Verify`, the program's one instruction: see [`solana_vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    solana_vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s message.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let key: &[u8; IDENTITY_LEN] = identity
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = entry
        .signature
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    brine_ed25519::verify_strict(&Address::from(*key), signature, &[&signed(entry.message)])
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
