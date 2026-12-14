//! The Ed25519 verifier for Vector accounts. See [`vector_interface`].
//!
//! The identity is the 32-byte public key. A signature is the 64-byte
//! `(R, s)`, over `"vector:" || digest`. `Initialize` stores the key as
//! given. One that is not a point of large order in its one canonical
//! encoding never verifies: `brine-ed25519` refuses the eight points of
//! small order and any other encoding, and the runtime what is not a point.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use vector_interface::{signed, Entry};

pinocchio::program_entrypoint_with_r2!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use vector_ed25519::ID;
use vector_ed25519::IDENTITY_LEN;

/// `Verify`, the program's one instruction: see [`vector_interface::verify`].
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_interface::verify(program_id, accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s digest.
pub fn verify(identity: &[u8], entry: Entry) -> ProgramResult {
    // A key that stays names no next identity, and this verifier no account
    // of its own.
    if entry.next.is_some() || !entry.accounts.is_empty() {
        return Err(ProgramError::InvalidArgument);
    }
    let key: &[u8; IDENTITY_LEN] = identity
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = entry
        .signature
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    brine_ed25519::verify_strict(&Address::from(*key), signature, &[&signed(entry.digest)])
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
