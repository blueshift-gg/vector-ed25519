//! Ed25519: what every verifier has to support, and the keys that are none.

use ed25519_dalek::{Signer, SigningKey, Verifier};
use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check},
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_vector_ed25519_sdk::{signer, ID as ED25519};
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_close_instruction,
    create_initialize_instruction, create_passthrough_instruction, create_withdraw_instruction,
    find_vector_pda, signed, AdvanceSigner, PassthroughSigner, ID as PROGRAM_ID,
};
use solana_vector_testing::{
    account_len, build_vector_account, expected_advanced_data, load_vector, process_transaction,
    refs, sign_advance_instructions, Key, NONCE,
};

/// Vector and this verifier, as built.
fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&ED25519, "../target/deploy/vector_ed25519");
    load_vector(&mut mollusk);
    mollusk
}

/// The identity of an Ed25519 key.
fn ed25519_pubkey(signing_key: &SigningKey) -> [u8; 32] {
    signing_key.verifying_key().to_bytes()
}

fn sign_message_ed25519(signing_key: &SigningKey, message: &[u8; 32]) -> [u8; 64] {
    signing_key.sign(&signed(message)).to_bytes()
}

/// A signed advance of an Ed25519 key's account: `[Verify, Advance]`.
fn sign_ed25519_advance(
    key: &SigningKey,
    nonce: &[u8; 32],
    pre: &[Instruction],
    post: &[Instruction],
    fee_payer: Option<&Address>,
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let identity = ed25519_pubkey(key);
    sign_advance_instructions(
        AdvanceSigner::new(&ED25519, &identity),
        nonce,
        |message| sign_message_ed25519(key, message),
        pre,
        post,
        fee_payer,
        valid_until,
    )
}
const SIGNER_PRIVKEY: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&SIGNER_PRIVKEY)
}

/// The scenarios every scheme shares, with [`signing_key`].
fn with_key(run: impl FnOnce(Key)) {
    let key = signing_key();
    run(Key {
        name: "ed25519",
        signer: signer(&ed25519_pubkey(&key), |bytes| {
            Ok(key.sign(bytes).to_bytes())
        }),
        mollusk,
    });
}

#[test]
fn initialize() {
    with_key(|key| key.initialize());
}

#[test]
fn advance_empty() {
    with_key(|key| key.advance_empty());
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    with_key(|key| key.round_trip_spl());
}

#[test]
fn revocation_orphans_presigned_advance() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);

    let rent_min = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let vector_account =
        build_vector_account(NONCE, &ED25519, &pubkey, rent_min + 5_000_000, &pubkey);
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(10_000_000_000, 0, &Address::default()),
    );

    // Pre-sign a normal advance at the outstanding nonce: a withdraw via
    // passthrough — the shape a custodian would hold in reserve.
    let withdraw_sub =
        create_withdraw_instruction(&find_vector_pda(&ED25519, &pubkey).0, &eoa, 3_000_000);
    let passthrough_ix = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &pubkey)],
        &[withdraw_sub],
    );
    let presigned_ixs = sign_ed25519_advance(
        &key,
        &NONCE,
        &[],
        std::slice::from_ref(&passthrough_ix),
        None,
        None,
    );

    // Kill-switch: an inert advance signed at the same nonce, broadcast as
    // a transaction of its `Verify` and the advance, and nothing else.
    let revocation_ixs = sign_ed25519_advance(&key, &NONCE, &[], &[], None, None);
    let next_nonce = advance_message(
        &[(AdvanceSigner::new(&ED25519, &pubkey), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let expected_vector_data = expected_advanced_data(next_nonce, &ED25519, &pubkey, &pubkey);

    let revocation: Vec<_> = revocation_ixs.iter().collect();
    let result = process_transaction(
        &mollusk,
        &revocation,
        &[(vector, vector_account), (eoa, eoa_account.clone())],
        &[
            Check::success(),
            Check::account(&vector).data(&expected_vector_data).build(),
        ],
    );
    let revoked_vector = result
        .resulting_accounts
        .iter()
        .find(|(address, _)| *address == vector)
        .expect("vector exists")
        .1
        .clone();

    // The original pre-signed advance — broadcast in its committed shape —
    // is orphaned: its message recomputes against the bumped nonce.
    process_transaction(
        &mollusk,
        &presigned_ixs
            .iter()
            .chain([&passthrough_ix])
            .collect::<Vec<_>>(),
        &[(vector, revoked_vector.clone()), (eoa, eoa_account)],
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );

    // Replaying the revocation fails the same way: it too was signed at
    // the consumed nonce.
    process_transaction(
        &mollusk,
        &revocation,
        &[(vector, revoked_vector)],
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );
}

#[test]
fn close_via_advance() {
    with_key(|key| key.close_via_advance());
}

#[test]
fn withdraw_via_advance() {
    with_key(|key| key.withdraw_via_advance());
}

/// A fee payer that is also an account of a signed instruction is a writable
/// signer there in the instructions sysvar, so the signature has to be made
/// for that fee payer.
#[test]
fn withdraw_to_the_fee_payer() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);
    let rent_min = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let payer = Address::new_unique();
    let accounts = [
        (payer, Account::new(10_000_000_000, 0, &Address::default())),
        (
            vector,
            build_vector_account(NONCE, &ED25519, &pubkey, rent_min + 5_000_000, &pubkey),
        ),
    ];

    let withdraw =
        create_withdraw_instruction(&find_vector_pda(&ED25519, &pubkey).0, &payer, 3_000_000);
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &pubkey)],
        &[withdraw],
    );
    let post = std::slice::from_ref(&passthrough);
    for (fee_payer, succeeds) in [(Some(&payer), true), (None, false)] {
        let mut transaction = sign_ed25519_advance(&key, &NONCE, &[], post, fee_payer, None);
        transaction.push(passthrough.clone());
        // The message the `Verify` names: an address with no account.
        let message = (transaction[0].accounts[1].pubkey, Account::default());
        let accounts = [&accounts[..], &[message]].concat();
        let result =
            mollusk.process_transaction_instructions(&transaction, &accounts, Some(&payer));
        assert_eq!(result.program_result.is_ok(), succeeds);
    }
}

/// Anyone can send lamports to the PDA before it exists. Short of rent, the
/// payer adds the difference; beyond it, the payer adds nothing. Either way
/// the account is created, and only once.
#[test]
fn initialize_a_funded_address() {
    let mollusk = mollusk();
    let pubkey = ed25519_pubkey(&signing_key());
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let (vector, _bump) = find_vector_pda(&ED25519, &pubkey);
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let init_ix = create_initialize_instruction(&payer, &ED25519, &pubkey);

    for at_address in [1, rent + 1] {
        let result = mollusk.process_and_validate_instruction(
            &init_ix,
            &[
                (payer, Account::new(1_000_000_000, 0, &system_program)),
                (vector, Account::new(at_address, 0, &system_program)),
                (system_program, system_program_account.clone()),
                (
                    ED25519,
                    mollusk_svm::program::create_program_account_loader_v3(&ED25519),
                ),
            ],
            &[
                Check::success(),
                Check::account(&vector)
                    .owner(&PROGRAM_ID)
                    .space(account_len(&pubkey))
                    .lamports(rent.max(at_address))
                    .build(),
            ],
        );
        println!(
            "ed25519 initialize, {at_address} lamports at the address: {} CUs",
            result.compute_units_consumed
        );

        let again = mollusk.process_instruction(&init_ix, &result.resulting_accounts);
        assert_eq!(
            again.program_result,
            mollusk_svm::result::ProgramResult::Success
        );
        assert_eq!(again.resulting_accounts, result.resulting_accounts);
    }
}

/// Run an advance of the account that stores `stored` as its key, with
/// `signature` over the message of an empty transaction, and expect `error`.
fn refused(stored: &[u8; 32], signature: &[u8; 64], error: ProgramError) {
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&ED25519, stored);
    let account = build_vector_account(NONCE, &ED25519, stored, 10_000_000, stored);
    let message = advance_message(
        &[(AdvanceSigner::new(&ED25519, stored), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let ixs = create_advance_instructions(
        &message,
        &[(AdvanceSigner::new(&ED25519, stored), signature)],
        None,
    );
    process_transaction(
        &mollusk,
        &ixs.iter().collect::<Vec<_>>(),
        &[(vector, account)],
        &[Check::err(error)],
    );
}

/// `Initialize` stores a key as given, so the verifier is what refuses a
/// key of small order: for one, `R = identity, s = 0` satisfies the
/// verification equation whatever the message, so anyone could sign.
#[test]
fn a_small_order_key_never_verifies() {
    // The identity point as `R`, and `s = 0`.
    let mut forgery = [0u8; 64];
    forgery[0] = 1;

    let mut order_two = [0xff; 32];
    order_two[0] = 0xec;
    order_two[31] = 0x7f;
    let mut order_four = [0u8; 32];
    order_four[31] = 0x80;
    let mut identity = [0u8; 32];
    identity[0] = 1;
    // Second encodings of small-order points: `y = p` (0) and `y = p + 1`
    // (1), under both signs.
    let mut y_is_p = [0xff; 32];
    y_is_p[0] = 0xed;
    y_is_p[31] = 0x7f;
    let mut y_is_p_plus_one = y_is_p;
    y_is_p_plus_one[0] = 0xee;
    let negative = |mut key: [u8; 32]| {
        key[31] |= 0x80;
        key
    };

    for key in [
        identity,
        order_two,
        [0; 32],
        order_four,
        y_is_p,
        negative(y_is_p),
        y_is_p_plus_one,
        negative(y_is_p_plus_one),
    ] {
        refused(&key, &forgery, ProgramError::MissingRequiredSignature);
        // Nor does a real key's signature pass for it.
        let message = advance_message(
            &[(AdvanceSigner::new(&ED25519, &key), NONCE)],
            &[],
            &[],
            None,
            None,
        );
        let signature = signing_key().sign(&signed(&message)).to_bytes();
        refused(&key, &signature, ProgramError::MissingRequiredSignature);
    }
}

/// A stored key that is no point of the curve never verifies.
#[test]
fn a_key_that_is_not_a_point_never_verifies() {
    let key = (2u8..)
        .map(|y| {
            let mut key = [0u8; 32];
            key[0] = y;
            key
        })
        .find(|key| !solana_address::bytes_are_curve_point(key))
        .unwrap();
    let message = advance_message(
        &[(AdvanceSigner::new(&ED25519, &key), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let signature = signing_key().sign(&signed(&message)).to_bytes();
    refused(&key, &signature, ProgramError::MissingRequiredSignature);
    refused(&key, &[0; 64], ProgramError::MissingRequiredSignature);
}

/// An Ed25519 key never changes. A `Verify` that carries a next key, validly
/// signed, is refused by the verifier.
#[test]
fn a_next_key_is_refused() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);
    let next_key = ed25519_pubkey(&SigningKey::from_bytes(&[7; 32]));
    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let account = build_vector_account(NONCE, &ED25519, &pubkey, 10_000_000, &pubkey);
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&ED25519, &pubkey)
            },
            NONCE,
        )],
        &[],
        &[],
        None,
        None,
    );
    let signature = key.sign(&signed(&message)).to_bytes();
    let ixs = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&ED25519, &pubkey)
            },
            &signature,
        )],
        None,
    );
    process_transaction(
        &mollusk,
        &ixs.iter().collect::<Vec<_>>(),
        &[(vector, account)],
        &[Check::err(ProgramError::InvalidInstructionData)],
    );
}

/// A closed account can be opened again at its address, by anyone, and its
/// key owns it again. Its nonce starts afresh from the latest slot hash, so
/// an advance signed for the closed account does not land on the new one;
/// one signed for the new nonce does.
#[test]
fn a_reopened_account_takes_no_advance_signed_before_it_closed() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let (payer, receiver) = (Address::new_unique(), Address::new_unique());
    let accounts = [
        (
            vector,
            build_vector_account(NONCE, &ED25519, &pubkey, rent, &pubkey),
        ),
        (receiver, Account::new(1_000_000_000, 0, &system_program)),
        (payer, Account::new(1_000_000_000, 0, &system_program)),
        (system_program, system_program_account),
        (
            ED25519,
            mollusk_svm::program::create_program_account_loader_v3(&ED25519),
        ),
    ];

    // Two advances signed at one nonce: one closes the account, one is kept.
    let close = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &pubkey)],
        &[create_close_instruction(
            &find_vector_pda(&ED25519, &pubkey).0,
            &receiver,
        )],
    );
    let mut closing =
        sign_ed25519_advance(&key, &NONCE, &[], std::slice::from_ref(&close), None, None);
    closing.push(close);
    let kept = sign_ed25519_advance(&key, &NONCE, &[], &[], None, None);

    let closed = process_transaction(&mollusk, &refs(&closing), &accounts, &[Check::success()]);
    let reopened = mollusk.process_and_validate_instruction(
        &create_initialize_instruction(&payer, &ED25519, &pubkey),
        &closed.resulting_accounts,
        &[Check::success()],
    );
    let (_, account) = reopened
        .resulting_accounts
        .iter()
        .find(|(address, _)| *address == vector)
        .unwrap();
    let nonce: [u8; 32] = account.data[..32].try_into().unwrap();
    assert_ne!(nonce, NONCE);

    let replayed = process_transaction(&mollusk, &refs(&kept), &reopened.resulting_accounts, &[]);
    assert!(replayed.program_result.is_err());
    let fresh = sign_ed25519_advance(&key, &nonce, &[], &[], None, None);
    let advanced = process_transaction(&mollusk, &refs(&fresh), &reopened.resulting_accounts, &[]);
    assert!(advanced.program_result.is_ok());
}

/// The eight points of order dividing 8, in their canonical encodings.
const SMALL_ORDER: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

fn unhex(hex: &str) -> [u8; 32] {
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

/// A point of small order cannot sign, or lets anyone sign: neither is a key.
/// Nor is a second encoding of a point, y at least p, nor bytes that are no
/// point. `Initialize` stores a key as given, so the Ed25519 verifier
/// refuses each of them when it signs, even with a signature that a
/// verifier without the check accepts.
#[test]
fn verify_refuses_small_order_non_canonical_and_off_curve_keys() {
    let mollusk = mollusk();

    // y = p, p + 1 and p + 2: second encodings of the points with y = 0, 1
    // and 2, with either sign bit.
    let mut weak: Vec<[u8; 32]> = Vec::new();
    for (low, high) in [(0xedu8, 0x7fu8), (0xee, 0x7f), (0xef, 0x7f)] {
        for sign in [0u8, 0x80] {
            let mut key = [0xff; 32];
            key[0] = low;
            key[31] = high | sign;
            weak.push(key);
        }
    }
    // The eight canonical ones. Dalek calls each one weak: these are the
    // torsion points.
    for hex in SMALL_ORDER {
        let key = unhex(hex);
        assert!(
            ed25519_dalek::VerifyingKey::from_bytes(&key)
                .unwrap()
                .is_weak(),
            "{hex}"
        );
        weak.push(key);
    }
    // Bytes that are not a point of the curve.
    let off_curve = (2u8..)
        .map(|byte| [byte; 32])
        .find(|key| ed25519_dalek::VerifyingKey::from_bytes(key).is_err())
        .unwrap();
    weak.push(off_curve);

    let mut forged = 0;
    for key in weak {
        let (vector, _) = find_vector_pda(&ED25519, &key);
        let accounts = [(
            vector,
            build_vector_account(NONCE, &ED25519, &key, 10_000_000_000, &key),
        )];
        let message = advance_message(
            &[(AdvanceSigner::new(&ED25519, &key), NONCE)],
            &[],
            &[],
            None,
            None,
        );
        // No one holds a secret for these keys, and no one needs one: with
        // `s = 0` and `R` a small-order point, the equation a verifier
        // checks holds for about one `R` in eight. Dalek's `verify` is such
        // a verifier, and finds the signature that it accepts.
        let signature = SMALL_ORDER
            .iter()
            .map(|r| [unhex(r), [0; 32]].concat())
            .find(|signature| {
                let signature = ed25519_dalek::Signature::from_slice(signature).unwrap();
                ed25519_dalek::VerifyingKey::from_bytes(&key)
                    .is_ok_and(|key| key.verify(&signed(&message), &signature).is_ok())
            });
        forged += signature.is_some() as usize;
        let signature = signature.unwrap_or(vec![0; 64]);
        let transaction = create_advance_instructions(
            &message,
            &[(AdvanceSigner::new(&ED25519, &key), &signature)],
            None,
        );
        let result = process_transaction(
            &mollusk,
            &transaction.iter().collect::<Vec<_>>(),
            &accounts,
            &[],
        );
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature),
            "{key:02x?}"
        );
        assert_eq!(result.resulting_accounts, accounts, "{key:02x?}");
    }
    // The check is what refuses them: without it, these land.
    assert!(forged > 0, "no forgery to refuse");
    println!("ed25519: {forged} forged signatures for weak keys refused");
}
