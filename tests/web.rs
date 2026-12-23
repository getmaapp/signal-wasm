#![cfg(target_arch = "wasm32")]
#![allow(clippy::expect_used, clippy::panic, clippy::unused_async)]

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::montgomery::MontgomeryPoint;
use signal_wasm::{
    WasmCiphertext, WasmCiphertextMessageType, WasmDecryptResult, WasmGroupMasterKey,
    WasmIdentityKeyPair, WasmInMemIdentityKeyStore, WasmInMemKyberPreKeyStore,
    WasmInMemPreKeyStore, WasmInMemSenderKeyStore, WasmInMemSessionStore,
    WasmInMemSignedPreKeyStore, WasmKyberPreKey, WasmPreKey, WasmPrivateKey, WasmProtocolAddress,
    WasmPublicKey, WasmSignedPreKey, create_sender_key_distribution, decrypt_group_message,
    decrypt_message, encrypt_group_message, encrypt_message, generate_kyber_pre_key,
    generate_pre_keys, generate_random_bytes, generate_registration_id, generate_safety_number,
    generate_signed_pre_key, generate_uuid, message_type_pre_key, message_type_sender_key,
    message_type_signal, process_pre_key_bundle, process_sender_key_distribution,
    ratchet_key_of_ciphertext, sign_with_identity_key, uuid_from_string, uuid_to_string,
    verify_identity_signature, verify_safety_number, verify_scannable_fingerprint,
};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

const ALICE_UUID: &str = "00000000-0000-0000-0000-00000000000A";
const BOB_UUID: &str = "00000000-0000-0000-0000-00000000000B";

fn create_test_identity() -> (WasmIdentityKeyPair, u32) {
    let private_key = WasmPrivateKey::generate();
    let public_key = private_key
        .public_key()
        .expect("public key derivation must succeed");
    let identity_key_pair = WasmIdentityKeyPair::new(&public_key, &private_key);
    (identity_key_pair, generate_registration_id())
}

fn address(name: &str) -> WasmProtocolAddress {
    WasmProtocolAddress::new(name.to_string(), 1).expect("device ID 1 must be valid")
}

fn mint_distribution_id() -> String {
    uuid_to_string(&generate_uuid()).expect("generated UUID must be serialisable")
}

fn js_error_code(err: &JsValue) -> String {
    js_sys::Reflect::get(err, &JsValue::from_str("code"))
        .ok()
        .and_then(|value| value.as_string())
        .unwrap_or_default()
}

fn js_error_message(err: &JsValue) -> String {
    js_sys::Reflect::get(err, &JsValue::from_str("message"))
        .ok()
        .and_then(|value| value.as_string())
        .unwrap_or_default()
}

struct PreKeyFixture {
    alice_identity: WasmIdentityKeyPair,
    alice_reg_id: u32,
    alice_address: WasmProtocolAddress,
    bob_address: WasmProtocolAddress,
    alice_session_store: WasmInMemSessionStore,
    alice_identity_store: WasmInMemIdentityKeyStore,
    bob_identity: WasmIdentityKeyPair,
    bob_reg_id: u32,
    bob_session_store: WasmInMemSessionStore,
    bob_identity_store: WasmInMemIdentityKeyStore,
    bob_prekey_store: WasmInMemPreKeyStore,
    bob_signed_prekey_store: WasmInMemSignedPreKeyStore,
    bob_kyber_prekey_store: WasmInMemKyberPreKeyStore,
}

async fn establish_prekey_session(with_one_time_ec: bool) -> PreKeyFixture {
    let (alice_identity, alice_reg_id) = create_test_identity();
    let alice_session_store = WasmInMemSessionStore::new();
    let alice_identity_store = WasmInMemIdentityKeyStore::new(&alice_identity, alice_reg_id);
    let alice_address = address(ALICE_UUID);

    let (bob_identity, bob_reg_id) = create_test_identity();
    let bob_session_store = WasmInMemSessionStore::new();
    let bob_identity_store = WasmInMemIdentityKeyStore::new(&bob_identity, bob_reg_id);
    let mut bob_prekey_store = WasmInMemPreKeyStore::new();
    let mut bob_signed_prekey_store = WasmInMemSignedPreKeyStore::new();
    let mut bob_kyber_prekey_store = WasmInMemKyberPreKeyStore::new();
    let bob_address = address(BOB_UUID);

    let signed_pre_key = generate_signed_pre_key(1, &bob_identity, &mut bob_signed_prekey_store)
        .await
        .expect("signed pre-key generation must succeed");
    let kyber_pre_key = generate_kyber_pre_key(1, &bob_identity, &mut bob_kyber_prekey_store)
        .await
        .expect("Kyber pre-key generation must succeed");

    let (prekey_id, prekey) = if with_one_time_ec {
        let keys = generate_pre_keys(1, 1, &mut bob_prekey_store)
            .await
            .expect("one-time pre-key generation must succeed");
        (Some(keys[0].id()), Some(keys[0].public_key()))
    } else {
        (None, None)
    };

    let bob_identity_pk = WasmPublicKey::deserialize(&bob_identity.public_key().serialize())
        .expect("identity public key must round-trip");

    let mut fixture = PreKeyFixture {
        alice_identity,
        alice_reg_id,
        alice_address,
        bob_address,
        alice_session_store,
        alice_identity_store,
        bob_identity,
        bob_reg_id,
        bob_session_store,
        bob_identity_store,
        bob_prekey_store,
        bob_signed_prekey_store,
        bob_kyber_prekey_store,
    };

    process_pre_key_bundle(
        &fixture.bob_address,
        &fixture.alice_address,
        fixture.bob_reg_id,
        &bob_identity_pk,
        signed_pre_key.id(),
        &WasmPublicKey::deserialize(&signed_pre_key.public_key())
            .expect("signed key must deserialise"),
        &signed_pre_key.signature(),
        prekey_id,
        prekey,
        kyber_pre_key.id(),
        &kyber_pre_key.public_key(),
        &kyber_pre_key.signature(),
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await
    .expect("Alice must process Bob's bundle");

    fixture
}

async fn alice_first_message(fixture: &mut PreKeyFixture, body: &[u8]) -> WasmCiphertext {
    let ciphertext = encrypt_message(
        body,
        &fixture.bob_address,
        &fixture.alice_address,
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await
    .expect("Alice's first message must encrypt");
    assert_eq!(
        ciphertext.message_type(),
        WasmCiphertextMessageType::PreKeySignalMessage,
        "first message must be pre-key"
    );
    ciphertext
}

async fn bob_decrypts(
    fixture: &mut PreKeyFixture,
    ciphertext: &WasmCiphertext,
) -> Result<WasmDecryptResult, JsValue> {
    decrypt_message(
        &ciphertext.body(),
        ciphertext.message_type(),
        &fixture.alice_address,
        &fixture.bob_address,
        &mut fixture.bob_session_store,
        &mut fixture.bob_identity_store,
        &mut fixture.bob_prekey_store,
        &fixture.bob_signed_prekey_store,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await
}

async fn bob_encrypts(fixture: &mut PreKeyFixture, body: &[u8]) -> WasmCiphertext {
    encrypt_message(
        body,
        &fixture.alice_address,
        &fixture.bob_address,
        &mut fixture.bob_session_store,
        &mut fixture.bob_identity_store,
    )
    .await
    .expect("Bob's reply must encrypt")
}

async fn alice_decrypts(
    fixture: &mut PreKeyFixture,
    ciphertext: &WasmCiphertext,
) -> Result<WasmDecryptResult, JsValue> {
    decrypt_message(
        &ciphertext.body(),
        ciphertext.message_type(),
        &fixture.bob_address,
        &fixture.alice_address,
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
        &mut WasmInMemPreKeyStore::new(),
        &WasmInMemSignedPreKeyStore::new(),
        &mut WasmInMemKyberPreKeyStore::new(),
    )
    .await
}

async fn regenerate_bob_bundle(
    fixture: &mut PreKeyFixture,
    key_id: u32,
    with_one_time_ec: bool,
) -> (Option<WasmPreKey>, WasmSignedPreKey, WasmKyberPreKey) {
    let prekey = if with_one_time_ec {
        let keys = generate_pre_keys(key_id, 1, &mut fixture.bob_prekey_store)
            .await
            .expect("replacement one-time pre-key must generate");
        keys.into_iter().next()
    } else {
        None
    };
    let signed = generate_signed_pre_key(
        key_id,
        &fixture.bob_identity,
        &mut fixture.bob_signed_prekey_store,
    )
    .await
    .expect("replacement signed pre-key must generate");
    let kyber = generate_kyber_pre_key(
        key_id,
        &fixture.bob_identity,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await
    .expect("replacement Kyber pre-key must generate");
    (prekey, signed, kyber)
}

async fn alice_reprocesses_bob_bundle(
    fixture: &mut PreKeyFixture,
    registration_id: u32,
    prekey: Option<&WasmPreKey>,
    signed: &WasmSignedPreKey,
    kyber: &WasmKyberPreKey,
) {
    let identity_key = WasmPublicKey::deserialize(&fixture.bob_identity.public_key().serialize())
        .expect("Bob's identity key must deserialise");
    let signed_key = WasmPublicKey::deserialize(&signed.public_key())
        .expect("Bob's signed pre-key must deserialise");
    process_pre_key_bundle(
        &fixture.bob_address,
        &fixture.alice_address,
        registration_id,
        &identity_key,
        signed.id(),
        &signed_key,
        &signed.signature(),
        prekey.map(WasmPreKey::id),
        prekey.map(WasmPreKey::public_key),
        kyber.id(),
        &kyber.public_key(),
        &kyber.signature(),
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await
    .expect("Alice must process the replacement bundle");
}

struct GroupFixture {
    alice_address: WasmProtocolAddress,
    distribution_id: String,
    distribution: Vec<u8>,
    alice_store: WasmInMemSenderKeyStore,
    bob_store: WasmInMemSenderKeyStore,
}

async fn establish_group() -> GroupFixture {
    let alice_address = address(ALICE_UUID);
    let distribution_id = mint_distribution_id();
    let mut alice_store = WasmInMemSenderKeyStore::new();
    let mut bob_store = WasmInMemSenderKeyStore::new();
    let distribution =
        create_sender_key_distribution(&alice_address, &distribution_id, &mut alice_store)
            .await
            .expect("sender-key distribution must be created");
    process_sender_key_distribution(&alice_address, &distribution, &mut bob_store)
        .await
        .expect("Bob must process the sender-key distribution");
    GroupFixture {
        alice_address,
        distribution_id,
        distribution,
        alice_store,
        bob_store,
    }
}

async fn encrypt_group(fixture: &mut GroupFixture, body: &[u8]) -> Vec<u8> {
    encrypt_group_message(
        &fixture.alice_address,
        &fixture.distribution_id,
        body,
        &mut fixture.alice_store,
    )
    .await
    .expect("group message must encrypt")
}

fn read_varint(buf: &[u8], pos: &mut usize) -> u64 {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        assert!(*pos < buf.len(), "varint must fit inside the input");
        let byte = buf[*pos];
        *pos += 1;
        result |= (u64::from(byte & 0x7f)) << shift;
        if byte & 0x80 == 0 {
            return result;
        }
        shift += 7;
        assert!(shift <= 63, "varint must not overflow u64");
    }
}

fn write_varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    while value >= 0x80 {
        let low_bits = u8::try_from(value & 0x7f).expect("seven bits must fit u8");
        out.push(low_bits | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).expect("final varint byte must fit u8"));
    out
}

fn protobuf_bytes_field(buf: &[u8], field_number: u32) -> Option<Vec<u8>> {
    let mut pos = 0;
    while pos < buf.len() {
        let tag = u32::try_from(read_varint(buf, &mut pos)).expect("protobuf tag must fit u32");
        let wire = tag & 7;
        let number = tag >> 3;
        match wire {
            0 => {
                read_varint(buf, &mut pos);
            }
            2 => {
                let length = usize::try_from(read_varint(buf, &mut pos))
                    .expect("protobuf length must fit usize");
                assert!(pos + length <= buf.len(), "protobuf field must be complete");
                let data = buf[pos..pos + length].to_vec();
                pos += length;
                if number == field_number {
                    return Some(data);
                }
            }
            _ => panic!("unexpected protobuf wire type {wire}"),
        }
    }
    None
}

fn replace_protobuf_bytes_field(buf: &[u8], field_number: u32, new_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len());
    let mut pos = 0;
    while pos < buf.len() {
        let tag_start = pos;
        let tag = u32::try_from(read_varint(buf, &mut pos)).expect("protobuf tag must fit u32");
        let wire = tag & 7;
        let number = tag >> 3;
        match wire {
            0 => {
                read_varint(buf, &mut pos);
                out.extend_from_slice(&buf[tag_start..pos]);
            }
            2 => {
                let length = usize::try_from(read_varint(buf, &mut pos))
                    .expect("protobuf length must fit usize");
                let end = pos + length;
                assert!(end <= buf.len(), "protobuf field must be complete");
                if number == field_number {
                    out.extend_from_slice(&write_varint(u64::from(tag)));
                    out.extend_from_slice(&write_varint(new_payload.len() as u64));
                    out.extend_from_slice(new_payload);
                } else {
                    out.extend_from_slice(&buf[tag_start..end]);
                }
                pos = end;
            }
            _ => panic!("unexpected protobuf wire type {wire}"),
        }
    }
    out
}

fn protobuf_field_count(buf: &[u8], field_number: u32) -> usize {
    let mut count = 0;
    let mut pos = 0;
    while pos < buf.len() {
        let tag = u32::try_from(read_varint(buf, &mut pos)).expect("protobuf tag must fit u32");
        let wire = tag & 7;
        let number = tag >> 3;
        match wire {
            0 => {
                read_varint(buf, &mut pos);
            }
            2 => {
                let length = usize::try_from(read_varint(buf, &mut pos))
                    .expect("protobuf length must fit usize");
                assert!(pos + length <= buf.len(), "protobuf field must be complete");
                if number == field_number {
                    count += 1;
                }
                pos += length;
            }
            _ => panic!("unexpected protobuf wire type {wire}"),
        }
    }
    count
}

fn remove_protobuf_bytes_field(buf: &[u8], field_number: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len());
    let mut pos = 0;
    while pos < buf.len() {
        let tag_start = pos;
        let tag = u32::try_from(read_varint(buf, &mut pos)).expect("protobuf tag must fit u32");
        let wire = tag & 7;
        let number = tag >> 3;
        match wire {
            0 => {
                read_varint(buf, &mut pos);
                out.extend_from_slice(&buf[tag_start..pos]);
            }
            2 => {
                let length = usize::try_from(read_varint(buf, &mut pos))
                    .expect("protobuf length must fit usize");
                let end = pos + length;
                assert!(end <= buf.len(), "protobuf field must be complete");
                if number != field_number {
                    out.extend_from_slice(&buf[tag_start..end]);
                }
                pos = end;
            }
            _ => panic!("unexpected protobuf wire type {wire}"),
        }
    }
    out
}

#[wasm_bindgen_test]
async fn test_identity_key_generation_round_trips() {
    let private_key = WasmPrivateKey::generate();
    let public_key = private_key
        .public_key()
        .expect("public key derivation must succeed");
    assert_ne!(public_key.serialize().len(), 0);

    let identity = WasmIdentityKeyPair::new(&public_key, &private_key);
    assert_eq!(identity.public_key().serialize(), public_key.serialize());
    assert_eq!(identity.private_key().serialize(), private_key.serialize());

    let restored = WasmIdentityKeyPair::deserialize(&identity.serialize())
        .expect("identity key pair must deserialise");
    assert_eq!(restored.public_key().serialize(), public_key.serialize());
    assert_eq!(restored.private_key().serialize(), private_key.serialize());
}

#[wasm_bindgen_test]
async fn test_protocol_address_exposes_name_and_device_id() {
    let addr = address("alice_firebase_uid");
    assert_eq!(addr.name(), "alice_firebase_uid");
    assert_eq!(addr.device_id(), 1);
}

#[wasm_bindgen_test]
async fn test_pre_key_generation_populates_store() {
    let mut store = WasmInMemPreKeyStore::new();
    let keys = generate_pre_keys(1, 5, &mut store)
        .await
        .expect("pre-key batch must generate");
    assert_eq!(keys.len(), 5);
    assert_eq!(keys[0].id(), 1);
    assert_ne!(keys[0].public_key().len(), 0);
    assert_ne!(keys[0].record().len(), 0);
    assert!(
        store
            .export_pre_key(1)
            .await
            .expect("export must work")
            .is_some()
    );
}

#[wasm_bindgen_test]
async fn test_signed_pre_key_generation_populates_store() {
    let (identity, _) = create_test_identity();
    let mut store = WasmInMemSignedPreKeyStore::new();
    let key = generate_signed_pre_key(1, &identity, &mut store)
        .await
        .expect("signed pre-key must generate");
    assert_eq!(key.id(), 1);
    assert_ne!(key.signature().len(), 0);
    assert_ne!(key.public_key().len(), 0);
    assert!(
        store
            .export_signed_pre_key(1)
            .await
            .expect("export must work")
            .is_some()
    );
}

#[wasm_bindgen_test]
async fn test_kyber_pre_key_generation_populates_store() {
    let (identity, _) = create_test_identity();
    let mut store = WasmInMemKyberPreKeyStore::new();
    let key = generate_kyber_pre_key(1, &identity, &mut store)
        .await
        .expect("Kyber pre-key must generate");
    assert_eq!(key.id(), 1);
    assert_ne!(key.signature().len(), 0);
    assert_eq!(key.public_key().len(), 1569);
    assert!(
        store
            .export_kyber_pre_key(1)
            .await
            .expect("export must work")
            .is_some()
    );
}

#[wasm_bindgen_test]
async fn test_session_establishment_and_messaging() {
    let mut fixture = establish_prekey_session(true).await;
    let ciphertext = alice_first_message(&mut fixture, b"Hello WASM World!").await;
    let decrypted = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("Bob must decrypt Alice's first message");
    assert_eq!(decrypted.plaintext(), b"Hello WASM World!");

    let reply = bob_encrypts(&mut fixture, b"Ack!").await;
    assert_eq!(
        reply.message_type(),
        WasmCiphertextMessageType::SignalMessage,
        "reply must be a Signal message"
    );
    let reply_decrypted = alice_decrypts(&mut fixture, &reply)
        .await
        .expect("Alice must decrypt Bob's reply");
    assert_eq!(reply_decrypted.plaintext(), b"Ack!");
    assert!(reply_decrypted.kyber_pre_key_id().is_none());
    assert!(reply_decrypted.signed_pre_key_id().is_none());
    assert!(reply_decrypted.one_time_pre_key_id().is_none());
}

#[wasm_bindgen_test]
async fn test_delete_session_removes_record() {
    let mut fixture = establish_prekey_session(true).await;
    assert!(
        fixture
            .alice_session_store
            .has_session(&fixture.bob_address)
            .await
            .expect("lookup must work")
    );
    assert!(
        fixture
            .alice_session_store
            .delete_session(&fixture.bob_address)
            .await
            .expect("delete must work")
    );
    assert!(
        !fixture
            .alice_session_store
            .has_session(&fixture.bob_address)
            .await
            .expect("lookup must work")
    );
}

#[wasm_bindgen_test]
async fn test_delete_session_missing_returns_false() {
    let mut store = WasmInMemSessionStore::new();
    assert!(
        !store
            .delete_session(&address("nobody"))
            .await
            .expect("delete must work")
    );
}

#[wasm_bindgen_test]
async fn test_delete_then_reestablish_session_round_trip() {
    let mut fixture = establish_prekey_session(true).await;
    assert!(
        fixture
            .alice_session_store
            .delete_session(&fixture.bob_address)
            .await
            .expect("delete must work")
    );
    let (prekey, signed, kyber) = regenerate_bob_bundle(&mut fixture, 2, true).await;
    let bob_registration_id = fixture.bob_reg_id;
    alice_reprocesses_bob_bundle(
        &mut fixture,
        bob_registration_id,
        prekey.as_ref(),
        &signed,
        &kyber,
    )
    .await;
    let ciphertext = alice_first_message(&mut fixture, b"after rollback").await;
    let decrypted = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("re-established session must decrypt");
    assert_eq!(decrypted.plaintext(), b"after rollback");
}

#[wasm_bindgen_test]
async fn test_session_remote_registration_id_missing_record() {
    let store = WasmInMemSessionStore::new();
    let id = store
        .session_remote_registration_id(&address("nobody"))
        .await
        .expect("registration lookup must work");
    assert_eq!(id, None);
}

#[wasm_bindgen_test]
async fn test_session_remote_registration_id_established_session() {
    let fixture = establish_prekey_session(true).await;
    let id = fixture
        .alice_session_store
        .session_remote_registration_id(&fixture.bob_address)
        .await
        .expect("registration lookup must work");
    assert_eq!(id, Some(fixture.bob_reg_id));
}

#[wasm_bindgen_test]
async fn test_session_remote_registration_id_archived_returns_none() {
    let mut fixture = establish_prekey_session(true).await;
    assert!(
        fixture
            .alice_session_store
            .session_remote_registration_id(&fixture.bob_address)
            .await
            .expect("lookup must work")
            .is_some()
    );
    fixture
        .alice_session_store
        .archive_session(&fixture.bob_address)
        .await
        .expect("archive must work");
    assert_eq!(
        fixture
            .alice_session_store
            .session_remote_registration_id(&fixture.bob_address)
            .await
            .expect("lookup must work"),
        None
    );
}

#[wasm_bindgen_test]
async fn test_session_remote_registration_id_refreshed_after_re_register() {
    let mut fixture = establish_prekey_session(true).await;
    fixture
        .alice_session_store
        .archive_session(&fixture.bob_address)
        .await
        .expect("archive must work");
    let new_registration_id = generate_registration_id();
    let (prekey, signed, kyber) = regenerate_bob_bundle(&mut fixture, 2, true).await;
    alice_reprocesses_bob_bundle(
        &mut fixture,
        new_registration_id,
        prekey.as_ref(),
        &signed,
        &kyber,
    )
    .await;
    let id = fixture
        .alice_session_store
        .session_remote_registration_id(&fixture.bob_address)
        .await
        .expect("lookup must work");
    assert_eq!(id, Some(new_registration_id));
}

#[wasm_bindgen_test]
async fn test_group_message_round_trip() {
    let mut fixture = establish_group().await;
    let ciphertext = encrypt_group(&mut fixture, b"Group Hello").await;
    let plaintext =
        decrypt_group_message(&fixture.alice_address, &ciphertext, &mut fixture.bob_store)
            .await
            .expect("group message must decrypt");
    assert_eq!(plaintext, b"Group Hello");
}

#[wasm_bindgen_test]
async fn test_group_roundtrip_caller_minted_distribution_id() {
    let mut fixture = establish_group().await;
    let exported = fixture
        .alice_store
        .export_sender_key(&fixture.alice_address, &fixture.distribution_id)
        .await
        .expect("export must work")
        .expect("record must exist");
    let mut restored = WasmInMemSenderKeyStore::new();
    restored
        .import_sender_key(&fixture.alice_address, &fixture.distribution_id, &exported)
        .await
        .expect("import must work");
    let ciphertext = encrypt_group(&mut fixture, b"Hydrated group round-trip").await;
    let plaintext = decrypt_group_message(&fixture.alice_address, &ciphertext, &mut restored)
        .await
        .expect("restored store must decrypt");
    assert_eq!(plaintext, b"Hydrated group round-trip");
}

#[wasm_bindgen_test]
async fn test_group_decrypt_wrong_distribution_id_fails() {
    let mut fixture = establish_group().await;
    fixture.distribution_id = mint_distribution_id();
    let distribution = create_sender_key_distribution(
        &fixture.alice_address,
        &fixture.distribution_id,
        &mut fixture.alice_store,
    )
    .await
    .expect("second distribution must be created");
    drop(distribution);
    let ciphertext = encrypt_group(&mut fixture, b"Wrong id").await;
    let error = decrypt_group_message(&fixture.alice_address, &ciphertext, &mut fixture.bob_store)
        .await
        .expect_err("unknown distribution must fail");
    assert_eq!(js_error_code(&error), "NoSenderKeyState");
    assert!(js_error_message(&error).starts_with("SignalError:"));
}

#[wasm_bindgen_test]
async fn test_remove_sender_key_rotates_key_material() {
    let mut fixture = establish_group().await;
    let original = fixture
        .alice_store
        .export_sender_key(&fixture.alice_address, &fixture.distribution_id)
        .await
        .expect("export must work")
        .expect("record must exist");
    assert!(
        fixture
            .alice_store
            .remove_sender_key(&fixture.alice_address, &fixture.distribution_id)
            .await
            .expect("removal must work")
    );
    assert_eq!(
        fixture
            .alice_store
            .export_sender_key(&fixture.alice_address, &fixture.distribution_id)
            .await
            .expect("export must work"),
        None
    );
    assert!(
        !fixture
            .alice_store
            .remove_sender_key(&fixture.alice_address, &fixture.distribution_id)
            .await
            .expect("second removal must work")
    );
    let distribution = create_sender_key_distribution(
        &fixture.alice_address,
        &fixture.distribution_id,
        &mut fixture.alice_store,
    )
    .await
    .expect("rotation must work");
    let rotated = fixture
        .alice_store
        .export_sender_key(&fixture.alice_address, &fixture.distribution_id)
        .await
        .expect("export must work")
        .expect("rotated record must exist");
    assert_ne!(original, rotated);
    process_sender_key_distribution(
        &fixture.alice_address,
        &distribution,
        &mut fixture.bob_store,
    )
    .await
    .expect("rotated distribution must process");
    let ciphertext = encrypt_group(&mut fixture, b"Post-rotation message").await;
    assert_eq!(
        decrypt_group_message(&fixture.alice_address, &ciphertext, &mut fixture.bob_store)
            .await
            .expect("rotated message must decrypt"),
        b"Post-rotation message"
    );
}

#[wasm_bindgen_test]
async fn test_group_decrypt_unknown_distribution_error_code() {
    let mut fixture = establish_group().await;
    let ciphertext = encrypt_group(&mut fixture, b"Unknown to Bob").await;
    let mut fresh = WasmInMemSenderKeyStore::new();
    let error = decrypt_group_message(&fixture.alice_address, &ciphertext, &mut fresh)
        .await
        .expect_err("unknown distribution must fail");
    assert_eq!(js_error_code(&error), "NoSenderKeyState");
}

#[wasm_bindgen_test]
async fn test_group_rejects_non_uuid_distribution_id() {
    let alice = address(ALICE_UUID);
    let mut store = WasmInMemSenderKeyStore::new();
    let error = create_sender_key_distribution(&alice, "team:general-chat-1", &mut store)
        .await
        .expect_err("non-UUID must fail");
    assert_eq!(js_error_code(&error), "Generic");
    let error = encrypt_group_message(&alice, "not-a-uuid", b"x", &mut store)
        .await
        .expect_err("non-UUID must fail");
    assert_eq!(js_error_code(&error), "Generic");
}

#[wasm_bindgen_test]
async fn test_group_master_key_derivation_round_trip() {
    let master_key = WasmGroupMasterKey::generate();
    assert_eq!(master_key.serialize().len(), 32);
    assert_eq!(master_key.derive_identifier().serialize().len(), 32);
    assert_eq!(
        master_key
            .derive_secret_params()
            .serialize_master_key()
            .len(),
        32
    );
    let restored =
        WasmGroupMasterKey::from_bytes(&master_key.serialize()).expect("master key must restore");
    assert_eq!(restored.serialize(), master_key.serialize());
    assert_eq!(
        restored.derive_identifier().serialize(),
        master_key.derive_identifier().serialize()
    );
}

#[wasm_bindgen_test]
async fn test_exported_session_restores_message_exchange() {
    let mut fixture = establish_prekey_session(true).await;
    let first = alice_first_message(&mut fixture, b"Msg 1").await;
    let _ = bob_decrypts(&mut fixture, &first)
        .await
        .expect("first message must decrypt");
    let session = fixture
        .alice_session_store
        .export_session(&fixture.bob_address)
        .await
        .expect("export must work")
        .expect("session must exist");
    let mut restored_sessions = WasmInMemSessionStore::new();
    restored_sessions
        .import_session(&fixture.bob_address, &session)
        .await
        .expect("session must import");
    let mut restored_identities =
        WasmInMemIdentityKeyStore::new(&fixture.alice_identity, fixture.alice_reg_id);
    let ciphertext = encrypt_message(
        b"Msg 2",
        &fixture.bob_address,
        &fixture.alice_address,
        &mut restored_sessions,
        &mut restored_identities,
    )
    .await
    .expect("restored session must encrypt");
    let decrypted = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("restored session message must decrypt");
    assert_eq!(decrypted.plaintext(), b"Msg 2");
}

#[wasm_bindgen_test]
async fn test_legacy_session_record_is_upgraded_on_next_mutation() {
    let mut fixture = establish_prekey_session(true).await;
    let exported = fixture
        .alice_session_store
        .export_session(&fixture.bob_address)
        .await
        .expect("session export must work")
        .expect("session must exist");
    let legacy = remove_protobuf_bytes_field(&exported, 3);
    assert!(protobuf_bytes_field(&legacy, 3).is_none());
    let mut restored_sessions = WasmInMemSessionStore::new();
    restored_sessions
        .import_session(&fixture.bob_address, &legacy)
        .await
        .expect("legacy record must import");
    let mut restored_identities =
        WasmInMemIdentityKeyStore::new(&fixture.alice_identity, fixture.alice_reg_id);
    let ciphertext = encrypt_message(
        b"legacy migration",
        &fixture.bob_address,
        &fixture.alice_address,
        &mut restored_sessions,
        &mut restored_identities,
    )
    .await
    .expect("legacy session must encrypt");
    let upgraded = restored_sessions
        .export_session(&fixture.bob_address)
        .await
        .expect("upgraded export must work")
        .expect("upgraded session must exist");
    assert!(protobuf_bytes_field(&upgraded, 3).is_some());
    let decrypted = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("migrated session message must decrypt");
    assert_eq!(decrypted.plaintext(), b"legacy migration");
}

#[wasm_bindgen_test]
async fn test_safety_numbers_match_and_self_verify() {
    let (alice, _) = create_test_identity();
    let (bob, _) = create_test_identity();
    let alice_view =
        generate_safety_number(ALICE_UUID, &alice.public_key(), BOB_UUID, &bob.public_key())
            .expect("Alice's safety number must generate");
    let bob_view =
        generate_safety_number(BOB_UUID, &bob.public_key(), ALICE_UUID, &alice.public_key())
            .expect("Bob's safety number must generate");
    assert_eq!(alice_view.displayable(), bob_view.displayable());
    assert!(
        verify_safety_number(
            &alice_view.scannable(),
            ALICE_UUID,
            &alice.public_key(),
            BOB_UUID,
            &bob.public_key()
        )
        .expect("self-consistency check must work")
    );
}

#[wasm_bindgen_test]
async fn test_registration_id_is_within_canonical_range() {
    let id = generate_registration_id();
    assert!(
        id > 0 && id <= 16383,
        "registration ID must be in range, got {id}"
    );
}

#[wasm_bindgen_test]
async fn test_uuid_text_round_trip() {
    let bytes = generate_uuid();
    assert_eq!(bytes.len(), 16);
    let text = uuid_to_string(&bytes).expect("UUID must convert to text");
    assert_eq!(
        uuid_from_string(&text).expect("UUID text must parse"),
        bytes
    );
}

#[wasm_bindgen_test]
async fn test_scannable_fingerprint_cross_perspective() {
    let (alice, _) = create_test_identity();
    let (bob, _) = create_test_identity();
    let bob_view =
        generate_safety_number(BOB_UUID, &bob.public_key(), ALICE_UUID, &alice.public_key())
            .expect("Bob's fingerprint must generate");
    assert!(
        verify_scannable_fingerprint(
            &bob_view.scannable(),
            ALICE_UUID,
            &alice.public_key(),
            BOB_UUID,
            &bob.public_key()
        )
        .expect("cross-perspective verification must work")
    );

    let mut tampered = bob_view.scannable();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    if let Ok(valid) = verify_scannable_fingerprint(
        &tampered,
        ALICE_UUID,
        &alice.public_key(),
        BOB_UUID,
        &bob.public_key(),
    ) {
        assert!(!valid, "tampered payload must not verify");
    }

    let mut wrong_version = bob_view.scannable();
    assert_eq!(&wrong_version[..2], &[0x08, 0x02]);
    wrong_version[1] = 1;
    let error = verify_scannable_fingerprint(
        &wrong_version,
        ALICE_UUID,
        &alice.public_key(),
        BOB_UUID,
        &bob.public_key(),
    )
    .expect_err("version mismatch must fail");
    assert_eq!(js_error_code(&error), "FingerprintVersionMismatch");

    let error = verify_scannable_fingerprint(
        &[0xff, 0xff, 0xff],
        ALICE_UUID,
        &alice.public_key(),
        BOB_UUID,
        &bob.public_key(),
    )
    .expect_err("garbage payload must fail");
    assert_eq!(js_error_code(&error), "FingerprintParsingError");

    let (mallory, _) = create_test_identity();
    assert!(
        !verify_scannable_fingerprint(
            &bob_view.scannable(),
            ALICE_UUID,
            &alice.public_key(),
            "00000000-0000-0000-0000-00000000000C",
            &mallory.public_key()
        )
        .expect("wrong contact must return false")
    );
}

#[wasm_bindgen_test]
async fn test_identity_signature_verifies_valid_and_rejects_invalid_inputs() {
    let (identity, _) = create_test_identity();
    let message = b"re-key authorisation challenge 0123456789";
    let signature =
        sign_with_identity_key(&identity.private_key(), message).expect("signing must work");
    assert_eq!(signature.len(), 64);
    assert!(verify_identity_signature(
        &identity.public_key(),
        message,
        &signature
    ));
    assert!(!verify_identity_signature(
        &identity.public_key(),
        b"different challenge",
        &signature
    ));
    let (other, _) = create_test_identity();
    assert!(!verify_identity_signature(
        &other.public_key(),
        message,
        &signature
    ));
    assert!(!verify_identity_signature(
        &identity.public_key(),
        message,
        &[0u8; 8]
    ));
}

#[wasm_bindgen_test]
async fn test_group_secret_params_master_key_getter() {
    let master_key = WasmGroupMasterKey::generate();
    assert_eq!(
        master_key.derive_secret_params().serialize_master_key(),
        master_key.serialize()
    );
}

#[wasm_bindgen_test]
async fn test_bob_rejects_highbit_basekey() {
    let mut fixture = establish_prekey_session(false).await;
    let ciphertext = alice_first_message(&mut fixture, b"high-bit base key").await;
    let body = ciphertext.body();
    let proto = &body[1..];
    let mut base_key = protobuf_bytes_field(proto, 2).expect("base key field must exist");
    assert_eq!(base_key.len(), 33);
    base_key[32] |= 0x80;
    let mut tampered = vec![body[0]];
    tampered.extend_from_slice(&replace_protobuf_bytes_field(proto, 2, &base_key));
    let result = decrypt_message(
        &tampered,
        ciphertext.message_type(),
        &fixture.alice_address,
        &fixture.bob_address,
        &mut fixture.bob_session_store,
        &mut fixture.bob_identity_store,
        &mut fixture.bob_prekey_store,
        &fixture.bob_signed_prekey_store,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await;
    assert!(result.is_err(), "high-bit base key must be rejected");
}

#[wasm_bindgen_test]
async fn test_bob_rejects_torsioned_basekey() {
    let mut fixture = establish_prekey_session(false).await;
    let ciphertext = alice_first_message(&mut fixture, b"torsioned base key").await;
    let body = ciphertext.body();
    let proto = &body[1..];
    let base_key = protobuf_bytes_field(proto, 2).expect("base key field must exist");
    let raw: [u8; 32] = base_key[1..]
        .try_into()
        .expect("base key must contain 32 bytes");
    let point = MontgomeryPoint(raw)
        .to_edwards(0)
        .expect("base key must map to Edwards");
    let tweaked = (point + EIGHT_TORSION[1]).to_montgomery();
    let mut tweaked_key = vec![0x05];
    tweaked_key.extend_from_slice(&tweaked.to_bytes());
    let mut tampered = vec![body[0]];
    tampered.extend_from_slice(&replace_protobuf_bytes_field(proto, 2, &tweaked_key));
    let result = decrypt_message(
        &tampered,
        ciphertext.message_type(),
        &fixture.alice_address,
        &fixture.bob_address,
        &mut fixture.bob_session_store,
        &mut fixture.bob_identity_store,
        &mut fixture.bob_prekey_store,
        &fixture.bob_signed_prekey_store,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await;
    assert!(result.is_err(), "torsioned base key must be rejected");
}

#[wasm_bindgen_test]
async fn test_decrypt_reports_consumed_prekey_ids() {
    let mut fixture = establish_prekey_session(true).await;
    let ciphertext = alice_first_message(&mut fixture, b"first").await;
    let result = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("decryption must work");
    assert_eq!(result.plaintext(), b"first");
    assert_eq!(result.one_time_pre_key_id(), Some(1));
    assert_eq!(result.kyber_pre_key_id(), Some(1));
    assert_eq!(result.signed_pre_key_id(), Some(1));
    assert_eq!(
        fixture
            .bob_prekey_store
            .export_pre_key(1)
            .await
            .expect("export must work"),
        None
    );
    assert!(
        fixture
            .bob_kyber_prekey_store
            .export_kyber_pre_key(1)
            .await
            .expect("export must work")
            .is_some()
    );
}

#[wasm_bindgen_test]
async fn test_failed_aead_does_not_consume_prekeys_or_mark_usage() {
    let mut fixture = establish_prekey_session(true).await;
    let ciphertext = alice_first_message(&mut fixture, b"AEAD failure").await;
    let mut tampered = ciphertext.body();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let result = decrypt_message(
        &tampered,
        ciphertext.message_type(),
        &fixture.alice_address,
        &fixture.bob_address,
        &mut fixture.bob_session_store,
        &mut fixture.bob_identity_store,
        &mut fixture.bob_prekey_store,
        &fixture.bob_signed_prekey_store,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await;
    assert!(result.is_err(), "tampered AEAD payload must fail");
    assert!(
        fixture
            .bob_prekey_store
            .export_pre_key(1)
            .await
            .expect("pre-key export must work")
            .is_some()
    );
    assert_eq!(
        fixture
            .bob_kyber_prekey_store
            .export_kyber_usage()
            .expect("usage export must work")
            .len(),
        5
    );
}

#[wasm_bindgen_test]
async fn test_replayed_prekey_message_same_process_is_duplicated() {
    let mut fixture = establish_prekey_session(true).await;
    let ciphertext = alice_first_message(&mut fixture, b"replay me").await;
    let _ = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("first decryption must work");
    let error = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect_err("replay must fail");
    assert_eq!(js_error_code(&error), "DuplicatedMessage");
}

#[wasm_bindgen_test]
async fn test_pre_key_message_with_own_base_key_is_rejected() {
    let mut fixture = establish_prekey_session(true).await;
    let ciphertext = alice_first_message(&mut fixture, b"own base key").await;
    let error = decrypt_message(
        &ciphertext.body(),
        ciphertext.message_type(),
        &fixture.bob_address,
        &fixture.alice_address,
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
        &mut WasmInMemPreKeyStore::new(),
        &WasmInMemSignedPreKeyStore::new(),
        &mut WasmInMemKyberPreKeyStore::new(),
    )
    .await
    .expect_err("a locally generated base key must not be accepted back");
    assert_eq!(js_error_code(&error), "Generic");
}

#[wasm_bindgen_test]
async fn test_kyber_usage_export_import_roundtrip() {
    let mut fixture = establish_prekey_session(true).await;
    let ciphertext = alice_first_message(&mut fixture, b"mark me").await;
    let _ = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("decryption must work");
    let usage = fixture
        .bob_kyber_prekey_store
        .export_kyber_usage()
        .expect("usage export must work");
    assert_eq!(usage.len(), 46);
    assert_eq!(usage[0], 1);
    let mut restored = WasmInMemKyberPreKeyStore::new();
    restored
        .import_kyber_usage(&usage)
        .expect("usage import must work");
    restored
        .import_kyber_usage(&usage)
        .expect("re-import must be idempotent");
    assert_eq!(
        restored
            .export_kyber_usage()
            .expect("usage export must work")
            .len(),
        46
    );
    assert!(restored.import_kyber_usage(&[]).is_err());
    assert!(restored.import_kyber_usage(&[2, 0, 0, 0, 0]).is_err());
    assert!(restored.import_kyber_usage(&[1, 0, 0, 0, 1]).is_err());
    let mut bad_key = vec![1, 0, 0, 0, 1];
    bad_key.extend_from_slice(&[0; 41]);
    assert!(restored.import_kyber_usage(&bad_key).is_err());
}

#[wasm_bindgen_test]
async fn test_kyber_replay_rejected_across_restart() {
    let mut fixture = establish_prekey_session(false).await;
    let ciphertext = alice_first_message(&mut fixture, b"last resort").await;
    let first = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("first decryption must work");
    assert_eq!(first.plaintext(), b"last resort");
    let kyber_record = fixture
        .bob_kyber_prekey_store
        .export_kyber_pre_key(1)
        .await
        .expect("export must work")
        .expect("Kyber record must exist");
    let signed_record = fixture
        .bob_signed_prekey_store
        .export_signed_pre_key(1)
        .await
        .expect("export must work")
        .expect("signed record must exist");
    let usage = fixture
        .bob_kyber_prekey_store
        .export_kyber_usage()
        .expect("usage export must work");

    let mut vulnerable = WasmInMemKyberPreKeyStore::new();
    vulnerable
        .import_kyber_pre_key(1, &kyber_record)
        .await
        .expect("import must work");
    let mut control_signed = WasmInMemSignedPreKeyStore::new();
    control_signed
        .import_signed_pre_key(1, &signed_record)
        .await
        .expect("import must work");
    let replay = decrypt_message(
        &ciphertext.body(),
        ciphertext.message_type(),
        &fixture.alice_address,
        &fixture.bob_address,
        &mut WasmInMemSessionStore::new(),
        &mut WasmInMemIdentityKeyStore::new(&fixture.bob_identity, fixture.bob_reg_id),
        &mut WasmInMemPreKeyStore::new(),
        &control_signed,
        &mut vulnerable,
    )
    .await;
    assert!(
        replay.is_ok(),
        "control without usage must demonstrate the original replay"
    );

    let mut patched = WasmInMemKyberPreKeyStore::new();
    patched
        .import_kyber_pre_key(1, &kyber_record)
        .await
        .expect("import must work");
    patched
        .import_kyber_usage(&usage)
        .expect("usage import must work");
    let mut patched_signed = WasmInMemSignedPreKeyStore::new();
    patched_signed
        .import_signed_pre_key(1, &signed_record)
        .await
        .expect("import must work");
    let error = decrypt_message(
        &ciphertext.body(),
        ciphertext.message_type(),
        &fixture.alice_address,
        &fixture.bob_address,
        &mut WasmInMemSessionStore::new(),
        &mut WasmInMemIdentityKeyStore::new(&fixture.bob_identity, fixture.bob_reg_id),
        &mut WasmInMemPreKeyStore::new(),
        &patched_signed,
        &mut patched,
    )
    .await
    .expect_err("persisted usage must reject replay");
    assert_eq!(js_error_code(&error), "ReusedKyberBaseKey");
}

#[wasm_bindgen_test]
async fn test_session_out_of_order_delivery() {
    let mut fixture = establish_prekey_session(false).await;
    let first = alice_first_message(&mut fixture, b"first").await;
    let _ = bob_decrypts(&mut fixture, &first)
        .await
        .expect("first message must decrypt");
    let reply = bob_encrypts(&mut fixture, b"reply").await;
    let _ = alice_decrypts(&mut fixture, &reply)
        .await
        .expect("reply must decrypt");

    let mut alice_messages = Vec::new();
    for index in 0..50 {
        let body = format!("Alice out-of-order {index}");
        let ciphertext = encrypt_message(
            body.as_bytes(),
            &fixture.bob_address,
            &fixture.alice_address,
            &mut fixture.alice_session_store,
            &mut fixture.alice_identity_store,
        )
        .await
        .expect("Alice message must encrypt");
        alice_messages.push((body, ciphertext));
    }
    for (body, ciphertext) in alice_messages.iter().rev() {
        assert_eq!(
            bob_decrypts(&mut fixture, ciphertext)
                .await
                .expect("out-of-order message must decrypt")
                .plaintext(),
            body.as_bytes()
        );
    }

    let mut bob_messages = Vec::new();
    for index in 0..50 {
        let body = format!("Bob out-of-order {index}");
        let ciphertext = encrypt_message(
            body.as_bytes(),
            &fixture.alice_address,
            &fixture.bob_address,
            &mut fixture.bob_session_store,
            &mut fixture.bob_identity_store,
        )
        .await
        .expect("Bob message must encrypt");
        bob_messages.push((body, ciphertext));
    }
    for (body, ciphertext) in bob_messages.iter().rev() {
        assert_eq!(
            alice_decrypts(&mut fixture, ciphertext)
                .await
                .expect("out-of-order reply must decrypt")
                .plaintext(),
            body.as_bytes()
        );
    }
}

#[wasm_bindgen_test]
async fn test_session_skipped_key_window() {
    let mut fixture = establish_prekey_session(false).await;
    let mut messages = Vec::new();
    for index in 0..2300 {
        let body = format!("It's over {index}");
        let ciphertext = encrypt_message(
            body.as_bytes(),
            &fixture.bob_address,
            &fixture.alice_address,
            &mut fixture.alice_session_store,
            &mut fixture.alice_identity_store,
        )
        .await
        .expect("message must encrypt");
        messages.push(ciphertext);
    }
    assert_eq!(
        bob_decrypts(&mut fixture, &messages[1000])
            .await
            .expect("message 1000 must decrypt")
            .plaintext(),
        b"It's over 1000"
    );
    assert_eq!(
        bob_decrypts(&mut fixture, &messages[2299])
            .await
            .expect("last message must decrypt")
            .plaintext(),
        b"It's over 2299"
    );
    let error = bob_decrypts(&mut fixture, &messages[5])
        .await
        .expect_err("old message must fail");
    assert_eq!(js_error_code(&error), "DuplicatedMessage");
}

#[wasm_bindgen_test]
async fn test_session_chain_jump_over_limit() {
    let mut fixture = establish_prekey_session(false).await;
    for _ in 0..25_001 {
        let _ = encrypt_message(
            b"Yet another message for you",
            &fixture.bob_address,
            &fixture.alice_address,
            &mut fixture.alice_session_store,
            &mut fixture.alice_identity_store,
        )
        .await
        .expect("message must encrypt");
    }
    let ciphertext = encrypt_message(
        b"Now you have gone too far",
        &fixture.bob_address,
        &fixture.alice_address,
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await
    .expect("final message must encrypt");
    assert!(bob_decrypts(&mut fixture, &ciphertext).await.is_err());
}

#[wasm_bindgen_test]
async fn test_group_replay_and_out_of_order_within_window() {
    let mut fixture = establish_group().await;
    let first = encrypt_group(&mut fixture, b"swim camp").await;
    let second = encrypt_group(&mut fixture, b"robot camp").await;
    let third = encrypt_group(&mut fixture, b"ninja camp").await;
    assert_eq!(
        decrypt_group_message(&fixture.alice_address, &first, &mut fixture.bob_store)
            .await
            .expect("first must decrypt"),
        b"swim camp"
    );
    let error = decrypt_group_message(&fixture.alice_address, &first, &mut fixture.bob_store)
        .await
        .expect_err("replay must fail");
    assert_eq!(js_error_code(&error), "DuplicatedMessage");
    assert_eq!(
        decrypt_group_message(&fixture.alice_address, &third, &mut fixture.bob_store)
            .await
            .expect("third must decrypt"),
        b"ninja camp"
    );
    assert_eq!(
        decrypt_group_message(&fixture.alice_address, &second, &mut fixture.bob_store)
            .await
            .expect("second must decrypt"),
        b"robot camp"
    );
}

#[wasm_bindgen_test]
async fn test_group_out_of_order_batch() {
    let mut fixture = establish_group().await;
    let mut messages = Vec::new();
    for index in 0..100 {
        let body = format!("nefarious plotting {index:02}/100");
        let ciphertext = encrypt_group(&mut fixture, body.as_bytes()).await;
        messages.push((body, ciphertext));
    }
    for (body, ciphertext) in messages.iter().rev() {
        assert_eq!(
            decrypt_group_message(&fixture.alice_address, ciphertext, &mut fixture.bob_store)
                .await
                .expect("out-of-order group message must decrypt"),
            body.as_bytes()
        );
    }
}

#[wasm_bindgen_test]
async fn test_group_too_far_in_the_future() {
    let mut fixture = establish_group().await;
    for index in 0..25_001 {
        encrypt_group(
            &mut fixture,
            format!("nefarious plotting {index}").as_bytes(),
        )
        .await;
    }
    let ciphertext = encrypt_group(&mut fixture, b"you got the plan?").await;
    assert!(
        decrypt_group_message(&fixture.alice_address, &ciphertext, &mut fixture.bob_store)
            .await
            .is_err()
    );
}

#[wasm_bindgen_test]
async fn test_group_message_key_limit() {
    let mut fixture = establish_group().await;
    let mut messages = Vec::new();
    for _ in 0..2010 {
        messages.push(encrypt_group(&mut fixture, b"too many messages").await);
    }
    assert!(
        decrypt_group_message(
            &fixture.alice_address,
            &messages[1000],
            &mut fixture.bob_store
        )
        .await
        .is_ok()
    );
    assert!(
        decrypt_group_message(
            &fixture.alice_address,
            &messages[2009],
            &mut fixture.bob_store
        )
        .await
        .is_ok()
    );
    assert!(
        decrypt_group_message(&fixture.alice_address, &messages[0], &mut fixture.bob_store)
            .await
            .is_err()
    );
}

#[wasm_bindgen_test]
async fn test_bad_signed_pre_key_signature() {
    let mut fixture = establish_prekey_session(false).await;
    let signed = generate_signed_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_signed_prekey_store,
    )
    .await
    .expect("signed pre-key must generate");
    let kyber = generate_kyber_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await
    .expect("Kyber pre-key must generate");
    let identity = WasmPublicKey::deserialize(&fixture.bob_identity.public_key().serialize())
        .expect("identity key must deserialise");
    let signed_key =
        WasmPublicKey::deserialize(&signed.public_key()).expect("signed key must deserialise");
    for bit in 0..8 * signed.signature().len() {
        let mut signature = signed.signature();
        signature[bit / 8] ^= 1 << (bit % 8);
        let result = process_pre_key_bundle(
            &fixture.bob_address,
            &fixture.alice_address,
            fixture.bob_reg_id,
            &identity,
            signed.id(),
            &signed_key,
            &signature,
            None,
            None,
            kyber.id(),
            &kyber.public_key(),
            &kyber.signature(),
            &mut fixture.alice_session_store,
            &mut fixture.alice_identity_store,
        )
        .await;
        assert!(result.is_err(), "corrupted signature bit {bit} must fail");
    }
    let bob_registration_id = fixture.bob_reg_id;
    alice_reprocesses_bob_bundle(&mut fixture, bob_registration_id, None, &signed, &kyber).await;
}

#[wasm_bindgen_test]
async fn test_bad_kyber_pre_key_signature() {
    let mut fixture = establish_prekey_session(false).await;
    let signed = generate_signed_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_signed_prekey_store,
    )
    .await
    .expect("signed pre-key must generate");
    let kyber = generate_kyber_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await
    .expect("Kyber pre-key must generate");
    let identity = WasmPublicKey::deserialize(&fixture.bob_identity.public_key().serialize())
        .expect("identity key must deserialise");
    let signed_key =
        WasmPublicKey::deserialize(&signed.public_key()).expect("signed key must deserialise");
    for bit in 0..8 * kyber.signature().len() {
        let mut signature = kyber.signature();
        signature[bit / 8] ^= 1 << (bit % 8);
        let result = process_pre_key_bundle(
            &fixture.bob_address,
            &fixture.alice_address,
            fixture.bob_reg_id,
            &identity,
            signed.id(),
            &signed_key,
            &signed.signature(),
            None,
            None,
            kyber.id(),
            &kyber.public_key(),
            &signature,
            &mut fixture.alice_session_store,
            &mut fixture.alice_identity_store,
        )
        .await;
        assert!(
            result.is_err(),
            "corrupted Kyber signature bit {bit} must fail"
        );
    }
    let bob_registration_id = fixture.bob_reg_id;
    alice_reprocesses_bob_bundle(&mut fixture, bob_registration_id, None, &signed, &kyber).await;
}

#[wasm_bindgen_test]
async fn test_process_pre_key_bundle_rejects_noncanonical_kyber_public_key() {
    let mut fixture = establish_prekey_session(false).await;
    let signed = generate_signed_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_signed_prekey_store,
    )
    .await
    .expect("signed pre-key must generate");
    let kyber = generate_kyber_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await
    .expect("Kyber pre-key must generate");
    let identity = WasmPublicKey::deserialize(&fixture.bob_identity.public_key().serialize())
        .expect("identity key must deserialise");
    let signed_key =
        WasmPublicKey::deserialize(&signed.public_key()).expect("signed key must deserialise");
    let mut malformed_kyber = kyber.public_key();
    malformed_kyber[1] = 0x01;
    malformed_kyber[2] = (malformed_kyber[2] & 0xf0) | 0x0d;
    let malformed_signature =
        sign_with_identity_key(&fixture.bob_identity.private_key(), &malformed_kyber)
            .expect("malformed KEM key must be signed for validation to reach encapsulation");
    let error = process_pre_key_bundle(
        &fixture.bob_address,
        &fixture.alice_address,
        fixture.bob_reg_id,
        &identity,
        signed.id(),
        &signed_key,
        &signed.signature(),
        None,
        None,
        kyber.id(),
        &malformed_kyber,
        &malformed_signature,
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await
    .expect_err("non-canonical KEM public key must be rejected");
    assert_eq!(js_error_code(&error), "BadKEMPublicKey");
}

#[wasm_bindgen_test]
async fn test_process_pre_key_bundle_rejects_mismatched_prekey_pair() {
    let mut fixture = establish_prekey_session(true).await;
    let prekey = generate_pre_keys(2, 1, &mut fixture.bob_prekey_store)
        .await
        .expect("pre-key must generate")
        .into_iter()
        .next()
        .expect("one pre-key must exist");
    let signed = generate_signed_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_signed_prekey_store,
    )
    .await
    .expect("signed pre-key must generate");
    let kyber = generate_kyber_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await
    .expect("Kyber pre-key must generate");
    let identity = WasmPublicKey::deserialize(&fixture.bob_identity.public_key().serialize())
        .expect("identity key must deserialise");
    let signed_key =
        WasmPublicKey::deserialize(&signed.public_key()).expect("signed key must deserialise");
    let result = process_pre_key_bundle(
        &fixture.bob_address,
        &fixture.alice_address,
        fixture.bob_reg_id,
        &identity,
        signed.id(),
        &signed_key,
        &signed.signature(),
        Some(prekey.id()),
        None,
        kyber.id(),
        &kyber.public_key(),
        &kyber.signature(),
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await;
    assert!(result.is_err(), "ID without key must fail");
    let result = process_pre_key_bundle(
        &fixture.bob_address,
        &fixture.alice_address,
        fixture.bob_reg_id,
        &identity,
        signed.id(),
        &signed_key,
        &signed.signature(),
        None,
        Some(prekey.public_key()),
        kyber.id(),
        &kyber.public_key(),
        &kyber.signature(),
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await;
    assert!(result.is_err(), "key without ID must fail");
    let bob_registration_id = fixture.bob_reg_id;
    alice_reprocesses_bob_bundle(
        &mut fixture,
        bob_registration_id,
        Some(&prekey),
        &signed,
        &kyber,
    )
    .await;
}

#[wasm_bindgen_test]
async fn test_session_archive_is_trimmed_to_three_records() {
    let mut fixture = establish_prekey_session(true).await;
    for key_id in 2..=5 {
        let (prekey, signed, kyber) = regenerate_bob_bundle(&mut fixture, key_id, true).await;
        let bob_registration_id = fixture.bob_reg_id;
        alice_reprocesses_bob_bundle(
            &mut fixture,
            bob_registration_id,
            prekey.as_ref(),
            &signed,
            &kyber,
        )
        .await;
    }
    fixture
        .alice_session_store
        .archive_session(&fixture.bob_address)
        .await
        .expect("archive must work");
    let record = fixture
        .alice_session_store
        .export_session(&fixture.bob_address)
        .await
        .expect("session export must work")
        .expect("session record must exist");
    assert_eq!(protobuf_field_count(&record, 2), 3);
}

#[wasm_bindgen_test]
async fn test_straggler_decrypts_without_promoting_archived_session() {
    let mut fixture = establish_prekey_session(true).await;
    let first = alice_first_message(&mut fixture, b"from Alice").await;
    let _ = bob_decrypts(&mut fixture, &first)
        .await
        .expect("first message must decrypt");
    let old_reply = bob_encrypts(&mut fixture, b"from Bob").await;
    let _ = alice_decrypts(&mut fixture, &old_reply)
        .await
        .expect("old reply must decrypt");
    let (prekey, signed, kyber) = regenerate_bob_bundle(&mut fixture, 2, true).await;
    let bob_registration_id = fixture.bob_reg_id;
    alice_reprocesses_bob_bundle(
        &mut fixture,
        bob_registration_id,
        prekey.as_ref(),
        &signed,
        &kyber,
    )
    .await;
    let active_message = alice_first_message(&mut fixture, b"new active session").await;
    let active_key =
        ratchet_key_of_ciphertext(&active_message.body(), active_message.message_type())
            .expect("active ratchet key extraction must work")
            .expect("active session must have a ratchet key");
    let late_reply = bob_encrypts(&mut fixture, b"from Bob 2").await;
    let decrypted = alice_decrypts(&mut fixture, &late_reply)
        .await
        .expect("straggler must decrypt");
    assert_eq!(decrypted.plaintext(), b"from Bob 2");
    assert!(
        fixture
            .alice_session_store
            .session_current_ratchet_key_matches(&fixture.bob_address, &active_key)
            .await
            .expect("active-session check must work"),
        "archived decryption must not promote the old session"
    );
}

#[wasm_bindgen_test]
async fn test_remove_kyber_pre_key_evicts_record_once() {
    let (identity, _) = create_test_identity();
    let mut store = WasmInMemKyberPreKeyStore::new();
    let _ = generate_kyber_pre_key(1, &identity, &mut store)
        .await
        .expect("Kyber pre-key must generate");
    assert!(
        store
            .export_kyber_pre_key(1)
            .await
            .expect("export must work")
            .is_some()
    );
    assert!(store.remove_kyber_pre_key(1));
    assert_eq!(
        store
            .export_kyber_pre_key(1)
            .await
            .expect("export must work"),
        None
    );
    assert!(!store.remove_kyber_pre_key(1));
}

fn usage_export(base_key: &WasmPublicKey, ids: &[u32]) -> Vec<u8> {
    let count = u32::try_from(ids.len()).expect("test usage record count must fit u32");
    let mut usage = vec![1];
    usage.extend_from_slice(&count.to_be_bytes());
    for id in ids {
        usage.extend_from_slice(&id.to_be_bytes());
        usage.extend_from_slice(&2u32.to_be_bytes());
        usage.extend_from_slice(&base_key.serialize());
    }
    usage
}

#[wasm_bindgen_test]
async fn test_remove_kyber_pre_key_prunes_usage() {
    let (identity, _) = create_test_identity();
    let mut store = WasmInMemKyberPreKeyStore::new();
    let _ = generate_kyber_pre_key(1, &identity, &mut store)
        .await
        .expect("Kyber pre-key must generate");
    let base_key = WasmPrivateKey::generate()
        .public_key()
        .expect("base key must generate");
    store
        .import_kyber_usage(&usage_export(&base_key, &[1]))
        .expect("usage import must work");
    assert_eq!(
        store
            .export_kyber_usage()
            .expect("usage export must work")
            .len(),
        46
    );
    assert!(store.remove_kyber_pre_key(1));
    assert_eq!(
        store.export_kyber_usage().expect("usage export must work"),
        [1, 0, 0, 0, 0]
    );
}

#[wasm_bindgen_test]
async fn test_remove_kyber_pre_key_keeps_last_resort_usage() {
    let (identity, _) = create_test_identity();
    let mut store = WasmInMemKyberPreKeyStore::new();
    let _ = generate_kyber_pre_key(1, &identity, &mut store)
        .await
        .expect("one-time key must generate");
    let _ = generate_kyber_pre_key(42, &identity, &mut store)
        .await
        .expect("last-resort key must generate");
    let base_key = WasmPrivateKey::generate()
        .public_key()
        .expect("base key must generate");
    store
        .import_kyber_usage(&usage_export(&base_key, &[1, 42]))
        .expect("usage import must work");
    assert!(store.remove_kyber_pre_key(1));
    let remaining = store.export_kyber_usage().expect("usage export must work");
    assert_eq!(remaining.len(), 46);
    assert_eq!(&remaining[5..9], &[0, 0, 0, 42]);
}

#[wasm_bindgen_test]
async fn test_ratchet_key_of_ciphertext_prekey_and_whisper_arms() {
    let mut fixture = establish_prekey_session(true).await;
    let first = alice_first_message(&mut fixture, b"retry-test-1").await;
    let alice_key = ratchet_key_of_ciphertext(&first.body(), first.message_type())
        .expect("extraction must work")
        .expect("pre-key must carry ratchet key");
    assert_eq!(alice_key.len(), 33);
    let _ = bob_decrypts(&mut fixture, &first)
        .await
        .expect("first message must decrypt");
    let reply = bob_encrypts(&mut fixture, b"ack").await;
    let bob_key = ratchet_key_of_ciphertext(&reply.body(), reply.message_type())
        .expect("extraction must work")
        .expect("reply must carry ratchet key");
    assert_eq!(bob_key.len(), 33);
    assert_ne!(alice_key, bob_key);
}

#[wasm_bindgen_test]
async fn test_session_current_ratchet_key_matches_lifecycle() {
    let mut fixture = establish_prekey_session(true).await;
    let first = alice_first_message(&mut fixture, b"m1").await;
    let sent_key = ratchet_key_of_ciphertext(&first.body(), first.message_type())
        .expect("extraction must work")
        .expect("key must exist");
    assert!(
        fixture
            .alice_session_store
            .session_current_ratchet_key_matches(&fixture.bob_address, &sent_key)
            .await
            .expect("match must work")
    );
    let _ = bob_decrypts(&mut fixture, &first)
        .await
        .expect("first message must decrypt");
    let reply = bob_encrypts(&mut fixture, b"ack").await;
    let _ = alice_decrypts(&mut fixture, &reply)
        .await
        .expect("reply must decrypt");
    assert!(
        !fixture
            .alice_session_store
            .session_current_ratchet_key_matches(&fixture.bob_address, &sent_key)
            .await
            .expect("match must work")
    );
    let second = encrypt_message(
        b"m2",
        &fixture.bob_address,
        &fixture.alice_address,
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await
    .expect("second message must encrypt");
    let new_key = ratchet_key_of_ciphertext(&second.body(), second.message_type())
        .expect("extraction must work")
        .expect("key must exist");
    assert!(
        fixture
            .alice_session_store
            .session_current_ratchet_key_matches(&fixture.bob_address, &new_key)
            .await
            .expect("match must work")
    );
    fixture
        .alice_session_store
        .archive_session(&fixture.bob_address)
        .await
        .expect("archive must work");
    assert!(
        !fixture
            .alice_session_store
            .session_current_ratchet_key_matches(&fixture.bob_address, &new_key)
            .await
            .expect("match must work")
    );
}

#[wasm_bindgen_test]
async fn test_ratchet_key_of_ciphertext_sender_key_and_error_arms() {
    assert_eq!(message_type_signal() as u8, 2);
    assert_eq!(message_type_pre_key() as u8, 3);
    assert_eq!(message_type_sender_key() as u8, 7);
    assert_eq!(WasmCiphertextMessageType::Plaintext as u8, 8);
    assert_eq!(
        ratchet_key_of_ciphertext(&[0x42, 0, 1], message_type_sender_key())
            .expect("sender-key arm must work"),
        None
    );
    assert!(ratchet_key_of_ciphertext(&[1], WasmCiphertextMessageType::Plaintext).is_err());
    assert!(ratchet_key_of_ciphertext(&[1, 2], message_type_signal()).is_err());
}

#[wasm_bindgen_test]
async fn test_session_current_ratchet_key_matches_no_session_and_garbage() {
    let store = WasmInMemSessionStore::new();
    let (identity, _) = create_test_identity();
    let addr = address("00000000-0000-0000-0000-0000000000CC");
    assert!(
        !store
            .session_current_ratchet_key_matches(&addr, &identity.public_key().serialize())
            .await
            .expect("match must work")
    );
    assert!(
        store
            .session_current_ratchet_key_matches(&addr, &[0x05, 0])
            .await
            .is_err()
    );
}

#[wasm_bindgen_test]
async fn test_protocol_address_rejects_invalid_device_ids() {
    for device_id in [0, 128, u32::MAX] {
        assert!(WasmProtocolAddress::new("device".to_string(), device_id).is_err());
    }
    for device_id in [1, 127] {
        assert!(WasmProtocolAddress::new("device".to_string(), device_id).is_ok());
    }
}

#[wasm_bindgen_test]
async fn test_oversized_generation_inputs_fail_without_partial_output() {
    let mut prekey_store = WasmInMemPreKeyStore::new();
    assert!(generate_pre_keys(1, 501, &mut prekey_store).await.is_err());
    assert!(
        prekey_store
            .export_pre_key(1)
            .await
            .expect("lookup must work")
            .is_none()
    );
    assert!(generate_random_bytes(1_048_577).is_err());
    assert_eq!(
        generate_random_bytes(1_048_576)
            .expect("maximum random byte request must succeed")
            .len(),
        1_048_576
    );
}

#[wasm_bindgen_test]
async fn test_prekey_import_id_mismatches_store_nothing() {
    let (identity, _) = create_test_identity();
    let mut source_prekeys = WasmInMemPreKeyStore::new();
    let prekey = generate_pre_keys(7, 1, &mut source_prekeys)
        .await
        .expect("pre-key generation must succeed")
        .into_iter()
        .next()
        .expect("one pre-key must be generated");
    let mut imported_prekeys = WasmInMemPreKeyStore::new();
    assert!(
        imported_prekeys
            .import_pre_key(8, &prekey.record())
            .await
            .is_err()
    );
    assert!(
        imported_prekeys
            .export_pre_key(7)
            .await
            .expect("lookup must work")
            .is_none()
    );
    assert!(
        imported_prekeys
            .export_pre_key(8)
            .await
            .expect("lookup must work")
            .is_none()
    );

    let mut source_signed = WasmInMemSignedPreKeyStore::new();
    let signed = generate_signed_pre_key(11, &identity, &mut source_signed)
        .await
        .expect("signed pre-key generation must succeed");
    let mut imported_signed = WasmInMemSignedPreKeyStore::new();
    assert!(
        imported_signed
            .import_signed_pre_key(12, &signed.record())
            .await
            .is_err()
    );
    assert!(
        imported_signed
            .export_signed_pre_key(11)
            .await
            .expect("lookup must work")
            .is_none()
    );

    let mut source_kyber = WasmInMemKyberPreKeyStore::new();
    let kyber = generate_kyber_pre_key(13, &identity, &mut source_kyber)
        .await
        .expect("Kyber pre-key generation must succeed");
    let mut imported_kyber = WasmInMemKyberPreKeyStore::new();
    assert!(
        imported_kyber
            .import_kyber_pre_key(14, &kyber.record())
            .await
            .is_err()
    );
    assert!(
        imported_kyber
            .export_kyber_pre_key(13)
            .await
            .expect("lookup must work")
            .is_none()
    );
}

#[wasm_bindgen_test]
async fn test_invalid_bundle_does_not_replace_existing_session() {
    let mut fixture = establish_prekey_session(true).await;
    let original_session = fixture
        .alice_session_store
        .export_session(&fixture.bob_address)
        .await
        .expect("session export must work")
        .expect("session must exist");
    let signed = generate_signed_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_signed_prekey_store,
    )
    .await
    .expect("signed pre-key generation must succeed");
    let kyber = generate_kyber_pre_key(
        2,
        &fixture.bob_identity,
        &mut fixture.bob_kyber_prekey_store,
    )
    .await
    .expect("Kyber pre-key generation must succeed");
    let mut signature = signed.signature();
    signature[0] ^= 1;
    let identity = WasmPublicKey::deserialize(&fixture.bob_identity.public_key().serialize())
        .expect("identity key must deserialise");
    let signed_key =
        WasmPublicKey::deserialize(&signed.public_key()).expect("signed key must deserialise");
    let error = process_pre_key_bundle(
        &fixture.bob_address,
        &fixture.alice_address,
        fixture.bob_reg_id,
        &identity,
        signed.id(),
        &signed_key,
        &signature,
        None,
        None,
        kyber.id(),
        &kyber.public_key(),
        &kyber.signature(),
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await
    .expect_err("invalid signature must reject the bundle");
    assert_eq!(js_error_code(&error), "SignatureValidationFailed");
    assert_eq!(
        fixture
            .alice_session_store
            .export_session(&fixture.bob_address)
            .await
            .expect("session export must work")
            .expect("session must exist"),
        original_session
    );
    let ciphertext = alice_first_message(&mut fixture, b"original trust retained").await;
    assert_eq!(
        bob_decrypts(&mut fixture, &ciphertext)
            .await
            .expect("original session must remain usable")
            .plaintext(),
        b"original trust retained"
    );
}

#[wasm_bindgen_test]
async fn test_changed_identity_bundle_cannot_replace_trust_or_session() {
    let mut fixture = establish_prekey_session(true).await;
    let original_session = fixture
        .alice_session_store
        .export_session(&fixture.bob_address)
        .await
        .expect("session export must work")
        .expect("session must exist");
    let (replacement_identity, replacement_registration_id) = create_test_identity();
    let mut replacement_signed_store = WasmInMemSignedPreKeyStore::new();
    let mut replacement_kyber_store = WasmInMemKyberPreKeyStore::new();
    let signed = generate_signed_pre_key(9, &replacement_identity, &mut replacement_signed_store)
        .await
        .expect("replacement signed pre-key must generate");
    let kyber = generate_kyber_pre_key(9, &replacement_identity, &mut replacement_kyber_store)
        .await
        .expect("replacement Kyber pre-key must generate");
    let signed_key =
        WasmPublicKey::deserialize(&signed.public_key()).expect("signed key must deserialise");
    let error = process_pre_key_bundle(
        &fixture.bob_address,
        &fixture.alice_address,
        replacement_registration_id,
        &replacement_identity.public_key(),
        signed.id(),
        &signed_key,
        &signed.signature(),
        None,
        None,
        kyber.id(),
        &kyber.public_key(),
        &kyber.signature(),
        &mut fixture.alice_session_store,
        &mut fixture.alice_identity_store,
    )
    .await
    .expect_err("a changed identity must not silently replace first-use trust");
    assert_eq!(js_error_code(&error), "UntrustedIdentity");
    assert_eq!(
        fixture
            .alice_session_store
            .export_session(&fixture.bob_address)
            .await
            .expect("session export must work")
            .expect("session must exist"),
        original_session
    );
    let ciphertext = alice_first_message(&mut fixture, b"original identity remains active").await;
    assert_eq!(
        bob_decrypts(&mut fixture, &ciphertext)
            .await
            .expect("original session must remain usable")
            .plaintext(),
        b"original identity remains active"
    );
}

#[wasm_bindgen_test]
async fn test_failed_decrypt_preserves_all_inspectable_recipient_state() {
    let mut fixture = establish_prekey_session(true).await;
    let ciphertext = alice_first_message(&mut fixture, b"atomic failure").await;
    let prekey_record = fixture
        .bob_prekey_store
        .export_pre_key(1)
        .await
        .expect("pre-key export must work");
    let usage = fixture
        .bob_kyber_prekey_store
        .export_kyber_usage()
        .expect("usage export must work");
    assert!(
        fixture
            .bob_session_store
            .export_session(&fixture.alice_address)
            .await
            .expect("session export must work")
            .is_none()
    );

    let mut tampered = ciphertext.body();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(
        decrypt_message(
            &tampered,
            ciphertext.message_type(),
            &fixture.alice_address,
            &fixture.bob_address,
            &mut fixture.bob_session_store,
            &mut fixture.bob_identity_store,
            &mut fixture.bob_prekey_store,
            &fixture.bob_signed_prekey_store,
            &mut fixture.bob_kyber_prekey_store,
        )
        .await
        .is_err()
    );

    assert_eq!(
        fixture
            .bob_prekey_store
            .export_pre_key(1)
            .await
            .expect("pre-key export must work"),
        prekey_record
    );
    assert_eq!(
        fixture
            .bob_kyber_prekey_store
            .export_kyber_usage()
            .expect("usage export must work"),
        usage
    );
    assert!(
        fixture
            .bob_session_store
            .export_session(&fixture.alice_address)
            .await
            .expect("session export must work")
            .is_none()
    );
    assert_eq!(
        bob_decrypts(&mut fixture, &ciphertext)
            .await
            .expect("untouched original message must remain decryptable")
            .plaintext(),
        b"atomic failure"
    );
}

#[wasm_bindgen_test]
async fn test_consumed_prekey_replay_stays_rejected_after_session_restart() {
    let mut fixture = establish_prekey_session(true).await;
    let ciphertext = alice_first_message(&mut fixture, b"replay after restart").await;
    let result = bob_decrypts(&mut fixture, &ciphertext)
        .await
        .expect("first decryption must succeed");
    assert_eq!(result.one_time_pre_key_id(), Some(1));
    assert!(
        fixture
            .bob_prekey_store
            .export_pre_key(1)
            .await
            .expect("pre-key export must work")
            .is_none()
    );

    let session = fixture
        .bob_session_store
        .export_session(&fixture.alice_address)
        .await
        .expect("session export must work")
        .expect("post-decrypt session must exist");
    let signed_record = fixture
        .bob_signed_prekey_store
        .export_signed_pre_key(1)
        .await
        .expect("signed pre-key export must work")
        .expect("signed pre-key must exist");
    let kyber_record = fixture
        .bob_kyber_prekey_store
        .export_kyber_pre_key(1)
        .await
        .expect("Kyber pre-key export must work")
        .expect("Kyber pre-key must exist");
    let usage = fixture
        .bob_kyber_prekey_store
        .export_kyber_usage()
        .expect("usage export must work");

    let mut restored_sessions = WasmInMemSessionStore::new();
    restored_sessions
        .import_session(&fixture.alice_address, &session)
        .await
        .expect("session import must work");
    let mut restored_signed = WasmInMemSignedPreKeyStore::new();
    restored_signed
        .import_signed_pre_key(1, &signed_record)
        .await
        .expect("signed pre-key import must work");
    let mut restored_kyber = WasmInMemKyberPreKeyStore::new();
    restored_kyber
        .import_kyber_pre_key(1, &kyber_record)
        .await
        .expect("Kyber pre-key import must work");
    restored_kyber
        .import_kyber_usage(&usage)
        .expect("usage import must work");
    let mut restored_prekeys = WasmInMemPreKeyStore::new();
    let replay = decrypt_message(
        &ciphertext.body(),
        ciphertext.message_type(),
        &fixture.alice_address,
        &fixture.bob_address,
        &mut restored_sessions,
        &mut WasmInMemIdentityKeyStore::new(&fixture.bob_identity, fixture.bob_reg_id),
        &mut restored_prekeys,
        &restored_signed,
        &mut restored_kyber,
    )
    .await;
    assert!(
        replay.is_err(),
        "a consumed pre-key message must not replay after restart"
    );
    assert!(
        restored_prekeys
            .export_pre_key(1)
            .await
            .expect("pre-key export must work")
            .is_none()
    );
}

#[wasm_bindgen_test]
async fn test_removed_member_and_replayed_old_skdm_cannot_read_rotated_messages() {
    let mut fixture = establish_group().await;
    let initial_record = fixture
        .bob_store
        .export_sender_key(&fixture.alice_address, &fixture.distribution_id)
        .await
        .expect("sender-key export must work")
        .expect("initial sender key must exist");
    let mut removed_store = WasmInMemSenderKeyStore::new();
    removed_store
        .import_sender_key(
            &fixture.alice_address,
            &fixture.distribution_id,
            &initial_record,
        )
        .await
        .expect("initial sender-key import must work");

    assert!(
        fixture
            .alice_store
            .remove_sender_key(&fixture.alice_address, &fixture.distribution_id)
            .await
            .expect("sender-key removal must work")
    );
    let rotated = create_sender_key_distribution(
        &fixture.alice_address,
        &fixture.distribution_id,
        &mut fixture.alice_store,
    )
    .await
    .expect("rotation must succeed");
    let mut active_store = WasmInMemSenderKeyStore::new();
    process_sender_key_distribution(&fixture.alice_address, &rotated, &mut active_store)
        .await
        .expect("active recipient must process rotation");

    let ciphertext = encrypt_group(&mut fixture, b"after member removal").await;
    assert_eq!(
        decrypt_group_message(&fixture.alice_address, &ciphertext, &mut active_store)
            .await
            .expect("active recipient must decrypt"),
        b"after member removal"
    );
    assert!(
        decrypt_group_message(&fixture.alice_address, &ciphertext, &mut removed_store)
            .await
            .is_err()
    );

    if let Err(error) = process_sender_key_distribution(
        &fixture.alice_address,
        &fixture.distribution,
        &mut removed_store,
    )
    .await
    {
        drop(error);
    }
    assert!(
        decrypt_group_message(&fixture.alice_address, &ciphertext, &mut removed_store)
            .await
            .is_err()
    );
}

#[wasm_bindgen_test]
async fn test_stale_skdm_replay_cannot_roll_back_active_group_recipient() {
    let mut fixture = establish_group().await;
    assert!(
        fixture
            .alice_store
            .remove_sender_key(&fixture.alice_address, &fixture.distribution_id)
            .await
            .expect("sender-key removal must work")
    );
    let rotated = create_sender_key_distribution(
        &fixture.alice_address,
        &fixture.distribution_id,
        &mut fixture.alice_store,
    )
    .await
    .expect("rotation must succeed");
    process_sender_key_distribution(&fixture.alice_address, &rotated, &mut fixture.bob_store)
        .await
        .expect("Bob must process the rotated distribution");

    if let Err(error) = process_sender_key_distribution(
        &fixture.alice_address,
        &fixture.distribution,
        &mut fixture.bob_store,
    )
    .await
    {
        drop(error);
    }
    let ciphertext = encrypt_group(&mut fixture, b"after stale distribution replay").await;
    assert_eq!(
        decrypt_group_message(&fixture.alice_address, &ciphertext, &mut fixture.bob_store)
            .await
            .expect("stale replay must not break the current group session"),
        b"after stale distribution replay"
    );
}

#[wasm_bindgen_test]
async fn test_new_group_member_cannot_decrypt_pre_join_message() {
    let mut fixture = establish_group().await;
    let old_message = encrypt_group(&mut fixture, b"before the new member joined").await;
    assert_eq!(
        decrypt_group_message(&fixture.alice_address, &old_message, &mut fixture.bob_store)
            .await
            .expect("initial member must decrypt"),
        b"before the new member joined"
    );

    let joined_distribution = create_sender_key_distribution(
        &fixture.alice_address,
        &fixture.distribution_id,
        &mut fixture.alice_store,
    )
    .await
    .expect("joining distribution must be created");
    let mut newcomer_store = WasmInMemSenderKeyStore::new();
    process_sender_key_distribution(
        &fixture.alice_address,
        &joined_distribution,
        &mut newcomer_store,
    )
    .await
    .expect("new member must process the joining distribution");

    let new_message = encrypt_group(&mut fixture, b"after the new member joined").await;
    assert_eq!(
        decrypt_group_message(&fixture.alice_address, &new_message, &mut newcomer_store)
            .await
            .expect("new member must decrypt post-join messages"),
        b"after the new member joined"
    );
    assert!(
        decrypt_group_message(&fixture.alice_address, &old_message, &mut newcomer_store)
            .await
            .is_err()
    );
}
