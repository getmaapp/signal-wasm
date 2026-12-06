use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::{Debug, Display, Formatter};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use libsignal_protocol as protocol;
use libsignal_protocol::{
    CiphertextMessage, CiphertextMessageType, DeviceId, Fingerprint, FingerprintError,
    GenericSignedPreKey, IdentityKey, IdentityKeyPair, InMemIdentityKeyStore,
    InMemSignedPreKeyStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore,
    PreKeyBundle, PreKeyId, PreKeyRecord, PreKeySignalMessage, PreKeyStore, PrivateKey,
    ProtocolAddress, PublicKey, SenderKeyDistributionMessage, SenderKeyRecord, SenderKeyStore,
    SessionRecord, SessionStore, SignalMessage, SignalProtocolError, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore, Timestamp, kem,
};
use uuid::Uuid;
use wasm_bindgen::prelude::{JsValue, wasm_bindgen};
use zeroize::Zeroizing;
use zkgroup::GroupIdentifierBytes;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

macro_rules! impl_redacted_debug {
    ($($name:ident),+ $(,)?) => {
        $(
            impl Debug for $name {
                fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
                    formatter.debug_struct(stringify!($name)).finish_non_exhaustive()
                }
            }
        )+
    };
}

const FINGERPRINT_VERSION: u32 = 2;
const FINGERPRINT_ITERATIONS: u32 = 5200;
const MAX_DEVICE_ID: u32 = 127;
const MAX_REGISTRATION_ID: u32 = 16383;
const MAX_PREKEY_BATCH_SIZE: u32 = 500;
const MAX_RANDOM_BYTES_LENGTH: usize = 1_048_576;
const GROUP_MASTER_KEY_SIZE: usize = 32;
const ATTACHMENT_KEY_SIZE: usize = 64;
const KYBER_USAGE_EXPORT_VERSION: u8 = 1;
const KYBER_USAGE_RECORD_SIZE: usize = 41;
const REUSED_BASE_KEY_MESSAGE: &str = "reused base key";

#[wasm_bindgen(start)]
pub fn init() {
    #[cfg(debug_assertions)]
    {
        console_error_panic_hook::set_once();
        web_sys::console::log_1(&"[Signal WASM] Module initialised (Debug Mode)".into());
    }
}

#[cfg(debug_assertions)]
#[wasm_bindgen]
pub fn log_to_console(message: &str) {
    web_sys::console::log_1(&message.into());
}

fn error_code(e: &SignalProtocolError) -> &'static str {
    match e {
        SignalProtocolError::NoSenderKeyState { .. } => "NoSenderKeyState",
        SignalProtocolError::DuplicatedMessage(..) => "DuplicatedMessage",
        SignalProtocolError::UntrustedIdentity(_) => "UntrustedIdentity",
        SignalProtocolError::InvalidKyberPreKeyId => "InvalidKyberPreKeyId",
        SignalProtocolError::InvalidPreKeyId => "InvalidPreKeyId",
        SignalProtocolError::InvalidSignedPreKeyId => "InvalidSignedPreKeyId",
        SignalProtocolError::SignatureValidationFailed => "SignatureValidationFailed",
        SignalProtocolError::SessionNotFound(_) => "SessionNotFound",
        SignalProtocolError::InvalidRegistrationId(_, _) => "InvalidRegistrationId",
        SignalProtocolError::BadKEMPublicKey(_) => "BadKEMPublicKey",
        SignalProtocolError::InvalidMessage(CiphertextMessageType::PreKey, msg)
            if msg.as_str() == REUSED_BASE_KEY_MESSAGE =>
        {
            "ReusedKyberBaseKey"
        }
        _ => "Generic",
    }
}

fn js_error_with_code(message: &str, code: &str) -> JsValue {
    let error = js_sys::Error::new(message);
    let _ = js_sys::Reflect::set(
        error.as_ref(),
        &JsValue::from_str("code"),
        &JsValue::from_str(code),
    );
    error.into()
}

fn error_message<E: Display>(e: E) -> String {
    #[cfg(debug_assertions)]
    {
        format!("SignalError: {e}")
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = e;
        "SignalError: Operation failed".to_string()
    }
}

fn signal_error_to_js(e: SignalProtocolError) -> JsValue {
    let code = error_code(&e);
    js_error_with_code(&error_message(e), code)
}

fn to_js_error<E: Display>(e: E) -> JsValue {
    js_error_with_code(&error_message(e), "Generic")
}

fn validation_error(message: &str) -> JsValue {
    #[cfg(debug_assertions)]
    {
        js_error_with_code(&format!("SignalError: {message}"), "Generic")
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = message;
        js_error_with_code("SignalError: Validation failed", "Generic")
    }
}

const fn fingerprint_error_code(e: &FingerprintError) -> &'static str {
    match e {
        FingerprintError::VersionMismatch { .. } => "FingerprintVersionMismatch",
        FingerprintError::ParsingError(_) | FingerprintError::InvalidIterationCount(_) => {
            "FingerprintParsingError"
        }
    }
}

fn fingerprint_error_to_js(e: FingerprintError) -> JsValue {
    let code = fingerprint_error_code(&e);
    js_error_with_code(&error_message(e), code)
}

fn make_device_id(id: u32) -> Result<DeviceId, JsValue> {
    DeviceId::try_from(id)
        .map_err(|_| validation_error(&format!("Invalid device ID (must be 1-{MAX_DEVICE_ID})")))
}

fn parse_distribution_id(id: &str) -> Result<Uuid, JsValue> {
    Uuid::parse_str(id).map_err(|_| {
        validation_error(&format!(
            "Invalid distribution id (must be a UUID string): {id}"
        ))
    })
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn now_epoch_millis() -> u64 {
    js_sys::Date::now() as u64
}

fn now_system_time() -> SystemTime {
    std::time::UNIX_EPOCH + Duration::from_millis(now_epoch_millis())
}

fn now_timestamp() -> Timestamp {
    Timestamp::from_epoch_millis(now_epoch_millis())
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmPrivateKey(PrivateKey);

#[wasm_bindgen]
impl WasmPrivateKey {
    #[wasm_bindgen(js_name = generate)]
    pub fn generate() -> Self {
        let mut rng = rand::rng();
        let keypair = KeyPair::generate(&mut rng);
        Self(keypair.private_key)
    }

    #[wasm_bindgen(js_name = getPublicKey)]
    pub fn public_key(&self) -> Result<WasmPublicKey, JsValue> {
        Ok(WasmPublicKey(self.0.public_key().map_err(to_js_error)?))
    }

    #[wasm_bindgen]
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize()
    }

    #[wasm_bindgen(js_name = deserialize)]
    pub fn deserialize(data: &[u8]) -> Result<Self, JsValue> {
        Ok(Self(PrivateKey::deserialize(data).map_err(to_js_error)?))
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmPublicKey(PublicKey);

#[wasm_bindgen]
impl WasmPublicKey {
    #[wasm_bindgen]
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize().to_vec()
    }

    #[wasm_bindgen(js_name = deserialize)]
    pub fn deserialize(data: &[u8]) -> Result<Self, JsValue> {
        Ok(Self(PublicKey::deserialize(data).map_err(to_js_error)?))
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmIdentityKeyPair {
    public_key: WasmPublicKey,
    private_key: WasmPrivateKey,
}

#[wasm_bindgen]
impl WasmIdentityKeyPair {
    #[wasm_bindgen(constructor)]
    pub fn new(public_key: &WasmPublicKey, private_key: &WasmPrivateKey) -> Self {
        Self {
            public_key: WasmPublicKey(public_key.0),
            private_key: WasmPrivateKey(private_key.0),
        }
    }

    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> WasmPublicKey {
        WasmPublicKey(self.public_key.0)
    }

    #[wasm_bindgen(getter)]
    pub fn private_key(&self) -> WasmPrivateKey {
        WasmPrivateKey(self.private_key.0)
    }

    #[wasm_bindgen]
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let pair = IdentityKeyPair::new(self.public_key.0.into(), self.private_key.0);
        pair.serialize().into_vec()
    }

    #[wasm_bindgen(js_name = deserialize)]
    pub fn deserialize(data: &[u8]) -> Result<Self, JsValue> {
        let pair = IdentityKeyPair::try_from(data).map_err(signal_error_to_js)?;
        let pub_key = *pair.identity_key();
        let priv_key = *pair.private_key();
        Ok(Self {
            public_key: WasmPublicKey(pub_key.into()),
            private_key: WasmPrivateKey(priv_key),
        })
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmProtocolAddress(ProtocolAddress);

#[wasm_bindgen]
impl WasmProtocolAddress {
    #[wasm_bindgen(constructor)]
    pub fn new(name: String, device_id: u32) -> Result<Self, JsValue> {
        let device_id = make_device_id(device_id)?;
        Ok(Self(ProtocolAddress::new(name, device_id)))
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn name(&self) -> String {
        self.0.name().to_string()
    }

    #[wasm_bindgen(getter, js_name = deviceId)]
    #[must_use]
    pub fn device_id(&self) -> u32 {
        self.0.device_id().into()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmInMemIdentityKeyStore(InMemIdentityKeyStore);

#[wasm_bindgen]
impl WasmInMemIdentityKeyStore {
    #[wasm_bindgen(constructor)]
    pub fn new(identity_key_pair: &WasmIdentityKeyPair, registration_id: u32) -> Self {
        let pair = IdentityKeyPair::new(
            identity_key_pair.public_key.0.into(),
            identity_key_pair.private_key.0,
        );
        Self(InMemIdentityKeyStore::new(pair, registration_id))
    }
}

#[derive(Clone)]
struct RemovableSessionStore {
    sessions: HashMap<ProtocolAddress, SessionRecord>,
}

impl RemovableSessionStore {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    fn remove(&mut self, address: &ProtocolAddress) -> bool {
        self.sessions.remove(address).is_some()
    }
}

#[async_trait(?Send)]
impl SessionStore for RemovableSessionStore {
    async fn load_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<SessionRecord>, SignalProtocolError> {
        Ok(self.sessions.get(address).cloned())
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<(), SignalProtocolError> {
        self.sessions.insert(address.clone(), record.clone());
        Ok(())
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmInMemSessionStore(RemovableSessionStore);

#[wasm_bindgen]
impl WasmInMemSessionStore {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(RemovableSessionStore::new())
    }

    #[wasm_bindgen]
    pub async fn has_session(&self, address: &WasmProtocolAddress) -> Result<bool, JsValue> {
        let session = self
            .0
            .load_session(&address.0)
            .await
            .map_err(signal_error_to_js)?;
        Ok(session.is_some())
    }

    #[wasm_bindgen]
    pub async fn archive_session(&mut self, address: &WasmProtocolAddress) -> Result<(), JsValue> {
        if let Some(mut session) = self
            .0
            .load_session(&address.0)
            .await
            .map_err(signal_error_to_js)?
        {
            session
                .archive_current_state()
                .map_err(signal_error_to_js)?;
            self.0
                .store_session(&address.0, &session)
                .await
                .map_err(signal_error_to_js)?;
        }
        Ok(())
    }

    #[wasm_bindgen]
    pub async fn delete_session(&mut self, address: &WasmProtocolAddress) -> Result<bool, JsValue> {
        std::future::ready(()).await;
        Ok(self.0.remove(&address.0))
    }

    #[wasm_bindgen]
    pub async fn session_remote_registration_id(
        &self,
        address: &WasmProtocolAddress,
    ) -> Result<Option<u32>, JsValue> {
        self.0
            .load_session(&address.0)
            .await
            .map_err(signal_error_to_js)?
            .map_or_else(
                || Ok(None),
                |record| match record.remote_registration_id() {
                    Ok(id) => Ok(Some(id)),
                    Err(SignalProtocolError::SessionNotFound(_)) => Ok(None),
                    Err(e) => Err(signal_error_to_js(e)),
                },
            )
    }

    #[wasm_bindgen]
    pub async fn export_session(
        &self,
        address: &WasmProtocolAddress,
    ) -> Result<Option<Vec<u8>>, JsValue> {
        self.0
            .load_session(&address.0)
            .await
            .map_err(signal_error_to_js)?
            .map_or_else(
                || Ok(None),
                |session| session.serialize().map(Some).map_err(signal_error_to_js),
            )
    }

    #[wasm_bindgen]
    pub async fn import_session(
        &mut self,
        address: &WasmProtocolAddress,
        session_bytes: &[u8],
    ) -> Result<(), JsValue> {
        let session = SessionRecord::deserialize(session_bytes).map_err(signal_error_to_js)?;
        self.0
            .store_session(&address.0, &session)
            .await
            .map_err(signal_error_to_js)?;
        Ok(())
    }

    #[wasm_bindgen]
    pub async fn session_current_ratchet_key_matches(
        &self,
        address: &WasmProtocolAddress,
        key_bytes: &[u8],
    ) -> Result<bool, JsValue> {
        let key = PublicKey::deserialize(key_bytes).map_err(to_js_error)?;
        self.0
            .load_session(&address.0)
            .await
            .map_err(signal_error_to_js)?
            .map_or_else(
                || Ok(false),
                |record| {
                    record
                        .current_ratchet_key_matches(&key)
                        .map_err(signal_error_to_js)
                },
            )
    }
}

impl Default for WasmInMemSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct ConsumptionTrackingPreKeyStore {
    records: HashMap<PreKeyId, PreKeyRecord>,
    consumed: Vec<u32>,
}

impl ConsumptionTrackingPreKeyStore {
    fn new() -> Self {
        Self {
            records: HashMap::new(),
            consumed: Vec::new(),
        }
    }
}

#[async_trait(?Send)]
impl PreKeyStore for ConsumptionTrackingPreKeyStore {
    async fn get_pre_key(&self, prekey_id: PreKeyId) -> Result<PreKeyRecord, SignalProtocolError> {
        self.records
            .get(&prekey_id)
            .cloned()
            .ok_or(SignalProtocolError::InvalidPreKeyId)
    }

    async fn save_pre_key(
        &mut self,
        prekey_id: PreKeyId,
        record: &PreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.records.insert(prekey_id, record.clone());
        Ok(())
    }

    async fn remove_pre_key(&mut self, prekey_id: PreKeyId) -> Result<(), SignalProtocolError> {
        if self.records.remove(&prekey_id).is_some() {
            self.consumed.push(u32::from(prekey_id));
        }
        Ok(())
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmInMemPreKeyStore(ConsumptionTrackingPreKeyStore);

#[wasm_bindgen]
impl WasmInMemPreKeyStore {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(ConsumptionTrackingPreKeyStore::new())
    }

    #[wasm_bindgen]
    pub async fn import_pre_key(&mut self, id: u32, record_bytes: &[u8]) -> Result<(), JsValue> {
        let record = PreKeyRecord::deserialize(record_bytes).map_err(signal_error_to_js)?;
        if u32::from(record.id().map_err(signal_error_to_js)?) != id {
            return Err(validation_error("PreKey ID mismatch"));
        }
        self.0
            .save_pre_key(id.into(), &record)
            .await
            .map_err(signal_error_to_js)?;
        Ok(())
    }

    #[wasm_bindgen]
    pub async fn export_pre_key(&self, id: u32) -> Result<Option<Vec<u8>>, JsValue> {
        match self.0.get_pre_key(id.into()).await {
            Ok(record) => Ok(Some(record.serialize().map_err(signal_error_to_js)?)),
            Err(SignalProtocolError::InvalidPreKeyId) => Ok(None),
            Err(e) => Err(signal_error_to_js(e)),
        }
    }
}

impl Default for WasmInMemPreKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmInMemSignedPreKeyStore(InMemSignedPreKeyStore);

#[wasm_bindgen]
impl WasmInMemSignedPreKeyStore {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(InMemSignedPreKeyStore::new())
    }

    #[wasm_bindgen]
    pub async fn import_signed_pre_key(
        &mut self,
        id: u32,
        record_bytes: &[u8],
    ) -> Result<(), JsValue> {
        let record = SignedPreKeyRecord::deserialize(record_bytes).map_err(signal_error_to_js)?;
        if u32::from(record.id().map_err(signal_error_to_js)?) != id {
            return Err(validation_error("Signed PreKey ID mismatch"));
        }
        self.0
            .save_signed_pre_key(id.into(), &record)
            .await
            .map_err(signal_error_to_js)?;
        Ok(())
    }

    #[wasm_bindgen]
    pub async fn export_signed_pre_key(&self, id: u32) -> Result<Option<Vec<u8>>, JsValue> {
        match self.0.get_signed_pre_key(id.into()).await {
            Ok(record) => Ok(Some(record.serialize().map_err(signal_error_to_js)?)),
            Err(SignalProtocolError::InvalidSignedPreKeyId) => Ok(None),
            Err(e) => Err(signal_error_to_js(e)),
        }
    }
}

impl Default for WasmInMemSignedPreKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct KyberUsageTrackingStore {
    records: HashMap<KyberPreKeyId, KyberPreKeyRecord>,
    base_keys_seen: HashMap<(u32, u32), Vec<PublicKey>>,
    consumed: Vec<(u32, u32)>,
}

impl KyberUsageTrackingStore {
    fn new() -> Self {
        Self {
            records: HashMap::new(),
            base_keys_seen: HashMap::new(),
            consumed: Vec::new(),
        }
    }

    fn export_usage(&self) -> Result<Vec<u8>, JsValue> {
        let count: usize = self.base_keys_seen.values().map(Vec::len).sum();
        let capacity = count
            .checked_mul(KYBER_USAGE_RECORD_SIZE)
            .and_then(|length| length.checked_add(5))
            .ok_or_else(|| validation_error("Kyber usage export length overflows"))?;
        let count = u32::try_from(count)
            .map_err(|_| validation_error("Kyber usage export contains too many records"))?;
        let mut out = Vec::with_capacity(capacity);
        out.push(KYBER_USAGE_EXPORT_VERSION);
        out.extend_from_slice(&count.to_be_bytes());
        for ((kyber_id, signed_id), base_keys) in &self.base_keys_seen {
            for base_key in base_keys {
                out.extend_from_slice(&kyber_id.to_be_bytes());
                out.extend_from_slice(&signed_id.to_be_bytes());
                out.extend_from_slice(&base_key.serialize());
            }
        }
        Ok(out)
    }

    fn import_usage(&mut self, bytes: &[u8]) -> Result<(), JsValue> {
        if bytes.len() < 5 {
            return Err(validation_error("Kyber usage export too short"));
        }
        if bytes[0] != KYBER_USAGE_EXPORT_VERSION {
            return Err(validation_error(&format!(
                "Unsupported kyber usage export version {}",
                bytes[0]
            )));
        }
        let count = u32::from_be_bytes(
            bytes[1..5]
                .try_into()
                .map_err(|_| validation_error("Kyber usage export header malformed"))?,
        );
        let count = usize::try_from(count)
            .map_err(|_| validation_error("Kyber usage export record count is unsupported"))?;
        let expected_length = count
            .checked_mul(KYBER_USAGE_RECORD_SIZE)
            .ok_or_else(|| validation_error("Kyber usage export length overflows"))?;
        let payload = &bytes[5..];
        if payload.len() != expected_length {
            return Err(validation_error(&format!(
                "Kyber usage export length mismatch: {count} records, {} payload bytes",
                payload.len()
            )));
        }
        let (records, _) = payload.as_chunks::<KYBER_USAGE_RECORD_SIZE>();
        for record in records {
            let kyber_id = u32::from_be_bytes([record[0], record[1], record[2], record[3]]);
            let signed_id = u32::from_be_bytes([record[4], record[5], record[6], record[7]]);
            let base_key = PublicKey::deserialize(&record[8..])
                .map_err(|_| validation_error("Kyber usage export contains an invalid base key"))?;
            let seen = self
                .base_keys_seen
                .entry((kyber_id, signed_id))
                .or_default();
            if !seen.contains(&base_key) {
                seen.push(base_key);
            }
        }
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for KyberUsageTrackingStore {
    async fn get_kyber_pre_key(
        &self,
        kyber_prekey_id: KyberPreKeyId,
    ) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        self.records
            .get(&kyber_prekey_id)
            .cloned()
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)
    }

    async fn save_kyber_pre_key(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.records.insert(kyber_prekey_id, record.clone());
        Ok(())
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        ec_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<(), SignalProtocolError> {
        let pair = (u32::from(kyber_prekey_id), u32::from(ec_prekey_id));
        let seen = self.base_keys_seen.entry(pair).or_default();
        if seen.contains(base_key) {
            return Err(SignalProtocolError::InvalidMessage(
                CiphertextMessageType::PreKey,
                REUSED_BASE_KEY_MESSAGE.to_owned(),
            ));
        }
        seen.push(*base_key);
        self.consumed.push(pair);
        Ok(())
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmInMemKyberPreKeyStore(KyberUsageTrackingStore);

#[wasm_bindgen]
impl WasmInMemKyberPreKeyStore {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(KyberUsageTrackingStore::new())
    }

    #[wasm_bindgen]
    pub async fn import_kyber_pre_key(
        &mut self,
        id: u32,
        record_bytes: &[u8],
    ) -> Result<(), JsValue> {
        let record = KyberPreKeyRecord::deserialize(record_bytes).map_err(signal_error_to_js)?;
        if u32::from(record.id().map_err(signal_error_to_js)?) != id {
            return Err(validation_error("Kyber PreKey ID mismatch"));
        }
        self.0
            .save_kyber_pre_key(id.into(), &record)
            .await
            .map_err(signal_error_to_js)?;
        Ok(())
    }

    #[wasm_bindgen]
    pub async fn export_kyber_pre_key(&self, id: u32) -> Result<Option<Vec<u8>>, JsValue> {
        match self.0.get_kyber_pre_key(id.into()).await {
            Ok(record) => Ok(Some(record.serialize().map_err(signal_error_to_js)?)),
            Err(SignalProtocolError::InvalidKyberPreKeyId) => Ok(None),
            Err(e) => Err(signal_error_to_js(e)),
        }
    }

    #[wasm_bindgen]
    pub fn export_kyber_usage(&self) -> Result<Vec<u8>, JsValue> {
        self.0.export_usage()
    }

    #[wasm_bindgen]
    pub fn import_kyber_usage(&mut self, bytes: &[u8]) -> Result<(), JsValue> {
        self.0.import_usage(bytes)
    }

    #[wasm_bindgen]
    pub fn remove_kyber_pre_key(&mut self, id: u32) -> bool {
        let removed = self.0.records.remove(&KyberPreKeyId::from(id)).is_some();
        if removed {
            self.0
                .base_keys_seen
                .retain(|(kyber_id, _), _| *kyber_id != id);
        }
        removed
    }
}

impl Default for WasmInMemKyberPreKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct RemovableSenderKeyStore {
    keys: HashMap<(Cow<'static, ProtocolAddress>, Uuid), SenderKeyRecord>,
}

impl RemovableSenderKeyStore {
    fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    fn remove(&mut self, sender: &ProtocolAddress, distribution_id: Uuid) -> bool {
        self.keys
            .remove(&(Cow::Owned(sender.clone()), distribution_id))
            .is_some()
    }
}

#[async_trait(?Send)]
impl SenderKeyStore for RemovableSenderKeyStore {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.keys.insert(
            (Cow::Owned(sender.clone()), distribution_id),
            record.clone(),
        );
        Ok(())
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> Result<Option<SenderKeyRecord>, SignalProtocolError> {
        Ok(self
            .keys
            .get(&(Cow::Borrowed(sender), distribution_id))
            .cloned())
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmInMemSenderKeyStore(RemovableSenderKeyStore);

#[wasm_bindgen]
impl WasmInMemSenderKeyStore {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(RemovableSenderKeyStore::new())
    }

    #[wasm_bindgen]
    pub async fn export_sender_key(
        &mut self,
        address: &WasmProtocolAddress,
        distribution_id: &str,
    ) -> Result<Option<Vec<u8>>, JsValue> {
        let distribution_uuid = parse_distribution_id(distribution_id)?;
        match self
            .0
            .load_sender_key(&address.0, distribution_uuid)
            .await
            .map_err(signal_error_to_js)?
        {
            Some(record) => Ok(Some(record.serialize().map_err(signal_error_to_js)?)),
            None => Ok(None),
        }
    }

    #[wasm_bindgen]
    pub async fn import_sender_key(
        &mut self,
        address: &WasmProtocolAddress,
        distribution_id: &str,
        record_bytes: &[u8],
    ) -> Result<(), JsValue> {
        let distribution_uuid = parse_distribution_id(distribution_id)?;
        let record = SenderKeyRecord::deserialize(record_bytes).map_err(signal_error_to_js)?;
        self.0
            .store_sender_key(&address.0, distribution_uuid, &record)
            .await
            .map_err(signal_error_to_js)?;
        Ok(())
    }

    #[wasm_bindgen]
    pub async fn remove_sender_key(
        &mut self,
        address: &WasmProtocolAddress,
        distribution_id: &str,
    ) -> Result<bool, JsValue> {
        std::future::ready(()).await;
        let distribution_uuid = parse_distribution_id(distribution_id)?;
        Ok(self.0.remove(&address.0, distribution_uuid))
    }
}

impl Default for WasmInMemSenderKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmPreKey {
    id: u32,
    public_key: Vec<u8>,
    record: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl WasmPreKey {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        self.record.to_vec()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmSignedPreKey {
    id: u32,
    public_key: Vec<u8>,
    signature: Vec<u8>,
    timestamp: u64,
    record: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl WasmSignedPreKey {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn signature(&self) -> Vec<u8> {
        self.signature.clone()
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        self.record.to_vec()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmKyberPreKey {
    id: u32,
    public_key: Vec<u8>,
    signature: Vec<u8>,
    timestamp: u64,
    record: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl WasmKyberPreKey {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn signature(&self) -> Vec<u8> {
        self.signature.clone()
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        self.record.to_vec()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WasmCiphertextMessageType {
    SignalMessage = 2,
    PreKeySignalMessage = 3,
    SenderKey = 7,
    Plaintext = 8,
}

impl From<CiphertextMessageType> for WasmCiphertextMessageType {
    fn from(message_type: CiphertextMessageType) -> Self {
        match message_type {
            CiphertextMessageType::Whisper => Self::SignalMessage,
            CiphertextMessageType::PreKey => Self::PreKeySignalMessage,
            CiphertextMessageType::SenderKey => Self::SenderKey,
            CiphertextMessageType::Plaintext => Self::Plaintext,
        }
    }
}

impl From<WasmCiphertextMessageType> for CiphertextMessageType {
    fn from(message_type: WasmCiphertextMessageType) -> Self {
        match message_type {
            WasmCiphertextMessageType::SignalMessage => Self::Whisper,
            WasmCiphertextMessageType::PreKeySignalMessage => Self::PreKey,
            WasmCiphertextMessageType::SenderKey => Self::SenderKey,
            WasmCiphertextMessageType::Plaintext => Self::Plaintext,
        }
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmCiphertext {
    message_type: WasmCiphertextMessageType,
    body: Vec<u8>,
}

#[wasm_bindgen]
impl WasmCiphertext {
    #[wasm_bindgen(getter)]
    pub fn message_type(&self) -> WasmCiphertextMessageType {
        self.message_type
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        self.body.clone()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmDecryptResult {
    plaintext: Vec<u8>,
    kyber_pre_key_id: Option<u32>,
    signed_pre_key_id: Option<u32>,
    one_time_pre_key_id: Option<u32>,
}

#[wasm_bindgen]
impl WasmDecryptResult {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn plaintext(&self) -> Vec<u8> {
        self.plaintext.clone()
    }

    #[wasm_bindgen(getter, js_name = kyberPreKeyId)]
    #[must_use]
    pub fn kyber_pre_key_id(&self) -> Option<u32> {
        self.kyber_pre_key_id
    }

    #[wasm_bindgen(getter, js_name = signedPreKeyId)]
    #[must_use]
    pub fn signed_pre_key_id(&self) -> Option<u32> {
        self.signed_pre_key_id
    }

    #[wasm_bindgen(getter, js_name = oneTimePreKeyId)]
    #[must_use]
    pub fn one_time_pre_key_id(&self) -> Option<u32> {
        self.one_time_pre_key_id
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmSafetyNumber {
    displayable: String,
    scannable: Vec<u8>,
}

#[wasm_bindgen]
impl WasmSafetyNumber {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn displayable(&self) -> String {
        self.displayable.clone()
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn scannable(&self) -> Vec<u8> {
        self.scannable.clone()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmGroupMasterKey {
    bytes: Zeroizing<[u8; GROUP_MASTER_KEY_SIZE]>,
}

impl WasmGroupMasterKey {
    fn master_key(&self) -> GroupMasterKey {
        GroupMasterKey::new(*self.bytes)
    }
}

#[wasm_bindgen]
impl WasmGroupMasterKey {
    #[wasm_bindgen]
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; GROUP_MASTER_KEY_SIZE]);
        let mut rng = rand::rng();
        rand::prelude::Rng::fill(&mut rng, bytes.as_mut());
        Self { bytes }
    }

    #[wasm_bindgen]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, JsValue> {
        let array: [u8; GROUP_MASTER_KEY_SIZE] = bytes.try_into().map_err(|_| {
            validation_error(&format!(
                "Invalid key length (must be {GROUP_MASTER_KEY_SIZE} bytes)"
            ))
        })?;
        Ok(Self {
            bytes: Zeroizing::new(array),
        })
    }

    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    #[wasm_bindgen]
    pub fn derive_secret_params(&self) -> WasmGroupSecretParams {
        WasmGroupSecretParams {
            master_key_bytes: self.bytes.clone(),
        }
    }

    #[wasm_bindgen]
    pub fn derive_identifier(&self) -> WasmGroupIdentifier {
        let params = GroupSecretParams::derive_from_master_key(self.master_key());
        WasmGroupIdentifier {
            inner: params.get_group_identifier(),
        }
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmGroupIdentifier {
    inner: GroupIdentifierBytes,
}

#[wasm_bindgen]
impl WasmGroupIdentifier {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        self.inner.to_vec()
    }
}

#[wasm_bindgen]
#[must_use]
#[derive(Clone)]
pub struct WasmGroupSecretParams {
    master_key_bytes: Zeroizing<[u8; GROUP_MASTER_KEY_SIZE]>,
}

impl WasmGroupSecretParams {
    fn secret_params(&self) -> GroupSecretParams {
        GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*self.master_key_bytes))
    }
}

#[wasm_bindgen]
impl WasmGroupSecretParams {
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn serialize_master_key(&self) -> Vec<u8> {
        self.master_key_bytes.to_vec()
    }

    #[wasm_bindgen(js_name = get_identifier)]
    pub fn identifier(&self) -> WasmGroupIdentifier {
        WasmGroupIdentifier {
            inner: self.secret_params().get_group_identifier(),
        }
    }
}

#[wasm_bindgen(js_name = generatePreKeys)]
pub async fn generate_pre_keys(
    start_id: u32,
    count: u32,
    prekey_store: &mut WasmInMemPreKeyStore,
) -> Result<Vec<WasmPreKey>, JsValue> {
    if count > MAX_PREKEY_BATCH_SIZE {
        return Err(validation_error(&format!(
            "Batch size {count} exceeds maximum {MAX_PREKEY_BATCH_SIZE}"
        )));
    }
    let mut rng = rand::rng();
    let mut result = Vec::new();

    for i in 0..count {
        let id = start_id.wrapping_add(i) & 0x00ff_ffff;
        let key_pair = KeyPair::generate(&mut rng);
        let prekey_record = PreKeyRecord::new(id.into(), &key_pair);
        let serialized = prekey_record.serialize().map_err(signal_error_to_js)?;

        prekey_store
            .0
            .save_pre_key(id.into(), &prekey_record)
            .await
            .map_err(signal_error_to_js)?;

        result.push(WasmPreKey {
            id,
            public_key: key_pair.public_key.serialize().to_vec(),
            record: Zeroizing::new(serialized),
        });
    }

    Ok(result)
}

#[wasm_bindgen(js_name = generateSignedPreKey)]
pub async fn generate_signed_pre_key(
    key_id: u32,
    identity_key_pair: &WasmIdentityKeyPair,
    signed_prekey_store: &mut WasmInMemSignedPreKeyStore,
) -> Result<WasmSignedPreKey, JsValue> {
    let mut rng = rand::rng();
    let key_pair = KeyPair::generate(&mut rng);
    let signature = identity_key_pair
        .private_key
        .0
        .calculate_signature(&key_pair.public_key.serialize(), &mut rng)
        .map_err(to_js_error)?;

    let timestamp = now_timestamp();
    let signed_prekey_record =
        SignedPreKeyRecord::new(key_id.into(), timestamp, &key_pair, &signature);
    let serialized = signed_prekey_record
        .serialize()
        .map_err(signal_error_to_js)?;

    signed_prekey_store
        .0
        .save_signed_pre_key(key_id.into(), &signed_prekey_record)
        .await
        .map_err(signal_error_to_js)?;

    Ok(WasmSignedPreKey {
        id: key_id,
        public_key: key_pair.public_key.serialize().to_vec(),
        signature: signature.to_vec(),
        timestamp: timestamp.epoch_millis(),
        record: Zeroizing::new(serialized),
    })
}

#[wasm_bindgen(js_name = generateKyberPreKey)]
pub async fn generate_kyber_pre_key(
    key_id: u32,
    identity_key_pair: &WasmIdentityKeyPair,
    kyber_prekey_store: &mut WasmInMemKyberPreKeyStore,
) -> Result<WasmKyberPreKey, JsValue> {
    let mut rng = rand::rng();
    let key_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let signature = identity_key_pair
        .private_key
        .0
        .calculate_signature(&key_pair.public_key.serialize(), &mut rng)
        .map_err(to_js_error)?;
    let timestamp = now_timestamp();
    let kyber_record = KyberPreKeyRecord::new(key_id.into(), timestamp, &key_pair, &signature);
    let serialized = kyber_record.serialize().map_err(signal_error_to_js)?;

    let public_key = key_pair.public_key.serialize().to_vec();

    kyber_prekey_store
        .0
        .save_kyber_pre_key(key_id.into(), &kyber_record)
        .await
        .map_err(signal_error_to_js)?;

    Ok(WasmKyberPreKey {
        id: key_id,
        public_key,
        signature: signature.to_vec(),
        timestamp: timestamp.epoch_millis(),
        record: Zeroizing::new(serialized),
    })
}

#[wasm_bindgen(js_name = generateRegistrationId)]
#[must_use]
pub fn generate_registration_id() -> u32 {
    loop {
        let val = rand::random::<u32>();
        if val < (u32::MAX / MAX_REGISTRATION_ID) * MAX_REGISTRATION_ID {
            break (val % MAX_REGISTRATION_ID) + 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[wasm_bindgen(js_name = processPreKeyBundle)]
pub async fn process_pre_key_bundle(
    recipient: &WasmProtocolAddress,
    local_address: &WasmProtocolAddress,
    registration_id: u32,
    identity_key: &WasmPublicKey,
    signed_prekey_id: u32,
    signed_prekey: &WasmPublicKey,
    signed_prekey_signature: &[u8],
    prekey_id: Option<u32>,
    prekey: Option<Vec<u8>>,
    kyber_prekey_id: u32,
    kyber_prekey: &[u8],
    kyber_prekey_signature: &[u8],
    session_store: &mut WasmInMemSessionStore,
    identity_store: &mut WasmInMemIdentityKeyStore,
) -> Result<(), JsValue> {
    let identity_key_pub = identity_key.0;
    let signed_prekey_pub = signed_prekey.0;
    let kyber_prekey_pub = kem::PublicKey::deserialize(kyber_prekey).map_err(signal_error_to_js)?;

    let prekey_tuple = match (prekey_id, prekey) {
        (Some(id), Some(bytes)) => {
            let pk = PublicKey::deserialize(&bytes).map_err(to_js_error)?;
            Some((id.into(), pk))
        }
        (None, None) => None,
        (Some(_), None) => return Err(validation_error("prekey_id provided without prekey")),
        (None, Some(_)) => return Err(validation_error("prekey provided without prekey_id")),
    };

    let bundle = PreKeyBundle::new(
        registration_id,
        recipient.0.device_id(),
        prekey_tuple,
        signed_prekey_id.into(),
        signed_prekey_pub,
        signed_prekey_signature.to_vec(),
        kyber_prekey_id.into(),
        kyber_prekey_pub,
        kyber_prekey_signature.to_vec(),
        identity_key_pub.into(),
    )
    .map_err(signal_error_to_js)?;

    let mut rng = rand::rng();
    protocol::process_prekey_bundle(
        &recipient.0,
        &local_address.0,
        &mut session_store.0,
        &mut identity_store.0,
        &bundle,
        now_system_time(),
        &mut rng,
    )
    .await
    .map_err(signal_error_to_js)?;

    Ok(())
}

#[wasm_bindgen(js_name = encryptMessage)]
pub async fn encrypt_message(
    plaintext: &[u8],
    recipient: &WasmProtocolAddress,
    local_address: &WasmProtocolAddress,
    session_store: &mut WasmInMemSessionStore,
    identity_store: &mut WasmInMemIdentityKeyStore,
) -> Result<WasmCiphertext, JsValue> {
    let mut rng = rand::rng();
    let ciphertext = protocol::message_encrypt(
        plaintext,
        &recipient.0,
        &local_address.0,
        &mut session_store.0,
        &mut identity_store.0,
        now_system_time(),
        &mut rng,
    )
    .await
    .map_err(signal_error_to_js)?;

    Ok(WasmCiphertext {
        message_type: ciphertext.message_type().into(),
        body: ciphertext.serialize().to_vec(),
    })
}

#[allow(clippy::too_many_arguments)]
#[wasm_bindgen(js_name = decryptMessage)]
pub async fn decrypt_message(
    ciphertext: &[u8],
    message_type: WasmCiphertextMessageType,
    sender: &WasmProtocolAddress,
    local_address: &WasmProtocolAddress,
    session_store: &mut WasmInMemSessionStore,
    identity_store: &mut WasmInMemIdentityKeyStore,
    prekey_store: &mut WasmInMemPreKeyStore,
    signed_prekey_store: &WasmInMemSignedPreKeyStore,
    kyber_prekey_store: &mut WasmInMemKyberPreKeyStore,
) -> Result<WasmDecryptResult, JsValue> {
    let mut rng = rand::rng();

    let msg_type = CiphertextMessageType::from(message_type);

    let ciphertext_msg: CiphertextMessage = match msg_type {
        CiphertextMessageType::Whisper => CiphertextMessage::SignalMessage(
            SignalMessage::try_from(ciphertext).map_err(signal_error_to_js)?,
        ),
        CiphertextMessageType::PreKey => CiphertextMessage::PreKeySignalMessage(
            PreKeySignalMessage::try_from(ciphertext).map_err(signal_error_to_js)?,
        ),
        _ => {
            return Err(validation_error(&format!(
                "Unsupported message type for decrypt: {msg_type:?}"
            )));
        }
    };

    prekey_store.0.consumed.clear();
    kyber_prekey_store.0.consumed.clear();

    let plaintext = protocol::message_decrypt(
        &ciphertext_msg,
        &sender.0,
        &local_address.0,
        &mut session_store.0,
        &mut identity_store.0,
        &mut prekey_store.0,
        &signed_prekey_store.0,
        &mut kyber_prekey_store.0,
        &mut rng,
    )
    .await
    .map_err(signal_error_to_js)?;

    let consumed_kyber = std::mem::take(&mut kyber_prekey_store.0.consumed);
    let consumed_ec = std::mem::take(&mut prekey_store.0.consumed);
    let (kyber_pre_key_id, signed_pre_key_id) = match consumed_kyber.last() {
        Some((kyber_id, signed_id)) => (Some(*kyber_id), Some(*signed_id)),
        None => (None, None),
    };

    Ok(WasmDecryptResult {
        plaintext,
        kyber_pre_key_id,
        signed_pre_key_id,
        one_time_pre_key_id: consumed_ec.last().copied(),
    })
}

#[wasm_bindgen(js_name = createSenderKeyDistribution)]
pub async fn create_sender_key_distribution(
    local_address: &WasmProtocolAddress,
    distribution_id: &str,
    sender_key_store: &mut WasmInMemSenderKeyStore,
) -> Result<Vec<u8>, JsValue> {
    let distribution_uuid = parse_distribution_id(distribution_id)?;
    let mut rng = rand::rng();
    let sender_key_distribution = protocol::create_sender_key_distribution_message(
        &local_address.0,
        distribution_uuid,
        &mut sender_key_store.0,
        &mut rng,
    )
    .await
    .map_err(signal_error_to_js)?;

    Ok(sender_key_distribution.serialized().to_vec())
}

#[wasm_bindgen(js_name = processSenderKeyDistribution)]
pub async fn process_sender_key_distribution(
    sender_address: &WasmProtocolAddress,
    distribution_message: &[u8],
    sender_key_store: &mut WasmInMemSenderKeyStore,
) -> Result<(), JsValue> {
    let sender_key_distribution =
        SenderKeyDistributionMessage::try_from(distribution_message).map_err(signal_error_to_js)?;
    protocol::process_sender_key_distribution_message(
        &sender_address.0,
        &sender_key_distribution,
        &mut sender_key_store.0,
    )
    .await
    .map_err(signal_error_to_js)?;
    Ok(())
}

#[wasm_bindgen(js_name = encryptGroupMessage)]
pub async fn encrypt_group_message(
    local_address: &WasmProtocolAddress,
    distribution_id: &str,
    plaintext: &[u8],
    sender_key_store: &mut WasmInMemSenderKeyStore,
) -> Result<Vec<u8>, JsValue> {
    let distribution_uuid = parse_distribution_id(distribution_id)?;
    let mut rng = rand::rng();
    let ciphertext = protocol::group_encrypt(
        &mut sender_key_store.0,
        &local_address.0,
        distribution_uuid,
        plaintext,
        &mut rng,
    )
    .await
    .map_err(signal_error_to_js)?;

    Ok(ciphertext.serialized().to_vec())
}

#[wasm_bindgen(js_name = decryptGroupMessage)]
pub async fn decrypt_group_message(
    sender_address: &WasmProtocolAddress,
    ciphertext: &[u8],
    sender_key_store: &mut WasmInMemSenderKeyStore,
) -> Result<Vec<u8>, JsValue> {
    let plaintext = protocol::group_decrypt(ciphertext, &mut sender_key_store.0, &sender_address.0)
        .await
        .map_err(signal_error_to_js)?;

    Ok(plaintext)
}

fn build_fingerprint(
    local_uuid: &str,
    local_identity_key: &WasmPublicKey,
    contact_uuid: &str,
    contact_identity_key: &WasmPublicKey,
) -> Result<Fingerprint, JsValue> {
    let local_key: IdentityKey = local_identity_key.0.into();
    let contact_key: IdentityKey = contact_identity_key.0.into();

    Fingerprint::new(
        FINGERPRINT_VERSION,
        FINGERPRINT_ITERATIONS,
        local_uuid.as_bytes(),
        &local_key,
        contact_uuid.as_bytes(),
        &contact_key,
    )
    .map_err(fingerprint_error_to_js)
}

#[wasm_bindgen(js_name = generateSafetyNumber)]
pub fn generate_safety_number(
    local_uuid: &str,
    local_identity_key: &WasmPublicKey,
    contact_uuid: &str,
    contact_identity_key: &WasmPublicKey,
) -> Result<WasmSafetyNumber, JsValue> {
    let fingerprint = build_fingerprint(
        local_uuid,
        local_identity_key,
        contact_uuid,
        contact_identity_key,
    )?;

    Ok(WasmSafetyNumber {
        displayable: fingerprint.display.to_string(),
        scannable: fingerprint
            .scannable
            .serialize()
            .map_err(fingerprint_error_to_js)?,
    })
}

#[wasm_bindgen(js_name = verifyScannableFingerprint)]
pub fn verify_scannable_fingerprint(
    scanned: &[u8],
    local_uuid: &str,
    local_identity_key: &WasmPublicKey,
    contact_uuid: &str,
    contact_identity_key: &WasmPublicKey,
) -> Result<bool, JsValue> {
    let fingerprint = build_fingerprint(
        local_uuid,
        local_identity_key,
        contact_uuid,
        contact_identity_key,
    )?;

    fingerprint
        .scannable
        .compare(scanned)
        .map_err(fingerprint_error_to_js)
}

#[wasm_bindgen(js_name = verifySafetyNumber)]
pub fn verify_safety_number(
    scanned: &[u8],
    local_uuid: &str,
    local_identity_key: &WasmPublicKey,
    contact_uuid: &str,
    contact_identity_key: &WasmPublicKey,
) -> Result<bool, JsValue> {
    use subtle::ConstantTimeEq;

    let expected = generate_safety_number(
        local_uuid,
        local_identity_key,
        contact_uuid,
        contact_identity_key,
    )?;

    let valid = scanned.ct_eq(&expected.scannable);
    Ok(valid.into())
}

#[wasm_bindgen(js_name = signWithIdentityKey)]
pub fn sign_with_identity_key(
    identity_private_key: &WasmPrivateKey,
    message: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let mut rng = rand::rng();
    let signature = identity_private_key
        .0
        .calculate_signature(message, &mut rng)
        .map_err(to_js_error)?;
    Ok(signature.into_vec())
}

#[wasm_bindgen(js_name = verifyIdentitySignature)]
#[must_use]
pub fn verify_identity_signature(
    identity_public_key: &WasmPublicKey,
    message: &[u8],
    signature: &[u8],
) -> bool {
    identity_public_key.0.verify_signature(message, signature)
}

#[wasm_bindgen]
pub fn generate_random_bytes(length: usize) -> Result<Vec<u8>, JsValue> {
    if length > MAX_RANDOM_BYTES_LENGTH {
        return Err(validation_error(&format!(
            "Requested length {length} exceeds maximum allowed {MAX_RANDOM_BYTES_LENGTH} bytes"
        )));
    }
    let mut bytes = vec![0u8; length];
    getrandom::fill(&mut bytes).map_err(|e| validation_error(&format!("CSPRNG error: {e}")))?;
    Ok(bytes)
}

#[wasm_bindgen]
pub fn generate_attachment_key() -> Result<Vec<u8>, JsValue> {
    generate_random_bytes(ATTACHMENT_KEY_SIZE)
}

#[wasm_bindgen]
#[must_use]
pub fn generate_uuid() -> Vec<u8> {
    Uuid::new_v4().as_bytes().to_vec()
}

#[wasm_bindgen]
pub fn uuid_to_string(bytes: &[u8]) -> Result<String, JsValue> {
    if bytes.len() != 16 {
        return Err(validation_error("UUID must be 16 bytes"));
    }
    let uuid = Uuid::from_slice(bytes).map_err(to_js_error)?;
    Ok(uuid.to_string())
}

#[wasm_bindgen]
pub fn uuid_from_string(s: &str) -> Result<Vec<u8>, JsValue> {
    let uuid = Uuid::parse_str(s).map_err(to_js_error)?;
    Ok(uuid.as_bytes().to_vec())
}

#[wasm_bindgen]
pub fn message_type_signal() -> WasmCiphertextMessageType {
    WasmCiphertextMessageType::SignalMessage
}

#[wasm_bindgen]
pub fn message_type_pre_key() -> WasmCiphertextMessageType {
    WasmCiphertextMessageType::PreKeySignalMessage
}

#[wasm_bindgen]
pub fn message_type_sender_key() -> WasmCiphertextMessageType {
    WasmCiphertextMessageType::SenderKey
}

#[wasm_bindgen]
pub fn ratchet_key_of_ciphertext(
    bytes: &[u8],
    message_type: WasmCiphertextMessageType,
) -> Result<Option<Vec<u8>>, JsValue> {
    let msg_type = CiphertextMessageType::from(message_type);
    match msg_type {
        CiphertextMessageType::Whisper => Ok(Some(
            SignalMessage::try_from(bytes)
                .map_err(signal_error_to_js)?
                .sender_ratchet_key()
                .serialize()
                .to_vec(),
        )),
        CiphertextMessageType::PreKey => Ok(Some(
            PreKeySignalMessage::try_from(bytes)
                .map_err(signal_error_to_js)?
                .message()
                .sender_ratchet_key()
                .serialize()
                .to_vec(),
        )),
        CiphertextMessageType::SenderKey => Ok(None),
        CiphertextMessageType::Plaintext => Err(validation_error(
            "Plaintext content carries no sender ratchet key",
        )),
    }
}

impl_redacted_debug!(
    WasmPrivateKey,
    WasmPublicKey,
    WasmIdentityKeyPair,
    WasmProtocolAddress,
    WasmInMemIdentityKeyStore,
    WasmInMemSessionStore,
    WasmInMemPreKeyStore,
    WasmInMemSignedPreKeyStore,
    WasmInMemKyberPreKeyStore,
    WasmInMemSenderKeyStore,
    WasmPreKey,
    WasmSignedPreKey,
    WasmKyberPreKey,
    WasmCiphertext,
    WasmDecryptResult,
    WasmSafetyNumber,
    WasmGroupMasterKey,
    WasmGroupIdentifier,
    WasmGroupSecretParams,
);
