//! libsignal Store 実装 + セッション確立・暗号化/復号 API
//!
//! libsignal v0.96.2 (PQXDH + SPQR Triple Ratchet) にアップグレード済み。
//! 主な変更:
//! - `PreKeyBundle::new` が 10 引数化、Kyber 必須 (PQXDH 必須、X3DH フォールバック廃止)
//! - `message_encrypt` / `message_decrypt_prekey` に `local_address` と `now` が追加
//! - `DeviceId` が newtype (u8, 1..=127) 化 — `DeviceId::new()` で明示構築
//!
//! libsignal の protocol 関数は async だが、Store の trait objects が Send ではないため、
//! flutter_rust_bridge の async ラッパーと互換性がない。
//! 解決策: 同期関数内で専用の single-thread runtime を使って block_on する。

use flutter_rust_bridge::frb;
use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const MAX_SIGNAL_WIRE_BYTES: usize = 262_144;
const SIGNAL_PAD_MAGIC: &[u8; 8] = b"ARCPAD\x01\x00";
const SIGNAL_MIN_PADDED_BYTES: usize = 256;
const TIMESTAMP_BUCKET_SECS: u64 = 60;
const PEER_STRIPE_COUNT: usize = 64;

fn coarsened_session_timestamp() -> SystemTime {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() / TIMESTAMP_BUCKET_SECS) * TIMESTAMP_BUCKET_SECS)
        .unwrap_or(0);
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn pad_signal_plaintext_iso7816(plain: &[u8]) -> Result<Vec<u8>, String> {
    let min_needed = SIGNAL_PAD_MAGIC
        .len()
        .checked_add(plain.len())
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| "Plaintext size overflow".to_string())?;
    if min_needed > MAX_SIGNAL_WIRE_BYTES {
        return Err(format!(
            "Plaintext with ISO/IEC 7816-4 padding exceeds max allowed wire size ({min_needed} > {MAX_SIGNAL_WIRE_BYTES})"
        ));
    }
    let next_pow2 = min_needed.max(SIGNAL_MIN_PADDED_BYTES).next_power_of_two();
    let target_len = next_pow2.min(MAX_SIGNAL_WIRE_BYTES);
    let mut padded = vec![0u8; target_len];
    padded[..SIGNAL_PAD_MAGIC.len()].copy_from_slice(SIGNAL_PAD_MAGIC);
    padded[SIGNAL_PAD_MAGIC.len()..SIGNAL_PAD_MAGIC.len() + plain.len()].copy_from_slice(plain);
    padded[SIGNAL_PAD_MAGIC.len() + plain.len()] = 0x80;
    Ok(padded)
}

fn unpad_signal_plaintext_iso7816(mut raw: Vec<u8>) -> Result<Vec<u8>, String> {
    if !raw.starts_with(SIGNAL_PAD_MAGIC) {
        return Ok(raw);
    }
    let prefix_len = SIGNAL_PAD_MAGIC.len();
    let mut idx = raw.len();
    while idx > prefix_len {
        idx -= 1;
        match raw[idx] {
            0x00 => continue,
            0x80 => {
                let out = raw[prefix_len..idx].to_vec();
                raw.zeroize();
                return Ok(out);
            }
            _ => break,
        }
    }
    raw.zeroize();
    Err("Malformed ISO/IEC 7816-4 Signal plaintext padding".to_string())
}

fn peer_stripe_index(peer_address: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in peer_address.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h as usize) % PEER_STRIPE_COUNT
}

fn validate_wire_len(label: &str, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_SIGNAL_WIRE_BYTES {
        return Err(format!(
            "{label} exceeds max allowed wire size ({} > {MAX_SIGNAL_WIRE_BYTES})",
            bytes.len()
        ));
    }
    Ok(())
}

// ============================================================
// グローバル状態
// ============================================================

lazy_static::lazy_static! {
    static ref STORE: Mutex<Option<InMemSignalProtocolStore>> = Mutex::new(None);
    static ref SESSION_MAP: Mutex<HashMap<String, bool>> = Mutex::new(HashMap::new());
    static ref PEER_STRIPES: Vec<Mutex<()>> = (0..PEER_STRIPE_COUNT).map(|_| Mutex::new(())).collect();
}

thread_local! {
    static LOCAL_RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Failed to create tokio runtime");
}

/// 内部 async 関数を同期的に実行するヘルパー（スレッドローカル Runtime 再利用で高速化）
fn block_on<F: std::future::Future>(f: F) -> F::Output {
    LOCAL_RUNTIME.with(|rt| rt.block_on(f))
}

/// u32 -> DeviceId 変換ヘルパー (libsignal v0.92 以降 `DeviceId::new` 必須、1..=127)
fn to_device_id(id: u32) -> Result<DeviceId, String> {
    if id == 0 || id > 127 {
        return Err(format!("Invalid device id {id}: must be 1..=127"));
    }
    DeviceId::new(id as u8).map_err(|e| format!("Invalid device id {id}: {e}"))
}

// ============================================================
// ストア初期化
// ============================================================

/// ストアを初期化（アプリ起動時に1回呼ぶ）
#[frb(sync)]
pub fn init_signal_store(
    mut identity_key_pair_bytes: Vec<u8>,
    registration_id: u32,
) -> Result<(), String> {
    let parsed = IdentityKeyPair::try_from(identity_key_pair_bytes.as_slice());
    identity_key_pair_bytes.zeroize();
    let identity_key_pair = parsed.map_err(|_| "Invalid identity key pair".to_string())?;

    let store = InMemSignalProtocolStore::new(identity_key_pair, registration_id)
        .map_err(|e| format!("Failed to create store: {e}"))?;

    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let mut sessions = SESSION_MAP.lock().map_err(|e| format!("Lock error: {e}"))?;
    *guard = Some(store);
    sessions.clear();

    Ok(())
}

/// Signed PreKey をストアに登録
#[frb(sync)]
pub fn store_signed_pre_key(
    key_id: u32,
    public_key_bytes: Vec<u8>,
    mut private_key_bytes: Vec<u8>,
    signature_bytes: Vec<u8>,
) -> Result<(), String> {
    let public_key = PublicKey::deserialize(&public_key_bytes)
        .map_err(|e| {
            private_key_bytes.zeroize();
            format!("Invalid public key: {e}")
        })?;
    let parsed_priv = PrivateKey::deserialize(&private_key_bytes);
    private_key_bytes.zeroize();
    let Ok(private_key) = parsed_priv else {
        return Err("Invalid prekey scalar".to_string());
    };

    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard.as_mut().ok_or("Store not initialized")?;

    let key_pair = KeyPair::new(public_key, private_key);

    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let record = SignedPreKeyRecord::new(
        SignedPreKeyId::from(key_id),
        Timestamp::from_epoch_millis(timestamp * 1000),
        &key_pair,
        &signature_bytes,
    );

    block_on(SignedPreKeyStore::save_signed_pre_key(
        store,
        SignedPreKeyId::from(key_id),
        &record,
    ))
    .map_err(|e| format!("Failed to store signed pre key: {e}"))?;

    Ok(())
}

/// One-Time PreKey をストアに登録
#[frb(sync)]
pub fn store_one_time_pre_key(
    key_id: u32,
    public_key_bytes: Vec<u8>,
    mut private_key_bytes: Vec<u8>,
) -> Result<(), String> {
    let public_key = PublicKey::deserialize(&public_key_bytes)
        .map_err(|e| {
            private_key_bytes.zeroize();
            format!("Invalid public key: {e}")
        })?;
    let parsed_priv = PrivateKey::deserialize(&private_key_bytes);
    private_key_bytes.zeroize();
    let Ok(private_key) = parsed_priv else {
        return Err("Invalid prekey scalar".to_string());
    };

    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard.as_mut().ok_or("Store not initialized")?;

    let key_pair = KeyPair::new(public_key, private_key);

    let record = PreKeyRecord::new(PreKeyId::from(key_id), &key_pair);

    block_on(PreKeyStore::save_pre_key(
        store,
        PreKeyId::from(key_id),
        &record,
    ))
    .map_err(|e| format!("Failed to store pre key: {e}"))?;

    Ok(())
}

// ============================================================
// セッション確立
// ============================================================

/// セッションを確立（送信者側 - Alice）
///
/// v0.92 以降 PQXDH 必須のため、Kyber PreKey (ML-KEM-1024) の提供は必須。
/// X3DH フォールバックは廃止された。
///
/// v0.94: `process_prekey_bundle` が local_address (own_address) を要求するため
/// 呼び出し側で渡す必要がある。
#[frb(sync)]
pub fn establish_session(
    own_address: String,
    own_device_id: u32,
    peer_address: String,
    peer_device_id: u32,
    peer_registration_id: u32,
    peer_identity_key_bytes: Vec<u8>,
    peer_signed_pre_key_id: u32,
    peer_signed_pre_key_bytes: Vec<u8>,
    peer_signed_pre_key_signature: Vec<u8>,
    peer_one_time_pre_key_id: Option<u32>,
    peer_one_time_pre_key_bytes: Option<Vec<u8>>,
    // PQXDH 必須 (v0.92+)
    peer_kyber_pre_key_id: u32,
    peer_kyber_pre_key_bytes: Vec<u8>,
    peer_kyber_pre_key_signature: Vec<u8>,
) -> Result<(), String> {
    let _peer_stripe = PEER_STRIPES[peer_stripe_index(&peer_address)]
        .lock()
        .map_err(|e| format!("Peer lock error: {e}"))?;
    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard.as_mut().ok_or("Store not initialized")?;

    let own_addr = ProtocolAddress::new(own_address, to_device_id(own_device_id)?);
    let peer_addr = ProtocolAddress::new(peer_address.clone(), to_device_id(peer_device_id)?);

    let peer_identity_key = IdentityKey::decode(&peer_identity_key_bytes)
        .map_err(|e| format!("Invalid peer identity key: {e}"))?;

    let peer_signed_pre_key = PublicKey::deserialize(&peer_signed_pre_key_bytes)
        .map_err(|e| format!("Invalid peer signed pre key: {e}"))?;

    let peer_kyber_public = kem::PublicKey::deserialize(&peer_kyber_pre_key_bytes)
        .map_err(|e| format!("Invalid peer KyberPreKey: {e}"))?;

    let one_time_pre_key = match (&peer_one_time_pre_key_id, &peer_one_time_pre_key_bytes) {
        (Some(_id), Some(bytes)) => Some(
            PublicKey::deserialize(bytes)
                .map_err(|e| format!("Invalid peer one-time pre key: {e}"))?,
        ),
        (None, None) => None,
        _ => return Err("One-time prekey id and key must be supplied together".to_string()),
    };

    let bundle = PreKeyBundle::new(
        peer_registration_id,
        to_device_id(peer_device_id)?,
        peer_one_time_pre_key_id
            .zip(one_time_pre_key)
            .map(|(id, key)| (PreKeyId::from(id), key)),
        SignedPreKeyId::from(peer_signed_pre_key_id),
        peer_signed_pre_key,
        peer_signed_pre_key_signature,
        KyberPreKeyId::from(peer_kyber_pre_key_id),
        peer_kyber_public,
        peer_kyber_pre_key_signature,
        peer_identity_key,
    )
    .map_err(|e| format!("Failed to create PreKeyBundle: {e}"))?;

    block_on(process_prekey_bundle(
        &peer_addr,
        &own_addr,
        &mut store.session_store,
        &mut store.identity_store,
        &bundle,
        coarsened_session_timestamp(),
        &mut OsRng.unwrap_err(),
    ))
    .map_err(|e| format!("Failed to process prekey bundle: {e}"))?;

    let mut sessions = SESSION_MAP.lock().map_err(|e| format!("Lock error: {e}"))?;
    sessions.insert(peer_address, true);

    Ok(())
}

/// KyberPreKey を Rust ストアに保存（受信側の PQXDH 復号用）
#[frb(sync)]
pub fn store_kyber_pre_key(mut kyber_pre_key_record_bytes: Vec<u8>) -> Result<(), String> {
    validate_wire_len("KyberPreKey record", &kyber_pre_key_record_bytes).map_err(|e| {
        kyber_pre_key_record_bytes.zeroize();
        e
    })?;
    let parsed_record = KyberPreKeyRecord::deserialize(&kyber_pre_key_record_bytes);
    kyber_pre_key_record_bytes.zeroize();
    let record = parsed_record.map_err(|e| format!("Invalid KyberPreKey record: {e}"))?;

    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard.as_mut().ok_or("Store not initialized")?;

    let key_id = record
        .id()
        .map_err(|e| format!("Failed to get KyberPreKey ID: {e}"))?;

    block_on(KyberPreKeyStore::save_kyber_pre_key(
        &mut store.kyber_pre_key_store,
        key_id,
        &record,
    ))
    .map_err(|e| format!("Failed to store KyberPreKey: {e}"))?;

    Ok(())
}

/// セッションが存在するか確認
#[frb(sync)]
pub fn has_signal_session(peer_address: String) -> bool {
    let sessions = SESSION_MAP.lock().unwrap_or_else(|e| e.into_inner());
    sessions.contains_key(&peer_address)
}

// ============================================================
// メッセージ暗号化/復号
// ============================================================

/// メッセージを暗号化
///
/// v0.92 以降は SPQR Triple Ratchet を自動適用 (新規セッションのみ)。
/// 既存の Double Ratchet セッションは互換性のため従来通り動作する。
///
/// `own_address` / `own_device_id` は SPQR Triple Ratchet の送信側 local_address。
/// Dart 側はログイン中ユーザーの UID + デバイス ID (Arc は単一デバイスモデルなので 1) を渡す。
#[frb(sync)]
pub fn signal_encrypt(
    own_address: String,
    own_device_id: u32,
    peer_address: String,
    peer_device_id: u32,
    mut plaintext: Vec<u8>,
) -> Result<SignalEncryptResult, String> {
    let padded_res = pad_signal_plaintext_iso7816(&plaintext);
    plaintext.zeroize();
    let mut padded_plaintext = zeroize::Zeroizing::new(padded_res?);
    let own_addr = ProtocolAddress::new(own_address, to_device_id(own_device_id)?);

    let _peer_stripe = PEER_STRIPES[peer_stripe_index(&peer_address)]
        .lock()
        .map_err(|e| format!("Peer lock error: {e}"))?;
    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard
        .as_mut()
        .ok_or_else(|| "Store not initialized".to_string())?;

    let peer_addr = ProtocolAddress::new(peer_address, to_device_id(peer_device_id)?);

    let encrypt_res = block_on(message_encrypt(
        &padded_plaintext,
        &peer_addr,
        &own_addr,
        &mut store.session_store,
        &mut store.identity_store,
        coarsened_session_timestamp(),
        &mut OsRng.unwrap_err(),
    ));
    padded_plaintext.zeroize();
    let ciphertext = encrypt_res.map_err(|e| format!("Encryption failed: {e}"))?;

    let msg_type = ciphertext.message_type() as u8;
    let serialized = ciphertext.serialize().to_vec();

    Ok(SignalEncryptResult {
        ciphertext: serialized,
        message_type: msg_type,
    })
}

/// メッセージを復号
///
/// `own_address` / `own_device_id` は SPQR Triple Ratchet の受信側 local_address。
#[frb(sync)]
pub fn signal_decrypt(
    own_address: String,
    own_device_id: u32,
    peer_address: String,
    peer_device_id: u32,
    ciphertext: Vec<u8>,
    message_type: u8,
) -> Result<Vec<u8>, String> {
    validate_wire_len("Ciphertext", &ciphertext)?;
    let own_addr = ProtocolAddress::new(own_address, to_device_id(own_device_id)?);

    let _peer_stripe = PEER_STRIPES[peer_stripe_index(&peer_address)]
        .lock()
        .map_err(|e| format!("Peer lock error: {e}"))?;
    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard.as_mut().ok_or("Store not initialized")?;

    let peer_addr = ProtocolAddress::new(peer_address.clone(), to_device_id(peer_device_id)?);

    let raw_plaintext = if message_type == CiphertextMessageType::PreKey as u8 {
        let msg = PreKeySignalMessage::try_from(ciphertext.as_slice())
            .map_err(|e| format!("Invalid PreKeySignalMessage: {e}"))?;

        block_on(message_decrypt_prekey(
            &msg,
            &peer_addr,
            &own_addr,
            &mut store.session_store,
            &mut store.identity_store,
            &mut store.pre_key_store,
            &mut store.signed_pre_key_store,
            &mut store.kyber_pre_key_store,
            &mut OsRng.unwrap_err(),
        ))
        .map_err(|e| format!("PreKey decryption failed: {e}"))?
        .plaintext
    } else if message_type == CiphertextMessageType::Whisper as u8 {
        let msg = SignalMessage::try_from(ciphertext.as_slice())
            .map_err(|e| format!("Invalid SignalMessage: {e}"))?;

        block_on(message_decrypt_signal(
            &msg,
            &peer_addr,
            &own_addr,
            &mut store.session_store,
            &mut store.identity_store,
            &mut OsRng.unwrap_err(),
        ))
        .map_err(|e| format!("Signal decryption failed: {e}"))?
    } else {
        return Err(format!("Unsupported Signal message type: {message_type}"));
    };

    let plaintext = unpad_signal_plaintext_iso7816(raw_plaintext)?;
    let mut sessions = SESSION_MAP.lock().map_err(|e| format!("Lock error: {e}"))?;
    sessions.insert(peer_address, true);
    Ok(plaintext)
}

// ============================================================
// セッション永続化
// ============================================================

/// `SessionRecord` が有効な `current_session` を持つか判定する。
///
/// libsignal v0.107.0+ (`v0.108.8`) の `SessionRecord::new_fresh()` は `TahiniSessionManagementState`
/// を含むため `serialize()` が空 (`vec![]`) ではなく `[26, 0]` (2B) を返す。
/// `SessionState::remote_registration_id()` は infallible であり、
/// `SessionRecord::remote_registration_id()` は `current_session.is_some()` のときのみ `Ok` を返す。
fn has_current_state(record: &SessionRecord) -> bool {
    record.remote_registration_id().is_ok()
}

fn has_any_session_state(record: &SessionRecord) -> bool {
    has_current_state(record) || record.archived_session_count() > 0
}

/// セッションレコードをバイト列としてエクスポート
#[frb(sync)]
pub fn export_session(
    peer_address: String,
    peer_device_id: u32,
) -> Result<Option<Vec<u8>>, String> {
    let guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard.as_ref().ok_or("Store not initialized")?;

    let peer_addr = ProtocolAddress::new(peer_address, to_device_id(peer_device_id)?);

    let session = block_on(SessionStore::load_session(&store.session_store, &peer_addr))
        .map_err(|e| format!("Failed to load session: {e}"))?;

    match session {
        Some(record) => {
            if !has_any_session_state(&record) {
                return Ok(None);
            }
            let bytes = record
                .serialize()
                .map_err(|e| format!("Failed to serialize session: {e}"))?;
            if bytes.is_empty() {
                return Ok(None);
            }
            Ok(Some(bytes))
        }
        None => Ok(None),
    }
}

/// バイト列からセッションレコードをインポート
#[frb(sync)]
pub fn import_session(
    peer_address: String,
    peer_device_id: u32,
    mut session_bytes: Vec<u8>,
) -> Result<(), String> {
    if session_bytes.is_empty() {
        return Err("Invalid session record: empty bytes".to_string());
    }
    validate_wire_len("Session record", &session_bytes).map_err(|e| {
        session_bytes.zeroize();
        e
    })?;
    let parsed_record = SessionRecord::deserialize(&session_bytes);
    session_bytes.zeroize();
    let record = parsed_record.map_err(|e| format!("Invalid session record: {e}"))?;
    if !has_any_session_state(&record) {
        return Err("Invalid session record: missing session state".to_string());
    }

    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard.as_mut().ok_or("Store not initialized")?;

    let peer_addr = ProtocolAddress::new(peer_address.clone(), to_device_id(peer_device_id)?);

    block_on(SessionStore::store_session(
        &mut store.session_store,
        &peer_addr,
        &record,
    ))
    .map_err(|e| format!("Failed to store session: {e}"))?;

    let mut sessions = SESSION_MAP.lock().map_err(|e| format!("Lock error: {e}"))?;
    if has_current_state(&record) {
        sessions.insert(peer_address, true);
    } else {
        sessions.remove(&peer_address);
    }

    Ok(())
}

/// 全セッションおよびインメモリストア（Identity / PreKey / Session）を一括クリア
///
/// アカウント切替・全鍵リセット・テスト teardown 時に、前アカウントの秘密鍵・
/// セッション・TOFU pin が RAM 上の `STORE` に残留するのを防ぐ。
/// ロック順序は他関数と同じく `STORE` -> `SESSION_MAP` に統一する。
///
/// 戻り値: クリアしたエントリ数
#[frb(sync)]
pub fn clear_all_signal_sessions() -> Result<u32, String> {
    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let mut sessions = SESSION_MAP.lock().map_err(|e| format!("Lock error: {e}"))?;
    *guard = None;
    let count = sessions.len() as u32;
    sessions.clear();
    Ok(count)
}

/// アクティブな送信セッションを Tahini `previous_sessions` へ退避し、次回送信で新規 PQXDH 確立を促す
///
/// `delete_signal_session` と異なり、旧ラチェット状態を `SessionRecord` 内の `previous_sessions`
/// リングバッファに保持するため、相手が旧セッションで暗号化して送信中だった遅延メッセージも復号できる。
/// チャット完全削除・Identity Key 変更・破損 blob 隔離時は本関数ではなく `delete_signal_session` を使う。
#[frb(sync)]
pub fn archive_signal_session(peer_address: String) -> Result<bool, String> {
    let _peer_stripe = PEER_STRIPES[peer_stripe_index(&peer_address)]
        .lock()
        .map_err(|e| format!("Peer lock error: {e}"))?;
    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let mut archived = false;
    if let Some(store) = guard.as_mut() {
        let peer_addr = ProtocolAddress::new(peer_address.clone(), to_device_id(1)?);
        if let Some(mut record) = block_on(SessionStore::load_session(&store.session_store, &peer_addr))
            .map_err(|e| format!("Failed to load session for archive: {e}"))?
        {
            if has_current_state(&record) {
                record
                    .archive_current_state()
                    .map_err(|e| format!("Failed to archive session state: {e}"))?;
                block_on(SessionStore::store_session(
                    &mut store.session_store,
                    &peer_addr,
                    &record,
                ))
                .map_err(|e| format!("Failed to persist archived session: {e}"))?;
                archived = true;
            } else if record.archived_session_count() > 0 {
                archived = true;
            }
        }
    }
    let mut sessions = SESSION_MAP.lock().map_err(|e| format!("Lock error: {e}"))?;
    sessions.remove(&peer_address);
    Ok(archived)
}

/// セッションを削除（SESSION_MAP + セッションストアの record を空で上書き）
///
/// **identity store には触れない**。ピアの Identity Key 信頼情報 (TOFU pin) は
/// セッション削除では消さない — 消すと再確立時に MITM 検知が効かなくなるため。
/// identity のリセットが必要な場合は `reset_peer_identity` を明示的に呼ぶ。
#[frb(sync)]
pub fn delete_signal_session(peer_address: String) -> Result<(), String> {
    // Keep both representations atomic using the same lock order as establish/import.
    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    if let Some(store) = guard.as_mut() {
        let peer_addr = ProtocolAddress::new(peer_address.clone(), to_device_id(1)?);
        let empty_session = SessionRecord::new_fresh();
        block_on(SessionStore::store_session(
            &mut store.session_store,
            &peer_addr,
            &empty_session,
        ))
        .map_err(|e| format!("Failed to clear session: {e}"))?;
    }

    // SESSION_MAP からエントリ削除
    let mut sessions = SESSION_MAP.lock().map_err(|e| format!("Lock error: {e}"))?;
    sessions.remove(&peer_address);

    Ok(())
}

/// ピアの Identity Key 信頼情報をリセット（untrusted identity エラー時に呼ぶ）
///
/// InMemSignalProtocolStore の identity_store に新しい Identity Key を
/// 保存し直すことで、次回のセッション確立で新しい鍵を受け入れる。
#[frb(sync)]
pub fn reset_peer_identity(
    peer_address: String,
    new_identity_key_bytes: Vec<u8>,
) -> Result<(), String> {
    let mut guard = STORE.lock().map_err(|e| format!("Lock error: {e}"))?;
    let store = guard.as_mut().ok_or("Store not initialized")?;

    let peer_addr = ProtocolAddress::new(peer_address, to_device_id(1)?);
    let new_identity_key = IdentityKey::decode(&new_identity_key_bytes)
        .map_err(|e| format!("Invalid identity key: {e}"))?;

    block_on(IdentityKeyStore::save_identity(
        &mut store.identity_store,
        &peer_addr,
        &new_identity_key,
    ))
    .map_err(|e| format!("Failed to save new identity: {e}"))?;

    // セッションもクリア（新しい鍵で再確立するため）— 失敗時は fail-closed
    block_on(async {
        let empty_session = SessionRecord::new_fresh();
        SessionStore::store_session(&mut store.session_store, &peer_addr, &empty_session).await
    })
    .map_err(|e| format!("Failed to clear session after identity reset: {e}"))?;

    let mut sessions = SESSION_MAP.lock().map_err(|e| format!("Lock error: {e}"))?;
    sessions.remove(peer_addr.name());

    Ok(())
}

// ============================================================
// 結果型
// ============================================================

pub struct SignalEncryptResult {
    pub ciphertext: Vec<u8>,
    pub message_type: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    lazy_static::lazy_static! {
        static ref TEST_MUTEX: Mutex<()> = Mutex::new(());
    }

    fn init_fresh_store_for_test() {
        let ikp = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
        init_signal_store(ikp.serialize().to_vec(), 1234).expect("init_signal_store");
    }

    #[test]
    fn deleted_or_reset_session_exports_as_none_and_rejects_empty_import() {
        let _lock = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        init_fresh_store_for_test();

        delete_signal_session("peer_a".into()).expect("delete_signal_session");
        assert!(!has_signal_session("peer_a".into()));
        assert_eq!(
            export_session("peer_a".into(), 1).expect("export_session after delete"),
            None,
            "SessionRecord::new_fresh() must never export as Some(vec![])"
        );

        let peer_ik = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
        reset_peer_identity("peer_a".into(), peer_ik.public_key().serialize().to_vec())
            .expect("reset_peer_identity");
        assert_eq!(
            export_session("peer_a".into(), 1).expect("export_session after reset"),
            None,
            "reset_peer_identity empty session must export as None"
        );

        assert!(
            import_session("peer_a".into(), 1, vec![]).is_err(),
            "empty session bytes must not be imported into SESSION_MAP"
        );
        let fresh_serialized = SessionRecord::new_fresh().serialize().expect("serialize fresh");
        assert!(
            import_session("peer_a".into(), 1, fresh_serialized).is_err(),
            "new_fresh() Tahini-only protobuf bytes ([26, 0]) must not be imported"
        );
        assert!(!has_signal_session("peer_a".into()));
    }

    #[test]
    fn clear_all_signal_sessions_resets_store_and_session_map() {
        let _lock = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        init_fresh_store_for_test();
        SESSION_MAP.lock().unwrap().insert("peer_x".into(), true);

        let cleared = clear_all_signal_sessions().expect("clear_all_signal_sessions");
        assert_eq!(cleared, 1);
        assert!(!has_signal_session("peer_x".into()));
        assert!(
            export_session("peer_x".into(), 1).is_err(),
            "STORE must be reset to None on clear_all_signal_sessions"
        );
    }

    #[test]
    fn oversized_wire_inputs_fail_closed() {
        let _lock = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        init_fresh_store_for_test();

        let oversized = vec![0u8; MAX_SIGNAL_WIRE_BYTES + 1];
        assert!(signal_decrypt(
            "me".into(),
            1,
            "peer".into(),
            1,
            oversized.clone(),
            2
        )
        .is_err());
        assert!(import_session("peer".into(), 1, oversized.clone()).is_err());
        assert!(store_kyber_pre_key(oversized).is_err());
    }

    #[test]
    fn iso7816_geometric_padding_equalizes_buckets_and_coarsens_time() {
        let short = pad_signal_plaintext_iso7816(b"ok").expect("pad short");
        let medium = pad_signal_plaintext_iso7816(&[0x41u8; 180]).expect("pad medium");
        assert_eq!(short.len(), 256);
        assert_eq!(medium.len(), 256);
        assert_eq!(unpad_signal_plaintext_iso7816(short).unwrap(), b"ok");
        assert_eq!(unpad_signal_plaintext_iso7816(medium).unwrap(), vec![0x41u8; 180]);

        let large = pad_signal_plaintext_iso7816(&[0x42u8; 300]).expect("pad large");
        assert_eq!(large.len(), 512);
        assert_eq!(unpad_signal_plaintext_iso7816(large).unwrap(), vec![0x42u8; 300]);

        let mut bad = SIGNAL_PAD_MAGIC.to_vec();
        bad.extend_from_slice(b"corrupt_no_marker");
        assert!(unpad_signal_plaintext_iso7816(bad).is_err());

        let bucket_secs = coarsened_session_timestamp()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(bucket_secs % TIMESTAMP_BUCKET_SECS, 0);
    }

    #[test]
    fn archived_session_exports_imports_and_decrypts_inflight_whisper() {
        let _lock = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let alice_ikp = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
        let alice_reg = 1001u32;
        let bob_ikp = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
        let bob_reg = 2002u32;

        // Bob generates SignedPreKey, OTPK, and KyberPreKey
        let bob_spk = crate::api::signal_protocol::generate_signed_pre_key(
            bob_ikp.serialize().to_vec(),
            7,
        )
        .expect("bob spk");
        let bob_otpk = crate::api::signal_protocol::generate_one_time_pre_key(11);
        let bob_kyber = crate::api::signal_protocol::generate_kyber_pre_key(
            bob_ikp.serialize().to_vec(),
            9,
        )
        .expect("bob kyber");

        // Alice establishes session with Bob and sends PreKey message
        init_signal_store(alice_ikp.serialize().to_vec(), alice_reg).expect("init alice");
        establish_session(
            "alice".into(),
            1,
            "bob".into(),
            1,
            bob_reg,
            bob_ikp.public_key().serialize().to_vec(),
            bob_spk.key_id,
            bob_spk.public_key.clone(),
            bob_spk.signature.clone(),
            Some(bob_otpk.key_id),
            Some(bob_otpk.public_key.clone()),
            bob_kyber.key_id,
            bob_kyber.public_key.clone(),
            bob_kyber.signature.clone(),
        )
        .expect("alice establish");
        let msg1 = signal_encrypt(
            "alice".into(),
            1,
            "bob".into(),
            1,
            b"hello-pqxdh".to_vec(),
        )
        .expect("alice encrypt 1");
        let msg_inflight = signal_encrypt(
            "alice".into(),
            1,
            "bob".into(),
            1,
            b"inflight-before-reset".to_vec(),
        )
        .expect("alice encrypt inflight");

        // Bob initializes store, installs prekeys, and decrypts msg1 (creating session with Alice)
        init_signal_store(bob_ikp.serialize().to_vec(), bob_reg).expect("init bob");
        store_signed_pre_key(
            bob_spk.key_id,
            bob_spk.public_key,
            bob_spk.private_key,
            bob_spk.signature,
        )
        .expect("store bob spk");
        store_one_time_pre_key(bob_otpk.key_id, bob_otpk.public_key, bob_otpk.private_key)
            .expect("store bob otpk");
        store_kyber_pre_key(bob_kyber.record_bytes).expect("store bob kyber");

        let plain1 = signal_decrypt(
            "bob".into(),
            1,
            "alice".into(),
            1,
            msg1.ciphertext,
            msg1.message_type,
        )
        .expect("bob decrypt 1");
        assert_eq!(plain1, b"hello-pqxdh");
        assert!(has_signal_session("alice".into()));

        // Bob archives current session instead of destroying it
        assert!(archive_signal_session("alice".into()).expect("archive"));
        assert!(!has_signal_session("alice".into()));

        // Archived record exports cleanly and survives store re-init + import
        let exported = export_session("alice".into(), 1)
            .expect("export archived")
            .expect("archived bytes must be Some");
        init_signal_store(bob_ikp.serialize().to_vec(), bob_reg).expect("reinit bob");
        import_session("alice".into(), 1, exported).expect("import archived");
        assert!(
            !has_signal_session("alice".into()),
            "archived-only import must not mark SESSION_MAP active"
        );

        // Bob can STILL decrypt Alice's in-flight Whisper message!
        let plain_inflight = signal_decrypt(
            "bob".into(),
            1,
            "alice".into(),
            1,
            msg_inflight.ciphertext,
            msg_inflight.message_type,
        )
        .expect("bob decrypt inflight on archived session");
        assert_eq!(plain_inflight, b"inflight-before-reset");
    }
}
