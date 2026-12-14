use flutter_rust_bridge::frb;
use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore;
use zeroize::Zeroize;

/// Signal Protocol の鍵ペアを生成
///
/// Identity Key Pair (X25519) を生成し、
/// 公開鍵と秘密鍵をバイト列で返す
#[frb(sync)]
pub fn generate_identity_key_pair() -> SignalKeyPairResult {
    let key_pair = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    let public_key = key_pair.public_key().serialize().to_vec();
    let private_key = key_pair.serialize().to_vec();

    SignalKeyPairResult {
        public_key,
        private_key,
    }
}

/// Signed PreKey を生成
#[frb(sync)]
pub fn generate_signed_pre_key(
    mut identity_key_pair_bytes: Vec<u8>,
    signed_pre_key_id: u32,
) -> Result<SignalSignedPreKeyResult, String> {
    let parsed = IdentityKeyPair::try_from(identity_key_pair_bytes.as_slice());
    identity_key_pair_bytes.zeroize();
    let identity_key_pair = parsed.map_err(|e| format!("Invalid identity key pair: {e}"))?;

    let signed_pre_key_pair = KeyPair::generate(&mut OsRng.unwrap_err());
    let signature = identity_key_pair
        .private_key()
        .calculate_signature(
            &signed_pre_key_pair.public_key.serialize(),
            &mut OsRng.unwrap_err(),
        )
        .map_err(|e| format!("Signature failed: {e}"))?;

    Ok(SignalSignedPreKeyResult {
        key_id: signed_pre_key_id,
        public_key: signed_pre_key_pair.public_key.serialize().to_vec(),
        private_key: signed_pre_key_pair.private_key.serialize().to_vec(),
        signature: signature.to_vec(),
    })
}

/// One-Time PreKey を生成
#[frb(sync)]
pub fn generate_one_time_pre_key(pre_key_id: u32) -> SignalKeyPairWithIdResult {
    let key_pair = KeyPair::generate(&mut OsRng.unwrap_err());

    SignalKeyPairWithIdResult {
        key_id: pre_key_id,
        public_key: key_pair.public_key.serialize().to_vec(),
        private_key: key_pair.private_key.serialize().to_vec(),
    }
}

/// KyberPreKey (ML-KEM-1024) を生成
///
/// PQXDH ハンドシェイクに使用。Identity Key で署名される。
/// 戻り値: KyberPreKeyRecord のシリアライズバイト列 + 公開鍵 + 署名
#[frb(sync)]
pub fn generate_kyber_pre_key(
    mut identity_key_pair_bytes: Vec<u8>,
    kyber_pre_key_id: u32,
) -> Result<SignalKyberPreKeyResult, String> {
    let parsed = IdentityKeyPair::try_from(identity_key_pair_bytes.as_slice());
    identity_key_pair_bytes.zeroize();
    let identity_key_pair = parsed.map_err(|e| format!("Invalid identity key pair: {e}"))?;

    let kyber_record = KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        KyberPreKeyId::from(kyber_pre_key_id),
        identity_key_pair.private_key(),
    )
    .map_err(|e| format!("Failed to generate KyberPreKey: {e}"))?;

    let public_key = kyber_record
        .key_pair()
        .map_err(|e| format!("Failed to get KyberPreKey key pair: {e}"))?
        .public_key
        .serialize()
        .to_vec();

    let signature = kyber_record
        .signature()
        .map_err(|e| format!("Failed to get KyberPreKey signature: {e}"))?
        .to_vec();

    let record_bytes = kyber_record
        .serialize()
        .map_err(|e| format!("Failed to serialize KyberPreKey: {e}"))?
        .to_vec();

    Ok(SignalKyberPreKeyResult {
        key_id: kyber_pre_key_id,
        public_key,
        signature,
        record_bytes,
    })
}

/// XEdDSA 署名を生成（Identity Key で署名）
///
/// libsignal の PrivateKey::calculate_signature() を使用。
/// Ed25519 ではなく XEdDSA（X25519 鍵で EdDSA 署名を行う方式）。
/// Signal Protocol の全ての署名はこの方式を使用する。
#[frb(sync)]
pub fn xeddsa_sign(mut identity_key_pair_bytes: Vec<u8>, data: Vec<u8>) -> Result<Vec<u8>, String> {
    let parsed = IdentityKeyPair::try_from(identity_key_pair_bytes.as_slice());
    identity_key_pair_bytes.zeroize();
    let identity_key_pair = parsed.map_err(|e| format!("Invalid identity key pair: {e}"))?;

    let signature = identity_key_pair
        .private_key()
        .calculate_signature(&data, &mut OsRng.unwrap_err())
        .map_err(|e| format!("XEdDSA signature failed: {e}"))?;

    Ok(signature.to_vec())
}

/// XEdDSA 署名を検証
///
/// libsignal の PublicKey::verify_signature() を使用。
#[frb(sync)]
pub fn xeddsa_verify(
    public_key_bytes: Vec<u8>,
    data: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, String> {
    let public_key = PublicKey::deserialize(&public_key_bytes)
        .map_err(|e| format!("Invalid public key: {e}"))?;

    Ok(public_key.verify_signature(&data, &signature))
}

/// libsignal のバージョン情報を返す（疎通確認用）
#[frb(sync)]
pub fn signal_protocol_version() -> String {
    "libsignal-protocol v0.109.3 (PQXDH + SPQR Triple Ratchet + Sender Key)".to_string()
}

/// XEdDSA 署名検証付き ML-KEM-1024 カプセル化（PQ-Sealed Sender v4 用）
#[frb(sync)]
pub fn ml_kem_1024_encapsulate_verified(
    recipient_identity_public_bytes: Vec<u8>,
    recipient_kyber_public_bytes: Vec<u8>,
    recipient_kyber_signature_bytes: Vec<u8>,
) -> Result<PqKemEncapsulationResult, String> {
    let normalized_identity = if recipient_identity_public_bytes.len() == 32 {
        let mut prefixed = Vec::with_capacity(33);
        prefixed.push(0x05);
        prefixed.extend_from_slice(&recipient_identity_public_bytes);
        prefixed
    } else if recipient_identity_public_bytes.len() == 33
        && recipient_identity_public_bytes[0] == 0x05
    {
        recipient_identity_public_bytes
    } else {
        return Err(format!(
            "Invalid identity public key length: expected 32 or 33, got {}",
            recipient_identity_public_bytes.len()
        ));
    };

    let identity_pub = PublicKey::deserialize(&normalized_identity)
        .map_err(|e| format!("Invalid identity public key: {e}"))?;

    if !identity_pub.verify_signature(&recipient_kyber_public_bytes, &recipient_kyber_signature_bytes)
    {
        return Err("Invalid XEdDSA signature on ML-KEM-1024 PreKey".to_string());
    }

    let kyber_pub = kem::PublicKey::deserialize(&recipient_kyber_public_bytes)
        .map_err(|e| format!("Invalid ML-KEM-1024 public key: {e}"))?;
    if kyber_pub.key_type() != kem::KeyType::Kyber1024 {
        return Err("Unsupported KEM key type: expected Kyber1024".to_string());
    }

    let (shared_secret, serialized_ct) = kyber_pub
        .encapsulate(&mut OsRng.unwrap_err())
        .map_err(|e| format!("ML-KEM-1024 encapsulate failed: {e}"))?;

    Ok(PqKemEncapsulationResult {
        shared_secret: shared_secret.into_vec(),
        ciphertext: serialized_ct.into_vec(),
    })
}

/// KyberPreKeyRecord から ML-KEM-1024 共有秘密をデカプセル化（PQ-Sealed Sender v4 復号用）
#[frb(sync)]
pub fn ml_kem_1024_decapsulate_from_record(
    mut kyber_pre_key_record_bytes: Vec<u8>,
    ciphertext_bytes: Vec<u8>,
) -> Result<Vec<u8>, String> {
    const MAX_RECORD_BYTES: usize = 65_536;
    if kyber_pre_key_record_bytes.len() > MAX_RECORD_BYTES {
        kyber_pre_key_record_bytes.zeroize();
        return Err("KyberPreKeyRecord exceeds max allowed size".to_string());
    }
    let parsed = KyberPreKeyRecord::deserialize(&kyber_pre_key_record_bytes);
    kyber_pre_key_record_bytes.zeroize();
    let record = parsed.map_err(|e| format!("Invalid KyberPreKeyRecord: {e}"))?;

    let secret_key = record
        .secret_key()
        .map_err(|e| format!("Failed to extract ML-KEM secret key: {e}"))?;
    if secret_key.key_type() != kem::KeyType::Kyber1024 {
        return Err("Unsupported KEM secret key type: expected Kyber1024".to_string());
    }

    let ct_box = ciphertext_bytes.into_boxed_slice();
    let shared_secret = secret_key
        .decapsulate(&ct_box)
        .map_err(|e| format!("ML-KEM-1024 decapsulate failed: {e}"))?;

    Ok(shared_secret.into_vec())
}

// ============================================================
// 結果型（Dart 側に返すデータ）
// ============================================================

/// 鍵ペアの結果
pub struct SignalKeyPairResult {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

/// Signed PreKey の結果
pub struct SignalSignedPreKeyResult {
    pub key_id: u32,
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// ID 付き鍵ペアの結果
pub struct SignalKeyPairWithIdResult {
    pub key_id: u32,
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

/// KyberPreKey の結果
pub struct SignalKyberPreKeyResult {
    pub key_id: u32,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub record_bytes: Vec<u8>,
}

/// ML-KEM-1024 カプセル化結果
pub struct PqKemEncapsulationResult {
    pub shared_secret: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    async fn build_recipient_store_and_bundle(
        reg_id: u32,
        device_id: u8,
    ) -> (
        InMemSignalProtocolStore,
        IdentityKeyPair,
        PreKeyBundle,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
    ) {
        let mut rng = OsRng.unwrap_err();
        let identity = IdentityKeyPair::generate(&mut rng);
        let mut store = InMemSignalProtocolStore::new(identity, reg_id).expect("create store");

        let spk_id = SignedPreKeyId::from(1u32);
        let spk_pair = KeyPair::generate(&mut rng);
        let spk_pub_bytes = spk_pair.public_key.serialize().to_vec();
        let spk_sig = identity
            .private_key()
            .calculate_signature(&spk_pub_bytes, &mut rng)
            .expect("sign spk")
            .to_vec();
        let spk_rec = SignedPreKeyRecord::new(
            spk_id,
            Timestamp::from_epoch_millis(1_700_000_000_000),
            &spk_pair,
            &spk_sig,
        );

        let opk_id = PreKeyId::from(10u32);
        let opk_pair = KeyPair::generate(&mut rng);
        let opk_rec = PreKeyRecord::new(opk_id, &opk_pair);

        let kyber_id = KyberPreKeyId::from(100u32);
        let kyber_rec =
            KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, kyber_id, identity.private_key())
                .expect("generate kyber1024");
        let kyber_pub = kyber_rec.key_pair().expect("kyber kp").public_key;
        let kyber_pub_bytes = kyber_pub.serialize().to_vec();
        let kyber_sig = kyber_rec.signature().expect("kyber sig").to_vec();

        store
            .save_signed_pre_key(spk_id, &spk_rec)
            .await
            .expect("save spk");
        store.save_pre_key(opk_id, &opk_rec).await.expect("save opk");
        store
            .save_kyber_pre_key(kyber_id, &kyber_rec)
            .await
            .expect("save kyber");

        let bundle = PreKeyBundle::new(
            reg_id,
            DeviceId::new(device_id).expect("device id"),
            Some((opk_id, opk_pair.public_key)),
            spk_id,
            spk_pair.public_key,
            spk_sig.clone(),
            kyber_id,
            kyber_pub,
            kyber_sig.clone(),
            *identity.identity_key(),
        )
        .expect("valid bundle");

        (
            store,
            identity,
            bundle,
            spk_pub_bytes,
            spk_sig,
            kyber_pub_bytes,
            kyber_sig,
        )
    }

    #[test]
    fn ml_kem_1024_key_sizes_and_xeddsa_tamper_rejection() {
        let id = generate_identity_key_pair();
        assert_eq!(id.public_key.len(), 33, "X25519 serialized public key must be 33B");

        let spk = generate_signed_pre_key(id.private_key.clone(), 7).expect("spk");
        assert_eq!(spk.public_key.len(), 33);
        assert_eq!(spk.signature.len(), 64);
        assert!(
            xeddsa_verify(id.public_key.clone(), spk.public_key.clone(), spk.signature.clone())
                .expect("verify spk")
        );

        let kyber = generate_kyber_pre_key(id.private_key.clone(), 42).expect("kyber1024");
        // FIPS 203 ML-KEM-1024 raw public key = 1,568B + 1B libsignal key-type tag = 1,569B
        assert_eq!(
            kyber.public_key.len(),
            1569,
            "libsignal serialized ML-KEM-1024 public key must be 1,569 bytes"
        );
        assert_eq!(kyber.signature.len(), 64);
        assert!(
            xeddsa_verify(
                id.public_key.clone(),
                kyber.public_key.clone(),
                kyber.signature.clone()
            )
            .expect("verify kyber sig")
        );

        // Negative 1: 1-bit flip in XEdDSA signature must fail verification
        let mut bad_sig = kyber.signature.clone();
        bad_sig[0] ^= 0x01;
        assert!(
            !xeddsa_verify(id.public_key.clone(), kyber.public_key.clone(), bad_sig)
                .expect("verify tampered sig")
        );

        // Negative 2: 1-bit flip in signed payload must fail verification
        let mut bad_payload = kyber.public_key.clone();
        bad_payload[100] ^= 0x80;
        assert!(
            !xeddsa_verify(id.public_key, bad_payload, kyber.signature)
                .expect("verify tampered payload")
        );
    }

    #[test]
    fn pqxdh_double_ratchet_roundtrip_and_negative_vectors() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");

        rt.block_on(async {
            let mut rng = OsRng.unwrap_err();
            let alice_id = IdentityKeyPair::generate(&mut rng);
            let mut alice_store =
                InMemSignalProtocolStore::new(alice_id, 1001).expect("alice store");
            let alice_addr =
                ProtocolAddress::new("alice".to_string(), DeviceId::new(1).expect("dev"));
            let bob_addr = ProtocolAddress::new("bob".to_string(), DeviceId::new(1).expect("dev"));

            let (
                mut bob_store,
                bob_id,
                bob_bundle,
                bob_spk_bytes,
                bob_spk_sig,
                bob_kyber_bytes,
                bob_kyber_sig,
            ) = build_recipient_store_and_bundle(2002, 1).await;

            // Negative A: Tampered SignedPreKey XEdDSA signature MUST fail process_prekey_bundle
            let mut tampered_spk_sig = bob_spk_sig.clone();
            tampered_spk_sig[3] ^= 0x01;
            let bad_spk_bundle = PreKeyBundle::new(
                2002,
                DeviceId::new(1).unwrap(),
                None,
                SignedPreKeyId::from(1u32),
                PublicKey::deserialize(&bob_spk_bytes).unwrap(),
                tampered_spk_sig,
                KyberPreKeyId::from(100u32),
                kem::PublicKey::deserialize(&bob_kyber_bytes).unwrap(),
                bob_kyber_sig.clone(),
                *bob_id.identity_key(),
            )
            .unwrap();
            assert!(
                process_prekey_bundle(
                    &bob_addr,
                    &alice_addr,
                    &mut alice_store.session_store,
                    &mut alice_store.identity_store,
                    &bad_spk_bundle,
                    SystemTime::now(),
                    &mut rng,
                )
                .await
                .is_err(),
                "Tampered SignedPreKey signature must be rejected"
            );

            // Negative B: Tampered ML-KEM-1024 KyberPreKey signature MUST fail process_prekey_bundle
            let mut tampered_kyber_sig = bob_kyber_sig.clone();
            tampered_kyber_sig[17] ^= 0x04;
            let bad_kyber_bundle = PreKeyBundle::new(
                2002,
                DeviceId::new(1).unwrap(),
                None,
                SignedPreKeyId::from(1u32),
                PublicKey::deserialize(&bob_spk_bytes).unwrap(),
                bob_spk_sig,
                KyberPreKeyId::from(100u32),
                kem::PublicKey::deserialize(&bob_kyber_bytes).unwrap(),
                tampered_kyber_sig,
                *bob_id.identity_key(),
            )
            .unwrap();
            assert!(
                process_prekey_bundle(
                    &bob_addr,
                    &alice_addr,
                    &mut alice_store.session_store,
                    &mut alice_store.identity_store,
                    &bad_kyber_bundle,
                    SystemTime::now(),
                    &mut rng,
                )
                .await
                .is_err(),
                "Tampered ML-KEM-1024 PreKey signature must be rejected"
            );

            // Positive: Valid PQXDH bundle establishes hybrid post-quantum session
            process_prekey_bundle(
                &bob_addr,
                &alice_addr,
                &mut alice_store.session_store,
                &mut alice_store.identity_store,
                &bob_bundle,
                SystemTime::now(),
                &mut rng,
            )
            .await
            .expect("valid PQXDH bundle must succeed");

            let plaintext = b"Arc PQXDH + Double Ratchet sovereign test vector";
            let ct = message_encrypt(
                plaintext,
                &bob_addr,
                &alice_addr,
                &mut alice_store.session_store,
                &mut alice_store.identity_store,
                SystemTime::now(),
                &mut rng,
            )
            .await
            .expect("encrypt prekey message");
            assert_eq!(ct.message_type(), CiphertextMessageType::PreKey);

            // Negative C: Tampered PreKeySignalMessage ciphertext MUST fail decryption
            let mut tampered_wire = ct.serialize().to_vec();
            let last_idx = tampered_wire.len() - 1;
            tampered_wire[last_idx] ^= 0x01;
            if let Ok(bad_pk_msg) = PreKeySignalMessage::try_from(tampered_wire.as_slice()) {
                assert!(
                    message_decrypt_prekey(
                        &bad_pk_msg,
                        &alice_addr,
                        &bob_addr,
                        &mut bob_store.session_store,
                        &mut bob_store.identity_store,
                        &mut bob_store.pre_key_store,
                        &bob_store.signed_pre_key_store,
                        &mut bob_store.kyber_pre_key_store,
                        &mut rng,
                    )
                    .await
                    .is_err(),
                    "Tampered PreKeySignalMessage must fail MAC/KEM authentication"
                );
            }

            // Positive: Bob decrypts Alice's PQXDH PreKey message and replies via Double Ratchet
            let pk_msg = PreKeySignalMessage::try_from(ct.serialize()).expect("parse prekey msg");
            let bob_pt = message_decrypt_prekey(
                &pk_msg,
                &alice_addr,
                &bob_addr,
                &mut bob_store.session_store,
                &mut bob_store.identity_store,
                &mut bob_store.pre_key_store,
                &bob_store.signed_pre_key_store,
                &mut bob_store.kyber_pre_key_store,
                &mut rng,
            )
            .await
            .expect("bob decrypt prekey");
            assert_eq!(bob_pt.plaintext.as_slice(), plaintext);

            let reply_pt = b"Bob ratchet reply";
            let reply_ct = message_encrypt(
                reply_pt,
                &alice_addr,
                &bob_addr,
                &mut bob_store.session_store,
                &mut bob_store.identity_store,
                SystemTime::now(),
                &mut rng,
            )
            .await
            .expect("bob encrypt reply");
            assert_eq!(reply_ct.message_type(), CiphertextMessageType::Whisper);

            let sig_msg = SignalMessage::try_from(reply_ct.serialize()).expect("parse whisper");
            let alice_pt = message_decrypt_signal(
                &sig_msg,
                &bob_addr,
                &alice_addr,
                &mut alice_store.session_store,
                &mut alice_store.identity_store,
                &mut rng,
            )
            .await
            .expect("alice decrypt reply");
            assert_eq!(alice_pt.as_slice(), reply_pt);

            // Negative D: MITM Identity Key swap after TOFU pin MUST be rejected
            let (_mallory_store, _mallory_id, mallory_bundle, _, _, _, _) =
                build_recipient_store_and_bundle(9999, 1).await;
            assert!(
                process_prekey_bundle(
                    &bob_addr,
                    &alice_addr,
                    &mut alice_store.session_store,
                    &mut alice_store.identity_store,
                    &mallory_bundle,
                    SystemTime::now(),
                    &mut rng,
                )
                .await
                .is_err(),
                "MITM identity swap on pinned peer must fail with UntrustedIdentity"
            );
        });
    }

    #[test]
    fn ml_kem_1024_unreduced_public_key_rejected_fips203() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");

        rt.block_on(async {
            let mut rng = OsRng.unwrap_err();
            let alice_id = IdentityKeyPair::generate(&mut rng);
            let mut alice_store =
                InMemSignalProtocolStore::new(alice_id, 1001).expect("alice store");
            let alice_addr =
                ProtocolAddress::new("alice".to_string(), DeviceId::new(1).expect("dev"));
            let bob_addr = ProtocolAddress::new("bob".to_string(), DeviceId::new(1).expect("dev"));

            let (_bob_store, bob_id, _bob_bundle, bob_spk_bytes, bob_spk_sig, bob_kyber_bytes, _) =
                build_recipient_store_and_bundle(3003, 1).await;

            // Mutate first 12-bit coefficient of serialized ML-KEM-1024 public key to 3329 (= q),
            // which violates FIPS 203 §7.2 modulus check even with a valid XEdDSA signature.
            assert_eq!(bob_kyber_bytes.len(), 1569);
            let mut malformed_kyber_bytes = bob_kyber_bytes;
            malformed_kyber_bytes[1] = 0x01;
            malformed_kyber_bytes[2] = (malformed_kyber_bytes[2] & 0xF0) | 0x0D;

            let malformed_kyber_sig = bob_id
                .private_key()
                .calculate_signature(&malformed_kyber_bytes, &mut rng)
                .expect("sign malformed kyber");

            let malformed_bundle = PreKeyBundle::new(
                3003,
                DeviceId::new(1).unwrap(),
                None,
                SignedPreKeyId::from(1u32),
                PublicKey::deserialize(&bob_spk_bytes).unwrap(),
                bob_spk_sig,
                KyberPreKeyId::from(100u32),
                kem::PublicKey::deserialize(&malformed_kyber_bytes).expect("valid length/type"),
                malformed_kyber_sig.to_vec(),
                *bob_id.identity_key(),
            )
            .unwrap();

            let err = process_prekey_bundle(
                &bob_addr,
                &alice_addr,
                &mut alice_store.session_store,
                &mut alice_store.identity_store,
                &malformed_bundle,
                SystemTime::now(),
                &mut rng,
            )
            .await
            .expect_err("unreduced ML-KEM-1024 public key must fail FIPS 203 validation");

            assert!(
                matches!(err, SignalProtocolError::BadKEMPublicKey(_)),
                "Expected SignalProtocolError::BadKEMPublicKey, got: {err:?}"
            );
        });
    }

    #[test]
    fn pq_sealed_sender_v4_ml_kem_1024_roundtrip_and_tamper_rejection() {
        let id = generate_identity_key_pair();
        let kyber = generate_kyber_pre_key(id.private_key.clone(), 404).expect("kyber1024");

        let encap = ml_kem_1024_encapsulate_verified(
            id.public_key.clone(),
            kyber.public_key.clone(),
            kyber.signature.clone(),
        )
        .expect("verified ML-KEM-1024 encapsulate");
        assert_eq!(encap.shared_secret.len(), 32);
        assert_eq!(encap.ciphertext.len(), 1569);

        let decap_ss = ml_kem_1024_decapsulate_from_record(
            kyber.record_bytes.clone(),
            encap.ciphertext.clone(),
        )
        .expect("ML-KEM-1024 decapsulate");
        assert_eq!(decap_ss, encap.shared_secret);

        let mut bad_sig = kyber.signature.clone();
        bad_sig[0] ^= 0x01;
        assert!(
            ml_kem_1024_encapsulate_verified(
                id.public_key.clone(),
                kyber.public_key.clone(),
                bad_sig,
            )
            .is_err(),
            "Tampered XEdDSA signature on ML-KEM-1024 PreKey must fail closed"
        );

        let mut bad_ct = encap.ciphertext.clone();
        bad_ct[100] ^= 0x80;
        let implicit_reject_ss =
            ml_kem_1024_decapsulate_from_record(kyber.record_bytes, bad_ct)
                .expect("ML-KEM implicit rejection returns pseudorandom secret");
        assert_ne!(implicit_reject_ss, encap.shared_secret);
    }

    #[test]
    fn xeddsa_verify_accepts_elixir_kt_trust_anchor_vectors() {
        use base64::Engine;

        let msg = b"arc-kt-xeddsa-vector-v1".to_vec();
        // Vector A (sign_bit = 1): KT Log anchor derived in Elixir via RFC 7748 + OTP Ed25519
        let log_pub = base64::engine::general_purpose::STANDARD
            .decode("Balul2ORP8Uoycu566M6b+VA2ykQgZSAATyrL5toI7AA")
            .expect("log pub b64");
        let log_sig = base64::engine::general_purpose::STANDARD
            .decode("/ZnMDevChqMvzEj9jCOyqMwSSS3ITS/7w70dC+X3spQ+1BshGhRsm5N5aWmL/I7Y2FxSdCTDZRwbSsc1VrDSiQ==")
            .expect("log sig b64");
        assert!(
            xeddsa_verify(log_pub.clone(), msg.clone(), log_sig.clone())
                .expect("xeddsa verify log vector"),
            "libsignal must accept Elixir RFC 7748 + Ed25519 XEdDSA vector (sign_bit=1)"
        );

        let mut bad_log_sig = log_sig;
        bad_log_sig[0] ^= 0x01;
        assert!(
            !xeddsa_verify(log_pub, msg.clone(), bad_log_sig).expect("tamper check"),
            "tampered XEdDSA vector signature must fail closed"
        );

        // Vector B (sign_bit = 0): UK-NCSC Witness anchor
        let witness_pub = base64::engine::general_purpose::STANDARD
            .decode("BVdncV7Yf99tvIgpdqV/r0pSKK1Hlpive0cdDnvmZMwn")
            .expect("witness pub b64");
        let witness_sig = base64::engine::general_purpose::STANDARD
            .decode("MbJ0qBv+ndpqXjGma1eb3YQLk8stLAa25nCQkoRaMurYmGVwk5M9nkKvaHdYaG1j0IL3GRAeJWLtC1t/qo32Dg==")
            .expect("witness sig b64");
        assert!(
            xeddsa_verify(witness_pub, msg, witness_sig).expect("xeddsa verify witness vector"),
            "libsignal must accept Elixir RFC 7748 + Ed25519 XEdDSA vector (sign_bit=0)"
        );
    }
}
