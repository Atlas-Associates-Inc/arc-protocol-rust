//! Stateful property-based and parallel multi-core fuzzing suite for
//! Arc's Rust crypto core (`libsignal-protocol v0.108.7`: PQXDH + SPQR Triple
//! Ratchet + `ArcSenderKeyStore`).
//!
//! Kept outside `crate::api` so `flutter_rust_bridge` never scans test code.

use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime};

use libsignal_protocol::*;
use proptest::prelude::*;
use rand::rngs::OsRng;
use rand::TryRngCore;
use uuid::Uuid;

use crate::sender_key_store::ArcSenderKeyStore;

#[derive(Clone, Debug)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() % (bound as u64)) as usize
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let v = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&v[..take]);
        }
        out
    }
}

fn new_current_thread_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Failed to create tokio runtime")
}

struct IsolatedParty {
    addr: ProtocolAddress,
    identity: IdentityKeyPair,
    reg_id: u32,
    store: InMemSignalProtocolStore,
    next_spk_id: u32,
    next_opk_id: u32,
    next_kyber_id: u32,
}

impl IsolatedParty {
    fn new(name: &str, device_id: u8, reg_id: u32) -> Self {
        let mut rng = OsRng.unwrap_err();
        let identity = IdentityKeyPair::generate(&mut rng);
        let store =
            InMemSignalProtocolStore::new(identity, reg_id).expect("create isolated store");
        let dev = DeviceId::new(device_id).expect("valid device id");
        Self {
            addr: ProtocolAddress::new(name.to_string(), dev),
            identity,
            reg_id,
            store,
            next_spk_id: 1,
            next_opk_id: 1,
            next_kyber_id: 1,
        }
    }

    fn publish_bundle(&mut self, rt: &tokio::runtime::Runtime, with_opk: bool) -> PreKeyBundle {
        let mut rng = OsRng.unwrap_err();
        let spk_id = SignedPreKeyId::from(self.next_spk_id);
        self.next_spk_id += 1;
        let spk_pair = KeyPair::generate(&mut rng);
        let spk_pub_bytes = spk_pair.public_key.serialize().to_vec();
        let spk_sig = self
            .identity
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
        rt.block_on(self.store.save_signed_pre_key(spk_id, &spk_rec))
            .expect("save spk");

        let opk_tuple = if with_opk {
            let opk_id = PreKeyId::from(self.next_opk_id);
            self.next_opk_id += 1;
            let opk_pair = KeyPair::generate(&mut rng);
            let opk_rec = PreKeyRecord::new(opk_id, &opk_pair);
            rt.block_on(self.store.save_pre_key(opk_id, &opk_rec))
                .expect("save opk");
            Some((opk_id, opk_pair.public_key))
        } else {
            None
        };

        let kyber_id = KyberPreKeyId::from(self.next_kyber_id);
        self.next_kyber_id += 1;
        let kyber_rec = KyberPreKeyRecord::generate(
            kem::KeyType::Kyber1024,
            kyber_id,
            self.identity.private_key(),
        )
        .expect("generate kyber1024");
        let kyber_pub = kyber_rec.key_pair().expect("kyber kp").public_key;
        let kyber_sig = kyber_rec.signature().expect("kyber sig").to_vec();
        rt.block_on(self.store.save_kyber_pre_key(kyber_id, &kyber_rec))
            .expect("save kyber");

        PreKeyBundle::new(
            self.reg_id,
            self.addr.device_id(),
            opk_tuple,
            spk_id,
            spk_pair.public_key,
            spk_sig,
            kyber_id,
            kyber_pub,
            kyber_sig,
            *self.identity.identity_key(),
        )
        .expect("construct PreKeyBundle")
    }
}

fn establish_pqxdh_session(
    rt: &tokio::runtime::Runtime,
    initiator: &mut IsolatedParty,
    responder: &mut IsolatedParty,
    with_opk: bool,
) {
    let bundle = responder.publish_bundle(rt, with_opk);
    let mut rng = OsRng.unwrap_err();
    rt.block_on(process_prekey_bundle(
        &responder.addr,
        &initiator.addr,
        &mut initiator.store.session_store,
        &mut initiator.store.identity_store,
        &bundle,
        SystemTime::now(),
        &mut rng,
    ))
    .expect("process_prekey_bundle");
}

fn encrypt_dm_isolated(
    rt: &tokio::runtime::Runtime,
    sender: &mut IsolatedParty,
    peer: &ProtocolAddress,
    plaintext: &[u8],
) -> (u8, Vec<u8>) {
    let mut rng = OsRng.unwrap_err();
    let ct = rt
        .block_on(message_encrypt(
            plaintext,
            peer,
            &sender.addr,
            &mut sender.store.session_store,
            &mut sender.store.identity_store,
            SystemTime::now(),
            &mut rng,
        ))
        .expect("message_encrypt");
    (ct.message_type() as u8, ct.serialize().to_vec())
}

fn decrypt_dm_isolated(
    rt: &tokio::runtime::Runtime,
    receiver: &mut IsolatedParty,
    peer: &ProtocolAddress,
    msg_type: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let mut rng = OsRng.unwrap_err();
    if msg_type == CiphertextMessageType::PreKey as u8 {
        let msg = PreKeySignalMessage::try_from(ciphertext)
            .map_err(|e| format!("Invalid PreKeySignalMessage: {e}"))?;
        let res = rt
            .block_on(message_decrypt_prekey(
                &msg,
                peer,
                &receiver.addr,
                &mut receiver.store.session_store,
                &mut receiver.store.identity_store,
                &mut receiver.store.pre_key_store,
                &mut receiver.store.signed_pre_key_store,
                &mut receiver.store.kyber_pre_key_store,
                &mut rng,
            ))
            .map_err(|e| format!("PreKey decryption failed: {e}"))?;
        Ok(res.plaintext)
    } else if msg_type == CiphertextMessageType::Whisper as u8 {
        let msg = SignalMessage::try_from(ciphertext)
            .map_err(|e| format!("Invalid SignalMessage: {e}"))?;
        rt.block_on(message_decrypt_signal(
            &msg,
            peer,
            &receiver.addr,
            &mut receiver.store.session_store,
            &mut receiver.store.identity_store,
            &mut rng,
        ))
        .map_err(|e| format!("Signal decryption failed: {e}"))
    } else {
        Err(format!("Unsupported Signal message type: {msg_type}"))
    }
}

fn verify_session_serialization_roundtrip(
    rt: &tokio::runtime::Runtime,
    party: &mut IsolatedParty,
    peer: &ProtocolAddress,
) {
    let loaded = rt
        .block_on(SessionStore::load_session(&party.store.session_store, peer))
        .expect("load_session");
    if let Some(rec) = loaded {
        if rec.remote_registration_id().is_ok() {
            let bytes = rec.serialize().expect("serialize session");
            assert!(!bytes.is_empty());
            let decoded = SessionRecord::deserialize(&bytes).expect("deserialize session");
            assert!(decoded.remote_registration_id().is_ok());
            rt.block_on(SessionStore::store_session(
                &mut party.store.session_store,
                peer,
                &decoded,
            ))
            .expect("store_session");
        }
    }
    // Verify Tahini [26, 0] SessionRecord::new_fresh() invariant stays intact.
    let fresh = SessionRecord::new_fresh();
    assert!(fresh.remote_registration_id().is_err());
}

#[derive(Clone, Debug)]
enum DmAction {
    AliceSend(Vec<u8>),
    BobSend(Vec<u8>),
    DeliverAt(usize),
    DropAt(usize),
    TamperFlipCopyAt(usize, usize),
    InjectGarbage(u8, Vec<u8>),
    RoundtripSerialize,
}

#[derive(Clone, Debug)]
struct QueuedPacket {
    from_alice: bool,
    msg_type: u8,
    ciphertext: Vec<u8>,
    plaintext: Vec<u8>,
    enqueued_step: u64,
}

fn dm_action_strategy() -> impl Strategy<Value = DmAction> {
    prop_oneof![
        4 => proptest::collection::vec(any::<u8>(), 0..256).prop_map(DmAction::AliceSend),
        3 => proptest::collection::vec(any::<u8>(), 0..256).prop_map(DmAction::BobSend),
        5 => (0usize..32).prop_map(DmAction::DeliverAt),
        1 => (0usize..32).prop_map(DmAction::DropAt),
        2 => (0usize..32, 0usize..512).prop_map(|(i, b)| DmAction::TamperFlipCopyAt(i, b)),
        2 => (prop_oneof![Just(2u8), Just(3u8), Just(0u8), Just(255u8)], proptest::collection::vec(any::<u8>(), 0..192))
            .prop_map(|(t, b)| DmAction::InjectGarbage(t, b)),
        1 => Just(DmAction::RoundtripSerialize),
    ]
}

fn flip_authenticated_wire_bytes(msg_type: u8, ct: &[u8], seed: usize) -> Vec<u8> {
    let mut corrupted = ct.to_vec();
    if seed % 7 == 0 && corrupted.len() > 2 {
        let new_len = (corrupted.len() / 2).max(1);
        corrupted.truncate(new_len);
        return corrupted;
    }
    if msg_type == CiphertextMessageType::PreKey as u8 {
        if let Ok(pk) = PreKeySignalMessage::try_from(ct) {
            let inner_bytes = pk.message().serialized();
            if !inner_bytes.is_empty() {
                if let Some(start) = ct.windows(inner_bytes.len()).position(|w| w == inner_bytes) {
                    let inner_pos = start + (seed % inner_bytes.len());
                    corrupted[inner_pos] ^= (1u8 << (seed % 8)) | 0x01;
                    return corrupted;
                }
            }
        }
    }
    let pos = seed % corrupted.len();
    corrupted[pos] ^= (1u8 << (seed % 8)) | 0x01;
    corrupted
}

fn drive_dm_actions(with_opk: bool, actions: Vec<DmAction>) {
    let rt = new_current_thread_rt();
    let mut alice = IsolatedParty::new("alice", 1, 1001);
    let mut bob = IsolatedParty::new("bob", 1, 2002);
    establish_pqxdh_session(&rt, &mut alice, &mut bob, with_opk);

    let mut queue: VecDeque<QueuedPacket> = VecDeque::new();
    let mut bob_has_session = false;

    for action in actions {
        match action {
            DmAction::AliceSend(pt) => {
                let (msg_type, ciphertext) = encrypt_dm_isolated(&rt, &mut alice, &bob.addr, &pt);
                queue.push_back(QueuedPacket {
                    from_alice: true,
                    msg_type,
                    ciphertext,
                    plaintext: pt,
                    enqueued_step: 0,
                });
            }
            DmAction::BobSend(pt) => {
                if !bob_has_session {
                    if let Some(pos) = queue.iter().position(|q| q.from_alice) {
                        let pkt = queue.remove(pos).unwrap();
                        let decrypted = decrypt_dm_isolated(
                            &rt,
                            &mut bob,
                            &alice.addr,
                            pkt.msg_type,
                            &pkt.ciphertext,
                        )
                        .expect("bootstrap alice->bob packet");
                        assert_eq!(decrypted, pkt.plaintext);
                        bob_has_session = true;
                    } else {
                        continue;
                    }
                }
                let (msg_type, ciphertext) = encrypt_dm_isolated(&rt, &mut bob, &alice.addr, &pt);
                queue.push_back(QueuedPacket {
                    from_alice: false,
                    msg_type,
                    ciphertext,
                    plaintext: pt,
                    enqueued_step: 0,
                });
            }
            DmAction::DeliverAt(raw_idx) => {
                if queue.is_empty() {
                    continue;
                }
                let idx = raw_idx % queue.len();
                let pkt = queue.remove(idx).unwrap();
                if pkt.from_alice {
                    let decrypted = decrypt_dm_isolated(
                        &rt,
                        &mut bob,
                        &alice.addr,
                        pkt.msg_type,
                        &pkt.ciphertext,
                    )
                    .expect("alice->bob decrypt must succeed");
                    assert_eq!(decrypted, pkt.plaintext);
                    bob_has_session = true;
                    // Replay must deterministically fail without corrupting state.
                    assert!(
                        decrypt_dm_isolated(
                            &rt,
                            &mut bob,
                            &alice.addr,
                            pkt.msg_type,
                            &pkt.ciphertext,
                        )
                        .is_err(),
                        "replayed PreKey/Signal packet must be rejected"
                    );
                } else {
                    let decrypted = decrypt_dm_isolated(
                        &rt,
                        &mut alice,
                        &bob.addr,
                        pkt.msg_type,
                        &pkt.ciphertext,
                    )
                    .expect("bob->alice decrypt must succeed");
                    assert_eq!(decrypted, pkt.plaintext);
                    assert!(
                        decrypt_dm_isolated(
                            &rt,
                            &mut alice,
                            &bob.addr,
                            pkt.msg_type,
                            &pkt.ciphertext,
                        )
                        .is_err(),
                        "replayed Signal packet must be rejected"
                    );
                }
            }
            DmAction::DropAt(raw_idx) => {
                if queue.is_empty() {
                    continue;
                }
                let idx = raw_idx % queue.len();
                queue.remove(idx);
            }
            DmAction::TamperFlipCopyAt(raw_idx, flip_seed) => {
                if queue.is_empty() {
                    continue;
                }
                let idx = raw_idx % queue.len();
                let pkt = &queue[idx];
                if pkt.ciphertext.is_empty() {
                    continue;
                }
                let corrupted = flip_authenticated_wire_bytes(pkt.msg_type, &pkt.ciphertext, flip_seed);
                let res = if pkt.from_alice {
                    decrypt_dm_isolated(&rt, &mut bob, &alice.addr, pkt.msg_type, &corrupted)
                } else {
                    decrypt_dm_isolated(&rt, &mut alice, &bob.addr, pkt.msg_type, &corrupted)
                };
                assert!(
                    res.is_err(),
                    "tampered authenticated ciphertext must never validate (msg_type={}, ct_len={})",
                    pkt.msg_type,
                    pkt.ciphertext.len()
                );
            }
            DmAction::InjectGarbage(msg_type, bytes) => {
                let res_bob = decrypt_dm_isolated(&rt, &mut bob, &alice.addr, msg_type, &bytes);
                assert!(res_bob.is_err());
                let res_alice = decrypt_dm_isolated(&rt, &mut alice, &bob.addr, msg_type, &bytes);
                assert!(res_alice.is_err());
            }
            DmAction::RoundtripSerialize => {
                verify_session_serialization_roundtrip(&rt, &mut alice, &bob.addr);
                if bob_has_session {
                    verify_session_serialization_roundtrip(&rt, &mut bob, &alice.addr);
                }
            }
        }
    }

    // Drain any remaining genuine packets in arbitrary order (first Alice->Bob if Bob unseeded).
    while !queue.is_empty() {
        let next_pos = if !bob_has_session {
            queue
                .iter()
                .position(|q| q.from_alice)
                .unwrap_or(0)
        } else {
            queue.len() - 1
        };
        let pkt = queue.remove(next_pos).unwrap();
        if pkt.from_alice {
            let decrypted =
                decrypt_dm_isolated(&rt, &mut bob, &alice.addr, pkt.msg_type, &pkt.ciphertext)
                    .expect("drain alice->bob");
            assert_eq!(decrypted, pkt.plaintext);
            bob_has_session = true;
        } else {
            let decrypted =
                decrypt_dm_isolated(&rt, &mut alice, &bob.addr, pkt.msg_type, &pkt.ciphertext)
                    .expect("drain bob->alice");
            assert_eq!(decrypted, pkt.plaintext);
        }
    }
}

#[derive(Clone, Debug)]
enum GroupAction {
    AliceEncrypt(Vec<u8>),
    DeliverBobAt(usize),
    TamperCarolAt(usize),
    RotateKey,
    ExportImportBob,
}

fn group_action_strategy() -> impl Strategy<Value = GroupAction> {
    prop_oneof![
        5 => proptest::collection::vec(any::<u8>(), 0..256).prop_map(GroupAction::AliceEncrypt),
        5 => (0usize..32).prop_map(GroupAction::DeliverBobAt),
        2 => (0usize..32).prop_map(GroupAction::TamperCarolAt),
        1 => Just(GroupAction::RotateKey),
        1 => Just(GroupAction::ExportImportBob),
    ]
}

fn drive_group_actions(actions: Vec<GroupAction>) {
    let rt = new_current_thread_rt();
    let alice_addr = ProtocolAddress::new("alice".to_string(), DeviceId::new(1).unwrap());
    let mut dist_id = Uuid::from_u128(0x11223344_5566_4777_8899_aabbccddeeff);
    let mut rng = OsRng.unwrap_err();

    let mut alice_store = ArcSenderKeyStore::new();
    let mut bob_store = ArcSenderKeyStore::new();
    let mut carol_store = ArcSenderKeyStore::new();

    let skdm = rt
        .block_on(create_sender_key_distribution_message(
            &alice_addr,
            dist_id,
            &mut alice_store,
            &mut rng,
        ))
        .expect("init skdm");
    let decoded = SenderKeyDistributionMessage::try_from(skdm.serialized()).expect("decode skdm");
    rt.block_on(process_sender_key_distribution_message(
        &alice_addr,
        &decoded,
        &mut bob_store,
    ))
    .expect("bob process skdm");
    rt.block_on(process_sender_key_distribution_message(
        &alice_addr,
        &decoded,
        &mut carol_store,
    ))
    .expect("carol process skdm");

    let mut bob_queue: VecDeque<(Vec<u8>, Vec<u8>)> = VecDeque::new();
    let mut rotation_epoch: u128 = 1;
    let mut rotated_out_carol = false;

    for action in actions {
        match action {
            GroupAction::AliceEncrypt(pt) => {
                let ct = rt
                    .block_on(group_encrypt(
                        &mut alice_store,
                        &alice_addr,
                        dist_id,
                        &pt,
                        &mut rng,
                    ))
                    .expect("group_encrypt");
                bob_queue.push_back((ct.serialized().to_vec(), pt));
            }
            GroupAction::DeliverBobAt(raw_idx) => {
                if bob_queue.is_empty() {
                    continue;
                }
                let idx = raw_idx % bob_queue.len();
                let (ct, pt) = bob_queue.remove(idx).unwrap();
                let out = rt
                    .block_on(group_decrypt(&ct, &mut bob_store, &alice_addr))
                    .expect("bob group_decrypt");
                assert_eq!(out, pt);
                // Replaying a consumed sender key iteration fails deterministically.
                assert!(rt
                    .block_on(group_decrypt(&ct, &mut bob_store, &alice_addr))
                    .is_err());
            }
            GroupAction::TamperCarolAt(raw_idx) => {
                if bob_queue.is_empty() {
                    continue;
                }
                let idx = raw_idx % bob_queue.len();
                let (ct, _pt) = &bob_queue[idx];
                if !ct.is_empty() {
                    let mut bad = ct.clone();
                    let tail = bad.len() - 1;
                    bad[tail] ^= 0x5A;
                    assert!(rt
                        .block_on(group_decrypt(&bad, &mut carol_store, &alice_addr))
                        .is_err());
                }
            }
            GroupAction::RotateKey => {
                // Drain pre-rotation packets for Bob before rotating epoch keys.
                while let Some((ct, pt)) = bob_queue.pop_front() {
                    let out = rt
                        .block_on(group_decrypt(&ct, &mut bob_store, &alice_addr))
                        .expect("drain pre-rotate");
                    assert_eq!(out, pt);
                }
                assert!(alice_store.delete(&alice_addr, dist_id));
                rotation_epoch += 1;
                dist_id = Uuid::from_u128(0x11223344_5566_4777_8899_000000000000 + rotation_epoch);
                let new_skdm = rt
                    .block_on(create_sender_key_distribution_message(
                        &alice_addr,
                        dist_id,
                        &mut alice_store,
                        &mut rng,
                    ))
                    .expect("rotate skdm");
                let new_decoded = SenderKeyDistributionMessage::try_from(new_skdm.serialized())
                    .expect("decode rotated skdm");
                rt.block_on(process_sender_key_distribution_message(
                    &alice_addr,
                    &new_decoded,
                    &mut bob_store,
                ))
                .expect("bob process rotated skdm");
                rotated_out_carol = true;
            }
            GroupAction::ExportImportBob => {
                if let Some(rec) = rt
                    .block_on(SenderKeyStore::load_sender_key(
                        &mut bob_store,
                        &alice_addr,
                        dist_id,
                    ))
                    .expect("load bob sender key")
                {
                    let bytes = rec.serialize().expect("serialize sender key");
                    let decoded_rec =
                        SenderKeyRecord::deserialize(&bytes).expect("deserialize sender key");
                    rt.block_on(SenderKeyStore::store_sender_key(
                        &mut bob_store,
                        &alice_addr,
                        dist_id,
                        &decoded_rec,
                    ))
                    .expect("restore bob sender key");
                }
            }
        }
    }

    if rotated_out_carol {
        let secret_after_eviction = b"post-eviction-confidential";
        let ct = rt
            .block_on(group_encrypt(
                &mut alice_store,
                &alice_addr,
                dist_id,
                secret_after_eviction,
                &mut rng,
            ))
            .expect("encrypt after eviction");
        assert!(
            rt.block_on(group_decrypt(
                ct.serialized(),
                &mut carol_store,
                &alice_addr
            ))
            .is_err(),
            "evicted member must NOT decrypt messages under rotated SenderKey"
        );
        let bob_out = rt
            .block_on(group_decrypt(
                ct.serialized(),
                &mut bob_store,
                &alice_addr
            ))
            .expect("remaining member decrypts post-rotation");
        assert_eq!(bob_out, secret_after_eviction);
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 24,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn proptest_pqxdh_spqr_ratchet_adversarial_stream(
        with_opk in any::<bool>(),
        actions in proptest::collection::vec(dm_action_strategy(), 12..36),
    ) {
        drive_dm_actions(with_opk, actions);
    }

    #[test]
    fn proptest_group_sender_key_rotation_and_tamper_resistance(
        actions in proptest::collection::vec(group_action_strategy(), 8..28),
    ) {
        drive_group_actions(actions);
    }
}

#[derive(Default)]
struct FuzzCounters {
    pqxdh_handshakes: AtomicU64,
    ratchet_messages_verified: AtomicU64,
    out_of_order_deliveries: AtomicU64,
    tamper_rejections: AtomicU64,
    replay_rejections: AtomicU64,
    sender_key_rotations: AtomicU64,
    panics: AtomicU64,
}

fn drain_causal_pending(
    rt: &tokio::runtime::Runtime,
    alice: &mut IsolatedParty,
    bob: &mut IsolatedParty,
    pending: &mut VecDeque<QueuedPacket>,
    bob_seeded: &mut bool,
) -> u64 {
    let mut verified = 0u64;
    while !pending.is_empty() {
        let mut progressed = false;
        let mut i = 0;
        while i < pending.len() {
            let can_try = pending[i].from_alice || *bob_seeded;
            if !can_try {
                i += 1;
                continue;
            }
            let res = if pending[i].from_alice {
                decrypt_dm_isolated(rt, bob, &alice.addr, pending[i].msg_type, &pending[i].ciphertext)
            } else {
                decrypt_dm_isolated(rt, alice, &bob.addr, pending[i].msg_type, &pending[i].ciphertext)
            };
            if let Ok(out) = res {
                let pkt = pending.remove(i).unwrap();
                assert_eq!(out, pkt.plaintext);
                if pkt.from_alice {
                    *bob_seeded = true;
                }
                let replay = if pkt.from_alice {
                    decrypt_dm_isolated(rt, bob, &alice.addr, pkt.msg_type, &pkt.ciphertext)
                } else {
                    decrypt_dm_isolated(rt, alice, &bob.addr, pkt.msg_type, &pkt.ciphertext)
                };
                assert!(replay.is_err(), "replayed packet during causal drain must fail");
                verified += 1;
                progressed = true;
            } else {
                i += 1;
            }
        }
        assert!(
            progressed,
            "SPQR/TripleRatchet deadlock: {} pending packets made zero progress",
            pending.len()
        );
    }
    verified
}

#[test]
fn colab_parallel_stateful_crypto_fuzz() {
    let total_iterations: u64 = std::env::var("ARC_COLAB_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(2_400);

    let hw_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let num_threads = hw_threads.min(total_iterations as usize).max(1);
    let per_thread_base = total_iterations / (num_threads as u64);
    let remainder = total_iterations % (num_threads as u64);

    let counters = FuzzCounters::default();
    let start = Instant::now();

    std::thread::scope(|s| {
        for tid in 0..num_threads {
            let iters = per_thread_base + if (tid as u64) < remainder { 1 } else { 0 };
            let c_ref = &counters;
            s.spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    let rt = new_current_thread_rt();
                    let mut prng = SplitMix64::new(0xA4C0_9380_0001u64 + (tid as u64) * 7919);
                    let mut rng = OsRng.unwrap_err();

                    let mut alice = IsolatedParty::new(&format!("alice_{tid}"), 1, 100 + tid as u32);
                    let mut bob = IsolatedParty::new(&format!("bob_{tid}"), 1, 500 + tid as u32);
                    establish_pqxdh_session(&rt, &mut alice, &mut bob, true);
                    c_ref.pqxdh_handshakes.fetch_add(1, Ordering::Relaxed);

                    // Group SenderKey state per worker
                    let g_addr = ProtocolAddress::new(
                        format!("group_sender_{tid}"),
                        DeviceId::new(1).unwrap(),
                    );
                    let mut g_sender = ArcSenderKeyStore::new();
                    let mut g_recv = ArcSenderKeyStore::new();
                    let mut g_dist = Uuid::from_u128(0xFEED_0000_0000_4000_8000_000000000000 + tid as u128 + 1);
                    let init_skdm = rt
                        .block_on(create_sender_key_distribution_message(
                            &g_addr,
                            g_dist,
                            &mut g_sender,
                            &mut rng,
                        ))
                        .expect("init worker skdm");
                    let init_decoded = SenderKeyDistributionMessage::try_from(init_skdm.serialized())
                        .expect("decode worker skdm");
                    rt.block_on(process_sender_key_distribution_message(
                        &g_addr,
                        &init_decoded,
                        &mut g_recv,
                    ))
                    .expect("recv worker skdm");

                    let mut pending: VecDeque<QueuedPacket> = VecDeque::new();
                    let mut bob_seeded = false;

                    for step in 0..iters {
                        // Rotate full PQXDH + SenderKey every 32 stateful steps.
                        if step > 0 && step % 32 == 0 {
                            let flushed = drain_causal_pending(
                                &rt,
                                &mut alice,
                                &mut bob,
                                &mut pending,
                                &mut bob_seeded,
                            );
                            c_ref.ratchet_messages_verified.fetch_add(flushed, Ordering::Relaxed);
                            c_ref.replay_rejections.fetch_add(flushed, Ordering::Relaxed);
                            alice = IsolatedParty::new(&format!("alice_{tid}"), 1, 100 + tid as u32);
                            bob = IsolatedParty::new(&format!("bob_{tid}"), 1, 500 + tid as u32);
                            establish_pqxdh_session(&rt, &mut alice, &mut bob, step % 64 == 0);
                            c_ref.pqxdh_handshakes.fetch_add(1, Ordering::Relaxed);
                            bob_seeded = false;

                            assert!(g_sender.delete(&g_addr, g_dist));
                            assert!(g_recv.delete(&g_addr, g_dist));
                            g_dist = Uuid::from_u128(
                                0xFEED_0000_0000_4000_8000_000000000000
                                    + ((tid as u128) << 32)
                                    + (step as u128)
                                    + 10,
                            );
                            let rot_skdm = rt
                                .block_on(create_sender_key_distribution_message(
                                    &g_addr,
                                    g_dist,
                                    &mut g_sender,
                                    &mut rng,
                                ))
                                .expect("rotate worker skdm");
                            let rot_decoded = SenderKeyDistributionMessage::try_from(rot_skdm.serialized())
                                .expect("decode rotated worker skdm");
                            rt.block_on(process_sender_key_distribution_message(
                                &g_addr,
                                &rot_decoded,
                                &mut g_recv,
                            ))
                            .expect("process rotated worker skdm");
                            c_ref.sender_key_rotations.fetch_add(1, Ordering::Relaxed);
                        }

                        // Enqueue a batch of 1..=3 messages (DM + optional Group)
                        let pt_len = prng.gen_usize(96) + 1;
                        let pt = prng.next_bytes(pt_len);
                        let send_bob = bob_seeded && (prng.next_u64() % 2 == 0);
                        let (msg_type, ct) = if send_bob {
                            encrypt_dm_isolated(&rt, &mut bob, &alice.addr, &pt)
                        } else {
                            encrypt_dm_isolated(&rt, &mut alice, &bob.addr, &pt)
                        };
                        pending.push_back(QueuedPacket {
                            from_alice: !send_bob,
                            msg_type,
                            ciphertext: ct,
                            plaintext: pt,
                            enqueued_step: step,
                        });

                        // Deliver out-of-order once queue accumulates > 1 or immediately if Alice->Bob bootstrap needed.
                        // Keep head-of-line lag bounded so SPQR retains its prior-1 epoch window under Forward Secrecy.
                        if !bob_seeded || pending.len() >= 3 || step + 1 == iters {
                            const MAX_SPQR_REORDER_LAG_STEPS: u64 = 6;
                            let idx = if !bob_seeded
                                || step.saturating_sub(pending[0].enqueued_step)
                                    >= MAX_SPQR_REORDER_LAG_STEPS
                            {
                                0
                            } else {
                                prng.gen_usize(pending.len())
                            };
                            if idx > 0 {
                                c_ref.out_of_order_deliveries.fetch_add(1, Ordering::Relaxed);
                            }
                            let pkt = pending.remove(idx).unwrap();
                            let tampered_len = pkt.ciphertext.len();
                            if tampered_len > 2 && prng.next_u64() % 4 == 0 {
                                let seed = prng.next_u64() as usize;
                                let tampered = flip_authenticated_wire_bytes(pkt.msg_type, &pkt.ciphertext, seed);
                                let bad_res = if pkt.from_alice {
                                    decrypt_dm_isolated(&rt, &mut bob, &alice.addr, pkt.msg_type, &tampered)
                                } else {
                                    decrypt_dm_isolated(&rt, &mut alice, &bob.addr, pkt.msg_type, &tampered)
                                };
                                assert!(bad_res.is_err());
                                c_ref.tamper_rejections.fetch_add(1, Ordering::Relaxed);
                            }

                            let deliver_res = if pkt.from_alice {
                                decrypt_dm_isolated(&rt, &mut bob, &alice.addr, pkt.msg_type, &pkt.ciphertext)
                            } else {
                                decrypt_dm_isolated(&rt, &mut alice, &bob.addr, pkt.msg_type, &pkt.ciphertext)
                            };
                            match deliver_res {
                                Ok(out) => {
                                    if pkt.from_alice {
                                        bob_seeded = true;
                                    }
                                    assert_eq!(out, pkt.plaintext);
                                    c_ref.ratchet_messages_verified.fetch_add(1, Ordering::Relaxed);

                                    // Replay verification
                                    let replay_res = if pkt.from_alice {
                                        decrypt_dm_isolated(&rt, &mut bob, &alice.addr, pkt.msg_type, &pkt.ciphertext)
                                    } else {
                                        decrypt_dm_isolated(&rt, &mut alice, &bob.addr, pkt.msg_type, &pkt.ciphertext)
                                    };
                                    assert!(replay_res.is_err());
                                    c_ref.replay_rejections.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(err) => {
                                    // SPQR enforces strict epoch causality: out-of-order E+1 packets return an error
                                    // without mutating state. Re-queue and verify FIFO head `pending[0]` still decrypts cleanly.
                                    assert!(idx > 0, "FIFO head packet failed decryption: {err}");
                                    pending.insert(idx, pkt);
                                    let head = pending.pop_front().unwrap();
                                    let head_out = if head.from_alice {
                                        let res = decrypt_dm_isolated(&rt, &mut bob, &alice.addr, head.msg_type, &head.ciphertext)
                                            .expect("FIFO head alice->bob decrypt after SPQR deferral");
                                        bob_seeded = true;
                                        res
                                    } else {
                                        decrypt_dm_isolated(&rt, &mut alice, &bob.addr, head.msg_type, &head.ciphertext)
                                            .expect("FIFO head bob->alice decrypt after SPQR deferral")
                                    };
                                    assert_eq!(head_out, head.plaintext);
                                    c_ref.ratchet_messages_verified.fetch_add(1, Ordering::Relaxed);

                                    let replay_res = if head.from_alice {
                                        decrypt_dm_isolated(&rt, &mut bob, &alice.addr, head.msg_type, &head.ciphertext)
                                    } else {
                                        decrypt_dm_isolated(&rt, &mut alice, &bob.addr, head.msg_type, &head.ciphertext)
                                    };
                                    assert!(replay_res.is_err());
                                    c_ref.replay_rejections.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }

                        // Exercise group SenderKey + garbage fuzz every 4 steps
                        if step % 4 == 0 {
                            let gpt = prng.next_bytes(32);
                            let gct = rt
                                .block_on(group_encrypt(&mut g_sender, &g_addr, g_dist, &gpt, &mut rng))
                                .expect("worker group_encrypt");
                            let gout = rt
                                .block_on(group_decrypt(gct.serialized(), &mut g_recv, &g_addr))
                                .expect("worker group_decrypt");
                            assert_eq!(gout, gpt);
                            c_ref.ratchet_messages_verified.fetch_add(1, Ordering::Relaxed);

                            let mut garbage = prng.next_bytes(48);
                            if !garbage.is_empty() {
                                garbage[0] ^= 0xFF;
                            }
                            assert!(decrypt_dm_isolated(
                                &rt,
                                &mut bob,
                                &alice.addr,
                                CiphertextMessageType::Whisper as u8,
                                &garbage,
                            )
                            .is_err());
                            c_ref.tamper_rejections.fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    // Final causal drain for this worker
                    let drained = drain_causal_pending(
                        &rt,
                        &mut alice,
                        &mut bob,
                        &mut pending,
                        &mut bob_seeded,
                    );
                    c_ref.ratchet_messages_verified.fetch_add(drained, Ordering::Relaxed);
                    c_ref.replay_rejections.fetch_add(drained, Ordering::Relaxed);
                    let _ = bob_seeded;
                }));
                if outcome.is_err() {
                    c_ref.panics.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });

    let elapsed = start.elapsed();
    let elapsed_ms = elapsed.as_millis().max(1);
    let panics = counters.panics.load(Ordering::Relaxed);
    let pqxdh_handshakes = counters.pqxdh_handshakes.load(Ordering::Relaxed);
    let ratchet_messages_verified = counters.ratchet_messages_verified.load(Ordering::Relaxed);
    let out_of_order_deliveries = counters.out_of_order_deliveries.load(Ordering::Relaxed);
    let tamper_rejections = counters.tamper_rejections.load(Ordering::Relaxed);
    let replay_rejections = counters.replay_rejections.load(Ordering::Relaxed);
    let sender_key_rotations = counters.sender_key_rotations.load(Ordering::Relaxed);
    let total_ops = pqxdh_handshakes
        + ratchet_messages_verified
        + tamper_rejections
        + replay_rejections
        + sender_key_rotations;
    let throughput = (total_ops as f64) / (elapsed.as_secs_f64().max(0.001));

    let json = format!(
        "{{\n  \"iterations\": {total_iterations},\n  \"threads\": {num_threads},\n  \"elapsed_ms\": {elapsed_ms},\n  \"throughput_ops_per_sec\": {throughput:.2},\n  \"pqxdh_handshakes\": {pqxdh_handshakes},\n  \"ratchet_messages_verified\": {ratchet_messages_verified},\n  \"out_of_order_deliveries\": {out_of_order_deliveries},\n  \"tamper_rejections\": {tamper_rejections},\n  \"replay_rejections\": {replay_rejections},\n  \"sender_key_rotations\": {sender_key_rotations},\n  \"panics\": {panics}\n}}\n"
    );
    println!("ARC_RUST_FUZZ_JSON={}", json.replace('\n', " "));

    if let Ok(path) = std::env::var("ARC_FUZZ_REPORT_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            if let Some(parent) = std::path::Path::new(trimmed).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(trimmed, json).expect("write ARC_FUZZ_REPORT_PATH");
        }
    }

    assert_eq!(panics, 0, "Parallel stateful crypto fuzz recorded panics!");
}
