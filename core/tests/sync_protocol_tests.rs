use std::collections::BTreeMap;

use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use foliokey_core::{
    client_build_pair_init, client_build_signal_init, client_build_sync_init,
    client_finish_pairing, client_finish_signal_handshake, client_finish_sync_handshake,
    decode_handshake_header, decode_handshake_nonce_b64, encode_handshake_frame,
    hkdf_sha256_expand, hkdf_sha256_extract,
    read_frame_body_len, read_signal_frame_body_len, server_accept_signal, server_accept_sync,
    server_handle_pair_init, CoreError, HandshakeErrorBody, OtpInfo, OtpOutput, OtpSecret,
    PairGrantPayload, PairResponseMessage, PairingPayload, SyncAckPayload, SyncFrameType,
    SyncMeta, SyncSnapshotEnvelope, SyncTriggerPayload, VaultDb, VaultEntry, VaultSession,
    DEFAULT_MAX_CLOCK_SKEW_SECS, HANDSHAKE_HEADER_LEN, MAX_DEVICE_FIELD_LEN,
    MAX_HANDSHAKE_FRAME_BYTES, MAX_HOST_LEN, MAX_PAIRING_HOSTS, MAX_SIGNAL_FRAME_BYTES,
    MAX_SYNC_FRAME_BYTES, MAX_VCLOCK_COUNTER, MDNS_SERVICE_TYPE, MSG_HANDSHAKE_ERROR,
    MSG_PAIR_INIT, MSG_PAIR_RESPONSE, MSG_SIGNAL_ACCEPT, MSG_SIGNAL_INIT, MSG_SYNC_ACCEPT,
    MSG_SYNC_INIT, SYNC_PROTOCOL_VERSION,
};

const TEST_SECRET_A: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const TEST_SECRET_B: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

fn make_entry(
    uuid: &str,
    entry_type: &str,
    name: &str,
    issuer: &str,
    secret: &str,
    favorite: bool,
    groups: Vec<&str>,
) -> VaultEntry {
    let (digits, period, counter) = match entry_type {
        "steam" => (5, Some(30), None),
        "hotp" => (6, None, Some(3)),
        _ => (6, Some(30), None),
    };
    VaultEntry {
        entry_type: entry_type.to_owned(),
        uuid: uuid.to_owned(),
        name: name.to_owned(),
        issuer: issuer.to_owned(),
        note: String::new(),
        favorite,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::from(secret),
            algo: "SHA1".to_owned(),
            digits,
            period,
            counter,
            pin: None,
            extra: BTreeMap::new(),
        },
        groups: groups.into_iter().map(str::to_owned).collect(),
        extra: BTreeMap::new(),
    }
}

fn make_pairing_payload(pair_token: [u8; 32], expires_at_unix: u64) -> PairingPayload {
    PairingPayload {
        protocol_version: SYNC_PROTOCOL_VERSION,
        device_id: "win-host-01".to_owned(),
        device_name: "Workstation".to_owned(),
        hosts: vec!["192.168.1.50".to_owned(), "10.0.0.50".to_owned()],
        port: 47890,
        pair_token_b64: URL_SAFE_NO_PAD.encode(pair_token),
        expires_at_unix,
    }
}

#[test]
fn session_otp_snapshots_populate_next_code_for_totp_and_steam_only() {
    let mut sess = VaultSession::new_empty("dev-otp");

    let e_totp = make_entry(
        "u-totp",
        "totp",
        "alice",
        "Cloud",
        TEST_SECRET_A,
        true,
        vec![],
    );
    let e_steam = make_entry(
        "u-steam",
        "steam",
        "gamer",
        "Steam",
        TEST_SECRET_B,
        false,
        vec![],
    );
    let e_hotp = make_entry(
        "u-hotp",
        "hotp",
        "counter-token",
        "Hardware",
        TEST_SECRET_A,
        false,
        vec![],
    );

    sess.upsert_entry(e_totp, 100).unwrap();
    sess.upsert_entry(e_steam, 100).unwrap();
    sess.upsert_entry(e_hotp, 100).unwrap();

    // Include an unsupported motp entry via open() to verify graceful degradation.
    let mut db = sess.db().clone();
    let mut e_motp = make_entry(
        "u-motp",
        "motp",
        "legacy",
        "OldCorp",
        TEST_SECRET_A,
        false,
        vec![],
    );
    e_motp.info.algo = "MD5".to_owned();
    e_motp.info.period = Some(10);
    db.entries.push(e_motp);

    let full_sess = VaultSession::open(db, None, "dev-otp", 100);
    let ts_now = 1_234_567_890u64;
    let ts_next = ts_now + 30;

    let all_now = full_sess.generate_all_otps(ts_now);
    let all_next = full_sess.generate_all_otps(ts_next);
    assert_eq!(all_now.len(), 4);

    // TOTP
    assert_eq!(all_now[0].uuid, "u-totp");
    let totp_next_code = match &all_next[0].result {
        Ok(OtpOutput::Totp(t)) => t.code.clone(),
        other => panic!("expected TOTP at next period, got {other:?}"),
    };
    assert_eq!(all_now[0].next_code.as_deref(), Some(totp_next_code.as_str()));

    // Steam
    assert_eq!(all_now[1].uuid, "u-steam");
    let steam_next_code = match &all_next[1].result {
        Ok(OtpOutput::Totp(t)) => t.code.clone(),
        other => panic!("expected Steam at next period, got {other:?}"),
    };
    assert_eq!(
        all_now[1].next_code.as_deref(),
        Some(steam_next_code.as_str())
    );

    // HOTP & unsupported MOTP must have next_code == None.
    assert_eq!(all_now[2].uuid, "u-hotp");
    assert!(matches!(all_now[2].result, Ok(OtpOutput::Hotp { .. })));
    assert_eq!(all_now[2].next_code, None);

    assert_eq!(all_now[3].uuid, "u-motp");
    assert!(all_now[3].result.is_err());
    assert_eq!(all_now[3].next_code, None);

    // Single-entry lookup matches.
    let single_totp = full_sess.generate_entry_otp("u-totp", ts_now).unwrap();
    assert_eq!(single_totp, all_now[0]);
    assert!(matches!(
        full_sess.generate_entry_otp("missing-uuid", ts_now),
        Err(CoreError::EntryNotFound(_))
    ));
}

#[test]
fn pairing_payload_uri_roundtrip_expiry_and_validation() {
    let token = [0x3Au8; 32];
    let payload = make_pairing_payload(token, 2_000);
    assert!(!payload.is_expired(1_999));
    assert!(payload.is_expired(2_000));
    assert_eq!(*payload.decode_pair_token().unwrap(), token);

    let uri = payload.to_uri().unwrap();
    assert!(uri.starts_with("foliokey-pair://v1?data="));
    let parsed = PairingPayload::from_uri(&uri).unwrap();
    assert_eq!(parsed, payload);

    // Debug output must redact pair_token_b64.
    let dbg = format!("{parsed:?}");
    assert!(!dbg.contains(&payload.pair_token_b64));

    // Reject wrong scheme / host / missing data.
    assert!(matches!(
        PairingPayload::from_uri("https://v1?data=abc"),
        Err(CoreError::InvalidSyncProtocol(_))
    ));
    assert!(matches!(
        PairingPayload::from_uri("foliokey-pair://v2?data=abc"),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // Reject empty hosts, port == 0, wrong version, and wrong token length.
    let mut bad_hosts = payload.clone();
    bad_hosts.hosts.clear();
    assert!(matches!(
        bad_hosts.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    let mut bad_port = payload.clone();
    bad_port.port = 0;
    assert!(matches!(
        bad_port.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    let mut bad_version = payload.clone();
    bad_version.protocol_version = 99;
    assert!(matches!(
        bad_version.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    let mut bad_token = payload;
    bad_token.pair_token_b64 = URL_SAFE_NO_PAD.encode([0x11u8; 16]);
    assert!(matches!(
        bad_token.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));
}

#[test]
fn hkdf_and_pairing_handshake_success_and_attack_rejections() {
    // Basic RFC 5869 HKDF sanity check.
    let prk = hkdf_sha256_extract(b"salt", b"ikm");
    let out1 = hkdf_sha256_expand(&prk, b"info", 42).unwrap();
    let out2 = hkdf_sha256_expand(&prk, b"info", 42).unwrap();
    assert_eq!(out1.len(), 42);
    assert_eq!(&*out1, &*out2);
    assert!(matches!(
        hkdf_sha256_expand(&prk, b"info", 0),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    let token = [0x5Cu8; 32];
    let payload = make_pairing_payload(token, 5_000);

    // 1. Happy path pairing handshake.
    let (init, client_state) =
        client_build_pair_init(&payload, "android-01", "PixelPhone", 4_000).unwrap();
    let (resp, server_cred) =
        server_handle_pair_init(&init, &token, 5_000, "win-host-01", "Workstation", 4_001)
            .unwrap();
    let client_cred = client_finish_pairing(client_state, &resp).unwrap();

    assert_eq!(client_cred.peer_device_id, "win-host-01");
    assert_eq!(client_cred.peer_device_name, "Workstation");
    assert_eq!(server_cred.peer_device_id, "android-01");
    assert_eq!(server_cred.peer_device_name, "PixelPhone");
    assert_eq!(*client_cred.link_key, *server_cred.link_key);

    // 2. Wrong pair_token rejected by server.
    let wrong_token = [0x99u8; 32];
    assert!(matches!(
        server_handle_pair_init(&init, &wrong_token, 5_000, "win-host-01", "Workstation", 4_001),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // 3. Expired pairing rejected on both client & server.
    assert!(matches!(
        client_build_pair_init(&payload, "android-01", "PixelPhone", 5_000),
        Err(CoreError::PairingExpired)
    ));
    assert!(matches!(
        server_handle_pair_init(&init, &token, 5_000, "win-host-01", "Workstation", 5_000),
        Err(CoreError::PairingExpired)
    ));

    // 4. Tampered server_mac rejected by client.
    let (_init2, client_state2) =
        client_build_pair_init(&payload, "android-01", "PixelPhone", 4_010).unwrap();
    let (mut resp2, _) =
        server_handle_pair_init(&_init2, &token, 5_000, "win-host-01", "Workstation", 4_011)
            .unwrap();
    let mut mac_bytes = STANDARD.decode(&resp2.server_mac_b64).unwrap();
    mac_bytes[0] ^= 0xff;
    resp2.server_mac_b64 = STANDARD.encode(mac_bytes);
    assert!(matches!(
        client_finish_pairing(client_state2, &resp2),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // 5. Low-order all-zero X25519 public key rejected cleanly.
    let (init3, client_state3) =
        client_build_pair_init(&payload, "android-01", "PixelPhone", 4_020).unwrap();
    let (mut resp3, _) =
        server_handle_pair_init(&init3, &token, 5_000, "win-host-01", "Workstation", 4_021)
            .unwrap();
    resp3.server_pubkey_b64 = STANDARD.encode([0u8; 32]);
    assert!(matches!(
        client_finish_pairing(client_state3, &resp3),
        Err(CoreError::SyncAuthFailed(_))
    ));
}

#[test]
fn routine_sync_handshake_and_frame_cipher_protections() {
    let link_key = [0x77u8; 32];
    let (sync_init, client_hs) =
        client_build_sync_init(&link_key, "android-01", "win-host-01", 10_000).unwrap();
    let (sync_accept, mut server_cipher) = server_accept_sync(
        &sync_init,
        &link_key,
        "win-host-01",
        10_001,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )
    .unwrap();
    let mut client_cipher =
        client_finish_sync_handshake(client_hs, &sync_accept, 10_002, DEFAULT_MAX_CLOCK_SKEW_SECS)
            .unwrap();

    // Bidirectional encrypted frame exchange.
    let frame_c2s = client_cipher
        .seal_frame(SyncFrameType::SnapshotEnvelope, b"hello-server")
        .unwrap();
    let body_len = read_frame_body_len(frame_c2s[..4].try_into().unwrap()).unwrap();
    assert_eq!(body_len, frame_c2s.len() - 4);
    let (ft, pt) = server_cipher.open_frame(&frame_c2s[4..]).unwrap();
    assert_eq!(ft, SyncFrameType::SnapshotEnvelope);
    assert_eq!(&*pt, b"hello-server");

    // Replaying the old frame (seq = 0 when recv_seq = 1) MUST be rejected.
    assert!(matches!(
        server_cipher.open_frame(&frame_c2s[4..]),
        Err(CoreError::SyncSequenceMismatch {
            expected: 1,
            actual: 0
        })
    ));

    // Tampered ciphertext rejected.
    let mut frame_c2s_2 = client_cipher
        .seal_frame(SyncFrameType::SyncAck, b"second-frame")
        .unwrap();
    let mid = frame_c2s_2.len() / 2;
    frame_c2s_2[mid] ^= 0x01;
    assert!(matches!(
        server_cipher.open_frame(&frame_c2s_2[4..]),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // Tampered frame_type (covered by AAD) rejected.
    let mut frame_s2c = server_cipher
        .seal_frame(SyncFrameType::SyncAck, b"ack-payload")
        .unwrap();
    frame_s2c[4] = SyncFrameType::SyncError as u8;
    assert!(matches!(
        client_cipher.open_frame(&frame_s2c[4..]),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // Oversized > 16 MiB frame length rejected before allocating.
    let too_large_prefix = ((MAX_SYNC_FRAME_BYTES as u32) + 1).to_be_bytes();
    assert!(matches!(
        read_frame_body_len(too_large_prefix),
        Err(CoreError::SyncFrameTooLarge { .. })
    ));

    // Excessive clock skew during handshake rejected.
    let (skew_init, _) =
        client_build_sync_init(&link_key, "android-01", "win-host-01", 10_000).unwrap();
    assert!(matches!(
        server_accept_sync(
            &skew_init,
            &link_key,
            "win-host-01",
            10_010,
            DEFAULT_MAX_CLOCK_SKEW_SECS
        ),
        Err(CoreError::ClockSkewExceeded { .. })
    ));
}

#[test]
fn end_to_end_scenario_a_clone_empty_phone_and_scenario_b_offline_concurrent_sync() {
    // =========================================================================
    // Scenario A: PC has TOTP + Steam + nested folders + favorites; empty phone
    // pairs via QR URI and completes one encrypted sync round-trip.
    // =========================================================================
    let mut pc = VaultSession::new_empty("pc-01");
    let g_cloud = pc.ensure_group_path("开发/云服务/阿里云", 1_000).unwrap();
    let g_games = pc.ensure_group_path("娱乐/游戏", 1_001).unwrap();

    let e1 = make_entry(
        "e-cloud",
        "totp",
        "ops@example.test",
        "Aliyun",
        TEST_SECRET_A,
        true,
        vec![&g_cloud],
    );
    let e2 = make_entry(
        "e-steam",
        "steam",
        "player_one",
        "Steam",
        TEST_SECRET_B,
        false,
        vec![&g_games],
    );
    pc.upsert_entry(e1, 1_002).unwrap();
    pc.upsert_entry(e2, 1_003).unwrap();
    pc.mark_saved();

    // Pairing over QR payload.
    let pair_token = [0xA5u8; 32];
    let mut qr_payload = make_pairing_payload(pair_token, 5_000);
    qr_payload.device_id = "pc-01".to_owned();
    let qr_uri = qr_payload.to_uri().unwrap();
    let scanned = PairingPayload::from_uri(&qr_uri).unwrap();
    let (pair_init, pair_client_state) =
        client_build_pair_init(&scanned, "phone-01", "Phone", 2_000).unwrap();
    let (pair_resp, pc_peer_cred) =
        server_handle_pair_init(&pair_init, &pair_token, 5_000, "pc-01", "Workstation", 2_001)
            .unwrap();
    let phone_peer_cred = client_finish_pairing(pair_client_state, &pair_resp).unwrap();
    assert_eq!(*pc_peer_cred.link_key, *phone_peer_cred.link_key);

    // Empty phone initiates routine sync session.
    let mut phone = VaultSession::new_empty("phone-01");
    let (sync_init, phone_hs) =
        client_build_sync_init(&phone_peer_cred.link_key, "phone-01", "pc-01", 2_100).unwrap();
    let (sync_accept, mut pc_cipher) = server_accept_sync(
        &sync_init,
        &pc_peer_cred.link_key,
        "pc-01",
        2_101,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )
    .unwrap();
    let mut phone_cipher =
        client_finish_sync_handshake(phone_hs, &sync_accept, 2_102, DEFAULT_MAX_CLOCK_SKEW_SECS)
            .unwrap();

    // Bidirectional encrypted envelope exchange:
    // Phone -> PC
    let phone_env_bytes = phone
        .export_sync_envelope("phone-01", 2_103)
        .unwrap()
        .encode_zeroizing()
        .unwrap();
    let phone_frame = phone_cipher
        .seal_frame(SyncFrameType::SnapshotEnvelope, &phone_env_bytes)
        .unwrap();
    let (ft1, opened_phone_env) = pc_cipher.open_frame(&phone_frame[4..]).unwrap();
    assert_eq!(ft1, SyncFrameType::SnapshotEnvelope);
    let decoded_phone_env = SyncSnapshotEnvelope::decode_and_validate(&opened_phone_env).unwrap();
    let _pc_report = pc.apply_remote_sync(&decoded_phone_env.db, &decoded_phone_env.meta, 2_104);

    // PC -> Phone
    let pc_env_bytes = pc
        .export_sync_envelope("pc-01", 2_105)
        .unwrap()
        .encode_zeroizing()
        .unwrap();
    let pc_frame = pc_cipher
        .seal_frame(SyncFrameType::SnapshotEnvelope, &pc_env_bytes)
        .unwrap();
    let (ft2, opened_pc_env) = phone_cipher.open_frame(&pc_frame[4..]).unwrap();
    assert_eq!(ft2, SyncFrameType::SnapshotEnvelope);
    let decoded_pc_env = SyncSnapshotEnvelope::decode_and_validate(&opened_pc_env).unwrap();
    let phone_report =
        phone.apply_remote_sync(&decoded_pc_env.db, &decoded_pc_env.meta, 2_106);

    assert_eq!(phone_report.entries_added.len(), 2);
    assert_eq!(phone_report.groups_added.len(), 2);
    assert_eq!(pc.db(), phone.db());
    assert_eq!(pc.sync_meta().entries, phone.sync_meta().entries);
    assert_eq!(pc.sync_meta().groups, phone.sync_meta().groups);
    assert_eq!(pc.build_folder_tree(), phone.build_folder_tree());

    // =========================================================================
    // Scenario B: Offline concurrent edits on both PC and Phone, followed by
    // encrypted protocol round-trip convergence.
    // =========================================================================
    // PC deletes e-steam, modifies e-cloud name, and adds e-pc-new.
    pc.delete_entry("e-steam", 3_000).unwrap();
    let mut pc_cloud = pc.get_entry_detail("e-cloud").unwrap();
    pc_cloud.name = "ops-pc@example.test".to_owned();
    pc.upsert_entry(pc_cloud, 3_010).unwrap();
    let e_pc_new = make_entry(
        "e-pc-new",
        "totp",
        "pc-added",
        "GitForge",
        TEST_SECRET_A,
        false,
        vec![&g_cloud],
    );
    pc.upsert_entry(e_pc_new, 3_020).unwrap();

    // Phone adds e-phone-new and modifies e-cloud concurrently (with later timestamp 3_050).
    let mut phone_cloud = phone.get_entry_detail("e-cloud").unwrap();
    phone_cloud.name = "ops-phone@example.test".to_owned();
    phone.upsert_entry(phone_cloud, 3_050).unwrap();
    let e_phone_new = make_entry(
        "e-phone-new",
        "totp",
        "phone-added",
        "MailSvc",
        TEST_SECRET_B,
        true,
        vec![],
    );
    phone.upsert_entry(e_phone_new, 3_060).unwrap();

    // New routine sync handshake at t=3_100.
    let (s_init_2, phone_hs_2) =
        client_build_sync_init(&phone_peer_cred.link_key, "phone-01", "pc-01", 3_100).unwrap();
    let (s_accept_2, mut pc_cipher_2) = server_accept_sync(
        &s_init_2,
        &pc_peer_cred.link_key,
        "pc-01",
        3_101,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )
    .unwrap();
    let mut phone_cipher_2 = client_finish_sync_handshake(
        phone_hs_2,
        &s_accept_2,
        3_102,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )
    .unwrap();

    // Phone -> PC encrypted frame
    let p_bytes_2 = phone
        .export_sync_envelope("phone-01", 3_103)
        .unwrap()
        .encode_zeroizing()
        .unwrap();
    let p_frame_2 = phone_cipher_2
        .seal_frame(SyncFrameType::SnapshotEnvelope, &p_bytes_2)
        .unwrap();
    let (_, p_open_2) = pc_cipher_2.open_frame(&p_frame_2[4..]).unwrap();
    let p_env_2 = SyncSnapshotEnvelope::decode_and_validate(&p_open_2).unwrap();
    let pc_rep_2 = pc.apply_remote_sync(&p_env_2.db, &p_env_2.meta, 3_104);

    // PC -> Phone encrypted frame (contains converged state + conflict copy + deletion tombstone)
    let c_bytes_2 = pc
        .export_sync_envelope("pc-01", 3_105)
        .unwrap()
        .encode_zeroizing()
        .unwrap();
    let c_frame_2 = pc_cipher_2
        .seal_frame(SyncFrameType::SnapshotEnvelope, &c_bytes_2)
        .unwrap();
    let (_, c_open_2) = phone_cipher_2.open_frame(&c_frame_2[4..]).unwrap();
    let c_env_2 = SyncSnapshotEnvelope::decode_and_validate(&c_open_2).unwrap();
    let phone_rep_2 = phone.apply_remote_sync(&c_env_2.db, &c_env_2.meta, 3_106);

    assert_eq!(pc_rep_2.conflict_copy_uuids.len(), 1);
    assert!(phone_rep_2.conflict_copy_uuids.is_empty());
    assert!(phone_rep_2.entries_deleted.contains(&"e-steam".to_owned()));

    // Both peers converge identically with 4 entries:
    // e-cloud (phone winner), e-cloud conflict copy (pc), e-pc-new, e-phone-new; e-steam deleted.
    assert_eq!(pc.db().entries.len(), 4);
    assert_eq!(pc.db().groups, phone.db().groups);
    let pc_entries_by_id: BTreeMap<&str, &VaultEntry> =
        pc.db().entries.iter().map(|e| (e.uuid.as_str(), e)).collect();
    let phone_entries_by_id: BTreeMap<&str, &VaultEntry> =
        phone.db().entries.iter().map(|e| (e.uuid.as_str(), e)).collect();
    assert_eq!(pc_entries_by_id, phone_entries_by_id);
    let pc_tree = pc.build_folder_tree();
    let phone_tree = phone.build_folder_tree();
    assert_eq!(pc_tree.ungrouped_entry_uuids, phone_tree.ungrouped_entry_uuids);
    let pc_cloud_set: std::collections::BTreeSet<String> = pc_tree
        .find_node("开发/云服务/阿里云")
        .unwrap()
        .collect_unique_entry_uuids()
        .into_iter()
        .collect();
    let phone_cloud_set: std::collections::BTreeSet<String> = phone_tree
        .find_node("开发/云服务/阿里云")
        .unwrap()
        .collect_unique_entry_uuids()
        .into_iter()
        .collect();
    assert_eq!(pc_cloud_set, phone_cloud_set);
    assert_eq!(pc_cloud_set.len(), 3);
    assert_eq!(pc.sync_meta().entries, phone.sync_meta().entries);
    assert_eq!(pc.sync_meta().groups, phone.sync_meta().groups);
    assert_eq!(pc.sync_meta().tombstones, phone.sync_meta().tombstones);
    assert!(!pc.db().entries.iter().any(|e| e.uuid == "e-steam"));

    // Confirm empty VaultDb envelope sanity.
    let empty_env = SyncSnapshotEnvelope {
        protocol_version: SYNC_PROTOCOL_VERSION,
        device_id: "x".to_owned(),
        sent_at_unix: 1,
        db: VaultDb::new_empty(),
        meta: foliokey_core::SyncMeta::new("x"),
    };
    let encoded = empty_env.encode_zeroizing().unwrap();
    assert_eq!(SyncSnapshotEnvelope::decode_and_validate(&encoded).unwrap(), empty_env);
}

#[test]
fn pairing_transcript_binding_and_grant_identity_mismatch_rejections() {
    let token = [0x6Bu8; 32];
    let payload = make_pairing_payload(token, 5_000);

    // 1. Tampered expected_server_device_id (server supplies a different server_device_id).
    let (init1, _state1) =
        client_build_pair_init(&payload, "android-01", "PixelPhone", 4_000).unwrap();
    assert!(matches!(
        server_handle_pair_init(&init1, &token, 5_000, "wrong-server-id", "Workstation", 4_001),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // 2. Tampered client_device_name on the wire.
    let mut tampered_name_init = init1.clone();
    tampered_name_init.client_device_name = "SpoofedPhone".to_owned();
    assert!(matches!(
        server_handle_pair_init(
            &tampered_name_init,
            &token,
            5_000,
            "win-host-01",
            "Workstation",
            4_001
        ),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // 3. Tampered expires_at_unix (server validates with different expiry than QR payload).
    assert!(matches!(
        server_handle_pair_init(&init1, &token, 5_500, "win-host-01", "Workstation", 4_001),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // 4. Malicious server produces valid AEAD + HMAC using shared secret, but sets
    // grant.server_device_name != resp.server_device_name.
    let (init2, client_state2) =
        client_build_pair_init(&payload, "android-01", "PixelPhone", 4_010).unwrap();

    let client_nonce = STANDARD.decode(&init2.client_nonce_b64).unwrap();
    let client_pubkey_vec = STANDARD.decode(&init2.client_pubkey_b64).unwrap();
    let client_pubkey: [u8; 32] = client_pubkey_vec.try_into().unwrap();

    let server_secret = StaticSecret::from([0x22u8; 32]);
    let server_pubkey = PublicKey::from(&server_secret).to_bytes();
    let dh_shared = server_secret
        .diffie_hellman(&PublicKey::from(client_pubkey))
        .to_bytes();

    let server_nonce = [0x33u8; 32];
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(&client_nonce);
    salt.extend_from_slice(&server_nonce);
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(&token);
    ikm.extend_from_slice(&dh_shared);
    let prk = hkdf_sha256_extract(&salt, &ikm);

    let mut enc_info = b"foliokey:pair:enc:v1\0".to_vec();
    enc_info.extend_from_slice(&(init2.client_device_id.len() as u32).to_be_bytes());
    enc_info.extend_from_slice(init2.client_device_id.as_bytes());
    enc_info.extend_from_slice(&(payload.device_id.len() as u32).to_be_bytes());
    enc_info.extend_from_slice(payload.device_id.as_bytes());
    let enc_key = hkdf_sha256_expand(&prk, &enc_info, 32).unwrap();

    let mut mac_info = b"foliokey:pair:mac:v1\0".to_vec();
    mac_info.extend_from_slice(&(init2.client_device_id.len() as u32).to_be_bytes());
    mac_info.extend_from_slice(init2.client_device_id.as_bytes());
    mac_info.extend_from_slice(&(payload.device_id.len() as u32).to_be_bytes());
    mac_info.extend_from_slice(payload.device_id.as_bytes());
    let mac_key = hkdf_sha256_expand(&prk, &mac_info, 32).unwrap();

    let mut aad = b"foliokey:pair:grant:v1\0".to_vec();
    aad.extend_from_slice(&SYNC_PROTOCOL_VERSION.to_be_bytes());
    aad.extend_from_slice(&(init2.client_device_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(init2.client_device_id.as_bytes());
    aad.extend_from_slice(&(init2.client_device_name.len() as u32).to_be_bytes());
    aad.extend_from_slice(init2.client_device_name.as_bytes());
    aad.extend_from_slice(&(payload.device_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(payload.device_id.as_bytes());
    aad.extend_from_slice(&payload.expires_at_unix.to_be_bytes());
    aad.extend_from_slice(&client_nonce);
    aad.extend_from_slice(&server_nonce);
    aad.extend_from_slice(&client_pubkey);
    aad.extend_from_slice(&server_pubkey);

    let forged_grant = PairGrantPayload {
        link_key_b64: STANDARD.encode([0x44u8; 32]),
        server_device_id: payload.device_id.clone(),
        server_device_name: "DifferentInnerName".to_owned(),
    };
    let mut grant_buf = serde_json::to_vec(&forged_grant).unwrap();
    let grant_nonce = [0x55u8; 12];
    let cipher = Aes256Gcm::new_from_slice(&enc_key).unwrap();
    let tag = cipher
        .encrypt_in_place_detached(&Nonce::from(grant_nonce), &aad, &mut grant_buf)
        .unwrap();
    grant_buf.extend_from_slice(tag.as_slice());

    let outer_name = "OuterDisplayedName";
    let mut resp_transcript = b"foliokey:pair:resp:v1\0".to_vec();
    resp_transcript.extend_from_slice(&aad);
    resp_transcript.extend_from_slice(&(outer_name.len() as u32).to_be_bytes());
    resp_transcript.extend_from_slice(outer_name.as_bytes());
    resp_transcript.extend_from_slice(&grant_nonce);
    resp_transcript.extend_from_slice(&(grant_buf.len() as u32).to_be_bytes());
    resp_transcript.extend_from_slice(&grant_buf);

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key).unwrap();
    mac.update(&resp_transcript);
    let server_mac = mac.finalize().into_bytes();

    let forged_resp = PairResponseMessage {
        protocol_version: SYNC_PROTOCOL_VERSION,
        server_device_id: payload.device_id.clone(),
        server_device_name: outer_name.to_owned(),
        server_nonce_b64: STANDARD.encode(server_nonce),
        server_pubkey_b64: STANDARD.encode(server_pubkey),
        grant_nonce_b64: STANDARD.encode(grant_nonce),
        encrypted_grant_b64: STANDARD.encode(grant_buf),
        server_mac_b64: STANDARD.encode(server_mac),
    };

    assert!(matches!(
        client_finish_pairing(client_state2, &forged_resp),
        Err(CoreError::SyncAuthFailed(_))
    ));
}

#[test]
fn pairing_and_envelope_input_limits_and_wire_handshake_framing() {
    let base = make_pairing_payload([0x11u8; 32], 5_000);

    // Zero expiry rejected.
    let mut zero_exp = base.clone();
    zero_exp.expires_at_unix = 0;
    assert!(matches!(
        zero_exp.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // > MAX_PAIRING_HOSTS rejected.
    let mut too_many_hosts = base.clone();
    too_many_hosts.hosts = vec!["192.168.1.1".to_owned(); MAX_PAIRING_HOSTS + 1];
    assert!(matches!(
        too_many_hosts.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // Host with whitespace / > MAX_HOST_LEN rejected.
    let mut ws_host = base.clone();
    ws_host.hosts = vec!["192.168.1.1 bad".to_owned()];
    assert!(matches!(
        ws_host.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    let mut long_host = base.clone();
    long_host.hosts = vec!["a".repeat(MAX_HOST_LEN + 1)];
    assert!(matches!(
        long_host.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // Oversized device_id / device_name rejected.
    let mut long_dev = base;
    long_dev.device_id = "d".repeat(MAX_DEVICE_FIELD_LEN + 1);
    assert!(matches!(
        long_dev.to_uri(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // SyncSnapshotEnvelope rejects empty payload & mismatched meta.device_id.
    assert!(matches!(
        SyncSnapshotEnvelope::decode_and_validate(&[]),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    let mismatch_env = SyncSnapshotEnvelope {
        protocol_version: SYNC_PROTOCOL_VERSION,
        device_id: "device-a".to_owned(),
        sent_at_unix: 100,
        db: VaultDb::new_empty(),
        meta: SyncMeta::new("device-b"),
    };
    assert!(matches!(
        mismatch_env.encode_zeroizing(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));
    let mismatch_bytes = serde_json::to_vec(&mismatch_env).unwrap();
    assert!(matches!(
        SyncSnapshotEnvelope::decode_and_validate(&mismatch_bytes),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // Wire handshake framing round-trip and limits.
    assert_eq!(MDNS_SERVICE_TYPE, "_foliokey-sync._tcp.local.");
    let err_body = HandshakeErrorBody {
        code: "AUTH_FAILED".to_owned(),
        message: "invalid mac".to_owned(),
    };
    let ack = SyncAckPayload::ok();
    assert_eq!(ack.protocol_version, SYNC_PROTOCOL_VERSION);
    assert!(ack.ok);

    for kind in [
        MSG_PAIR_INIT,
        MSG_PAIR_RESPONSE,
        MSG_SYNC_INIT,
        MSG_SYNC_ACCEPT,
        MSG_HANDSHAKE_ERROR,
    ] {
        let frame = encode_handshake_frame(kind, &err_body).unwrap();
        let hdr: [u8; HANDSHAKE_HEADER_LEN] = frame[..HANDSHAKE_HEADER_LEN].try_into().unwrap();
        let (decoded_kind, decoded_len) = decode_handshake_header(hdr).unwrap();
        assert_eq!(decoded_kind, kind);
        assert_eq!(decoded_len, frame.len() - HANDSHAKE_HEADER_LEN);
        let decoded_body: HandshakeErrorBody =
            serde_json::from_slice(&frame[HANDSHAKE_HEADER_LEN..]).unwrap();
        assert_eq!(decoded_body, err_body);
    }

    // Invalid kind rejected on encode & decode.
    assert!(matches!(
        encode_handshake_frame(0x42, &err_body),
        Err(CoreError::InvalidSyncProtocol(_))
    ));
    let mut bad_hdr = [0u8; HANDSHAKE_HEADER_LEN];
    bad_hdr[0] = 0x42;
    assert!(matches!(
        decode_handshake_header(bad_hdr),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // > MAX_HANDSHAKE_FRAME_BYTES rejected on encode & decode.
    let huge_body = HandshakeErrorBody {
        code: "TOO_BIG".to_owned(),
        message: "x".repeat(MAX_HANDSHAKE_FRAME_BYTES + 1),
    };
    assert!(matches!(
        encode_handshake_frame(MSG_HANDSHAKE_ERROR, &huge_body),
        Err(CoreError::SyncFrameTooLarge { .. })
    ));
    let mut oversized_hdr = [0u8; HANDSHAKE_HEADER_LEN];
    oversized_hdr[0] = MSG_PAIR_INIT;
    oversized_hdr[1..5].copy_from_slice(&((MAX_HANDSHAKE_FRAME_BYTES as u32) + 1).to_be_bytes());
    assert!(matches!(
        decode_handshake_header(oversized_hdr),
        Err(CoreError::SyncFrameTooLarge { .. })
    ));
}

#[test]
fn signal_handshake_domain_separation_blocks_cross_protocol_replay() {
    let link_key = [0x7Au8; 32];
    let now = 1_700_000_000u64;

    // 1. Handshake framing supports MSG_SIGNAL_INIT / MSG_SIGNAL_ACCEPT.
    let (sig_init, sig_state) =
        client_build_signal_init(&link_key, "phone-01", "pc-01", now).unwrap();
    let frame = encode_handshake_frame(MSG_SIGNAL_INIT, &sig_init).unwrap();
    let hdr: [u8; HANDSHAKE_HEADER_LEN] = frame[..HANDSHAKE_HEADER_LEN].try_into().unwrap();
    assert_eq!(
        decode_handshake_header(hdr).unwrap(),
        (MSG_SIGNAL_INIT, frame.len() - HANDSHAKE_HEADER_LEN)
    );

    // 2. Cross-protocol replay: signal init replayed to sync server MUST fail HMAC check.
    assert!(matches!(
        server_accept_sync(&sig_init, &link_key, "pc-01", now, DEFAULT_MAX_CLOCK_SKEW_SECS),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // 3. Reverse replay: sync init replayed to signal server MUST fail HMAC check.
    let (sync_init, sync_state) =
        client_build_sync_init(&link_key, "phone-01", "pc-01", now).unwrap();
    assert!(matches!(
        server_accept_signal(&sync_init, &link_key, "pc-01", now, DEFAULT_MAX_CLOCK_SKEW_SECS),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // 4. Valid signal & sync accept messages cannot be swapped across client handshake finishers.
    let (sig_accept, mut server_sig_cipher) =
        server_accept_signal(&sig_init, &link_key, "pc-01", now, DEFAULT_MAX_CLOCK_SKEW_SECS)
            .unwrap();
    let accept_frame = encode_handshake_frame(MSG_SIGNAL_ACCEPT, &sig_accept).unwrap();
    let accept_hdr: [u8; HANDSHAKE_HEADER_LEN] =
        accept_frame[..HANDSHAKE_HEADER_LEN].try_into().unwrap();
    assert_eq!(decode_handshake_header(accept_hdr).unwrap().0, MSG_SIGNAL_ACCEPT);

    let (sync_accept, _) =
        server_accept_sync(&sync_init, &link_key, "pc-01", now, DEFAULT_MAX_CLOCK_SKEW_SECS)
            .unwrap();
    assert!(matches!(
        client_finish_sync_handshake(sync_state, &sig_accept, now, DEFAULT_MAX_CLOCK_SKEW_SECS),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // Fresh signal handshake cannot finish using a sync accept payload.
    let (_sig_init_2, sig_state_2) =
        client_build_signal_init(&link_key, "phone-01", "pc-01", now).unwrap();
    assert!(matches!(
        client_finish_signal_handshake(sig_state_2, &sync_accept, now, DEFAULT_MAX_CLOCK_SKEW_SECS),
        Err(CoreError::SyncAuthFailed(_))
    ));

    // 5. Full signal channel encrypted frame exchange (Ping, Pong, SyncTrigger, Bye).
    let mut client_sig_cipher = client_finish_signal_handshake(
        sig_state,
        &sig_accept,
        now,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )
    .unwrap();

    let ping_wire = client_sig_cipher.seal_frame(SyncFrameType::Ping, &[]).unwrap();
    let (ft, plain) = server_sig_cipher.open_frame(&ping_wire[4..]).unwrap();
    assert_eq!(ft, SyncFrameType::Ping);
    assert!(plain.is_empty());

    let pong_wire = server_sig_cipher.seal_frame(SyncFrameType::Pong, &[]).unwrap();
    let (ft, plain) = client_sig_cipher.open_frame(&pong_wire[4..]).unwrap();
    assert_eq!(ft, SyncFrameType::Pong);
    assert!(plain.is_empty());

    let trigger = SyncTriggerPayload {
        trigger_id: "trig-1".to_owned(),
        reason: "vault_changed".to_owned(),
        triggered_at_unix: now + 5,
    };
    let trig_bytes = serde_json::to_vec(&trigger).unwrap();
    let trig_wire = server_sig_cipher
        .seal_frame(SyncFrameType::SyncTrigger, &trig_bytes)
        .unwrap();
    let (ft, opened) = client_sig_cipher.open_frame(&trig_wire[4..]).unwrap();
    assert_eq!(ft, SyncFrameType::SyncTrigger);
    assert_eq!(serde_json::from_slice::<SyncTriggerPayload>(&opened).unwrap(), trigger);

    let bye_wire = client_sig_cipher.seal_frame(SyncFrameType::Bye, &[]).unwrap();
    let (ft, _) = server_sig_cipher.open_frame(&bye_wire[4..]).unwrap();
    assert_eq!(ft, SyncFrameType::Bye);
}

#[test]
fn signal_frame_body_len_enforces_64kib_limit() {
    assert_eq!(MAX_SIGNAL_FRAME_BYTES, 64 * 1024);

    // Signal frame accepts minimum (25B) and exact upper bound (64 KiB).
    assert_eq!(read_signal_frame_body_len(25u32.to_be_bytes()).unwrap(), 25);
    assert_eq!(
        read_signal_frame_body_len((MAX_SIGNAL_FRAME_BYTES as u32).to_be_bytes()).unwrap(),
        MAX_SIGNAL_FRAME_BYTES
    );

    // Below minimum rejected.
    assert!(matches!(
        read_signal_frame_body_len(24u32.to_be_bytes()),
        Err(CoreError::CorruptedCiphertext(_))
    ));

    // Above 64 KiB (including 16 MiB) rejected with MAX_SIGNAL_FRAME_BYTES.
    let over_signal = (MAX_SIGNAL_FRAME_BYTES + 1) as u32;
    assert!(matches!(
        read_signal_frame_body_len(over_signal.to_be_bytes()),
        Err(CoreError::SyncFrameTooLarge {
            size,
            max
        }) if size == MAX_SIGNAL_FRAME_BYTES + 1 && max == MAX_SIGNAL_FRAME_BYTES
    ));
    assert!(matches!(
        read_signal_frame_body_len((MAX_SYNC_FRAME_BYTES as u32).to_be_bytes()),
        Err(CoreError::SyncFrameTooLarge {
            size,
            max
        }) if size == MAX_SYNC_FRAME_BYTES && max == MAX_SIGNAL_FRAME_BYTES
    ));

    // Data sync frame keeps 16 MiB limit unchanged.
    assert_eq!(
        read_frame_body_len((MAX_SYNC_FRAME_BYTES as u32).to_be_bytes()).unwrap(),
        MAX_SYNC_FRAME_BYTES
    );
    assert!(matches!(
        read_frame_body_len(((MAX_SYNC_FRAME_BYTES + 1) as u32).to_be_bytes()),
        Err(CoreError::SyncFrameTooLarge {
            size,
            max
        }) if size == MAX_SYNC_FRAME_BYTES + 1 && max == MAX_SYNC_FRAME_BYTES
    ));
}

#[test]
fn snapshot_validation_rejects_duplicates_future_ts_and_saturated_vclock() {
    let base_now = 1_700_000_000u64;

    // Duplicate entry UUID rejected.
    let mut sess_dup = VaultSession::new_empty("dev-val");
    let e = make_entry("dup-e", "totp", "a", "Svc", TEST_SECRET_A, false, vec![]);
    let mut env_dup = sess_dup.export_sync_envelope("dev-val", base_now).unwrap();
    env_dup.db.entries.push(e.clone());
    env_dup.db.entries.push(e);
    assert!(matches!(
        env_dup.encode_zeroizing(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // Extreme future timestamp rejected by validate_for_merge.
    sess_dup.upsert_entry(make_entry("ok-e", "totp", "a", "Svc", TEST_SECRET_A, false, vec![]), base_now).unwrap();
    let mut env_future = sess_dup.export_sync_envelope("dev-val", u64::MAX).unwrap();
    assert!(matches!(
        env_future.validate_for_merge(base_now),
        Err(CoreError::InvalidSyncProtocol(_))
    ));
    env_future.sent_at_unix = base_now + 86_401;
    assert!(matches!(
        env_future.validate_for_merge(base_now),
        Err(CoreError::InvalidSyncProtocol(_))
    ));
    env_future.sent_at_unix = base_now + 1_000;
    assert!(env_future.validate_for_merge(base_now).is_ok());

    // Saturated vclock counter rejected.
    let mut env_sat = sess_dup.export_sync_envelope("dev-val", base_now).unwrap();
    env_sat
        .meta
        .entries
        .get_mut("ok-e")
        .unwrap()
        .vclock
        .insert("dev-val".to_owned(), MAX_VCLOCK_COUNTER + 1);
    assert!(matches!(
        env_sat.encode_zeroizing(),
        Err(CoreError::InvalidSyncProtocol(_))
    ));

    // In-place decrypt round-trip and auth-failure zeroization.
    let link_key = [0x4Bu8; 32];
    let (s_init, c_state) = client_build_sync_init(&link_key, "cli-ip", "srv-ip", base_now).unwrap();
    let (s_acc, mut srv_cipher) =
        server_accept_sync(&s_init, &link_key, "srv-ip", base_now, DEFAULT_MAX_CLOCK_SKEW_SECS)
            .unwrap();
    let mut cli_cipher =
        client_finish_sync_handshake(c_state, &s_acc, base_now, DEFAULT_MAX_CLOCK_SKEW_SECS)
            .unwrap();

    let payload = b"secret-in-place-payload";
    let wire = srv_cipher.seal_frame(SyncFrameType::SnapshotEnvelope, payload).unwrap();
    let mut buf = zeroize::Zeroizing::new(wire[4..].to_vec());
    let ft = cli_cipher.open_frame_in_place(&mut buf).unwrap();
    assert_eq!(ft, SyncFrameType::SnapshotEnvelope);
    assert_eq!(buf.as_slice(), payload);

    // Tampered frame is zeroized on authentication failure.
    let wire2 = srv_cipher.seal_frame(SyncFrameType::SnapshotEnvelope, b"do-not-leak").unwrap();
    let mut bad_buf = zeroize::Zeroizing::new(wire2[4..].to_vec());
    let last = bad_buf.len() - 1;
    bad_buf[last] ^= 0xAA;
    assert!(matches!(
        cli_cipher.open_frame_in_place(&mut bad_buf),
        Err(CoreError::SyncAuthFailed(_))
    ));
    assert!(bad_buf.is_empty());
}

#[test]
fn decode_handshake_nonce_rejects_whitespace_variants() {
    let raw = [0x5Au8; 32];
    let valid_b64 = STANDARD.encode(raw);
    assert_eq!(decode_handshake_nonce_b64(&valid_b64).unwrap(), raw);

    for bad in [
        format!(" {valid_b64}"),
        format!("{valid_b64} "),
        format!("{valid_b64}\n"),
        format!("{}\n{}", &valid_b64[..10], &valid_b64[10..]),
        format!("{}\t{}", &valid_b64[..4], &valid_b64[4..]),
    ] {
        assert!(
            matches!(
                decode_handshake_nonce_b64(&bad),
                Err(CoreError::InvalidSyncProtocol(_))
            ),
            "whitespace nonce should be rejected: {bad:?}"
        );
    }

    // Server sync handshake also rejects whitespace-padded client nonces.
    let link_key = [0x4Cu8; 32];
    let (mut init_msg, _state) =
        client_build_sync_init(&link_key, "cli-ws", "srv-ws", 1_700_000_000).unwrap();
    init_msg.client_nonce_b64 = format!(" {}", init_msg.client_nonce_b64);
    assert!(matches!(
        server_accept_sync(
            &init_msg,
            &link_key,
            "srv-ws",
            1_700_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS
        ),
        Err(CoreError::InvalidSyncProtocol(_))
    ));
}
