use std::collections::BTreeMap;

use zeroize::Zeroizing;

use foliokey_core::{
    advance_hotp_counter, bootstrap_sync_meta, check_clock_skew, compute_entry_content_hash,
    decrypt_aegis_vault, decrypt_sync_meta, delete_entry, delete_folder_prefix,
    encrypt_aegis_vault, encrypt_sync_meta, ensure_group_path, export_otpauth_uri,
    merge_sync_state, merge_vault_db, parse_otpauth_uri, prune_tombstones, record_entry_delete,
    record_entry_upsert, rename_folder_prefix, sync_meta_cipher_version, upsert_entry,
    validate_entry, CoreError, ImportConflictPolicy, MasterKey, OtpInfo, OtpOutput, OtpSecret,
    SyncEntityKind, SyncMeta, TombstoneRecord, VaultDb, VaultEntry, VaultGroup, VaultSession,
    AEGIS_DB_VERSION, CONFLICT_COPY_SUFFIX, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_TOMBSTONE_RETENTION_SECS, SYNC_META_CIPHER_VERSION_V1, SYNC_META_CIPHER_VERSION_V2,
};

const TEST_BASE32_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn make_totp_entry(uuid: &str, name: &str, issuer: &str, groups: Vec<&str>) -> VaultEntry {
    VaultEntry {
        entry_type: "totp".to_owned(),
        uuid: uuid.to_owned(),
        name: name.to_owned(),
        issuer: issuer.to_owned(),
        note: format!("sensitive-note-{uuid}"),
        favorite: false,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::from(TEST_BASE32_SECRET),
            algo: "SHA1".to_owned(),
            digits: 6,
            period: Some(30),
            counter: None,
            pin: None,
            extra: BTreeMap::new(),
        },
        groups: groups.into_iter().map(str::to_owned).collect(),
        extra: BTreeMap::new(),
    }
}

#[test]
fn otpauth_uri_round_trip_special_chars_and_validation() {
    let totp_uri = "otpauth://totp/Cloud%20Corp%3Asynthetic%2Buser%40example.test?secret=gezd-gnbv%20gy3t-qojq%20gezd-gnbv%20gy3t-qojq===&issuer=Cloud%20Corp&algorithm=SHA256&digits=8&period=45";
    let parsed = parse_otpauth_uri(totp_uri).unwrap();
    assert_eq!(parsed.entry_type, "totp");
    assert_eq!(parsed.issuer, "Cloud Corp");
    assert_eq!(parsed.name, "synthetic+user@example.test");
    assert_eq!(parsed.info.secret.expose_secret(), TEST_BASE32_SECRET);
    assert_eq!(parsed.info.algo, "SHA256");
    assert_eq!(parsed.info.digits, 8);
    assert_eq!(parsed.info.period, Some(45));
    assert_eq!(parsed.info.counter, None);
    assert!(uuid::Uuid::parse_str(&parsed.uuid).is_ok());

    let exported: Zeroizing<String> = export_otpauth_uri(&parsed).unwrap();
    assert!(exported.starts_with("otpauth://totp/Cloud%20Corp:synthetic%2Buser%40example.test?"));
    let reparsed = parse_otpauth_uri(&exported).unwrap();
    assert_eq!(reparsed.entry_type, parsed.entry_type);
    assert_eq!(reparsed.issuer, parsed.issuer);
    assert_eq!(reparsed.name, parsed.name);
    assert_eq!(reparsed.info, parsed.info);

    // HOTP URI.
    let hotp_uri = "otpauth://hotp/Hardware:token1?secret=GEZDGNBVGY3TQOJQ&counter=7&digits=6";
    let hotp = parse_otpauth_uri(hotp_uri).unwrap();
    assert_eq!(hotp.entry_type, "hotp");
    assert_eq!(hotp.info.counter, Some(7));
    assert_eq!(hotp.info.period, None);
    let hotp_exported = export_otpauth_uri(&hotp).unwrap();
    let hotp_reparsed = parse_otpauth_uri(&hotp_exported).unwrap();
    assert_eq!(hotp_reparsed.info.counter, Some(7));

    // Steam URI via encoder=steam and steam host.
    let steam_uri =
        "otpauth://totp/Steam:player_one?secret=GEZDGNBVGY3TQOJQ&encoder=steam&issuer=Steam";
    let steam = parse_otpauth_uri(steam_uri).unwrap();
    assert_eq!(steam.entry_type, "steam");
    assert_eq!(steam.info.digits, 5);
    let steam_exported = export_otpauth_uri(&steam).unwrap();
    assert!(steam_exported.starts_with("otpauth://steam/"));

    // Invalid URIs and unsupported export types.
    assert!(matches!(
        parse_otpauth_uri("https://example.test/totp/user?secret=GEZDGNBVGY3TQOJQ"),
        Err(CoreError::InvalidOtpAuthUri(_))
    ));
    assert!(matches!(
        parse_otpauth_uri("otpauth://totp/user?algorithm=SHA1"),
        Err(CoreError::InvalidOtpAuthUri(_))
    ));
    assert!(matches!(
        parse_otpauth_uri("otpauth://totp/bad%ZZlabel?secret=GEZDGNBVGY3TQOJQ"),
        Err(CoreError::InvalidOtpAuthUri(_))
    ));
    assert!(matches!(
        parse_otpauth_uri("otpauth://totp/user?secret=GEZDGNBVGY3TQOJQ&period=0"),
        Err(CoreError::InvalidOtpParameters(_))
    ));

    let mut custom = parsed;
    custom.entry_type = "motp".to_owned();
    assert!(matches!(
        export_otpauth_uri(&custom),
        Err(CoreError::UnsupportedOtpType(_))
    ));
}

#[test]
fn entry_crud_and_folder_segment_boundary_ops() {
    let mut db = VaultDb::new_empty();

    let g_dev = ensure_group_path(&mut db, " /开发/ ").unwrap();
    let g_dev_dup = ensure_group_path(&mut db, "开发").unwrap();
    assert_eq!(g_dev, g_dev_dup);
    let g_dev_cloud = ensure_group_path(&mut db, "开发/云服务").unwrap();
    let g_developer = ensure_group_path(&mut db, "开发者").unwrap();
    let g_developer_sub = ensure_group_path(&mut db, "开发者/工具").unwrap();
    let g_existing_target = ensure_group_path(&mut db, "研发/云服务").unwrap();

    let mut e1 = make_totp_entry("e-1", "alice", "Cloud", vec![&g_dev, &g_dev_cloud]);
    e1.entry_type = "hotp".to_owned();
    e1.info.period = None;
    e1.info.counter = Some(10);
    assert!(validate_entry(&e1).is_ok());
    upsert_entry(&mut db, e1).unwrap();

    let e2 = make_totp_entry(
        "e-2",
        "bob",
        "DevTools",
        vec![&g_developer, &g_developer_sub],
    );
    upsert_entry(&mut db, e2).unwrap();

    assert_eq!(advance_hotp_counter(&mut db, "e-1").unwrap(), 11);
    assert!(matches!(
        advance_hotp_counter(&mut db, "e-2"),
        Err(CoreError::UnsupportedOtpType(_))
    ));
    assert!(matches!(
        advance_hotp_counter(&mut db, "missing"),
        Err(CoreError::EntryNotFound(_))
    ));

    // Overflow check on u64::MAX.
    db.entries[0].info.counter = Some(u64::MAX);
    assert!(matches!(
        advance_hotp_counter(&mut db, "e-1"),
        Err(CoreError::CounterOverflow(_))
    ));

    // Rename "开发" -> "研发": must rename "开发" & "开发/云服务" (merging into existing "研发/云服务"),
    // and MUST NOT touch "开发者" or "开发者/工具".
    let renamed = rename_folder_prefix(&mut db, "开发", "研发").unwrap();
    assert_eq!(renamed, 2);

    let names: Vec<&str> = db.groups.iter().map(|g| g.name.as_str()).collect();
    assert!(names.contains(&"研发"));
    assert!(names.contains(&"研发/云服务"));
    assert!(names.contains(&"开发者"));
    assert!(names.contains(&"开发者/工具"));
    assert!(!names.contains(&"开发"));
    assert!(!names.contains(&"开发/云服务"));

    // Merged "研发/云服务" keeps pre-existing UUID and remaps e-1 cleanly.
    assert!(db.entries[0].groups.contains(&g_dev));
    assert!(db.entries[0].groups.contains(&g_existing_target));
    assert!(!db.entries[0].groups.contains(&g_dev_cloud));
    assert_eq!(db.entries[1].groups, vec![g_developer, g_developer_sub]);

    // Delete "开发者" prefix: removes 2 groups, prunes e-2.groups, NEVER deletes e-2 itself.
    let deleted_groups = delete_folder_prefix(&mut db, "开发者").unwrap();
    assert_eq!(deleted_groups, 2);
    assert_eq!(db.entries.len(), 2);
    assert!(db.entries[1].groups.is_empty());

    let removed = delete_entry(&mut db, "e-2").unwrap();
    assert_eq!(removed.uuid, "e-2");
    assert_eq!(db.entries.len(), 1);
}

#[test]
fn merge_vault_db_policies_and_group_remap() {
    let mut base = VaultDb::new_empty();
    let g_base = ensure_group_path(&mut base, "工作/云").unwrap();
    let e_shared = make_totp_entry("u-shared", "old-name", "OldIssuer", vec![&g_base]);
    upsert_entry(&mut base, e_shared).unwrap();

    let mut incoming = VaultDb::new_empty();
    incoming.groups.push(VaultGroup {
        uuid: "incoming-g-1".to_owned(),
        name: " /工作 / 云/ ".to_owned(),
        extra: BTreeMap::new(),
    });
    incoming.groups.push(VaultGroup {
        uuid: "incoming-g-2".to_owned(),
        name: "个人".to_owned(),
        extra: BTreeMap::new(),
    });
    incoming.entries.push(make_totp_entry(
        "u-shared",
        "new-name",
        "NewIssuer",
        vec!["incoming-g-1", "incoming-g-2"],
    ));
    incoming.entries.push(make_totp_entry(
        "u-new",
        "fresh",
        "FreshIssuer",
        vec!["incoming-g-1"],
    ));

    // 1. SkipExisting.
    let mut t1 = base.clone();
    let s1 = merge_vault_db(&mut t1, incoming.clone(), ImportConflictPolicy::SkipExisting);
    assert_eq!(s1.added, 1);
    assert_eq!(s1.skipped, 1);
    assert_eq!(s1.groups_merged, 1);
    assert_eq!(t1.entries[0].name, "old-name");
    assert_eq!(t1.entries[1].groups, vec![g_base.clone()]);

    // 2. OverwriteExisting.
    let mut t2 = base.clone();
    let s2 = merge_vault_db(
        &mut t2,
        incoming.clone(),
        ImportConflictPolicy::OverwriteExisting,
    );
    assert_eq!(s2.added, 1);
    assert_eq!(s2.updated, 1);
    assert_eq!(t2.entries[0].name, "new-name");
    assert!(t2.entries[0].groups.contains(&g_base));
    assert!(t2.entries[0].groups.contains(&"incoming-g-2".to_owned()));

    // 3. KeepBoth.
    let mut t3 = base;
    let s3 = merge_vault_db(&mut t3, incoming, ImportConflictPolicy::KeepBoth);
    assert_eq!(s3.added, 1);
    assert_eq!(s3.duplicated, 1);
    assert_eq!(t3.entries.len(), 3);
    assert_ne!(t3.entries[1].uuid, "u-shared");
}

#[test]
fn sync_engine_bidirectional_merge_tombstones_clock_and_encryption() {
    // Clock skew checks.
    assert_eq!(
        check_clock_skew(1_000, 1_005, DEFAULT_MAX_CLOCK_SKEW_SECS).unwrap(),
        5
    );
    assert_eq!(
        check_clock_skew(1_005, 1_000, DEFAULT_MAX_CLOCK_SKEW_SECS).unwrap(),
        -5
    );
    assert!(matches!(
        check_clock_skew(1_000, 1_006, DEFAULT_MAX_CLOCK_SKEW_SECS),
        Err(CoreError::ClockSkewExceeded {
            skew_secs: 6,
            max_skew_secs: 5
        })
    ));

    // Shared baseline vault at t = 1000.
    let base_db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: vec![VaultGroup {
            uuid: "g-shared".to_owned(),
            name: "Shared".to_owned(),
            extra: BTreeMap::new(),
        }],
        entries: vec![
            make_totp_entry("e-del", "to-delete", "Svc", vec!["g-shared"]),
            make_totp_entry("e-single", "before-single", "Svc", vec!["g-shared"]),
            make_totp_entry("e-conflict", "base-name", "Svc", vec!["g-shared"]),
            make_totp_entry("e-same", "same-base", "Svc", vec!["g-shared"]),
        ],
        extra: BTreeMap::new(),
    };

    let mut local_db = base_db.clone();
    let mut local_meta = bootstrap_sync_meta(&local_db, "win-dev", 1000);

    let mut remote_db = base_db.clone();
    let mut remote_meta = local_meta.clone();
    remote_meta.device_id = "android-dev".to_owned();

    // Local offline actions:
    // - Add A ("e-local-add")
    // - Delete C ("e-del")
    // - Edit E ("e-conflict") at t=1010
    // - Edit F ("e-same") identically at t=1011
    let e_local_add = make_totp_entry("e-local-add", "local-only", "Svc", vec!["g-shared"]);
    upsert_entry(&mut local_db, e_local_add.clone()).unwrap();
    record_entry_upsert(&mut local_meta, &e_local_add, 1005);

    delete_entry(&mut local_db, "e-del").unwrap();
    record_entry_delete(&mut local_meta, "e-del", 1006);

    let local_conflict_mut = local_db
        .entries
        .iter_mut()
        .find(|e| e.uuid == "e-conflict")
        .unwrap();
    local_conflict_mut.name = "win-edited".to_owned();
    let local_conflict_snap = local_conflict_mut.clone();
    record_entry_upsert(&mut local_meta, &local_conflict_snap, 1010);

    let local_same_mut = local_db
        .entries
        .iter_mut()
        .find(|e| e.uuid == "e-same")
        .unwrap();
    local_same_mut.name = "same-updated".to_owned();
    let local_same_snap = local_same_mut.clone();
    record_entry_upsert(&mut local_meta, &local_same_snap, 1011);

    // Remote offline actions:
    // - Add B ("e-remote-add")
    // - Edit D ("e-single") at t=1008
    // - Edit E ("e-conflict") at t=1020 (later timestamp, so wins primary slot)
    // - Edit F ("e-same") identically at t=1012
    let e_remote_add = make_totp_entry("e-remote-add", "remote-only", "Svc", vec!["g-shared"]);
    upsert_entry(&mut remote_db, e_remote_add.clone()).unwrap();
    record_entry_upsert(&mut remote_meta, &e_remote_add, 1007);

    let remote_single_mut = remote_db
        .entries
        .iter_mut()
        .find(|e| e.uuid == "e-single")
        .unwrap();
    remote_single_mut.name = "android-single-edited".to_owned();
    let remote_single_snap = remote_single_mut.clone();
    record_entry_upsert(&mut remote_meta, &remote_single_snap, 1008);

    let remote_conflict_mut = remote_db
        .entries
        .iter_mut()
        .find(|e| e.uuid == "e-conflict")
        .unwrap();
    remote_conflict_mut.name = "android-edited".to_owned();
    let remote_conflict_snap = remote_conflict_mut.clone();
    record_entry_upsert(&mut remote_meta, &remote_conflict_snap, 1020);

    let remote_same_mut = remote_db
        .entries
        .iter_mut()
        .find(|e| e.uuid == "e-same")
        .unwrap();
    remote_same_mut.name = "same-updated".to_owned();
    let remote_same_snap = remote_same_mut.clone();
    record_entry_upsert(&mut remote_meta, &remote_same_snap, 1012);

    // Restore local `e-single` untouched? Already untouched! Verify baseline count.
    assert_eq!(base_db.entries.len(), 4);

    let report = merge_sync_state(&mut local_db, &mut local_meta, &remote_db, &remote_meta, 1030);

    // A & B present.
    assert!(local_db.entries.iter().any(|e| e.uuid == "e-local-add"));
    assert!(local_db.entries.iter().any(|e| e.uuid == "e-remote-add"));
    assert_eq!(report.entries_added, vec!["e-remote-add".to_owned()]);

    // C ("e-del") did NOT resurrect!
    assert!(!local_db.entries.iter().any(|e| e.uuid == "e-del"));
    assert!(local_meta.tombstones.contains_key("e-del"));

    // D ("e-single") updated cleanly.
    assert_eq!(
        local_db
            .entries
            .iter()
            .find(|e| e.uuid == "e-single")
            .unwrap()
            .name,
        "android-single-edited"
    );

    // F ("e-same") converged with ZERO conflict copy.
    assert_eq!(report.conflict_copy_uuids.len(), 1);
    assert_eq!(report.conflicted_source_uuids, vec!["e-conflict".to_owned()]);

    // E ("e-conflict") keeps remote winner and preserves local as conflict copy.
    assert_eq!(
        local_db
            .entries
            .iter()
            .find(|e| e.uuid == "e-conflict")
            .unwrap()
            .name,
        "android-edited"
    );
    let copy_uuid = &report.conflict_copy_uuids[0];
    let copy_entry = local_db
        .entries
        .iter()
        .find(|e| &e.uuid == copy_uuid)
        .unwrap();
    assert_eq!(copy_entry.name, format!("win-edited{CONFLICT_COPY_SUFFIX}"));

    // Also verify anti-zombie symmetric case: merging local state back into remote deletes e-del on remote too.
    let reverse_report =
        merge_sync_state(&mut remote_db, &mut remote_meta, &local_db, &local_meta, 1031);
    assert!(reverse_report.entries_deleted.contains(&"e-del".to_owned()));
    assert!(!remote_db.entries.iter().any(|e| e.uuid == "e-del"));

    // Verify encrypted SyncMeta round-trip and tamper detection.
    let key = MasterKey::from_bytes([0x42u8; 32]);
    let mut enc_meta = encrypt_sync_meta(&local_meta, &key).unwrap();
    let dec_meta = decrypt_sync_meta(&enc_meta, &key).unwrap();
    assert_eq!(dec_meta, local_meta);

    let last = enc_meta.len() - 1;
    enc_meta[last] ^= 0xff;
    assert!(matches!(
        decrypt_sync_meta(&enc_meta, &key),
        Err(CoreError::CorruptedCiphertext(_))
    ));

    // Tombstone pruning.
    local_meta.tombstones.insert(
        "old-tomb".to_owned(),
        TombstoneRecord {
            entity_kind: SyncEntityKind::Entry,
            rev: 2,
            deleted_at: 100,
            deleted_by: "win-dev".to_owned(),
            vclock: BTreeMap::new(),
        },
    );
    assert_eq!(prune_tombstones(&mut local_meta, 1000, 500), 1);
    assert!(!local_meta.tombstones.contains_key("old-tomb"));
    assert!(local_meta.tombstones.contains_key("e-del"));

    // Keep baseline variable acknowledged cleanly.
    assert_eq!(base_db.entries.len(), 4);
}

#[test]
fn vault_session_redacted_summary_batch_otp_and_dirty_flow() {
    let mut session = VaultSession::new_empty("desktop-01");
    assert!(!session.is_dirty());

    let g_uuid = session.ensure_group_path("开发/后端", 100).unwrap();
    assert!(session.is_dirty());
    session.mark_saved();
    assert!(!session.is_dirty());

    let totp = make_totp_entry("s-totp", "alice", "GitForge", vec![&g_uuid]);
    session.upsert_entry(totp, 101).unwrap();
    assert!(session.is_dirty());

    let mut motp = make_totp_entry("s-motp", "legacy", "OldCorp", vec![]);
    motp.entry_type = "motp".to_owned();
    motp.info.pin = Some(OtpSecret::from("1234"));
    session.db().entries.len(); // read-only borrow works
    // Insert motp via ops-level bypass? `upsert_entry` validates OTP type, so test mixed db via VaultSession::open.
    let mut mixed_db = session.db().clone();
    mixed_db.entries.push(motp);

    let mut mixed_session = VaultSession::open(mixed_db, None, "desktop-01", 200);
    assert!(!mixed_session.is_vault_dirty());
    assert!(mixed_session.is_meta_dirty());
    mixed_session.mark_meta_saved();
    assert!(!mixed_session.is_dirty());

    // EntrySummary JSON MUST NOT leak secret, pin, or note body.
    let summaries = mixed_session.list_summaries();
    assert_eq!(summaries.len(), 2);
    let summary_json = serde_json::to_string(&summaries).unwrap();
    assert!(!summary_json.contains(TEST_BASE32_SECRET));
    assert!(!summary_json.contains("1234"));
    assert!(!summary_json.contains("sensitive-note-"));
    assert!(summaries[0].has_note);

    // Search and detail lookup.
    assert_eq!(mixed_session.search_summaries("gitforge").len(), 1);
    let detail = mixed_session.get_entry_detail("s-totp").unwrap();
    assert_eq!(detail.info.secret.expose_secret(), TEST_BASE32_SECRET);

    // Batch OTP generation degrades only the unsupported motp entry.
    let snapshots = mixed_session.generate_all_otps(59);
    assert_eq!(snapshots.len(), 2);
    assert!(matches!(snapshots[0].result, Ok(OtpOutput::Totp(_))));
    assert!(snapshots[1].result.is_err());

    // Export encrypted Aegis Vault v1 and import into a fresh session.
    let exported = mixed_session.export_aegis_encrypted("session-pw").unwrap();
    let decrypted = decrypt_aegis_vault(&exported, "session-pw").unwrap();
    assert_eq!(decrypted.entries.len(), 2);

    let mut target_session = VaultSession::new_empty("android-02");
    let import_res = target_session
        .import_aegis_vault(&exported, "session-pw", ImportConflictPolicy::SkipExisting, 300)
        .unwrap();
    assert_eq!(import_res.added, 2);
    assert!(target_session.is_dirty());
    target_session.mark_saved();

    // Remote sync updates dirty flag.
    let mut remote_only = VaultSession::new_empty("peer-03");
    remote_only
        .upsert_entry(
            make_totp_entry("s-peer", "peer-acc", "PeerSvc", vec![]),
            305,
        )
        .unwrap();
    let sync_rep =
        target_session.apply_remote_sync(remote_only.db(), remote_only.sync_meta(), 310);
    assert_eq!(sync_rep.entries_added, vec!["s-peer".to_owned()]);
    assert!(target_session.is_dirty());

    // Also confirm encrypted export/import helper works cleanly on empty session.
    let empty_enc = encrypt_aegis_vault(&VaultDb::new_empty(), "empty").unwrap();
    assert_eq!(decrypt_aegis_vault(&empty_enc, "empty").unwrap().entries.len(), 0);
    target_session.lock();
}

#[test]
fn sync_local_winner_push_back_converges_without_duplicate_copy() {
    let mut db_a = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![make_totp_entry("e-fork", "base", "Svc", vec![])],
        extra: BTreeMap::new(),
    };
    let mut meta_a = bootstrap_sync_meta(&db_a, "dev-a", 100);

    let mut db_b = db_a.clone();
    let mut meta_b = bootstrap_sync_meta(&db_b, "dev-a", 100);
    meta_b.device_id = "dev-b".to_owned();

    // A edits later (t=200 -> wins); B edits earlier (t=150 -> loses).
    db_a.entries[0].name = "edit-from-a".to_owned();
    let snap_a = db_a.entries[0].clone();
    record_entry_upsert(&mut meta_a, &snap_a, 200);

    db_b.entries[0].name = "edit-from-b".to_owned();
    let snap_b = db_b.entries[0].clone();
    record_entry_upsert(&mut meta_b, &snap_b, 150);

    // A wins locally during merge(A, B).
    let r1 = merge_sync_state(&mut db_a, &mut meta_a, &db_b, &meta_b, 210);
    assert_eq!(r1.conflict_copy_uuids.len(), 1);
    let copy_uuid = r1.conflict_copy_uuids[0].clone();
    assert_eq!(db_a.entries.len(), 2);

    // Push merged_A back to B: merge(B, merged_A) MUST converge cleanly without creating a 2nd copy.
    let r2 = merge_sync_state(&mut db_b, &mut meta_b, &db_a, &meta_a, 211);
    assert!(r2.conflict_copy_uuids.is_empty());
    assert_eq!(db_b.entries.len(), 2);
    assert_eq!(
        db_b.entries.iter().find(|e| e.uuid == "e-fork").unwrap().name,
        "edit-from-a"
    );
    assert_eq!(
        db_b.entries.iter().find(|e| e.uuid == copy_uuid).unwrap().name,
        format!("edit-from-b{CONFLICT_COPY_SUFFIX}")
    );
}

#[test]
fn sync_symmetric_merge_and_second_sync_converges_cleanly() {
    let base = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![make_totp_entry("e-sym", "base", "Svc", vec![])],
        extra: BTreeMap::new(),
    };
    let mut db_a = base.clone();
    let mut meta_a = bootstrap_sync_meta(&db_a, "dev-a", 100);
    let mut db_b = base;
    let mut meta_b = meta_a.clone();
    meta_b.device_id = "dev-b".to_owned();

    db_a.entries[0].name = "alpha-edit".to_owned();
    let a_snap = db_a.entries[0].clone();
    record_entry_upsert(&mut meta_a, &a_snap, 120);

    db_b.entries[0].name = "beta-edit".to_owned();
    let b_snap = db_b.entries[0].clone();
    record_entry_upsert(&mut meta_b, &b_snap, 130);

    // Snapshot before symmetric merges.
    let pre_db_a = db_a.clone();
    let pre_meta_a = meta_a.clone();
    let pre_db_b = db_b.clone();
    let pre_meta_b = meta_b.clone();

    let rep_a = merge_sync_state(&mut db_a, &mut meta_a, &pre_db_b, &pre_meta_b, 200);
    let rep_b = merge_sync_state(&mut db_b, &mut meta_b, &pre_db_a, &pre_meta_a, 200);

    assert_eq!(rep_a.conflict_copy_uuids.len(), 1);
    assert_eq!(rep_a.conflict_copy_uuids, rep_b.conflict_copy_uuids);
    assert_eq!(db_a.entries, db_b.entries);

    // Second sync in both directions must produce zero changes.
    let second_a = merge_sync_state(&mut db_a, &mut meta_a, &db_b, &meta_b, 205);
    assert!(second_a.entries_added.is_empty());
    assert!(second_a.entries_updated.is_empty());
    assert!(second_a.entries_deleted.is_empty());
    assert!(second_a.conflict_copy_uuids.is_empty());
    assert!(!second_a.meta_changed);
}

#[test]
fn sync_three_device_transitive_prevents_silent_overwrite() {
    let base = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![make_totp_entry("e-3way", "v1", "Svc", vec![])],
        extra: BTreeMap::new(),
    };
    let mut db_a = base.clone();
    let mut meta_a = bootstrap_sync_meta(&db_a, "dev-a", 100);
    let mut db_b = base.clone();
    let mut meta_b = meta_a.clone();
    meta_b.device_id = "dev-b".to_owned();
    let mut db_c = base;
    let mut meta_c = meta_a.clone();
    meta_c.device_id = "dev-c".to_owned();

    // A edits twice (rev=3, vclock={dev-a: 3}).
    db_a.entries[0].name = "a-v2".to_owned();
    let a2 = db_a.entries[0].clone();
    record_entry_upsert(&mut meta_a, &a2, 110);
    db_a.entries[0].name = "a-v3".to_owned();
    let a3 = db_a.entries[0].clone();
    record_entry_upsert(&mut meta_a, &a3, 120);

    // A syncs with clean C: C fast-forwards to a-v3.
    let rep_c = merge_sync_state(&mut db_c, &mut meta_c, &db_a, &meta_a, 125);
    assert_eq!(rep_c.entries_updated, vec!["e-3way".to_owned()]);
    assert!(rep_c.conflict_copy_uuids.is_empty());

    // B concurrently edits once (rev=2, vclock={dev-a: 1, dev-b: 1}).
    db_b.entries[0].name = "b-concurrent".to_owned();
    let b1 = db_b.entries[0].clone();
    record_entry_upsert(&mut meta_b, &b1, 115);

    // Syncing B with C (which holds A's higher rev=3) MUST NOT silently overwrite B!
    let rep_bc = merge_sync_state(&mut db_b, &mut meta_b, &db_c, &meta_c, 130);
    assert_eq!(rep_bc.conflict_copy_uuids.len(), 1);
    assert_eq!(db_b.entries.len(), 2);
    assert_eq!(
        db_b.entries.iter().find(|e| e.uuid == "e-3way").unwrap().name,
        "a-v3"
    );
    assert_eq!(
        db_b.entries
            .iter()
            .find(|e| e.uuid == rep_bc.conflict_copy_uuids[0])
            .unwrap()
            .name,
        format!("b-concurrent{CONFLICT_COPY_SUFFIX}")
    );
}

#[test]
fn sync_dangling_group_prune_and_session_granular_dirty_flags() {
    // 1. Dangling group pruning bumps rev & vclock and marks entry updated.
    let mut db_local = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: vec![VaultGroup {
            uuid: "g-drop".to_owned(),
            name: "Temp".to_owned(),
            extra: BTreeMap::new(),
        }],
        entries: vec![make_totp_entry("e-grp", "user", "Svc", vec!["g-drop"])],
        extra: BTreeMap::new(),
    };
    let mut meta_local = bootstrap_sync_meta(&db_local, "win", 100);

    // Remote has deleted g-drop while local concurrently updated e-grp (or kept it referencing g-drop).
    let mut db_remote = db_local.clone();
    let mut meta_remote = bootstrap_sync_meta(&db_remote, "win", 100);
    meta_remote.device_id = "android".to_owned();
    db_remote.groups.clear();
    meta_remote.groups.remove("g-drop");
    meta_remote.tombstones.insert(
        "g-drop".to_owned(),
        TombstoneRecord {
            entity_kind: SyncEntityKind::Group,
            rev: 2,
            deleted_at: 110,
            deleted_by: "android".to_owned(),
            vclock: BTreeMap::from([("win".to_owned(), 1), ("android".to_owned(), 1)]),
        },
    );

    let rev_before = meta_local.entries["e-grp"].rev;
    let rep = merge_sync_state(&mut db_local, &mut meta_local, &db_remote, &meta_remote, 120);
    assert!(rep.groups_deleted.contains(&"g-drop".to_owned()));
    assert!(rep.entries_updated.contains(&"e-grp".to_owned()));
    assert!(db_local.entries[0].groups.is_empty());
    assert!(meta_local.entries["e-grp"].rev > rev_before);

    // 2. Tombstone-only remote sync sets meta_dirty=true and vault_dirty=false.
    let mut sess = VaultSession::new_empty("win");
    let mut remote_tomb_meta = foliokey_core::SyncMeta::new("android");
    remote_tomb_meta.tombstones.insert(
        "e-remote-gone".to_owned(),
        TombstoneRecord {
            entity_kind: SyncEntityKind::Entry,
            rev: 1,
            deleted_at: 200,
            deleted_by: "android".to_owned(),
            vclock: BTreeMap::from([("android".to_owned(), 1)]),
        },
    );
    let tomb_rep = sess.apply_remote_sync(&VaultDb::new_empty(), &remote_tomb_meta, 210);
    assert!(tomb_rep.meta_changed);
    assert!(!sess.is_vault_dirty());
    assert!(sess.is_meta_dirty());
    assert!(sess.is_dirty());
    sess.mark_meta_saved();
    assert!(!sess.is_dirty());

    // 3. No-op upsert_entry does NOT mark vault_dirty or meta_dirty.
    let entry = make_totp_entry("e-noop", "alice", "Svc", vec![]);
    sess.upsert_entry(entry.clone(), 300).unwrap();
    assert!(sess.is_vault_dirty());
    assert!(sess.is_meta_dirty());
    sess.mark_saved();
    sess.upsert_entry(entry, 305).unwrap();
    assert!(!sess.is_vault_dirty());
    assert!(!sess.is_meta_dirty());

    // 4. import_aegis_vault adding only a new group (zero new entries) marks vault_dirty=true.
    let incoming_group_only = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: vec![VaultGroup {
            uuid: "g-only-new".to_owned(),
            name: "ImportedOnlyGroup".to_owned(),
            extra: BTreeMap::new(),
        }],
        entries: Vec::new(),
        extra: BTreeMap::new(),
    };
    let enc_group_only = encrypt_aegis_vault(&incoming_group_only, "pw-group").unwrap();
    let imp_summary = sess
        .import_aegis_vault(&enc_group_only, "pw-group", ImportConflictPolicy::SkipExisting, 310)
        .unwrap();
    assert_eq!(imp_summary.groups_added, 1);
    assert_eq!(imp_summary.added, 0);
    assert!(sess.is_vault_dirty());
    assert!(sess.is_meta_dirty());
}

#[test]
fn otpauth_colon_issuer_long_cjk_zero_realloc_roundtrip() {
    let mut entry = make_totp_entry("e-cjk", "用户账号@测试域名.example", "Acme:Prod", vec![]);
    let exported = export_otpauth_uri(&entry).unwrap();
    // Exact capacity preallocation ensures secret insertion never triggered realloc.
    assert_eq!(exported.capacity(), exported.len());

    let reparsed = parse_otpauth_uri(&exported).unwrap();
    assert_eq!(reparsed.issuer, "Acme:Prod");
    assert_eq!(reparsed.name, "用户账号@测试域名.example");
    assert_eq!(reparsed.info.secret.expose_secret(), TEST_BASE32_SECRET);

    // Direct URI containing percent-encoded colon inside issuer segment + unencoded separator ':'.
    let direct_colon = "otpauth://totp/Acme%3AProd:alice%40corp.test?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30";
    let parsed_direct = parse_otpauth_uri(direct_colon).unwrap();
    assert_eq!(parsed_direct.issuer, "Acme:Prod");
    assert_eq!(parsed_direct.name, "alice@corp.test");

    // Long CJK label check.
    entry.name = "中文标签超长账户名称测试一二三四五六七八九十".to_owned();
    let long_exported = export_otpauth_uri(&entry).unwrap();
    assert_eq!(long_exported.capacity(), long_exported.len());
    let long_reparsed = parse_otpauth_uri(&long_exported).unwrap();
    assert_eq!(long_reparsed.name, entry.name);
}

#[test]
fn nonstandard_otp_metadata_edit_and_folder_descendant_guard() {
    let mut motp = make_totp_entry("e-motp", "legacy-user", "Corp", vec![]);
    motp.entry_type = "motp".to_owned();
    motp.info.algo = "MD5".to_owned();
    motp.info.period = Some(10);
    motp.info.pin = Some(OtpSecret::from("1234"));

    let db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![motp.clone()],
        extra: BTreeMap::new(),
    };
    let mut sess = VaultSession::open(db, None, "win", 100);
    sess.mark_saved();

    // Metadata-only edit on existing motp entry MUST succeed.
    let mut edited_meta = motp.clone();
    edited_meta.note = "updated metadata note".to_owned();
    edited_meta.favorite = true;
    sess.upsert_entry(edited_meta, 110).unwrap();
    assert!(sess.is_vault_dirty());
    assert_eq!(sess.get_entry_detail("e-motp").unwrap().note, "updated metadata note");

    // Modifying `info` on motp entry MUST be rejected by validate_entry.
    let mut edited_info = motp;
    edited_info.info.digits = 8;
    assert!(matches!(
        sess.upsert_entry(edited_info, 120),
        Err(CoreError::UnsupportedOtpType(_))
    ));

    // Renaming folder into its own descendant MUST fail with InvalidFolderPath.
    let mut folder_db = VaultDb::new_empty();
    ensure_group_path(&mut folder_db, "开发").unwrap();
    assert!(matches!(
        rename_folder_prefix(&mut folder_db, "开发", "开发/子目录"),
        Err(CoreError::InvalidFolderPath(_))
    ));

    // merge_vault_db fills blank UUIDs and skips blank "///" groups while counting groups_added.
    let mut target = VaultDb::new_empty();
    let mut incoming = VaultDb::new_empty();
    incoming.groups.push(VaultGroup {
        uuid: "   ".to_owned(),
        name: "///".to_owned(),
        extra: BTreeMap::new(),
    });
    incoming.groups.push(VaultGroup {
        uuid: "".to_owned(),
        name: "新分组".to_owned(),
        extra: BTreeMap::new(),
    });
    incoming
        .entries
        .push(make_totp_entry(" ", "blank-uuid-entry", "Svc", vec![]));

    let summary = merge_vault_db(&mut target, incoming, ImportConflictPolicy::SkipExisting);
    assert_eq!(summary.groups_added, 1);
    assert_eq!(summary.added, 1);
    assert_eq!(target.groups.len(), 1);
    assert!(uuid::Uuid::parse_str(&target.groups[0].uuid).is_ok());
    assert!(uuid::Uuid::parse_str(&target.entries[0].uuid).is_ok());
}

#[test]
fn sync_favorite_only_concurrent_edit_converges_without_conflict_copy() {
    let base_entry = make_totp_entry("e-fav", "user@fav.test", "GitHub", vec![]);
    let base_db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![base_entry.clone()],
        extra: BTreeMap::new(),
    };

    let mut db_a = base_db.clone();
    let mut meta_a = bootstrap_sync_meta(&db_a, "dev-a", 100);
    let mut db_b = base_db;
    let mut meta_b = meta_a.clone();
    meta_b.device_id = "dev-b".to_owned();

    // A sets favorite = true at t=200.
    db_a.entries[0].favorite = true;
    let a_snap = db_a.entries[0].clone();
    record_entry_upsert(&mut meta_a, &a_snap, 200);

    // B toggles true then false at t=250 (creates a divergent vclock while ending at favorite = false).
    db_b.entries[0].favorite = true;
    let b_mid = db_b.entries[0].clone();
    record_entry_upsert(&mut meta_b, &b_mid, 210);
    db_b.entries[0].favorite = false;
    let b_snap = db_b.entries[0].clone();
    record_entry_upsert(&mut meta_b, &b_snap, 250);

    let pre_db_a = db_a.clone();
    let pre_meta_a = meta_a.clone();
    let pre_db_b = db_b.clone();
    let pre_meta_b = meta_b.clone();

    let rep_a = merge_sync_state(&mut db_a, &mut meta_a, &pre_db_b, &pre_meta_b, 260);
    let rep_b = merge_sync_state(&mut db_b, &mut meta_b, &pre_db_a, &pre_meta_a, 260);

    // Must converge via LWW (B's t=250 favorite=false wins) with ZERO conflict copies.
    assert!(rep_a.conflict_copy_uuids.is_empty());
    assert!(rep_b.conflict_copy_uuids.is_empty());
    assert_eq!(rep_a.entries_updated, vec!["e-fav".to_owned()]);
    assert!(rep_b.entries_updated.is_empty());
    assert_eq!(db_a.entries.len(), 1);
    assert_eq!(db_b.entries.len(), 1);
    assert!(!db_a.entries[0].favorite);
    assert!(!db_b.entries[0].favorite);
    assert_eq!(meta_a.entries["e-fav"], meta_b.entries["e-fav"]);

    // When another field ALSO differs alongside favorite, conflict copy MUST still be created.
    db_a.entries[0].favorite = true;
    let a_fav2 = db_a.entries[0].clone();
    record_entry_upsert(&mut meta_a, &a_fav2, 300);

    db_b.entries[0].name = "renamed@fav.test".to_owned();
    let b_name = db_b.entries[0].clone();
    record_entry_upsert(&mut meta_b, &b_name, 310);

    let rep_conflict = merge_sync_state(&mut db_a, &mut meta_a, &db_b, &meta_b, 320);
    assert_eq!(rep_conflict.conflict_copy_uuids.len(), 1);
    assert_eq!(db_a.entries.len(), 2);
}

#[test]
fn sync_ordering_lww_merge_append_rename_delete_and_v1_compat() {
    // 1. Legacy v1 SyncMeta JSON without entry_order / folder_orders deserializes cleanly.
    let v1_json = r#"{
        "schema_version": 1,
        "device_id": "legacy-pc",
        "entries": {},
        "groups": {},
        "tombstones": {}
    }"#;
    let legacy_meta: foliokey_core::SyncMeta = serde_json::from_str(v1_json).unwrap();
    assert!(legacy_meta.entry_order.is_none());
    assert!(legacy_meta.folder_orders.is_empty());

    // 2. VaultSession ordering APIs only set meta_dirty = true and NEVER vault_dirty.
    let mut sess_a = VaultSession::new_empty("dev-a");
    let g_dev_cloud = sess_a.ensure_group_path("开发/云服务", 100).unwrap();
    let g_dev_db = sess_a.ensure_group_path("开发/数据库", 100).unwrap();
    let g_work = sess_a.ensure_group_path("工作/客户", 100).unwrap();
    let e1 = make_totp_entry("e1", "one", "Svc", vec![&g_dev_cloud]);
    let e2 = make_totp_entry("e2", "two", "Svc", vec![&g_work]);
    sess_a.upsert_entry(e1, 100).unwrap();
    sess_a.upsert_entry(e2, 100).unwrap();
    sess_a.mark_saved();

    assert!(sess_a.set_entry_order(vec!["e1".into(), "e1".into(), "nonexistent".into(), "e2".into()], 110));
    assert!(!sess_a.is_vault_dirty());
    assert!(sess_a.is_meta_dirty());
    assert_eq!(sess_a.get_entry_order(), vec!["e1".to_owned(), "e2".to_owned()]);
    sess_a.mark_saved();

    // No-op ordering write must return false and stay clean.
    assert!(!sess_a.set_entry_order(vec!["e1".into(), "e2".into()], 120));
    assert!(!sess_a.is_meta_dirty());

    assert!(sess_a.set_folder_order("".into(), vec!["工作".into(), "开发".into(), "不存在".into()], 130));
    assert!(sess_a.set_folder_order("开发".into(), vec!["开发/数据库".into(), "开发/云服务".into()], 130));
    assert!(!sess_a.is_vault_dirty());
    assert!(sess_a.is_meta_dirty());
    sess_a.mark_saved();

    // Sync baseline to B.
    let mut sess_b = VaultSession::open(sess_a.db().clone(), Some(sess_a.sync_meta().clone()), "dev-b", 140);
    sess_b.mark_saved();

    // 3. Offline concurrent edits:
    // - A adds e_a and folder "个人", updates root folder order at t=250 (wins root "").
    let g_personal = sess_a.ensure_group_path("个人", 240).unwrap();
    let e_a = make_totp_entry("e_a", "added-on-a", "Svc", vec![&g_personal]);
    sess_a.upsert_entry(e_a, 240).unwrap();
    assert!(sess_a.set_entry_order(vec!["e1".into(), "e2".into(), "e_a".into()], 150));
    assert!(sess_a.set_folder_order("".into(), vec!["个人".into(), "工作".into(), "开发".into()], 250));
    sess_a.mark_saved();

    // - B adds e_b, drags entry_order to [e2, e1, e_b] at t=200 (wins entry_order!),
    //   and drags "开发" folder order at t=260 (wins "开发" bucket!).
    let e_b = make_totp_entry("e_b", "added-on-b", "Svc", vec![&g_dev_db]);
    sess_b.upsert_entry(e_b, 190).unwrap();
    assert!(sess_b.set_entry_order(vec!["e2".into(), "e1".into(), "e_b".into()], 200));
    assert!(sess_b.set_folder_order("开发".into(), vec!["开发/云服务".into(), "开发/数据库".into()], 260));
    sess_b.mark_saved();

    let a_env = sess_a.export_sync_envelope("dev-a", 270).unwrap();
    let b_env = sess_b.export_sync_envelope("dev-b", 270).unwrap();

    let rep_a = sess_a.apply_remote_sync(b_env.db(), b_env.meta(), 280);
    let rep_b = sess_b.apply_remote_sync(a_env.db(), a_env.meta(), 280);

    assert!(rep_a.order_changed);
    assert!(rep_b.order_changed);
    // Both peers converge to B's winning entry_order [e2, e1, e_b] + A's newly added e_a appended!
    assert_eq!(sess_a.get_entry_order(), vec!["e2".to_owned(), "e1".to_owned(), "e_b".to_owned(), "e_a".to_owned()]);
    assert_eq!(sess_b.get_entry_order(), sess_a.get_entry_order());
    // Per-parentPath LWW: "" comes from A (t=250) + contains everything, "开发" comes from B (t=260)!
    assert_eq!(sess_a.get_folder_orders(), sess_b.get_folder_orders());
    assert_eq!(
        sess_a.get_folder_orders().get("").unwrap(),
        &vec!["个人".to_owned(), "工作".to_owned(), "开发".to_owned()]
    );
    assert_eq!(
        sess_a.get_folder_orders().get("开发").unwrap(),
        &vec!["开发/云服务".to_owned(), "开发/数据库".to_owned()]
    );
    sess_a.mark_saved();
    sess_b.mark_saved();

    // 4. Order-only sync sets order_changed=true, meta_changed=true, meta_dirty=true, vault_dirty=false.
    assert!(sess_a.set_entry_order(vec!["e_a".into(), "e_b".into(), "e1".into(), "e2".into()], 300));
    let a_order_only = sess_a.export_sync_envelope("dev-a", 301).unwrap();
    let rep_order_only = sess_b.apply_remote_sync(a_order_only.db(), a_order_only.meta(), 302);
    assert!(rep_order_only.order_changed);
    assert!(rep_order_only.meta_changed);
    assert!(sess_b.is_meta_dirty());
    assert!(!sess_b.is_vault_dirty());
    assert_eq!(sess_b.get_entry_order(), vec!["e_a".to_owned(), "e_b".to_owned(), "e1".to_owned(), "e2".to_owned()]);

    // 5. Cascade folder rename (with collision merge) and folder/entry deletion.
    sess_a.ensure_group_path("工程/旧模块", 310).unwrap();
    assert!(sess_a.set_folder_order("".into(), vec!["个人".into(), "工作".into(), "开发".into(), "工程".into()], 310));
    assert!(sess_a.set_folder_order("工程".into(), vec!["工程/旧模块".into()], 310));
    sess_a.rename_folder_prefix("开发", "工程", 320).unwrap();
    assert_eq!(
        sess_a.get_folder_orders().get("").unwrap(),
        &vec!["个人".to_owned(), "工作".to_owned(), "工程".to_owned()]
    );
    assert_eq!(
        sess_a.get_folder_orders().get("工程").unwrap(),
        &vec!["工程/旧模块".to_owned(), "工程/云服务".to_owned(), "工程/数据库".to_owned()]
    );

    sess_a.delete_folder_prefix("工程", 330).unwrap();
    assert!(!sess_a.get_folder_orders().contains_key("工程"));
    assert_eq!(
        sess_a.get_folder_orders().get("").unwrap(),
        &vec!["个人".to_owned(), "工作".to_owned()]
    );

    sess_a.delete_entry("e1", 340).unwrap();
    assert_eq!(sess_a.get_entry_order(), vec!["e_a".to_owned(), "e_b".to_owned(), "e2".to_owned()]);
}

#[test]
fn vault_session_open_and_import_deduplicate_entry_uuids() {
    use std::collections::HashSet;

    let dup_uuid = "11111111-1111-4111-8111-111111111111";
    let db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![
            make_totp_entry(dup_uuid, "first", "Svc", vec![]),
            make_totp_entry(dup_uuid, "second-dup", "Svc", vec![]),
            make_totp_entry("", "blank", "Svc", vec![]),
        ],
        extra: BTreeMap::new(),
    };

    let mut sess = VaultSession::open(db, None, "dev-open", 100);
    assert!(sess.is_vault_dirty());
    assert!(sess.is_meta_dirty());
    assert_eq!(sess.db().entries.len(), 3);
    assert_eq!(sess.db().entries[0].uuid, dup_uuid);
    assert_eq!(sess.db().entries[0].name, "first");
    let open_ids: HashSet<&str> = sess.db().entries.iter().map(|e| e.uuid.as_str()).collect();
    assert_eq!(open_ids.len(), 3);
    assert!(sess
        .db()
        .entries
        .iter()
        .all(|e| uuid::Uuid::parse_str(&e.uuid).is_ok()));

    // Importing an encrypted Aegis vault containing duplicate entry UUIDs keeps all entries.
    let incoming_dup = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![
            make_totp_entry("22222222-2222-4222-8222-222222222222", "imp-1", "Imp", vec![]),
            make_totp_entry("22222222-2222-4222-8222-222222222222", "imp-2", "Imp", vec![]),
        ],
        extra: BTreeMap::new(),
    };
    let enc_incoming = encrypt_aegis_vault(&incoming_dup, "imp-pw").unwrap();
    let summary = sess
        .import_aegis_vault(&enc_incoming, "imp-pw", ImportConflictPolicy::SkipExisting, 200)
        .unwrap();
    assert_eq!(summary.added, 2);
    assert_eq!(sess.db().entries.len(), 5);
    let all_ids: HashSet<&str> = sess.db().entries.iter().map(|e| e.uuid.as_str()).collect();
    assert_eq!(all_ids.len(), 5);
}

#[test]
fn fksm_v2_random_salt_aad_legacy_v1_compat_and_wrong_key() {
    use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce};

    let master_key = MasterKey::from_bytes([0x3Au8; 32]);
    let wrong_key = MasterKey::from_bytes([0x99u8; 32]);
    let mut meta = SyncMeta::new("dev-fksm");
    record_entry_upsert(&mut meta, &make_totp_entry("e1", "alice", "Svc", vec![]), 1_000);

    let c1 = encrypt_sync_meta(&meta, &master_key).unwrap();
    let c2 = encrypt_sync_meta(&meta, &master_key).unwrap();
    assert_eq!(&c1[..4], b"FKSM");
    assert_eq!(sync_meta_cipher_version(&c1), Some(SYNC_META_CIPHER_VERSION_V2));
    assert_eq!(sync_meta_cipher_version(&c2), Some(SYNC_META_CIPHER_VERSION_V2));
    // Each write uses a fresh random 32B HKDF salt.
    assert_ne!(&c1[5..37], &c2[5..37]);
    assert_eq!(decrypt_sync_meta(&c1, &master_key).unwrap(), meta);
    assert!(matches!(
        decrypt_sync_meta(&c1, &wrong_key),
        Err(CoreError::CorruptedCiphertext(_))
    ));

    // Tampering a single byte inside the 37-byte AAD salt fails verification.
    let mut tampered = c1.clone();
    tampered[10] ^= 0x01;
    assert!(matches!(
        decrypt_sync_meta(&tampered, &master_key),
        Err(CoreError::CorruptedCiphertext(_))
    ));

    // Legacy FKSM\x01 ciphertext still decrypts cleanly with the same MasterKey.
    let mut plain = serde_json::to_vec(&meta).unwrap();
    let aad = [b'F', b'K', b'S', b'M', SYNC_META_CIPHER_VERSION_V1];
    let nonce = [0x44u8; 12];
    let tag = Aes256Gcm::new_from_slice(master_key.as_bytes())
        .unwrap()
        .encrypt_in_place_detached(&Nonce::from(nonce), &aad, &mut plain)
        .unwrap();
    let mut v1_blob = Vec::new();
    v1_blob.extend_from_slice(&aad);
    v1_blob.extend_from_slice(&nonce);
    v1_blob.extend_from_slice(&plain);
    v1_blob.extend_from_slice(tag.as_slice());
    assert_eq!(sync_meta_cipher_version(&v1_blob), Some(SYNC_META_CIPHER_VERSION_V1));
    assert_eq!(decrypt_sync_meta(&v1_blob, &master_key).unwrap(), meta);
}

#[test]
fn merge_recomputes_forged_remote_hash_auto_prunes_tombstones_and_keeps_monotonic_ts() {
    // 1. Remote sends a mutated entry while forging content_hash equal to local's hash.
    let mut db_local = VaultDb::new_empty();
    let orig = make_totp_entry("e-hash", "orig-name", "Svc", vec![]);
    db_local.entries.push(orig.clone());
    let mut meta_local = bootstrap_sync_meta(&db_local, "dev-a", 1_000);
    let local_hash = compute_entry_content_hash(&orig);

    let mut db_remote = db_local.clone();
    db_remote.entries[0].name = "forged-remote-name".to_owned();
    let mut meta_remote = meta_local.clone();
    meta_remote.device_id = "dev-b".to_owned();
    let rs = meta_remote.entries.get_mut("e-hash").unwrap();
    rs.rev = 2;
    rs.updated_at = 1_010;
    rs.updated_by = "dev-b".to_owned();
    rs.vclock.insert("dev-b".to_owned(), 1);
    rs.content_hash = local_hash; // Forged hash pretending nothing changed!

    let report = merge_sync_state(&mut db_local, &mut meta_local, &db_remote, &meta_remote, 1_020);
    assert_eq!(report.entries_updated, vec!["e-hash"]);
    assert_eq!(db_local.entries[0].name, "forged-remote-name");
    assert_eq!(
        meta_local.entries["e-hash"].content_hash,
        compute_entry_content_hash(&db_local.entries[0])
    );

    // 2. Automatic tombstone pruning in VaultSession::open and merge_sync_state, plus expired rejection.
    let now = 20_000_000u64;
    let expired_ts = now - DEFAULT_TOMBSTONE_RETENTION_SECS - 10;
    let mut meta_with_old = SyncMeta::new("dev-a");
    meta_with_old.tombstones.insert(
        "old-tomb".to_owned(),
        TombstoneRecord {
            entity_kind: SyncEntityKind::Entry,
            rev: 1,
            deleted_at: expired_ts,
            deleted_by: "dev-a".to_owned(),
            vclock: BTreeMap::from([("dev-a".to_owned(), 1)]),
        },
    );
    let sess = VaultSession::open(VaultDb::new_empty(), Some(meta_with_old), "dev-a", now);
    assert!(sess.sync_meta().tombstones.is_empty());
    assert!(sess.is_meta_dirty());

    let mut clean_db = VaultDb::new_empty();
    let mut clean_meta = SyncMeta::new("dev-a");
    let mut remote_expired_tomb = SyncMeta::new("dev-b");
    remote_expired_tomb.tombstones.insert(
        "remote-old-tomb".to_owned(),
        TombstoneRecord {
            entity_kind: SyncEntityKind::Entry,
            rev: 1,
            deleted_at: expired_ts,
            deleted_by: "dev-b".to_owned(),
            vclock: BTreeMap::from([("dev-b".to_owned(), 1)]),
        },
    );
    let _ = merge_sync_state(
        &mut clean_db,
        &mut clean_meta,
        &VaultDb::new_empty(),
        &remote_expired_tomb,
        now,
    );
    assert!(!clean_meta.tombstones.contains_key("remote-old-tomb"));

    // 3. Local clock rollback keeps updated_at / deleted_at monotonic.
    let mut sess_mono = VaultSession::new_empty("dev-mono");
    let mut entry = make_totp_entry("e-mono", "v1", "Svc", vec![]);
    sess_mono.upsert_entry(entry.clone(), 1_000).unwrap();
    entry.name = "v2".to_owned();
    sess_mono.upsert_entry(entry, 500).unwrap();
    assert_eq!(sess_mono.sync_meta().entries["e-mono"].updated_at, 1_000);
    sess_mono.set_entry_order(vec!["e-mono".to_owned()], 1_200);
    sess_mono.delete_entry("e-mono", 400).unwrap();
    assert_eq!(sess_mono.sync_meta().tombstones["e-mono"].deleted_at, 1_000);
    assert_eq!(sess_mono.sync_meta().entry_order.as_ref().unwrap().updated_at, 1_200);
}
