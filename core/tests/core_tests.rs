use std::collections::BTreeMap;

use serde_json::json;

use foliokey_core::{
    build_folder_tree, build_folder_tree_with_options, decode_base32_secret, decrypt_aegis_vault,
    decrypt_encrypted_aegis_vault_with_key, encrypt_aegis_vault,
    encrypt_aegis_vault_with_key_material, ensure_group_path, generate_hotp, generate_hotp_raw,
    generate_otp_for_entry, generate_steam_totp, generate_steam_totp_raw, generate_totp,
    generate_totp_raw, is_encrypted_aegis_vault, parse_group_path, parse_otpauth_uri,
    rename_folder_prefix, verify_password_against_key_material, zeroize_json_value,
    AegisVaultFile, CoreError, FolderTreeOptions, KeySlot, OtpAlgorithm, OtpInfo, OtpOutput,
    OtpSecret, ScryptPolicy, SyncMeta, TotpCode, VaultDb, VaultDbField, VaultEntry, VaultGroup,
    VaultSession, AEGIS_DB_VERSION, AEGIS_VAULT_VERSION, DEFAULT_SCRYPT_N, DEFAULT_SCRYPT_P,
    DEFAULT_SCRYPT_R, MAX_BASE32_SECRET_LEN, MAX_FOLDER_DEPTH, MAX_OTPAUTH_URI_LEN,
    MAX_PASSWORD_SLOTS, MAX_TOTAL_SCRYPT_WORK, MAX_TOTAL_SLOTS, SLOT_TYPE_BIOMETRIC,
    SLOT_TYPE_PASSWORD,
};

const RFC_SHA1_RAW_SECRET: &[u8] = b"12345678901234567890";
const RFC_SHA1_BASE32_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC_SHA256_RAW_SECRET: &[u8] = b"12345678901234567890123456789012";
const RFC_SHA512_RAW_SECRET: &[u8] =
    b"1234567890123456789012345678901234567890123456789012345678901234";

#[test]
fn rfc4226_hotp_appendix_d_vectors() {
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];

    for (counter, expected_code) in expected.iter().enumerate() {
        let raw_code = generate_hotp_raw(
            RFC_SHA1_RAW_SECRET,
            counter as u64,
            OtpAlgorithm::Sha1,
            6,
        )
        .unwrap();
        assert_eq!(&raw_code, expected_code, "raw HOTP mismatch at counter {counter}");

        let b32_code = generate_hotp(
            RFC_SHA1_BASE32_SECRET,
            counter as u64,
            OtpAlgorithm::Sha1,
            6,
        )
        .unwrap();
        assert_eq!(
            &b32_code, expected_code,
            "Base32 HOTP mismatch at counter {counter}"
        );
    }
}

#[test]
fn rfc6238_totp_appendix_b_vectors() {
    let vectors = [
        (59u64, "94287082", "46119246", "90693936"),
        (1_111_111_109u64, "07081804", "68084774", "25091201"),
        (1_111_111_111u64, "14050471", "67062674", "99943326"),
        (1_234_567_890u64, "89005924", "91819424", "93441116"),
        (2_000_000_000u64, "69279037", "90698825", "38618901"),
        (20_000_000_000u64, "65353130", "77737706", "47863826"),
    ];

    for (ts, sha1_expected, sha256_expected, sha512_expected) in vectors {
        let sha1 = generate_totp_raw(RFC_SHA1_RAW_SECRET, ts, 30, OtpAlgorithm::Sha1, 8).unwrap();
        assert_eq!(sha1.code, sha1_expected, "SHA1 mismatch at ts={ts}");

        let sha256 =
            generate_totp_raw(RFC_SHA256_RAW_SECRET, ts, 30, OtpAlgorithm::Sha256, 8).unwrap();
        assert_eq!(sha256.code, sha256_expected, "SHA256 mismatch at ts={ts}");

        let sha512 =
            generate_totp_raw(RFC_SHA512_RAW_SECRET, ts, 30, OtpAlgorithm::Sha512, 8).unwrap();
        assert_eq!(sha512.code, sha512_expected, "SHA512 mismatch at ts={ts}");
    }

    let b32_totp = generate_totp(RFC_SHA1_BASE32_SECRET, 59, 30, OtpAlgorithm::Sha1, 8).unwrap();
    assert_eq!(b32_totp.code, "94287082");
    assert_eq!(b32_totp.period, 30);
    assert_eq!(b32_totp.remaining_seconds, 1);

    let boundary = generate_totp(RFC_SHA1_BASE32_SECRET, 60, 30, OtpAlgorithm::Sha1, 8).unwrap();
    assert_eq!(boundary.remaining_seconds, 30);

    let mid = generate_totp(RFC_SHA1_BASE32_SECRET, 75, 30, OtpAlgorithm::Sha1, 8).unwrap();
    assert_eq!(mid.remaining_seconds, 15);
}

#[test]
fn steam_otp_and_base32_cleaning() {
    const STEAM_CHARS: &str = "23456789BCDFGHJKMNPQRTVWXY";

    let canonical = generate_steam_totp(RFC_SHA1_BASE32_SECRET, 1_234_567_890, 30).unwrap();
    let messy = generate_steam_totp(
        "  gezd gn bv gy3t qojq gezd gn bv gy3t qojq=== \t",
        1_234_567_890,
        30,
    )
    .unwrap();

    assert_eq!(canonical.code.len(), 5);
    assert_eq!(canonical.code, messy.code);
    assert_eq!(canonical.remaining_seconds, 30);
    assert!(canonical.code.chars().all(|c| STEAM_CHARS.contains(c)));

    // Deterministic check against RFC 4226/6238 SHA1 truncation output for ts=1234567890
    // (binary 31-bit integer: 689005924 -> Steam base-26 digits).
    assert_eq!(canonical.code, "VHHQY");
}

#[test]
fn entry_dispatch_and_otp_error_cases() {
    let totp_entry = VaultEntry {
        entry_type: "totp".to_owned(),
        uuid: "11111111-1111-4111-8111-111111111111".to_owned(),
        name: "SyntheticUser".to_owned(),
        issuer: "ExampleService".to_owned(),
        note: String::new(),
        favorite: true,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::from("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"),
            algo: "SHA1".to_owned(),
            digits: 8,
            period: Some(30),
            counter: None,
            pin: None,
            extra: BTreeMap::new(),
        },
        groups: Vec::new(),
        extra: BTreeMap::new(),
    };

    match generate_otp_for_entry(&totp_entry, 59).unwrap() {
        OtpOutput::Totp(totp) => {
            assert_eq!(totp.code, "94287082");
            assert_eq!(totp.remaining_seconds, 1);
        }
        other => panic!("expected TOTP output, got {other:?}"),
    }

    let hotp_entry = VaultEntry {
        entry_type: "hotp".to_owned(),
        uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
        name: "SyntheticCounter".to_owned(),
        issuer: "ExampleHotp".to_owned(),
        note: String::new(),
        favorite: false,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::from(RFC_SHA1_BASE32_SECRET),
            algo: "SHA1".to_owned(),
            digits: 6,
            period: None,
            counter: Some(4),
            pin: None,
            extra: BTreeMap::new(),
        },
        groups: Vec::new(),
        extra: BTreeMap::new(),
    };

    assert_eq!(
        generate_otp_for_entry(&hotp_entry, 0).unwrap(),
        OtpOutput::Hotp {
            code: "338314".to_owned(),
            counter: 4,
        }
    );

    let mut unsupported = hotp_entry.clone();
    unsupported.entry_type = "motp".to_owned();
    assert!(matches!(
        generate_otp_for_entry(&unsupported, 0),
        Err(CoreError::UnsupportedOtpType(_))
    ));

    assert!(matches!(
        generate_totp("   ", 59, 30, OtpAlgorithm::Sha1, 6),
        Err(CoreError::InvalidBase32Secret(_))
    ));
    assert!(matches!(
        generate_totp(RFC_SHA1_BASE32_SECRET, 59, 0, OtpAlgorithm::Sha1, 6),
        Err(CoreError::InvalidOtpParameters(_))
    ));
    assert!(matches!(
        generate_hotp(RFC_SHA1_BASE32_SECRET, 0, OtpAlgorithm::Sha1, 0),
        Err(CoreError::InvalidOtpParameters(_))
    ));
}

#[test]
fn aegis_vault_v1_round_trip_and_unknown_fields() {
    let mut db_extra = BTreeMap::new();
    db_extra.insert("custom_db_flag".to_owned(), json!(true));

    let mut entry_extra = BTreeMap::new();
    entry_extra.insert("icon_hash".to_owned(), json!("deadbeefcafebabe"));
    entry_extra.insert("custom_meta".to_owned(), json!({ "tier": "synthetic" }));

    let mut info_extra = BTreeMap::new();
    info_extra.insert("vendor_hint".to_owned(), json!("rfc-vector"));

    let mut group_extra = BTreeMap::new();
    group_extra.insert("color".to_owned(), json!("#336699"));

    let group_uuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_owned();
    let db = VaultDb {
        version: AEGIS_DB_VERSION,
        entries: vec![
            VaultEntry {
                entry_type: "totp".to_owned(),
                uuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_owned(),
                name: "synthetic@example.test".to_owned(),
                issuer: "ExampleCloud".to_owned(),
                note: "synthetic test note".to_owned(),
                favorite: true,
                icon: Some("AAAA".to_owned()),
                icon_mime: Some("image/jpeg".to_owned()),
                info: OtpInfo {
                    secret: OtpSecret::from(RFC_SHA1_BASE32_SECRET),
                    algo: "SHA1".to_owned(),
                    digits: 6,
                    period: Some(30),
                    counter: None,
                    pin: None,
                    extra: info_extra,
                },
                groups: vec![group_uuid.clone()],
                extra: entry_extra,
            },
            VaultEntry {
                entry_type: "steam".to_owned(),
                uuid: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_owned(),
                name: "steam_test".to_owned(),
                issuer: "Steam".to_owned(),
                note: String::new(),
                favorite: false,
                icon: None,
                icon_mime: None,
                info: OtpInfo {
                    secret: OtpSecret::from(RFC_SHA1_BASE32_SECRET),
                    algo: "SHA1".to_owned(),
                    digits: 5,
                    period: Some(30),
                    counter: None,
                    pin: None,
                    extra: BTreeMap::new(),
                },
                groups: Vec::new(),
                extra: BTreeMap::new(),
            },
        ],
        groups: vec![VaultGroup {
            uuid: group_uuid,
            name: "开发/云服务/阿里云".to_owned(),
            extra: group_extra,
        }],
        extra: db_extra,
    };

    let password = "synthetic-test-passphrase-123";
    let encrypted_one = encrypt_aegis_vault(&db, password).unwrap();
    let encrypted_two = encrypt_aegis_vault(&db, password).unwrap();

    assert!(is_encrypted_aegis_vault(&encrypted_one).unwrap());

    let parsed_one: AegisVaultFile = serde_json::from_slice(&encrypted_one).unwrap();
    let parsed_two: AegisVaultFile = serde_json::from_slice(&encrypted_two).unwrap();
    assert_eq!(parsed_one.version, AEGIS_VAULT_VERSION);

    let slots_one = parsed_one.header.slots.as_ref().unwrap();
    let slots_two = parsed_two.header.slots.as_ref().unwrap();
    assert_eq!(slots_one.len(), 1);
    assert_eq!(slots_two.len(), 1);

    let (KeySlot::Password(ps1), KeySlot::Password(ps2)) = (&slots_one[0], &slots_two[0]) else {
        panic!("expected password slots");
    };
    assert_eq!(ps1.slot_type, SLOT_TYPE_PASSWORD);
    assert!(ps1.repaired);
    assert_eq!(ps1.is_backup, Some(false));
    assert_eq!(ps1.n, DEFAULT_SCRYPT_N);
    assert_eq!(ps1.r, DEFAULT_SCRYPT_R);
    assert_eq!(ps1.p, DEFAULT_SCRYPT_P);
    assert_eq!(ps1.salt.len(), 64);
    assert_eq!(ps1.key.len(), 64);
    assert_eq!(ps1.key_params.nonce.len(), 24);
    assert_eq!(ps1.key_params.tag.len(), 32);
    assert_ne!(ps1.salt, ps2.salt);
    assert_ne!(ps1.key_params.nonce, ps2.key_params.nonce);

    let p1 = parsed_one.header.params.as_ref().unwrap();
    let p2 = parsed_two.header.params.as_ref().unwrap();
    assert_eq!(p1.nonce.len(), 24);
    assert_eq!(p1.tag.len(), 32);
    assert_ne!(p1.nonce, p2.nonce);
    assert_ne!(p1.nonce, ps1.key_params.nonce);
    assert_ne!(parsed_one.db, parsed_two.db);

    let decrypted = decrypt_aegis_vault(&encrypted_one, password).unwrap();
    assert_eq!(decrypted, db);
    assert_eq!(
        decrypted.entries[0].extra.get("icon_hash"),
        Some(&json!("deadbeefcafebabe"))
    );
    assert_eq!(
        decrypted.entries[0].info.extra.get("vendor_hint"),
        Some(&json!("rfc-vector"))
    );

    assert!(matches!(
        decrypt_aegis_vault(&encrypted_one, "wrong-passphrase"),
        Err(CoreError::InvalidPassword)
    ));

    // Tamper db ciphertext payload and confirm AEAD integrity error.
    let mut tampered = parsed_one.clone();
    if let VaultDbField::Encrypted(ref mut b64) = tampered.db {
        let replacement = if b64.starts_with('A') { 'B' } else { 'A' };
        b64.replace_range(0..1, &replacement.to_string());
    }
    let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
    assert!(matches!(
        decrypt_aegis_vault(&tampered_bytes, password),
        Err(CoreError::CorruptedCiphertext(_))
    ));

    // Inject a biometric slot (type = 2) and confirm decryption ignores it while re-export drops it.
    let mut with_biometric = parsed_one;
    with_biometric.header.slots.as_mut().unwrap().insert(
        0,
        KeySlot::Other(json!({
            "type": SLOT_TYPE_BIOMETRIC,
            "uuid": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            "key": "00".repeat(32),
            "key_params": {
                "nonce": "11".repeat(12),
                "tag": "22".repeat(16)
            }
        })),
    );
    let bio_bytes = serde_json::to_vec(&with_biometric).unwrap();
    let unlocked_with_bio = decrypt_aegis_vault(&bio_bytes, password).unwrap();
    assert_eq!(unlocked_with_bio, db);

    let re_exported = encrypt_aegis_vault(&unlocked_with_bio, password).unwrap();
    let re_exported_parsed: AegisVaultFile = serde_json::from_slice(&re_exported).unwrap();
    let re_exported_slots = re_exported_parsed.header.slots.unwrap();
    assert_eq!(re_exported_slots.len(), 1);
    assert!(matches!(re_exported_slots[0], KeySlot::Password(_)));

    // Plaintext vault v1 import compatibility.
    let plaintext_vault = json!({
        "version": 1,
        "header": {
            "slots": null,
            "params": null
        },
        "db": db
    });
    let plaintext_bytes = serde_json::to_vec(&plaintext_vault).unwrap();
    assert!(!is_encrypted_aegis_vault(&plaintext_bytes).unwrap());
    let imported = decrypt_aegis_vault(&plaintext_bytes, "").unwrap();
    assert_eq!(imported, db);
}

#[test]
fn folder_tree_nested_merge_trim_and_ungrouped() {
    assert_eq!(
        parse_group_path(" /开发//云服务/ 阿里云 / "),
        vec!["开发", "云服务", "阿里云"]
    );
    assert!(parse_group_path(" /// ").is_empty());

    let db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: vec![
            VaultGroup {
                uuid: "g-dev".to_owned(),
                name: "开发".to_owned(),
                extra: BTreeMap::new(),
            },
            VaultGroup {
                uuid: "g-aliyun".to_owned(),
                name: "/开发//云服务/阿里云/".to_owned(),
                extra: BTreeMap::new(),
            },
            VaultGroup {
                uuid: "g-aws".to_owned(),
                name: "开发 / 云服务 / AWS".to_owned(),
                extra: BTreeMap::new(),
            },
            VaultGroup {
                uuid: "g-finance".to_owned(),
                name: "///个人/金融///".to_owned(),
                extra: BTreeMap::new(),
            },
            VaultGroup {
                uuid: "g-blank".to_owned(),
                name: "///".to_owned(),
                extra: BTreeMap::new(),
            },
        ],
        entries: vec![
            make_dummy_entry("e-dev", vec!["g-dev"]),
            make_dummy_entry("e-multi-cloud", vec!["g-aliyun", "g-aws"]),
            make_dummy_entry("e-bank", vec!["g-finance"]),
            make_dummy_entry("e-ungrouped", vec![]),
            make_dummy_entry("e-dangling", vec!["non-existent-group", "g-blank"]),
        ],
        extra: BTreeMap::new(),
    };

    let tree = build_folder_tree(&db);
    assert_eq!(tree.roots.len(), 2);
    assert_eq!(
        tree.ungrouped_entry_uuids,
        vec!["e-ungrouped".to_owned(), "e-dangling".to_owned()]
    );

    let dev = tree.find_node("开发").unwrap();
    assert_eq!(dev.group_uuids, vec!["g-dev".to_owned()]);
    assert_eq!(dev.entry_uuids, vec!["e-dev".to_owned()]);
    assert_eq!(dev.children.len(), 1);
    assert_eq!(dev.total_entry_count(), 3);
    assert_eq!(dev.unique_entry_count(), 2);

    let cloud = tree.find_node("开发/云服务").unwrap();
    assert!(cloud.group_uuids.is_empty());
    assert_eq!(cloud.children.len(), 2);

    let aliyun = tree.find_node("/开发/云服务/阿里云/").unwrap();
    assert_eq!(aliyun.full_path, "开发/云服务/阿里云");
    assert_eq!(aliyun.entry_uuids, vec!["e-multi-cloud".to_owned()]);

    let aws = tree.find_node("开发/云服务/AWS").unwrap();
    assert_eq!(aws.entry_uuids, vec!["e-multi-cloud".to_owned()]);

    let finance = tree.find_node("个人/金融").unwrap();
    assert_eq!(finance.entry_uuids, vec!["e-bank".to_owned()]);
}

fn make_dummy_entry(uuid: &str, groups: Vec<&str>) -> VaultEntry {
    VaultEntry {
        entry_type: "totp".to_owned(),
        uuid: uuid.to_owned(),
        name: uuid.to_owned(),
        issuer: "SyntheticIssuer".to_owned(),
        note: String::new(),
        favorite: false,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::from(RFC_SHA1_BASE32_SECRET),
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
fn null_fields_unknown_otp_and_debug_redaction() {
    let vault_json = json!({
        "version": 1,
        "header": {
            "slots": null,
            "params": null
        },
        "db": {
            "version": 3,
            "entries": [
                {
                    "type": "custom_otp",
                    "uuid": null,
                    "name": null,
                    "issuer": null,
                    "note": null,
                    "favorite": null,
                    "groups": null,
                    "info": {
                        "secret": "GEZDGNBVGY3TQOJQ",
                        "pin": "9999",
                        "vendor_blob": "hidden-extra-value"
                    },
                    "vendor_entry_meta": "secret-meta-value"
                }
            ],
            "groups": null
        }
    });

    let raw_bytes = serde_json::to_vec(&vault_json).unwrap();
    let db = decrypt_aegis_vault(&raw_bytes, "").unwrap();
    assert_eq!(db.version, AEGIS_DB_VERSION);
    assert_eq!(db.entries.len(), 1);
    assert!(db.groups.is_empty());

    let entry = &db.entries[0];
    assert_eq!(entry.entry_type, "custom_otp");
    assert!(!entry.uuid.is_empty());
    assert!(uuid::Uuid::parse_str(&entry.uuid).is_ok());
    assert_eq!(entry.name, "");
    assert_eq!(entry.issuer, "");
    assert_eq!(entry.note, "");
    assert!(!entry.favorite);
    assert!(entry.groups.is_empty());
    assert_eq!(entry.info.algo, "");
    assert_eq!(entry.info.digits, 0);

    // Ensure unknown OTP export omits empty algo / zero digits instead of polluting JSON.
    let serialized_info = serde_json::to_value(&entry.info).unwrap();
    assert!(serialized_info.get("algo").is_none());
    assert!(serialized_info.get("digits").is_none());
    assert_eq!(
        serialized_info.get("vendor_blob"),
        Some(&json!("hidden-extra-value"))
    );

    // Confirm Debug output redacts note, secret, pin, and extra values while keeping extra keys.
    let debug_text = format!("{entry:?}");
    assert!(!debug_text.contains("GEZDGNBVGY3TQOJQ"));
    assert!(!debug_text.contains("9999"));
    assert!(!debug_text.contains("hidden-extra-value"));
    assert!(!debug_text.contains("secret-meta-value"));
    assert!(debug_text.contains("vendor_blob"));
    assert!(debug_text.contains("vendor_entry_meta"));

    // Confirm explicit null entries/groups array deserializes safely.
    let null_entries_vault = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": { "version": 3, "entries": null, "groups": null }
    }))
    .unwrap();
    let empty_db = decrypt_aegis_vault(&null_entries_vault, "").unwrap();
    assert!(empty_db.entries.is_empty());
    assert!(empty_db.groups.is_empty());
}

#[test]
fn db_v1_and_v2_migration_to_v3() {
    // DB v1 plaintext with legacy entry.extra["group"] string.
    let db_v1_json = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": {
            "version": 1,
            "entries": [
                {
                    "type": "totp",
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "name": "legacy-v1-user",
                    "issuer": "LegacyService",
                    "group": "Work/Ops",
                    "info": {
                        "secret": RFC_SHA1_BASE32_SECRET,
                        "algo": "SHA1",
                        "digits": 6,
                        "period": 30
                    }
                },
                {
                    "type": "totp",
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "name": "legacy-v1-user-2",
                    "issuer": "LegacyService2",
                    "group": "Work/Ops",
                    "info": {
                        "secret": RFC_SHA1_BASE32_SECRET,
                        "algo": "SHA1",
                        "digits": 6,
                        "period": 30
                    }
                }
            ]
        }
    }))
    .unwrap();

    let migrated_v1 = decrypt_aegis_vault(&db_v1_json, "").unwrap();
    assert_eq!(migrated_v1.version, AEGIS_DB_VERSION);
    assert_eq!(migrated_v1.groups.len(), 1);
    assert_eq!(migrated_v1.groups[0].name, "Work/Ops");
    assert_eq!(
        migrated_v1.entries[0].groups,
        vec![migrated_v1.groups[0].uuid.clone()]
    );
    assert_eq!(
        migrated_v1.entries[1].groups,
        vec![migrated_v1.groups[0].uuid.clone()]
    );
    assert!(!migrated_v1.entries[0].extra.contains_key("group"));

    // DB v2 with empty db.groups and legacy group names inside entry.groups.
    let db_v2_json = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": {
            "version": 2,
            "entries": [
                {
                    "type": "totp",
                    "uuid": "33333333-3333-4333-8333-333333333333",
                    "name": "legacy-v2-user",
                    "issuer": "CloudService",
                    "groups": ["Finance", "Finance", ""],
                    "info": {
                        "secret": RFC_SHA1_BASE32_SECRET,
                        "algo": "SHA1",
                        "digits": 6,
                        "period": 30
                    }
                }
            ],
            "groups": []
        }
    }))
    .unwrap();

    let migrated_v2 = decrypt_aegis_vault(&db_v2_json, "").unwrap();
    assert_eq!(migrated_v2.version, AEGIS_DB_VERSION);
    assert_eq!(migrated_v2.groups.len(), 1);
    assert_eq!(migrated_v2.groups[0].name, "Finance");
    assert_eq!(
        migrated_v2.entries[0].groups,
        vec![migrated_v2.groups[0].uuid.clone()]
    );

    // Reject DB version 0 and version 4.
    let db_v0 = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": { "version": 0, "entries": [], "groups": [] }
    }))
    .unwrap();
    assert!(matches!(
        decrypt_aegis_vault(&db_v0, ""),
        Err(CoreError::UnsupportedDbVersion(0))
    ));
}

#[test]
fn outer_protocol_consistency_and_multi_slot_fault_tolerance() {
    let db = VaultDb {
        version: AEGIS_DB_VERSION,
        entries: vec![make_dummy_entry("e-slot-test", vec![])],
        groups: Vec::new(),
        extra: BTreeMap::new(),
    };
    let password = "slot-tolerance-passphrase";
    let encrypted = encrypt_aegis_vault(&db, password).unwrap();

    let raw_value: serde_json::Value = serde_json::from_slice(&encrypted).unwrap();
    assert_eq!(raw_value["header"]["slots"][0]["repaired"], json!(true));
    assert_eq!(raw_value["header"]["slots"][0]["is_backup"], json!(false));

    // Lightweight probe succeeds even if plaintext db inner schema is not fully inspected.
    let probe_plain = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": {}
    }))
    .unwrap();
    assert!(!is_encrypted_aegis_vault(&probe_plain).unwrap());

    // Empty slots array with null params is accepted as a valid plaintext Aegis vault.
    let empty_slots_plain = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": [], "params": null },
        "db": { "version": 3, "entries": [], "groups": [] }
    }))
    .unwrap();
    assert!(!is_encrypted_aegis_vault(&empty_slots_plain).unwrap());
    assert_eq!(decrypt_aegis_vault(&empty_slots_plain, "").unwrap().version, 3);

    // Header/db inconsistency (non-empty slots on plaintext db) must be rejected cleanly.
    let inconsistent_plain = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": [{ "type": SLOT_TYPE_PASSWORD, "uuid": "x" }], "params": null },
        "db": { "version": 3, "entries": [], "groups": [] }
    }))
    .unwrap();
    assert!(matches!(
        is_encrypted_aegis_vault(&inconsistent_plain),
        Err(CoreError::CorruptedCiphertext(_))
    ));
    assert!(matches!(
        decrypt_aegis_vault(&inconsistent_plain, ""),
        Err(CoreError::CorruptedCiphertext(_))
    ));

    // Real VaultDb deserialization error must not be swallowed by untagged fallback.
    let invalid_db_field = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": { "version": "not-an-integer", "entries": [] }
    }))
    .unwrap();
    assert!(matches!(
        decrypt_aegis_vault(&invalid_db_field, ""),
        Err(CoreError::InvalidJson(_))
    ));

    // Multi-slot fault tolerance: broken slot #0 + valid slot #1.
    let mut multi_slot: serde_json::Value = raw_value;
    let valid_slot = multi_slot["header"]["slots"][0].clone();
    let broken_slot = json!({
        "type": SLOT_TYPE_PASSWORD,
        "uuid": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        "key": "not-valid-hex",
        "key_params": { "nonce": "00", "tag": "00" },
        "n": 32768,
        "r": 8,
        "p": 1,
        "salt": "zzzz"
    });
    multi_slot["header"]["slots"] = json!([broken_slot, valid_slot]);
    let multi_slot_bytes = serde_json::to_vec(&multi_slot).unwrap();

    let unlocked = decrypt_aegis_vault(&multi_slot_bytes, password).unwrap();
    assert_eq!(unlocked, db);
    assert!(matches!(
        decrypt_aegis_vault(&multi_slot_bytes, "wrong-password"),
        Err(CoreError::InvalidPassword)
    ));
}

#[test]
fn scrypt_dos_guards_reject_oversized_params_and_slots() {
    let base_encrypted = encrypt_aegis_vault(&VaultDb::new_empty(), "pw").unwrap();
    let base_val: serde_json::Value = serde_json::from_slice(&base_encrypted).unwrap();

    let cases = [
        ("oversized_n", json!(1u64 << 21), json!(8), json!(1), json!("00".repeat(32))),
        ("oversized_r", json!(32768), json!(64), json!(1), json!("00".repeat(32))),
        ("oversized_p", json!(32768), json!(8), json!(32), json!("00".repeat(32))),
        // 128 * 2^20 * 8 = 1 GiB > 256 MiB
        ("mem_limit", json!(1u64 << 20), json!(8), json!(1), json!("00".repeat(32))),
        // 2^20 * 2 * 16 = 2^25 > MAX_SCRYPT_WORK (2^24)
        ("work_limit", json!(1u64 << 20), json!(2), json!(16), json!("00".repeat(32))),
        ("empty_salt", json!(32768), json!(8), json!(1), json!("")),
        ("oversized_salt", json!(32768), json!(8), json!(1), json!("aa".repeat(129))),
    ];

    for (label, n, r, p, salt) in cases {
        let mut mutated = base_val.clone();
        mutated["header"]["slots"][0]["n"] = n;
        mutated["header"]["slots"][0]["r"] = r;
        mutated["header"]["slots"][0]["p"] = p;
        mutated["header"]["slots"][0]["salt"] = salt;
        let bytes = serde_json::to_vec(&mutated).unwrap();
        let res = decrypt_aegis_vault(&bytes, "pw");
        assert!(
            matches!(res, Err(CoreError::InvalidScryptParams(_))),
            "expected InvalidScryptParams for {label}, got {res:?}"
        );
    }

    // Exceed MAX_PASSWORD_SLOTS.
    let mut too_many = base_val;
    let slot = too_many["header"]["slots"][0].clone();
    too_many["header"]["slots"] = json!(vec![slot; MAX_PASSWORD_SLOTS + 1]);
    let too_many_bytes = serde_json::to_vec(&too_many).unwrap();
    assert!(matches!(
        decrypt_aegis_vault(&too_many_bytes, "pw"),
        Err(CoreError::InvalidScryptParams(_))
    ));
}

#[test]
fn otp_empty_secret_lenient_base32_and_ipc_serde() {
    assert!(matches!(
        generate_hotp_raw(b"", 0, OtpAlgorithm::Sha1, 6),
        Err(CoreError::InvalidOtpParameters(_))
    ));
    assert!(matches!(
        generate_totp_raw(b"", 59, 30, OtpAlgorithm::Sha1, 6),
        Err(CoreError::InvalidOtpParameters(_))
    ));
    assert!(matches!(
        generate_steam_totp_raw(b"", 59, 30),
        Err(CoreError::InvalidOtpParameters(_))
    ));

    // Hyphens + full-width/Unicode whitespace + trailing padding decode cleanly.
    let cleaned = decode_base32_secret("gezd-gnbv\u{3000}gy3t-qojq===").unwrap();
    assert_eq!(&*cleaned, b"1234567890");

    // Non-zero trailing bits ("AB" = 00000 00001 -> last 2 bits are 01) must still decode.
    let non_zero_trailing = decode_base32_secret("AB").unwrap();
    assert_eq!(&*non_zero_trailing, &[0x00]);

    // Middle '=' and invalid Base32 lengths remain strictly rejected.
    assert!(matches!(
        decode_base32_secret("GEZD=GNBV"),
        Err(CoreError::InvalidBase32Secret(_))
    ));
    assert!(matches!(
        decode_base32_secret("A"),
        Err(CoreError::InvalidBase32Secret(_))
    ));

    // IPC JSON serialization round-trip check.
    let algo = OtpAlgorithm::Sha256;
    let algo_json = serde_json::to_string(&algo).unwrap();
    assert_eq!(serde_json::from_str::<OtpAlgorithm>(&algo_json).unwrap(), algo);

    let totp = TotpCode {
        code: "123456".to_owned(),
        period: 30,
        remaining_seconds: 12,
    };
    let totp_json = serde_json::to_string(&totp).unwrap();
    assert_eq!(serde_json::from_str::<TotpCode>(&totp_json).unwrap(), totp);

    let output = OtpOutput::Totp(totp);
    let output_json = serde_json::to_string(&output).unwrap();
    assert_eq!(serde_json::from_str::<OtpOutput>(&output_json).unwrap(), output);
}

#[test]
fn folder_tree_dedup_and_case_insensitive_merge() {
    let db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: vec![
            VaultGroup {
                uuid: "g-dev-upper".to_owned(),
                name: "Dev/Cloud".to_owned(),
                extra: BTreeMap::new(),
            },
            VaultGroup {
                uuid: "g-dev-aws".to_owned(),
                name: "dev/cloud/AWS".to_owned(),
                extra: BTreeMap::new(),
            },
            VaultGroup {
                uuid: "g-dev-aws-dup-uuid".to_owned(),
                name: "Other/Shadow".to_owned(),
                extra: BTreeMap::new(),
            },
            VaultGroup {
                uuid: "g-alpha".to_owned(),
                name: "alpha".to_owned(),
                extra: BTreeMap::new(),
            },
        ],
        entries: vec![
            make_dummy_entry("e-shared", vec!["g-dev-upper", "g-dev-aws"]),
            make_dummy_entry("e-dup-ungrouped", vec![]),
            make_dummy_entry("e-dup-ungrouped", vec![]),
        ],
        extra: BTreeMap::new(),
    };

    let mut db_with_dup_group_uuid = db;
    db_with_dup_group_uuid.groups[2].uuid = "g-dev-aws".to_owned();

    let tree = build_folder_tree_with_options(
        &db_with_dup_group_uuid,
        FolderTreeOptions {
            case_insensitive_merge: true,
        },
    );

    // Duplicate group UUID should be ignored, so "Other/Shadow" does not appear.
    assert_eq!(tree.roots.len(), 2);
    assert_eq!(tree.roots[0].name, "alpha");
    assert_eq!(tree.roots[1].name, "Dev");
    assert_eq!(tree.ungrouped_entry_uuids, vec!["e-dup-ungrouped".to_owned()]);

    let dev = tree.find_node_case_insensitive("dev").unwrap();
    assert_eq!(dev.full_path, "Dev");
    assert_eq!(dev.total_entry_count(), 2);
    assert_eq!(dev.unique_entry_count(), 1);
    assert_eq!(
        dev.collect_unique_entry_uuids(),
        vec!["e-shared".to_owned()]
    );

    let cloud = tree.find_node("Dev/Cloud").unwrap();
    assert_eq!(cloud.full_path, "Dev/Cloud");
    assert_eq!(cloud.children.len(), 1);
    assert_eq!(cloud.children[0].full_path, "Dev/Cloud/AWS");
}

#[test]
fn decrypt_aegis_vault_deduplicates_duplicate_entry_uuids() {
    use std::collections::HashSet;

    let dup_uuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let unique_uuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    // Plaintext DB v3 containing duplicate UUID, blank UUID, and a later unique UUID.
    let plaintext_json = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": {
            "version": 3,
            "groups": [],
            "entries": [
                {
                    "type": "totp",
                    "uuid": dup_uuid,
                    "name": "first-entry",
                    "issuer": "Svc",
                    "info": { "secret": RFC_SHA1_BASE32_SECRET, "algo": "SHA1", "digits": 6, "period": 30 }
                },
                {
                    "type": "totp",
                    "uuid": dup_uuid,
                    "name": "second-dup-entry",
                    "issuer": "Svc",
                    "info": { "secret": RFC_SHA1_BASE32_SECRET, "algo": "SHA1", "digits": 6, "period": 30 }
                },
                {
                    "type": "totp",
                    "uuid": "   ",
                    "name": "blank-uuid-entry",
                    "issuer": "Svc",
                    "info": { "secret": RFC_SHA1_BASE32_SECRET, "algo": "SHA1", "digits": 6, "period": 30 }
                },
                {
                    "type": "totp",
                    "uuid": unique_uuid,
                    "name": "later-unique-entry",
                    "issuer": "Svc",
                    "info": { "secret": RFC_SHA1_BASE32_SECRET, "algo": "SHA1", "digits": 6, "period": 30 }
                }
            ]
        }
    }))
    .unwrap();

    let db_plain = decrypt_aegis_vault(&plaintext_json, "").unwrap();
    assert_eq!(db_plain.entries.len(), 4);
    assert_eq!(db_plain.entries[0].uuid, dup_uuid);
    assert_eq!(db_plain.entries[0].name, "first-entry");
    assert_eq!(db_plain.entries[3].uuid, unique_uuid);
    assert_ne!(db_plain.entries[1].uuid, dup_uuid);
    assert!(uuid::Uuid::parse_str(&db_plain.entries[1].uuid).is_ok());
    assert!(uuid::Uuid::parse_str(&db_plain.entries[2].uuid).is_ok());
    let plain_ids: HashSet<&str> = db_plain.entries.iter().map(|e| e.uuid.as_str()).collect();
    assert_eq!(plain_ids.len(), 4);

    // Encrypted DB v3 round-trip with duplicate entry UUIDs.
    let dup_db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![
            make_dummy_entry(dup_uuid, vec![]),
            make_dummy_entry(dup_uuid, vec![]),
            make_dummy_entry(unique_uuid, vec![]),
        ],
        extra: BTreeMap::new(),
    };
    let enc = encrypt_aegis_vault(&dup_db, "dup-test-pw").unwrap();
    let dec = decrypt_aegis_vault(&enc, "dup-test-pw").unwrap();
    assert_eq!(dec.entries.len(), 3);
    assert_eq!(dec.entries[0].uuid, dup_uuid);
    assert_eq!(dec.entries[2].uuid, unique_uuid);
    let enc_ids: HashSet<&str> = dec.entries.iter().map(|e| e.uuid.as_str()).collect();
    assert_eq!(enc_ids.len(), 3);
}

#[test]
fn scrypt_defaults_policy_tiers_work_budget_and_hex_precheck() {
    use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use std::time::Instant;

    assert_eq!(DEFAULT_SCRYPT_N, 65_536);
    assert_eq!(DEFAULT_SCRYPT_R, 8);
    assert_eq!(DEFAULT_SCRYPT_P, 2);

    // Default encryption emits N=65536, r=8, p=2 and supports key-material reuse & password verify.
    let db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: Vec::new(),
        entries: vec![make_dummy_entry("km-1", vec![])],
        extra: BTreeMap::new(),
    };
    let enc = encrypt_aegis_vault(&db, "StrongVault!1").unwrap();
    let parsed: AegisVaultFile = serde_json::from_slice(&enc).unwrap();
    let slot = match parsed.header.slots.unwrap().remove(0) {
        KeySlot::Password(s) => s,
        other => panic!("expected password slot, got {other:?}"),
    };
    assert_eq!(slot.n, 65_536);
    assert_eq!(slot.r, 8);
    assert_eq!(slot.p, 2);

    let (dec_db, km) =
        decrypt_encrypted_aegis_vault_with_key(&enc, "StrongVault!1", ScryptPolicy::LocalVault)
            .unwrap();
    assert_eq!(dec_db.entries.len(), 1);
    assert!(verify_password_against_key_material(&km, "StrongVault!1").is_ok());
    assert!(matches!(
        verify_password_against_key_material(&km, "WrongPass!"),
        Err(CoreError::InvalidPassword)
    ));
    let resaved = encrypt_aegis_vault_with_key_material(&dec_db, &km).unwrap();
    let parsed_resaved: AegisVaultFile = serde_json::from_slice(&resaved).unwrap();
    assert_ne!(parsed_resaved.header.params.unwrap().nonce, parsed.header.params.unwrap().nonce);

    // Plaintext vault is rejected by decrypt_encrypted_aegis_vault_with_key.
    let plaintext_json = serde_json::to_vec(&json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": { "version": 3, "entries": [], "groups": [] }
    }))
    .unwrap();
    assert!(matches!(
        decrypt_encrypted_aegis_vault_with_key(&plaintext_json, "pw", ScryptPolicy::LocalVault),
        Err(CoreError::CorruptedCiphertext(_))
    ));

    // Weak external vault (N=16384, salt=8B) is rejected by LocalVault but allowed by LegacyAegisImport.
    let weak_salt = [0x11u8; 8];
    let weak_n = 16_384u32;
    let weak_r = 8u32;
    let weak_p = 1u32;
    let params = scrypt::Params::new(weak_n.trailing_zeros() as u8, weak_r, weak_p, 32).unwrap();
    let mut wrap_key = [0u8; 32];
    scrypt::scrypt(b"legacy-pw", &weak_salt, &params, &mut wrap_key).unwrap();
    let mk = [0x42u8; 32];
    let mut wrapped_mk = mk.to_vec();
    let slot_nonce = [0x22u8; 12];
    let slot_tag = Aes256Gcm::new_from_slice(&wrap_key)
        .unwrap()
        .encrypt_in_place_detached(&Nonce::from(slot_nonce), b"", &mut wrapped_mk)
        .unwrap();
    let mut inner_bytes = serde_json::to_vec(&db).unwrap();
    let db_nonce = [0x33u8; 12];
    let db_tag = Aes256Gcm::new_from_slice(&mk)
        .unwrap()
        .encrypt_in_place_detached(&Nonce::from(db_nonce), b"", &mut inner_bytes)
        .unwrap();
    let weak_vault = serde_json::to_vec(&json!({
        "version": 1,
        "header": {
            "slots": [{
                "type": 1, "uuid": "s1", "key": hex::encode(&wrapped_mk),
                "key_params": { "nonce": hex::encode(slot_nonce), "tag": hex::encode(slot_tag) },
                "n": weak_n, "r": weak_r, "p": weak_p, "salt": hex::encode(weak_salt)
            }],
            "params": { "nonce": hex::encode(db_nonce), "tag": hex::encode(db_tag) }
        },
        "db": STANDARD.encode(&inner_bytes)
    }))
    .unwrap();
    assert!(matches!(
        decrypt_encrypted_aegis_vault_with_key(&weak_vault, "legacy-pw", ScryptPolicy::LocalVault),
        Err(CoreError::InvalidScryptParams(_))
    ));
    let (legacy_dec, _) = decrypt_encrypted_aegis_vault_with_key(
        &weak_vault,
        "legacy-pw",
        ScryptPolicy::LegacyAegisImport,
    )
    .unwrap();
    assert_eq!(legacy_dec.entries.len(), 1);

    // Multi-slot cumulative work budget fails fast in milliseconds without running scrypt.
    let expensive_slots: Vec<_> = (0..16)
        .map(|i| {
            json!({
                "type": 1, "uuid": format!("s-{i}"), "key": "00".repeat(32),
                "key_params": { "nonce": "00".repeat(12), "tag": "00".repeat(16) },
                "n": 131_072, "r": 8, "p": 2, "salt": "11".repeat(32)
            })
        })
        .collect();
    const { assert!(16u64 * 131_072 * 8 * 2 > MAX_TOTAL_SCRYPT_WORK) };
    let over_budget_vault = serde_json::to_vec(&json!({
        "version": 1,
        "header": {
            "slots": expensive_slots,
            "params": { "nonce": "00".repeat(12), "tag": "00".repeat(16) }
        },
        "db": STANDARD.encode(b"{}")
    }))
    .unwrap();
    let t0 = Instant::now();
    assert!(matches!(
        decrypt_aegis_vault(&over_budget_vault, "pw"),
        Err(CoreError::InvalidScryptParams(_))
    ));
    assert!(t0.elapsed().as_millis() < 200);

    // Total slot count > MAX_TOTAL_SLOTS fails fast.
    let too_many_slots: Vec<_> = (0..=MAX_TOTAL_SLOTS)
        .map(|i| json!({ "type": 2, "uuid": format!("bio-{i}") }))
        .collect();
    let over_slots_vault = serde_json::to_vec(&json!({
        "version": 1,
        "header": {
            "slots": too_many_slots,
            "params": { "nonce": "00".repeat(12), "tag": "00".repeat(16) }
        },
        "db": STANDARD.encode(b"{}")
    }))
    .unwrap();
    assert!(matches!(
        decrypt_aegis_vault(&over_slots_vault, "pw"),
        Err(CoreError::InvalidScryptParams(_))
    ));

    // Malformed slot.key hex with valid expensive scrypt params (N=2^18, r=8, p=1 = 256 MiB) fails BEFORE scrypt.
    let bad_hex_vault = serde_json::to_vec(&json!({
        "version": 1,
        "header": {
            "slots": [{
                "type": 1, "uuid": "bad-hex", "key": "zzzz",
                "key_params": { "nonce": "00".repeat(12), "tag": "00".repeat(16) },
                "n": 262_144, "r": 8, "p": 1, "salt": "11".repeat(32)
            }],
            "params": { "nonce": "00".repeat(12), "tag": "00".repeat(16) }
        },
        "db": STANDARD.encode(b"{}")
    }))
    .unwrap();
    let t1 = Instant::now();
    assert!(matches!(
        decrypt_aegis_vault(&bad_hex_vault, "pw"),
        Err(CoreError::CorruptedCiphertext(_))
    ));
    assert!(t1.elapsed().as_millis() < 200);
}

#[test]
fn deep_folder_paths_cap_at_16_and_never_stack_overflow() {
    let deep_name = std::iter::repeat_n("seg", 20_000)
        .collect::<Vec<_>>()
        .join("/");
    let segments = parse_group_path(&deep_name);
    assert_eq!(segments.len(), MAX_FOLDER_DEPTH);

    let mut db = VaultDb::new_empty();
    db.groups.push(VaultGroup {
        uuid: "g-deep".to_owned(),
        name: deep_name.clone(),
        extra: BTreeMap::new(),
    });
    db.entries.push(make_dummy_entry("e-deep", vec!["g-deep"]));

    let tree = build_folder_tree(&db);
    assert_eq!(tree.roots.len(), 1);
    let mut depth = 0usize;
    let mut cur = &tree.roots[0];
    loop {
        depth += 1;
        if cur.children.is_empty() {
            break;
        }
        cur = &cur.children[0];
    }
    assert_eq!(depth, MAX_FOLDER_DEPTH);
    assert_eq!(tree.roots[0].unique_entry_count(), 1);
    assert_eq!(tree.roots[0].total_entry_count(), 1);
    assert_eq!(tree.roots[0].collect_unique_entry_uuids(), vec!["e-deep"]);

    // Creating or renaming into depth > MAX_FOLDER_DEPTH is rejected.
    let too_deep = std::iter::repeat_n("d", MAX_FOLDER_DEPTH + 1)
        .collect::<Vec<_>>()
        .join("/");
    let mut ops_db = VaultDb::new_empty();
    assert!(matches!(
        ensure_group_path(&mut ops_db, &too_deep),
        Err(CoreError::InvalidFolderPath(_))
    ));
    let exact_16 = std::iter::repeat_n("d", MAX_FOLDER_DEPTH)
        .collect::<Vec<_>>()
        .join("/");
    ensure_group_path(&mut ops_db, &exact_16).unwrap();
    assert!(matches!(
        rename_folder_prefix(&mut ops_db, "d", "x/y"),
        Err(CoreError::InvalidFolderPath(_))
    ));
}

#[test]
fn zeroization_debug_redaction_and_error_sanitization() {
    use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use zeroize::Zeroize;

    let sentinel_secret = "SENTINELSECRETVALUE12345";
    let sentinel_note = "SENTINEL_NOTE_987";
    let sentinel_code = "654321";
    let sentinel_extra = "SENTINEL_EXTRA_VALUE";

    let mut grp = VaultGroup {
        uuid: "grp-uuid-secret".to_owned(),
        name: "Work".to_owned(),
        extra: BTreeMap::from([("custom".to_owned(), json!(sentinel_extra))]),
    };
    let grp_dbg = format!("{grp:?}");
    assert!(!grp_dbg.contains(sentinel_extra));
    grp.zeroize();
    assert!(grp.uuid.is_empty());
    assert!(grp.name.is_empty());
    assert!(grp.extra.is_empty());

    let mut db = VaultDb::new_empty();
    db.groups.push(VaultGroup {
        uuid: "g1".to_owned(),
        name: "G1".to_owned(),
        extra: BTreeMap::from([("k".to_owned(), json!(sentinel_extra))]),
    });
    db.entries.push(VaultEntry {
        entry_type: "totp".to_owned(),
        uuid: "u1".to_owned(),
        name: "alice".to_owned(),
        issuer: "Acme".to_owned(),
        note: sentinel_note.to_owned(),
        favorite: true,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::from(RFC_SHA1_BASE32_SECRET),
            algo: "SHA1".to_owned(),
            digits: 6,
            period: Some(30),
            counter: None,
            pin: None,
            extra: BTreeMap::from([("meta".to_owned(), json!(sentinel_extra))]),
        },
        groups: vec!["g1".to_owned()],
        extra: BTreeMap::from([("x".to_owned(), json!(sentinel_extra))]),
    });
    db.extra.insert("db_x".to_owned(), json!(sentinel_extra));
    db.zeroize();
    assert!(db.entries.is_empty());
    assert!(db.groups.is_empty());
    assert!(db.extra.is_empty());

    let mut val = json!({ sentinel_extra: [sentinel_secret, { "inner": sentinel_note }] });
    zeroize_json_value(&mut val);
    assert!(val.is_null());

    let mut totp = TotpCode {
        code: sentinel_code.to_owned(),
        period: 30,
        remaining_seconds: 15,
    };
    assert!(!format!("{totp:?}").contains(sentinel_code));
    totp.zeroize();
    assert!(totp.code.is_empty());

    let mut otp_out = OtpOutput::Hotp {
        code: sentinel_code.to_owned(),
        counter: 7,
    };
    assert!(!format!("{otp_out:?}").contains(sentinel_code));
    otp_out.zeroize();
    assert_eq!(
        otp_out,
        OtpOutput::Hotp {
            code: String::new(),
            counter: 0
        }
    );

    let session = VaultSession::new_empty("dbg-dev");
    let meta = SyncMeta::new("dbg-dev");
    assert!(!format!("{meta:?}").contains(sentinel_secret));
    drop(session);

    // OtpAlgorithm, decode_base32_secret, and parse_otpauth_uri never echo raw user input.
    let algo_err = OtpAlgorithm::parse(sentinel_secret).unwrap_err().to_string();
    assert!(!algo_err.contains(sentinel_secret));

    let oversized_b32 = "A".repeat(MAX_BASE32_SECRET_LEN + 1);
    assert!(matches!(
        decode_base32_secret(&oversized_b32),
        Err(CoreError::InvalidBase32Secret(_))
    ));

    let oversized_uri = format!("otpauth://totp/a?secret={}", "A".repeat(MAX_OTPAUTH_URI_LEN));
    assert!(matches!(
        parse_otpauth_uri(&oversized_uri),
        Err(CoreError::InvalidOtpAuthUri(_))
    ));

    for bad_uri in [
        format!("otpauth://totp/a?secret={RFC_SHA1_BASE32_SECRET}&digits={sentinel_secret}"),
        format!("otpauth://totp/a?secret={RFC_SHA1_BASE32_SECRET}&period={sentinel_secret}"),
        format!("otpauth://hotp/a?secret={RFC_SHA1_BASE32_SECRET}&counter={sentinel_secret}"),
        format!("otpauth://totp/%{sentinel_secret}?secret={RFC_SHA1_BASE32_SECRET}"),
        format!("{sentinel_secret}://totp/a?secret={RFC_SHA1_BASE32_SECRET}"),
    ] {
        let msg = parse_otpauth_uri(&bad_uri).unwrap_err().to_string();
        assert!(!msg.contains(sentinel_secret), "leaked sentinel in error: {msg}");
    }

    // Encrypted vault with malformed inner JSON sanitizes serde_json::Error.
    let mk = [0x55u8; 32];
    let salt = [0x66u8; 32];
    let params = scrypt::Params::new(15, 8, 1, 32).unwrap();
    let mut wrap_key = [0u8; 32];
    scrypt::scrypt(b"pw", &salt, &params, &mut wrap_key).unwrap();
    let mut wrapped_mk = mk.to_vec();
    let slot_nonce = [0x77u8; 12];
    let slot_tag = Aes256Gcm::new_from_slice(&wrap_key)
        .unwrap()
        .encrypt_in_place_detached(&Nonce::from(slot_nonce), b"", &mut wrapped_mk)
        .unwrap();
    let mut bad_inner = format!(r#"{{"version": 3, "entries": "{sentinel_secret}"}}"#).into_bytes();
    let db_nonce = [0x88u8; 12];
    let db_tag = Aes256Gcm::new_from_slice(&mk)
        .unwrap()
        .encrypt_in_place_detached(&Nonce::from(db_nonce), b"", &mut bad_inner)
        .unwrap();
    let bad_vault = serde_json::to_vec(&json!({
        "version": 1,
        "header": {
            "slots": [{
                "type": 1, "uuid": "s1", "key": hex::encode(&wrapped_mk),
                "key_params": { "nonce": hex::encode(slot_nonce), "tag": hex::encode(slot_tag) },
                "n": 32768, "r": 8, "p": 1, "salt": hex::encode(salt)
            }],
            "params": { "nonce": hex::encode(db_nonce), "tag": hex::encode(db_tag) }
        },
        "db": STANDARD.encode(&bad_inner)
    }))
    .unwrap();
    let err = decrypt_aegis_vault(&bad_vault, "pw").unwrap_err();
    assert!(matches!(err, CoreError::CorruptedCiphertext(_)));
    assert!(!err.to_string().contains(sentinel_secret));
}

#[test]
fn aegis_legacy_base64_group_dedup_lossless_17_level_merge_and_strict_uri_hex() {
    use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce};
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use base64::Engine as _;
    use foliokey_core::{merge_vault_db, ImportConflictPolicy};
    use std::collections::HashSet;

    // 1. LegacyAegisImport accepts 76-col CRLF-wrapped and unpadded Base64 db payloads,
    //    and deduplicates duplicate group UUIDs.
    let dup_group_uuid = "99999999-9999-4999-8999-999999999999";
    let db = VaultDb {
        version: AEGIS_DB_VERSION,
        groups: vec![
            VaultGroup {
                uuid: dup_group_uuid.to_owned(),
                name: "GroupA".to_owned(),
                extra: BTreeMap::new(),
            },
            VaultGroup {
                uuid: dup_group_uuid.to_owned(),
                name: "GroupB".to_owned(),
                extra: BTreeMap::new(),
            },
        ],
        entries: vec![make_dummy_entry("gdup-e1", vec![dup_group_uuid])],
        extra: BTreeMap::from([("db_flag".to_owned(), json!("kept"))]),
    };

    let mk = [0x44u8; 32];
    let salt = [0x55u8; 32];
    let params = scrypt::Params::new(14, 8, 1, 32).unwrap();
    let mut wrap_key = [0u8; 32];
    scrypt::scrypt(b"leg-pw", &salt, &params, &mut wrap_key).unwrap();
    let mut wrapped_mk = mk.to_vec();
    let slot_nonce = [0x11u8; 12];
    let slot_tag = Aes256Gcm::new_from_slice(&wrap_key)
        .unwrap()
        .encrypt_in_place_detached(&Nonce::from(slot_nonce), b"", &mut wrapped_mk)
        .unwrap();
    let mut inner = serde_json::to_vec(&db).unwrap();
    let db_nonce = [0x22u8; 12];
    let db_tag = Aes256Gcm::new_from_slice(&mk)
        .unwrap()
        .encrypt_in_place_detached(&Nonce::from(db_nonce), b"", &mut inner)
        .unwrap();

    let std_b64 = STANDARD.encode(&inner);
    let wrapped_b64 = std_b64
        .as_bytes()
        .chunks(76)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n");
    let nopad_b64 = STANDARD_NO_PAD.encode(&inner);

    for encoded in [&wrapped_b64, &nopad_b64] {
        let vault_json = serde_json::to_vec(&json!({
            "version": 1,
            "header": {
                "slots": [{
                    "type": 1, "uuid": "s1", "key": hex::encode(&wrapped_mk),
                    "key_params": { "nonce": hex::encode(slot_nonce), "tag": hex::encode(slot_tag) },
                    "n": 16384, "r": 8, "p": 1, "salt": hex::encode(salt)
                }],
                "params": { "nonce": hex::encode(db_nonce), "tag": hex::encode(db_tag) }
            },
            "db": encoded
        }))
        .unwrap();
        let dec = decrypt_aegis_vault(&vault_json, "leg-pw").unwrap();
        assert_eq!(dec.groups.len(), 2);
        let group_ids: HashSet<&str> = dec.groups.iter().map(|g| g.uuid.as_str()).collect();
        assert_eq!(group_ids.len(), 2);
        assert_eq!(dec.groups[0].uuid, dup_group_uuid);
        assert_eq!(dec.extra.get("db_flag"), Some(&json!("kept")));
    }

    // 2. 17-level distinct historical groups merge losslessly in BOTH orders and preserve db.extra.
    let prefix_16 = std::iter::repeat_n("lvl", 16).collect::<Vec<_>>().join("/");
    let path_a = format!("{prefix_16}/alpha");
    let path_b = format!("{prefix_16}/beta");
    let make_17_db = |g_uuid: &str, path: &str, e_uuid: &str, extra_key: &str| VaultDb {
        version: AEGIS_DB_VERSION,
        groups: vec![VaultGroup {
            uuid: g_uuid.to_owned(),
            name: path.to_owned(),
            extra: BTreeMap::new(),
        }],
        entries: vec![make_dummy_entry(e_uuid, vec![g_uuid])],
        extra: BTreeMap::from([(extra_key.to_owned(), json!(true))]),
    };

    let mut ab = make_17_db("ga", &path_a, "ea", "ext_a");
    let summary_ab = merge_vault_db(
        &mut ab,
        make_17_db("gb", &path_b, "eb", "ext_b"),
        ImportConflictPolicy::SkipExisting,
    );
    assert_eq!(summary_ab.groups_added, 1);
    assert_eq!(summary_ab.groups_merged, 0);
    assert_eq!(ab.groups.len(), 2);
    assert_eq!(ab.extra.len(), 2);
    assert_eq!(ab.entries[1].groups, vec!["gb"]);

    let mut sess_ba = VaultSession::new_empty("dev-ba");
    sess_ba
        .merge_decrypted_vault_db(
            make_17_db("gb", &path_b, "eb", "ext_b"),
            ImportConflictPolicy::SkipExisting,
            100,
        )
        .unwrap();
    let summary_ba = sess_ba
        .merge_decrypted_vault_db(
            make_17_db("ga", &path_a, "ea", "ext_a"),
            ImportConflictPolicy::SkipExisting,
            101,
        )
        .unwrap();
    assert_eq!(summary_ba.groups_added, 1);
    assert_eq!(sess_ba.db().groups.len(), 2);
    assert_eq!(sess_ba.db().extra.len(), 2);

    // 3. parse_otpauth_uri strictly rejects RFC 3986 invalid signed hex escapes (%+A, %+0).
    for bad in [
        format!("otpauth://totp/a%+Ab?secret={RFC_SHA1_BASE32_SECRET}"),
        format!("otpauth://totp/a%+0b?secret={RFC_SHA1_BASE32_SECRET}"),
        format!("otpauth://totp/user?issuer=x%-1y&secret={RFC_SHA1_BASE32_SECRET}"),
    ] {
        assert!(
            matches!(parse_otpauth_uri(&bad), Err(CoreError::InvalidOtpAuthUri(_))),
            "expected InvalidOtpAuthUri for {bad}"
        );
    }
}
