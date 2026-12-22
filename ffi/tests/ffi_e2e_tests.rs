use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use foliokey_core::{
    decode_handshake_header, encode_handshake_frame, read_frame_body_len, server_accept_signal,
    server_accept_sync, server_handle_pair_init, HandshakeErrorBody, OtpInfo, OtpSecret,
    PairInitMessage, PairingPayload, SyncAckPayload, SyncFrameType, SyncInitMessage,
    SyncSnapshotEnvelope, SyncTriggerPayload, VaultEntry, VaultSession,
    DEFAULT_MAX_CLOCK_SKEW_SECS, HANDSHAKE_HEADER_LEN, MAX_SIGNAL_FRAME_BYTES,
    MSG_HANDSHAKE_ERROR, MSG_PAIR_INIT, MSG_PAIR_RESPONSE, MSG_SIGNAL_ACCEPT, MSG_SIGNAL_INIT,
    MSG_SYNC_ACCEPT, MSG_SYNC_INIT, SYNC_KEY_LEN, SYNC_PROTOCOL_VERSION,
};
use foliokey_ffi::storage::backups_dir_path;
use foliokey_ffi::{
    pair_with_desktop, parse_otpauth_uri_preview, parse_pairing_uri, vault_exists,
    FfiDeleteFolderMode, FfiEntryInput, FfiError, FfiFolderOrderBucket, FfiOtpType, FfiSignalClient,
    FfiSignalEvent, FolioKeySession,
};
use serde::Serialize;
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("foliokey_ffi_{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn current_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn count_backup_files(dir: &Path) -> usize {
    let backups = backups_dir_path(dir);
    if !backups.is_dir() {
        return 0;
    }
    fs::read_dir(backups)
        .expect("read backups dir")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("backup_") && n.ends_with(".aegis.json"))
        })
        .count()
}

fn totp_input(name: &str, issuer: &str, secret: &str, groups: Vec<&str>) -> FfiEntryInput {
    FfiEntryInput {
        otp_type: FfiOtpType::Totp,
        name: name.to_owned(),
        issuer: issuer.to_owned(),
        secret: Some(secret.to_owned()),
        note: "initial note".to_owned(),
        favorite: false,
        groups: groups.into_iter().map(str::to_owned).collect(),
        digits: Some(6),
        period: Some(30),
        counter: None,
        algorithm: Some("SHA1".to_owned()),
    }
}

#[test]
fn session_full_lifecycle_and_lock_enforcement() {
    let temp = TempDirGuard::new("lifecycle");
    let data_dir = temp.path_str();
    let pass1 = "MasterPass!123";
    let pass2 = "UpdatedPass!456";

    assert!(!vault_exists(data_dir.clone()));
    assert!(matches!(
        FolioKeySession::open_vault(data_dir.clone(), pass1.to_owned(), "android-1".to_owned()),
        Err(FfiError::VaultNotFound)
    ));

    let session =
        FolioKeySession::create_new_vault(data_dir.clone(), pass1.to_owned(), "android-1".to_owned())
            .expect("create vault");
    assert!(vault_exists(data_dir.clone()));
    assert!(!session.is_locked());

    assert!(matches!(
        FolioKeySession::create_new_vault(
            data_dir.clone(),
            pass1.to_owned(),
            "android-1".to_owned(),
        ),
        Err(FfiError::InvalidInput { .. })
    ));

    let totp = session
        .add_entry(totp_input(
            "alice@cloud.example",
            "Cloud",
            "JBSWY3DPEHPK3PXP",
            vec!["工作/云服务", "开发/Git"],
        ))
        .expect("add totp");
    let hotp = session
        .add_entry(FfiEntryInput {
            otp_type: FfiOtpType::Hotp,
            name: "hardware-key".to_owned(),
            issuer: "Corp".to_owned(),
            secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned()),
            note: String::new(),
            favorite: false,
            groups: Vec::new(),
            digits: Some(6),
            period: None,
            counter: Some(5),
            algorithm: Some("SHA1".to_owned()),
        })
        .expect("add hotp");
    let steam = session
        .add_entry(FfiEntryInput {
            otp_type: FfiOtpType::Steam,
            name: "gamer".to_owned(),
            issuer: "Steam".to_owned(),
            secret: Some("JBSWY3DPEHPK3PXP".to_owned()),
            note: String::new(),
            favorite: false,
            groups: Vec::new(),
            digits: Some(5),
            period: Some(30),
            counter: None,
            algorithm: Some("SHA1".to_owned()),
        })
        .expect("add steam");

    let uri = "otpauth://totp/Acme%3AProd:bob%40acme.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%3AProd&digits=6&period=30";
    let preview = parse_otpauth_uri_preview(uri.to_owned()).expect("preview uri");
    assert_eq!(preview.otp_type, FfiOtpType::Totp);
    assert_eq!(preview.issuer, "Acme:Prod");
    assert_eq!(preview.name, "bob@acme.com");
    assert!(preview.secret.is_some());

    let from_uri = session
        .add_entry_from_otpauth_uri(uri.to_owned(), vec!["开发/Git".to_owned()])
        .expect("add from uri");
    assert_eq!(from_uri.issuer, "Acme:Prod");

    let entries = session.list_entries().expect("list entries");
    assert_eq!(entries.len(), 4);

    let ts = 1_700_000_005u64;
    let otps = session.get_all_otps(ts).expect("get all otps");
    assert_eq!(otps.len(), 4);

    let totp_snap = session
        .get_entry_otp(totp.uuid.clone(), ts)
        .expect("totp snap");
    assert!(totp_snap.code.is_some());
    assert!(totp_snap.next_code.is_some());
    assert_eq!(totp_snap.period, 30);
    let totp_next = session
        .get_entry_otp(totp.uuid.clone(), ts + 30)
        .expect("totp next snap");
    assert_eq!(totp_snap.next_code, totp_next.code);

    let steam_snap = session
        .get_entry_otp(steam.uuid.clone(), ts)
        .expect("steam snap");
    assert_eq!(steam_snap.digits, 5);
    assert!(steam_snap.code.as_ref().is_some_and(|c| c.len() == 5));
    assert!(steam_snap.next_code.is_some());
    let steam_next = session
        .get_entry_otp(steam.uuid.clone(), ts + 30)
        .expect("steam next snap");
    assert_eq!(steam_snap.next_code, steam_next.code);

    let hotp_snap = session
        .get_entry_otp(hotp.uuid.clone(), ts)
        .expect("hotp snap");
    assert!(hotp_snap.code.is_some());
    assert_eq!(hotp_snap.next_code, None);
    let next_counter = session
        .increment_hotp(hotp.uuid.clone())
        .expect("increment hotp");
    assert_eq!(next_counter, 6);
    let hotp_after = session
        .get_entry_otp(hotp.uuid.clone(), ts)
        .expect("hotp after");
    assert_ne!(hotp_snap.code, hotp_after.code);

    // Edit entry omitting `secret` preserves existing secret and code.
    let updated_totp = session
        .update_entry(
            totp.uuid.clone(),
            FfiEntryInput {
                otp_type: FfiOtpType::Totp,
                name: "alice-renamed@cloud.example".to_owned(),
                issuer: "Cloud".to_owned(),
                secret: None,
                note: "edited note".to_owned(),
                favorite: false,
                groups: totp.groups.clone(),
                digits: Some(6),
                period: Some(30),
                counter: None,
                algorithm: Some("SHA1".to_owned()),
            },
        )
        .expect("update without secret");
    assert_eq!(updated_totp.name, "alice-renamed@cloud.example");
    let totp_after_update = session
        .get_entry_otp(totp.uuid.clone(), ts)
        .expect("totp after update");
    assert_eq!(totp_after_update.code, totp_snap.code);

    let fav = session
        .toggle_favorite(totp.uuid.clone())
        .expect("toggle favorite");
    assert!(fav);

    // Add unrelated sibling prefix to verify segment-boundary rename isolation.
    let sibling = session
        .add_entry(totp_input(
            "dev-sibling",
            "Sibling",
            "JBSWY3DPEHPK3PXP",
            vec!["开发者"],
        ))
        .expect("add sibling");

    let tree = session.get_folder_tree().expect("folder tree");
    assert_eq!(tree.total_entries, 5);
    assert_eq!(tree.favorite_count, 1);
    assert_eq!(tree.unfiled_count, 2);

    let renamed = session
        .rename_folder("开发".to_owned(), "工程".to_owned())
        .expect("rename folder");
    assert_eq!(renamed, 1);
    let after_rename = session.list_entries().expect("entries after rename");
    let sibling_entry = after_rename
        .iter()
        .find(|e| e.uuid == sibling.uuid)
        .expect("sibling present");
    assert_eq!(sibling_entry.groups, vec!["开发者".to_owned()]);
    let uri_entry = after_rename
        .iter()
        .find(|e| e.uuid == from_uri.uuid)
        .expect("uri entry present");
    assert_eq!(uri_entry.groups, vec!["工程/Git".to_owned()]);

    // Delete folder with MoveToUnfiled preserves entries.
    let count_before_unfile = session.list_entries().expect("list").len();
    session
        .delete_folder("工作".to_owned(), FfiDeleteFolderMode::MoveToUnfiled)
        .expect("delete folder unfiled");
    assert_eq!(session.list_entries().expect("list").len(), count_before_unfile);

    // Delete folder with DeleteEntries removes entries inside it.
    session
        .delete_folder("开发者".to_owned(), FfiDeleteFolderMode::DeleteEntries)
        .expect("delete folder and entries");
    let remaining_after_delete = session.list_entries().expect("list");
    assert!(remaining_after_delete.iter().all(|e| e.uuid != sibling.uuid));

    // Export QR matrix.
    let qr = session
        .export_entry_qr_matrix(totp.uuid.clone())
        .expect("export qr");
    assert!(qr.width > 0);
    assert_eq!(qr.modules.len(), (qr.width as usize) * (qr.width as usize));
    assert!(qr.modules.iter().all(|&m| m == 0 || m == 1));

    // Export encrypted Aegis JSON and import into a second vault.
    let exported = session
        .export_aegis_encrypted_json("BackupPass!999".to_owned())
        .expect("export aegis");
    let temp2 = TempDirGuard::new("import_target");
    let session2 = FolioKeySession::create_new_vault(
        temp2.path_str(),
        "SecondPass!123".to_owned(),
        "android-2".to_owned(),
    )
    .expect("create target vault");
    let imp1 = session2
        .import_aegis_json(exported.clone(), Some("BackupPass!999".to_owned()), false)
        .expect("import first time");
    assert_eq!(imp1.imported, remaining_after_delete.len() as u32);
    let imp2 = session2
        .import_aegis_json(exported.clone(), Some("BackupPass!999".to_owned()), false)
        .expect("import skip existing");
    assert_eq!(imp2.imported, 0);
    assert_eq!(imp2.skipped, remaining_after_delete.len() as u32);
    let imp3 = session2
        .import_aegis_json(exported, Some("BackupPass!999".to_owned()), true)
        .expect("import overwrite existing");
    assert_eq!(imp3.updated, remaining_after_delete.len() as u32);

    // Trigger enough writes to test 15-file backup cap.
    for idx in 0..18u32 {
        let _ = session
            .add_entry(totp_input(
                &format!("extra-{idx}"),
                "Issuer",
                "JBSWY3DPEHPK3PXP",
                Vec::new(),
            ))
            .expect("add extra entry");
    }
    assert!(count_backup_files(&temp.path) <= 15);

    // Password change verification.
    assert!(matches!(
        session.change_password("WrongPass".to_owned(), pass2.to_owned()),
        Err(FfiError::InvalidPassword)
    ));
    session
        .change_password(pass1.to_owned(), pass2.to_owned())
        .expect("change password");
    let count_before_reopen = session.list_entries().expect("count").len();

    // Lock enforcement.
    session.lock();
    assert!(session.is_locked());
    assert!(matches!(session.list_entries(), Err(FfiError::VaultLocked)));
    assert!(matches!(session.get_all_otps(ts), Err(FfiError::VaultLocked)));
    assert!(matches!(
        session.get_entry_otp(totp.uuid.clone(), ts),
        Err(FfiError::VaultLocked)
    ));
    assert!(matches!(session.get_folder_tree(), Err(FfiError::VaultLocked)));
    assert!(matches!(
        session.add_entry(totp_input("x", "y", "JBSWY3DPEHPK3PXP", Vec::new())),
        Err(FfiError::VaultLocked)
    ));
    assert!(matches!(
        session.delete_entry(totp.uuid.clone()),
        Err(FfiError::VaultLocked)
    ));
    assert!(matches!(
        session.change_password(pass2.to_owned(), "Another!123".to_owned()),
        Err(FfiError::VaultLocked)
    ));
    assert!(matches!(
        session.export_aegis_encrypted_json("Other!123".to_owned()),
        Err(FfiError::VaultLocked)
    ));

    // Old password rejected, new password succeeds on reopen.
    assert!(matches!(
        FolioKeySession::open_vault(data_dir.clone(), pass1.to_owned(), "android-1".to_owned()),
        Err(FfiError::InvalidPassword)
    ));
    let reopened =
        FolioKeySession::open_vault(data_dir, pass2.to_owned(), "android-1".to_owned())
            .expect("reopen with new password");
    assert_eq!(reopened.list_entries().expect("reopened list").len(), count_before_reopen);
}

fn core_totp_entry(uuid: &str, name: &str, issuer: &str, favorite: bool, groups: Vec<String>) -> VaultEntry {
    VaultEntry {
        entry_type: "totp".to_owned(),
        uuid: uuid.to_owned(),
        name: name.to_owned(),
        issuer: issuer.to_owned(),
        note: "desktop secret note".to_owned(),
        favorite,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::new("JBSWY3DPEHPK3PXP"),
            algo: "SHA1".to_owned(),
            digits: 6,
            period: Some(30),
            counter: None,
            pin: None,
            extra: BTreeMap::new(),
        },
        groups,
        extra: BTreeMap::new(),
    }
}

fn core_steam_entry(uuid: &str, name: &str) -> VaultEntry {
    VaultEntry {
        entry_type: "steam".to_owned(),
        uuid: uuid.to_owned(),
        name: name.to_owned(),
        issuer: "Steam".to_owned(),
        note: String::new(),
        favorite: false,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::new("JBSWY3DPEHPK3PXP"),
            algo: "SHA1".to_owned(),
            digits: 5,
            period: Some(30),
            counter: None,
            pin: None,
            extra: BTreeMap::new(),
        },
        groups: Vec::new(),
        extra: BTreeMap::new(),
    }
}

struct MockServerState {
    session: Option<VaultSession>,
    server_device_id: String,
    server_device_name: String,
    pair_token: [u8; SYNC_KEY_LEN],
    pair_expires_at: u64,
    peers: BTreeMap<String, [u8; SYNC_KEY_LEN]>,
}

fn write_server_handshake<T: Serialize>(stream: &mut TcpStream, kind: u8, payload: &T) {
    let frame = encode_handshake_frame(kind, payload).expect("encode handshake");
    stream.write_all(&frame).expect("write handshake");
    stream.flush().expect("flush handshake");
}

fn send_server_error(stream: &mut TcpStream, code: &str, message: &str) {
    write_server_handshake(
        stream,
        MSG_HANDSHAKE_ERROR,
        &HandshakeErrorBody {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    );
}

fn handle_mock_server_once(listener: &TcpListener, state: &Arc<Mutex<MockServerState>>, now: u64) {
    let (mut stream, _) = listener.accept().expect("accept tcp");
    let mut header = [0u8; HANDSHAKE_HEADER_LEN];
    stream.read_exact(&mut header).expect("read header");
    let (kind, len) = decode_handshake_header(header).expect("decode header");
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).expect("read body");

    match kind {
        MSG_PAIR_INIT => {
            let init: PairInitMessage = serde_json::from_slice(&body).expect("parse pair init");
            let mut st = state.lock().expect("lock state");
            match server_handle_pair_init(
                &init,
                &st.pair_token,
                st.pair_expires_at,
                &st.server_device_id,
                &st.server_device_name,
                now,
            ) {
                Ok((resp, cred)) => {
                    st.peers
                        .insert(cred.peer_device_id.clone(), *cred.link_key);
                    write_server_handshake(&mut stream, MSG_PAIR_RESPONSE, &resp);
                }
                Err(err) => {
                    send_server_error(&mut stream, "AUTH_FAILED", &err.to_string());
                }
            }
        }
        MSG_SYNC_INIT => {
            let init: SyncInitMessage = serde_json::from_slice(&body).expect("parse sync init");
            let mut st = state.lock().expect("lock state");
            if st.session.is_none() {
                send_server_error(&mut stream, "VAULT_LOCKED", "desktop vault is locked");
                return;
            }
            let Some(&link_key) = st.peers.get(&init.client_device_id) else {
                send_server_error(&mut stream, "UNKNOWN_PEER", "unknown peer");
                return;
            };
            let accept_res = server_accept_sync(
                &init,
                &link_key,
                &st.server_device_id,
                now,
                DEFAULT_MAX_CLOCK_SKEW_SECS,
            );
            let (accept, mut cipher) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    send_server_error(&mut stream, "AUTH_FAILED", &err.to_string());
                    return;
                }
            };
            write_server_handshake(&mut stream, MSG_SYNC_ACCEPT, &accept);

            let mut len_prefix = [0u8; 4];
            stream.read_exact(&mut len_prefix).expect("read enc len");
            let body_len = read_frame_body_len(len_prefix).expect("parse enc len");
            let mut frame_body = vec![0u8; body_len];
            stream.read_exact(&mut frame_body).expect("read enc body");
            let (frame_type, plain) = cipher.open_frame(&frame_body).expect("open client frame");
            assert_eq!(frame_type, SyncFrameType::SnapshotEnvelope);

            let remote_env =
                SyncSnapshotEnvelope::decode_and_validate(&plain).expect("decode client env");
            let server_id = st.server_device_id.clone();
            let sess = st.session.as_mut().expect("unlocked session");
            let _report = sess.apply_remote_sync(remote_env.db(), remote_env.meta(), now);
            let converged = sess
                .export_sync_envelope(&server_id, now)
                .expect("export converged");
            let encoded = converged.encode_zeroizing().expect("encode converged");
            let reply_frame = cipher
                .seal_frame(SyncFrameType::SnapshotEnvelope, &encoded)
                .expect("seal reply");
            stream.write_all(&reply_frame).expect("write reply");
            stream.flush().expect("flush reply");

            let mut ack_len_prefix = [0u8; 4];
            stream
                .read_exact(&mut ack_len_prefix)
                .expect("read ack len");
            let ack_len = read_frame_body_len(ack_len_prefix).expect("parse ack len");
            let mut ack_body = vec![0u8; ack_len];
            stream.read_exact(&mut ack_body).expect("read ack body");
            let (ack_type, ack_plain) = cipher.open_frame(&ack_body).expect("open ack");
            assert_eq!(ack_type, SyncFrameType::SyncAck);
            let ack: SyncAckPayload = serde_json::from_slice(&ack_plain).expect("parse ack");
            assert!(ack.ok);
        }
        other => panic!("unexpected handshake frame kind: 0x{other:02x}"),
    }
}

#[test]
fn lan_sync_e2e_tcp_loopback() {
    let base_now = current_unix();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();

    let mut pc_session = VaultSession::new_empty("pc-1");
    let g_uuid = pc_session
        .ensure_group_path("工作/云服务", base_now)
        .expect("pc ensure group");
    let _ = pc_session
        .upsert_entry(
            core_totp_entry(
                "entry-1",
                "alice@pc.com",
                "CloudPC",
                true,
                vec![g_uuid.clone()],
            ),
            base_now,
        )
        .expect("pc upsert 1");
    let _ = pc_session
        .upsert_entry(core_totp_entry("entry-2", "delete-me", "Temp", false, Vec::new()), base_now)
        .expect("pc upsert 2");
    let _ = pc_session
        .upsert_entry(core_steam_entry("entry-3", "gamer-pc"), base_now)
        .expect("pc upsert 3");

    let pair_token = [0x42u8; SYNC_KEY_LEN];
    let pair_expires_at = base_now + 300;
    let pairing_payload = PairingPayload {
        protocol_version: SYNC_PROTOCOL_VERSION,
        device_id: "pc-1".to_owned(),
        device_name: "Desktop Host".to_owned(),
        hosts: vec!["127.0.0.1".to_owned()],
        port,
        pair_token_b64: STANDARD.encode(pair_token),
        expires_at_unix: pair_expires_at,
    };
    let uri = pairing_payload.to_uri().expect("build pairing uri");

    let info = parse_pairing_uri((*uri).clone(), base_now).expect("parse pairing uri");
    assert_eq!(info.server_device_id, "pc-1");
    assert_eq!(info.port, port);
    assert!(matches!(
        parse_pairing_uri((*uri).clone(), pair_expires_at),
        Err(FfiError::PairingExpired)
    ));

    let server_state = Arc::new(Mutex::new(MockServerState {
        session: Some(pc_session),
        server_device_id: "pc-1".to_owned(),
        server_device_name: "Desktop Host".to_owned(),
        pair_token,
        pair_expires_at,
        peers: BTreeMap::new(),
    }));

    // Scenario A: Pairing + empty phone clone.
    let st_pair = Arc::clone(&server_state);
    let listener_pair = listener.try_clone().expect("clone listener");
    let pair_handle = thread::spawn(move || {
        handle_mock_server_once(&listener_pair, &st_pair, base_now);
    });
    let paired = pair_with_desktop(
        (*uri).clone(),
        "phone-1".to_owned(),
        "Pixel Phone".to_owned(),
        base_now,
    )
    .expect("pair with desktop");
    pair_handle.join().expect("pair server join");
    assert_eq!(paired.peer_device_id, "pc-1");
    assert_eq!(paired.link_key.len(), SYNC_KEY_LEN);

    let phone_temp = TempDirGuard::new("phone_sync");
    let phone_session = FolioKeySession::create_new_vault(
        phone_temp.path_str(),
        "PhonePass!123".to_owned(),
        "phone-1".to_owned(),
    )
    .expect("create phone vault");

    let st_sync1 = Arc::clone(&server_state);
    let listener_sync1 = listener.try_clone().expect("clone listener");
    let sync1_time = base_now + 2;
    let sync1_handle = thread::spawn(move || {
        handle_mock_server_once(&listener_sync1, &st_sync1, sync1_time);
    });
    let report_a = phone_session
        .sync_with_desktop(
            vec!["127.0.0.1".to_owned()],
            port,
            "phone-1".to_owned(),
            "pc-1".to_owned(),
            paired.link_key.clone(),
            sync1_time,
        )
        .expect("scenario A sync");
    sync1_handle.join().expect("sync1 join");
    assert!(report_a.local_changed);
    assert_eq!(report_a.entries_added, 3);
    let phone_entries_a = phone_session.list_entries().expect("phone list A");
    assert_eq!(phone_entries_a.len(), 3);
    assert_eq!(phone_session.get_folder_tree().expect("phone tree A").roots.len(), 1);

    // Verify reopened phone session persists cloned data & vclock.
    phone_session.lock();
    let phone_reopened = FolioKeySession::open_vault(
        phone_temp.path_str(),
        "PhonePass!123".to_owned(),
        "phone-1".to_owned(),
    )
    .expect("reopen phone after A");
    assert_eq!(phone_reopened.list_entries().expect("reopened A").len(), 3);

    // Scenario B: Offline concurrent edits + deletion convergence + multi-host fallback (`::1` -> `127.0.0.1`).
    let edit_time = base_now + 10;
    {
        let mut st = server_state.lock().expect("lock pc");
        let pc = st.session.as_mut().expect("pc unlocked");
        let mut modified = pc.get_entry_detail("entry-1").expect("get entry-1");
        modified.name = "alice-updated@pc.com".to_owned();
        let _ = pc.upsert_entry(modified, edit_time).expect("pc update entry-1");
        let _ = pc
            .upsert_entry(
                core_totp_entry("pc-only", "pc@extra.com", "PcExtra", false, Vec::new()),
                edit_time,
            )
            .expect("pc add pc-only");
    }

    let _ = phone_reopened
        .add_entry(totp_input(
            "phone@extra.com",
            "PhoneExtra",
            "JBSWY3DPEHPK3PXP",
            vec!["移动端"],
        ))
        .expect("phone add mobile-only");
    phone_reopened
        .delete_entry("entry-2".to_owned())
        .expect("phone delete entry-2");

    let sync2_time = current_unix();
    let st_sync2 = Arc::clone(&server_state);
    let listener_sync2 = listener.try_clone().expect("clone listener");
    let sync2_handle = thread::spawn(move || {
        handle_mock_server_once(&listener_sync2, &st_sync2, sync2_time);
    });
    let report_b = phone_reopened
        .sync_with_desktop(
            vec!["::1".to_owned(), "127.0.0.1".to_owned()],
            port,
            "phone-1".to_owned(),
            "pc-1".to_owned(),
            paired.link_key.clone(),
            sync2_time,
        )
        .expect("scenario B sync with multi-host fallback");
    sync2_handle.join().expect("sync2 join");
    assert!(report_b.local_changed);

    let phone_final = phone_reopened.list_entries().expect("phone final");
    let (pc_final_count, pc_has_deleted, pc_has_phone_entry, pc_entry1_name) = {
        let st = server_state.lock().expect("lock pc check");
        let pc = st.session.as_ref().expect("pc unlocked");
        (
            pc.db().entries.len(),
            pc.db().entries.iter().any(|e| e.uuid == "entry-2"),
            pc.db().entries.iter().any(|e| e.name == "phone@extra.com"),
            pc.get_entry_detail("entry-1").expect("pc entry-1").name.clone(),
        )
    };
    assert_eq!(phone_final.len(), 4);
    assert_eq!(pc_final_count, 4);
    assert!(!pc_has_deleted);
    assert!(phone_final.iter().all(|e| e.uuid != "entry-2"));
    assert!(pc_has_phone_entry);
    assert!(phone_final.iter().any(|e| e.uuid == "pc-only"));
    assert_eq!(pc_entry1_name, "alice-updated@pc.com");
    assert_eq!(
        phone_final
            .iter()
            .find(|e| e.uuid == "entry-1")
            .expect("phone entry-1")
            .name,
        "alice-updated@pc.com"
    );

    // Scenario C1: Wrong link_key -> SyncAuthFailed.
    let st_bad_auth = Arc::clone(&server_state);
    let listener_bad_auth = listener.try_clone().expect("clone listener");
    let bad_auth_handle = thread::spawn(move || {
        handle_mock_server_once(&listener_bad_auth, &st_bad_auth, sync2_time);
    });
    let bad_auth_res = phone_reopened.sync_with_desktop(
        vec!["127.0.0.1".to_owned()],
        port,
        "phone-1".to_owned(),
        "pc-1".to_owned(),
        vec![0x99u8; SYNC_KEY_LEN],
        sync2_time,
    );
    bad_auth_handle.join().expect("bad auth server join");
    assert!(matches!(bad_auth_res, Err(FfiError::SyncAuthFailed)));

    // Scenario C2: Remote VAULT_LOCKED -> RemoteVaultLocked.
    let saved_pc_session = server_state.lock().expect("lock").session.take();
    assert!(saved_pc_session.is_some());
    let st_locked = Arc::clone(&server_state);
    let listener_locked = listener.try_clone().expect("clone listener");
    let locked_handle = thread::spawn(move || {
        handle_mock_server_once(&listener_locked, &st_locked, sync2_time);
    });
    let locked_res = phone_reopened.sync_with_desktop(
        vec!["127.0.0.1".to_owned()],
        port,
        "phone-1".to_owned(),
        "pc-1".to_owned(),
        paired.link_key,
        sync2_time,
    );
    locked_handle.join().expect("locked server join");
    assert!(matches!(locked_res, Err(FfiError::RemoteVaultLocked)));
}

#[test]
fn ordering_sidecar_only_persistence_and_sync_convergence() {
    let base_now = current_unix();
    let phone_temp = TempDirGuard::new("order_phone");
    let phone_dir = phone_temp.path_str();
    let phone_pass = "OrderPhone!123";

    let phone = FolioKeySession::create_new_vault(
        phone_dir.clone(),
        phone_pass.to_owned(),
        "phone-order".to_owned(),
    )
    .expect("create vault");

    let e1 = phone
        .add_entry(totp_input("u1", "I1", "JBSWY3DPEHPK3PXP", vec!["工作/云服务"]))
        .expect("add e1");
    let e2 = phone
        .add_entry(totp_input("u2", "I2", "JBSWY3DPEHPK3PXP", vec!["开发"]))
        .expect("add e2");

    let backups_before = count_backup_files(&phone_temp.path);

    // Ordering updates persist ONLY to sync_meta.enc — zero vault backup rotation!
    phone
        .set_entry_order(vec![e2.uuid.clone(), e1.uuid.clone()], base_now + 10)
        .expect("set entry order");
    phone
        .set_folder_order(String::new(), vec!["开发".to_owned(), "工作".to_owned()], base_now + 10)
        .expect("set folder order");
    assert_eq!(count_backup_files(&phone_temp.path), backups_before);
    assert_eq!(
        phone.get_entry_order().expect("get order"),
        vec![e2.uuid.clone(), e1.uuid.clone()]
    );
    assert_eq!(
        phone.get_folder_orders().expect("get folder orders"),
        vec![FfiFolderOrderBucket {
            parent_path: String::new(),
            items: vec!["开发".to_owned(), "工作".to_owned()],
        }]
    );

    // Reopen verifies sidecar persistence.
    phone.lock();
    let reopened = FolioKeySession::open_vault(
        phone_dir,
        phone_pass.to_owned(),
        "phone-order".to_owned(),
    )
    .expect("reopen vault");
    assert_eq!(
        reopened.get_entry_order().expect("reopened order"),
        vec![e2.uuid.clone(), e1.uuid.clone()]
    );

    // Order-only sync from mock desktop with higher timestamp sets local_changed == true.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let pc_session = VaultSession::new_empty("pc-order");
    let link_key = [0x55u8; SYNC_KEY_LEN];

    // Sync initial baseline from reopened -> pc_session first, then change order on PC.
    let mut peers = BTreeMap::new();
    peers.insert("phone-order".to_owned(), link_key);
    let server_state = Arc::new(Mutex::new(MockServerState {
        session: Some(pc_session),
        server_device_id: "pc-order".to_owned(),
        server_device_name: "PC Order".to_owned(),
        pair_token: [0x11u8; SYNC_KEY_LEN],
        pair_expires_at: base_now + 300,
        peers,
    }));

    let st1 = Arc::clone(&server_state);
    let l1 = listener.try_clone().expect("clone");
    let h1 = thread::spawn(move || handle_mock_server_once(&l1, &st1, base_now + 20));
    reopened
        .sync_with_desktop(
            vec!["127.0.0.1".to_owned()],
            port,
            "phone-order".to_owned(),
            "pc-order".to_owned(),
            link_key.to_vec(),
            base_now + 20,
        )
        .expect("baseline sync");
    h1.join().expect("join1");

    {
        let mut st = server_state.lock().expect("lock pc");
        let pc = st.session.as_mut().expect("pc unlocked");
        assert!(pc.set_entry_order(vec![e1.uuid.clone(), e2.uuid.clone()], base_now + 50));
    }

    let st2 = Arc::clone(&server_state);
    let l2 = listener.try_clone().expect("clone");
    let h2 = thread::spawn(move || handle_mock_server_once(&l2, &st2, base_now + 60));
    let report = reopened
        .sync_with_desktop(
            vec!["127.0.0.1".to_owned()],
            port,
            "phone-order".to_owned(),
            "pc-order".to_owned(),
            link_key.to_vec(),
            base_now + 60,
        )
        .expect("order-only sync");
    h2.join().expect("join2");

    assert!(report.local_changed);
    assert_eq!(report.entries_added, 0);
    assert_eq!(report.entries_updated, 0);
    assert_eq!(
        reopened.get_entry_order().expect("synced order"),
        vec![e1.uuid, e2.uuid]
    );
}

#[test]
fn signal_client_e2e_trigger_heartbeat_and_fast_disconnect() {
    let base_now = current_unix();
    let link_key = [0x3Cu8; SYNC_KEY_LEN];
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind signal loopback");
    let port = listener.local_addr().expect("addr").port();

    // 1. SyncTrigger -> Heartbeat Ping/Pong -> Bye sequence.
    let l1 = listener.try_clone().expect("clone");
    let srv1 = thread::spawn(move || {
        let (mut stream, _) = l1.accept().expect("accept");
        let mut header = [0u8; HANDSHAKE_HEADER_LEN];
        stream.read_exact(&mut header).expect("read header");
        let (kind, len) = decode_handshake_header(header).expect("decode header");
        assert_eq!(kind, MSG_SIGNAL_INIT);
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).expect("read body");
        let init: SyncInitMessage = serde_json::from_slice(&body).expect("parse init");

        let (accept, mut cipher) = server_accept_signal(
            &init,
            &link_key,
            "pc-sig",
            base_now,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )
        .expect("accept signal");
        write_server_handshake(&mut stream, MSG_SIGNAL_ACCEPT, &accept);

        let trigger = SyncTriggerPayload {
            trigger_id: "trig-99".to_owned(),
            reason: "vault_changed".to_owned(),
            triggered_at_unix: base_now + 1,
        };
        let trig_frame = cipher
            .seal_frame(
                SyncFrameType::SyncTrigger,
                &serde_json::to_vec(&trigger).expect("json"),
            )
            .expect("seal trigger");
        stream.write_all(&trig_frame).expect("write trigger");
        stream.flush().expect("flush");

        // Wait for client's Ping frame and respond with Pong.
        let mut len_prefix = [0u8; 4];
        stream.read_exact(&mut len_prefix).expect("read ping len");
        let body_len = read_frame_body_len(len_prefix).expect("ping len");
        let mut ping_body = vec![0u8; body_len];
        stream.read_exact(&mut ping_body).expect("read ping body");
        let (ft, _) = cipher.open_frame(&ping_body).expect("open ping");
        assert_eq!(ft, SyncFrameType::Ping);

        let pong_frame = cipher.seal_frame(SyncFrameType::Pong, &[]).expect("seal pong");
        stream.write_all(&pong_frame).expect("write pong");
        stream.flush().expect("flush pong");

        // Finally send Bye frame.
        let bye_frame = cipher.seal_frame(SyncFrameType::Bye, &[]).expect("seal bye");
        stream.write_all(&bye_frame).expect("write bye");
        stream.flush().expect("flush bye");
    });

    let mut key_buf = link_key.to_vec();
    let client = FfiSignalClient::connect(
        vec!["127.0.0.1".to_owned()],
        port,
        "phone-sig".to_owned(),
        "pc-sig".to_owned(),
        key_buf.clone(),
        base_now,
    )
    .expect("connect signal");
    key_buf.clear();

    assert_eq!(
        client.next_event(80).expect("event 1"),
        FfiSignalEvent::SyncTrigger {
            trigger_id: "trig-99".to_owned(),
            reason: "vault_changed".to_owned(),
            triggered_at_unix: base_now + 1,
        }
    );
    assert_eq!(client.next_event(80).expect("event 2"), FfiSignalEvent::HeartbeatAck);
    assert_eq!(client.next_event(80).expect("event 3"), FfiSignalEvent::Closed);
    srv1.join().expect("srv1 join");

    // 2. Blocking next_event wakes cleanly and quickly on disconnect(), while server receives Bye.
    let l2 = listener;
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let srv2 = thread::spawn(move || {
        let (mut stream, _) = l2.accept().expect("accept2");
        let mut header = [0u8; HANDSHAKE_HEADER_LEN];
        stream.read_exact(&mut header).expect("read header2");
        let (kind, len) = decode_handshake_header(header).expect("decode header2");
        assert_eq!(kind, MSG_SIGNAL_INIT);
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).expect("read body2");
        let init: SyncInitMessage = serde_json::from_slice(&body).expect("parse init2");
        let (accept, mut cipher) = server_accept_signal(
            &init,
            &link_key,
            "pc-sig",
            base_now,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )
        .expect("accept signal2");
        write_server_handshake(&mut stream, MSG_SIGNAL_ACCEPT, &accept);

        let _ = done_rx.recv();
        let mut len_prefix = [0u8; 4];
        stream.read_exact(&mut len_prefix).expect("read bye len");
        let body_len = read_frame_body_len(len_prefix).expect("bye len");
        let mut bye_body = vec![0u8; body_len];
        stream.read_exact(&mut bye_body).expect("read bye body");
        let (ft, _) = cipher.open_frame(&bye_body).expect("open bye");
        assert_eq!(ft, SyncFrameType::Bye);
    });

    let client2 = FfiSignalClient::connect(
        vec!["127.0.0.1".to_owned()],
        port,
        "phone-sig".to_owned(),
        "pc-sig".to_owned(),
        link_key.to_vec(),
        base_now,
    )
    .expect("connect signal2");

    let c2_reader = Arc::clone(&client2);
    let reader_handle = thread::spawn(move || c2_reader.next_event(25_000));
    thread::sleep(Duration::from_millis(80));
    let t0 = Instant::now();
    client2.disconnect();
    let ev = reader_handle.join().expect("reader join").expect("next_event result");
    let elapsed = t0.elapsed();
    assert_eq!(ev, FfiSignalEvent::Closed);
    assert!(
        elapsed < Duration::from_millis(300),
        "disconnect took too long: {elapsed:?}"
    );
    let _ = done_tx.send(());
    srv2.join().expect("srv2 join");
}

#[test]
fn signal_client_rejects_oversized_frame_header_over_64kib() {
    let base_now = current_unix();
    let link_key = [0x6Du8; SYNC_KEY_LEN];
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind signal limit");
    let port = listener.local_addr().expect("addr").port();

    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut header = [0u8; HANDSHAKE_HEADER_LEN];
        stream.read_exact(&mut header).expect("read header");
        let (kind, len) = decode_handshake_header(header).expect("decode header");
        assert_eq!(kind, MSG_SIGNAL_INIT);
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).expect("read body");
        let init: SyncInitMessage = serde_json::from_slice(&body).expect("parse init");
        let (accept, _cipher) = server_accept_signal(
            &init,
            &link_key,
            "pc-limit",
            base_now,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )
        .expect("accept signal");
        write_server_handshake(&mut stream, MSG_SIGNAL_ACCEPT, &accept);

        // Send a malformed frame header claiming MAX_SIGNAL_FRAME_BYTES + 1 bytes.
        let oversized = (MAX_SIGNAL_FRAME_BYTES as u32 + 1).to_be_bytes();
        stream.write_all(&oversized).expect("write oversized header");
        stream.flush().expect("flush");
    });

    let client = FfiSignalClient::connect(
        vec!["127.0.0.1".to_owned()],
        port,
        "phone-limit".to_owned(),
        "pc-limit".to_owned(),
        link_key.to_vec(),
        base_now,
    )
    .expect("connect signal");

    let err = client.next_event(1_000).expect_err("must reject >64KiB signal frame");
    assert!(matches!(err, FfiError::ProtocolError { .. }), "unexpected err: {err:?}");
    srv.join().expect("srv join");
}

#[test]
fn ffi_vault_import_and_open_deduplicate_entry_uuids() {
    use std::collections::HashSet;

    let temp = TempDirGuard::new("dup_uuid_ffi");
    let data_dir = temp.path_str();
    let dup_uuid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    let dup_json = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": {
            "version": 3,
            "groups": [],
            "entries": [
                {
                    "type": "totp",
                    "uuid": dup_uuid,
                    "name": "entry-first",
                    "issuer": "DupSvc",
                    "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 }
                },
                {
                    "type": "totp",
                    "uuid": dup_uuid,
                    "name": "entry-second",
                    "issuer": "DupSvc",
                    "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 }
                }
            ]
        }
    }))
    .expect("serialize dup json");

    fs::write(temp.path.join("vault.aegis.json"), &dup_json).expect("write vault");
    let opened = FolioKeySession::open_vault(
        data_dir.clone(),
        "AnyPass!123".to_owned(),
        "android-dup".to_owned(),
    )
    .expect("open dup vault");
    let opened_entries = opened.list_entries().expect("list opened");
    assert_eq!(opened_entries.len(), 2);
    assert_eq!(opened_entries[0].uuid, dup_uuid);
    let opened_ids: HashSet<&str> = opened_entries.iter().map(|e| e.uuid.as_str()).collect();
    assert_eq!(opened_ids.len(), 2);

    let imp = opened
        .import_aegis_json(dup_json, None, false)
        .expect("import dup vault");
    assert_eq!(imp.skipped, 1);
    assert_eq!(imp.imported, 1);
    let after_entries = opened.list_entries().expect("list after import");
    assert_eq!(after_entries.len(), 3);
    let after_ids: HashSet<&str> = after_entries.iter().map(|e| e.uuid.as_str()).collect();
    assert_eq!(after_ids.len(), 3);
}
