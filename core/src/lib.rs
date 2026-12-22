#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod crypto;
pub mod error;
pub mod folder;
pub mod model;
pub mod ops;
pub mod otp;
pub mod session;
pub mod sync;
pub mod sync_protocol;
pub mod uri;

pub use crypto::{
    decrypt_aegis_vault, encrypt_aegis_vault, is_encrypted_aegis_vault, DEFAULT_SCRYPT_N,
    DEFAULT_SCRYPT_P, DEFAULT_SCRYPT_R, MAX_PASSWORD_SLOTS, MAX_SALT_LEN, MAX_SCRYPT_LOG_N,
    MAX_SCRYPT_MEM_BYTES, MAX_SCRYPT_P, MAX_SCRYPT_R, MAX_SCRYPT_WORK,
};
pub use error::{CoreError, Result};
pub use folder::{
    build_folder_tree, build_folder_tree_with_options, parse_group_path, FolderNode, FolderTree,
    FolderTreeOptions,
};
pub use model::{
    AegisVaultFile, CipherParams, KeySlot, MasterKey, OtpInfo, OtpSecret, PasswordSlot, VaultDb,
    VaultDbField, VaultEntry, VaultGroup, VaultHeader, VaultPassword, AEGIS_DB_VERSION,
    AEGIS_VAULT_VERSION, SLOT_TYPE_BIOMETRIC, SLOT_TYPE_PASSWORD, SLOT_TYPE_RAW,
};
pub use ops::{
    advance_hotp_counter, delete_entry, delete_folder_prefix, ensure_group_path, merge_vault_db,
    rename_folder_prefix, upsert_entry, validate_entry, ImportConflictPolicy, ImportSummary,
};
pub use otp::{
    decode_base32_secret, generate_hotp, generate_hotp_raw, generate_otp_for_entry,
    generate_steam_totp, generate_steam_totp_raw, generate_totp, generate_totp_raw, OtpAlgorithm,
    OtpOutput, TotpCode, DEFAULT_TOTP_PERIOD, STEAM_DIGITS,
};
pub use session::{EntryOtpSnapshot, EntrySummary, VaultSession};
pub use sync::{
    bootstrap_sync_meta, check_clock_skew, compute_entry_content_hash, compute_group_content_hash,
    decrypt_sync_meta, encrypt_sync_meta, merge_sync_state, merge_vclock, prune_tombstones,
    record_entry_delete, record_entry_upsert, record_group_delete, record_group_upsert,
    sync_meta_after_bulk_change, vclock_dominates, vclock_dominates_or_eq, ItemSyncState,
    OrderedListSyncState, SyncEntityKind, SyncMergeReport, SyncMeta, TombstoneRecord,
    CONFLICT_COPY_SUFFIX, DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_TOMBSTONE_RETENTION_SECS,
    MAX_FOLDER_ORDER_BUCKETS, MAX_ORDER_ITEMS, SYNC_META_SCHEMA_VERSION,
};
pub use sync_protocol::{
    client_build_pair_init, client_build_signal_init, client_build_sync_init,
    client_finish_pairing, client_finish_signal_handshake, client_finish_sync_handshake,
    decode_handshake_header, encode_handshake_frame, hkdf_sha256_expand, hkdf_sha256_extract,
    read_frame_body_len, read_frame_body_len_with_limit, read_signal_frame_body_len,
    server_accept_signal, server_accept_sync, server_handle_pair_init,
    ClientPairingState, ClientSignalHandshakeState, ClientSyncHandshakeState, HandshakeErrorBody,
    PairGrantPayload, PairInitMessage, PairResponseMessage, PairedPeerCredential, PairingPayload,
    SyncAcceptMessage, SyncAckPayload, SyncChannelCipher, SyncChannelReceiver, SyncChannelSender,
    SyncFrameType, SyncInitMessage, SyncSnapshotEnvelope, SyncTriggerPayload, DIR_CLIENT_TO_SERVER, DIR_SERVER_TO_CLIENT,
    HANDSHAKE_HEADER_LEN, MAX_DEVICE_FIELD_LEN, MAX_HANDSHAKE_FRAME_BYTES, MAX_HOST_LEN,
    MAX_PAIRING_HOSTS, MAX_SIGNAL_FRAME_BYTES, MAX_SYNC_FRAME_BYTES, MDNS_SERVICE_TYPE, MSG_HANDSHAKE_ERROR,
    MSG_PAIR_INIT, MSG_PAIR_RESPONSE, MSG_SIGNAL_ACCEPT, MSG_SIGNAL_INIT, MSG_SYNC_ACCEPT,
    MSG_SYNC_INIT, PAIRING_URI_HOST, PAIRING_URI_SCHEME, SYNC_HANDSHAKE_NONCE_LEN, SYNC_KEY_LEN,
    SYNC_MAC_LEN, SYNC_NONCE_LEN, SYNC_PROTOCOL_VERSION, SYNC_TAG_LEN,
};
pub use uri::{export_otpauth_uri, parse_otpauth_uri};
