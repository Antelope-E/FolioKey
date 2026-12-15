package com.antelopee.foliokey.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.util.Arrays
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware/AndroidKeyStore-backed AES-256-GCM envelope storage for sensitive client secrets.
 *
 * Uses `foliokey_quick_unlock_v2` bound to BIOMETRIC_STRONG via BiometricPrompt.CryptoObject
 * and uses `foliokey_sync_peers_v1` to encrypt paired LAN sync peer credentials.
 */
class KeystoreVault(context: Context) {

    private val securityDir: File = File(context.filesDir, "security").apply { mkdirs() }
    private val quickUnlockFile = File(securityDir, "quick_unlock_v2.bin")
    private val syncPeersFile = File(securityDir, "sync_peers_v1.bin")
    private val ioLock = Any()

    init {
        cleanupLegacyV1()
    }

    private fun cleanupLegacyV1() {
        synchronized(ioLock) {
            listOf("quick_unlock_v1.bin", "quick_unlock_v1.bin.corrupt").forEach { name ->
                val legacy = File(securityDir, name)
                if (legacy.exists()) {
                    legacy.delete()
                }
            }
            deleteKeyStoreAlias(LEGACY_ALIAS_QUICK_UNLOCK_V1)
        }
    }

    fun hasQuickUnlockSecret(): Boolean = synchronized(ioLock) {
        quickUnlockFile.isFile && quickUnlockFile.length() > HEADER_SIZE
    }

    fun clearQuickUnlockSecret() {
        synchronized(ioLock) {
            if (quickUnlockFile.exists()) {
                quickUnlockFile.delete()
            }
            deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
        }
    }

    /**
     * Prepares an ENCRYPT_MODE Cipher backed by the BIOMETRIC_STRONG-bound v2 key.
     * Re-creates the key automatically if an older key was invalidated by biometric enrollment.
     */
    fun prepareQuickUnlockEncryptCipher(): Cipher = synchronized(ioLock) {
        try {
            val secretKey = getOrCreateBiometricBoundKey(ALIAS_QUICK_UNLOCK)
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, secretKey)
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
            val freshKey = generateBiometricBoundKey(ALIAS_QUICK_UNLOCK)
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, freshKey)
            }
        } catch (_: GeneralSecurityException) {
            deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
            val freshKey = generateBiometricBoundKey(ALIAS_QUICK_UNLOCK)
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, freshKey)
            }
        } catch (_: ProviderException) {
            deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
            val freshKey = generateBiometricBoundKey(ALIAS_QUICK_UNLOCK)
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, freshKey)
            }
        }
    }

    fun saveQuickUnlockWithAuthenticatedCipher(cipher: Cipher, passwordBytes: ByteArray) {
        synchronized(ioLock) {
            val iv = cipher.iv
            require(iv.size == IV_LEN_BYTES) { "Unexpected GCM IV length: ${iv.size}" }
            val ciphertext = cipher.doFinal(passwordBytes)
            val out = ByteArray(2 + iv.size + ciphertext.size)
            try {
                out[0] = FORMAT_VERSION_V2
                out[1] = iv.size.toByte()
                System.arraycopy(iv, 0, out, 2, iv.size)
                System.arraycopy(ciphertext, 0, out, 2 + iv.size, ciphertext.size)
                writeBytesAtomically(quickUnlockFile, out)
            } finally {
                Arrays.fill(out, 0.toByte())
                Arrays.fill(ciphertext, 0.toByte())
            }
        }
    }

    /**
     * Reads `quick_unlock_v2.bin` and initializes a DECRYPT_MODE Cipher for BiometricPrompt.CryptoObject.
     * Returns null (and archives `.corrupt`) if missing, malformed, or invalidated.
     */
    fun prepareQuickUnlockDecryptCipher(): Pair<Cipher, ByteArray>? = synchronized(ioLock) {
        if (!quickUnlockFile.isFile) {
            return@synchronized null
        }
        try {
            val raw = quickUnlockFile.readBytes()
            if (raw.size <= HEADER_SIZE || raw[0] != FORMAT_VERSION_V2) {
                archiveCorruptFile(quickUnlockFile)
                return@synchronized null
            }
            val ivLen = raw[1].toInt() and 0xFF
            if (ivLen != IV_LEN_BYTES || raw.size <= 2 + ivLen) {
                archiveCorruptFile(quickUnlockFile)
                return@synchronized null
            }
            val iv = raw.copyOfRange(2, 2 + ivLen)
            val ciphertext = raw.copyOfRange(2 + ivLen, raw.size)
            val secretKey = getExistingAesGcmKey(ALIAS_QUICK_UNLOCK)
            if (secretKey == null) {
                archiveCorruptFile(quickUnlockFile)
                return@synchronized null
            }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher to ciphertext
        } catch (_: KeyPermanentlyInvalidatedException) {
            archiveCorruptFile(quickUnlockFile)
            deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
            null
        } catch (_: ProviderException) {
            archiveCorruptFile(quickUnlockFile)
            deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
            null
        } catch (_: GeneralSecurityException) {
            archiveCorruptFile(quickUnlockFile)
            deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
            null
        } catch (_: IOException) {
            archiveCorruptFile(quickUnlockFile)
            null
        }
    }

    fun decryptQuickUnlockWithAuthenticatedCipher(cipher: Cipher, ciphertext: ByteArray): ByteArray? {
        return try {
            cipher.doFinal(ciphertext)
        } catch (_: AEADBadTagException) {
            synchronized(ioLock) {
                archiveCorruptFile(quickUnlockFile)
            }
            null
        } catch (_: ProviderException) {
            synchronized(ioLock) {
                archiveCorruptFile(quickUnlockFile)
                deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
            }
            null
        } catch (_: GeneralSecurityException) {
            synchronized(ioLock) {
                archiveCorruptFile(quickUnlockFile)
                deleteKeyStoreAlias(ALIAS_QUICK_UNLOCK)
            }
            null
        }
    }

    // Encrypts and persists paired LAN sync peer link keys using Android Keystore.
    fun saveSyncPeersBlob(payload: ByteArray) {
        encryptAndWriteUnbound(ALIAS_SYNC_PEERS, syncPeersFile, payload)
    }

    fun readSyncPeersBlob(): ByteArray? = decryptOrArchiveCorrupt(ALIAS_SYNC_PEERS, syncPeersFile)

    fun clearSyncPeersBlob() {
        synchronized(ioLock) {
            if (syncPeersFile.exists()) {
                syncPeersFile.delete()
            }
            deleteKeyStoreAlias(ALIAS_SYNC_PEERS)
        }
    }

    private fun encryptAndWriteUnbound(alias: String, targetFile: File, plaintext: ByteArray) {
        synchronized(ioLock) {
            val secretKey = getOrCreateUnboundKey(alias)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            require(iv.size == IV_LEN_BYTES) { "Unexpected GCM IV length: ${iv.size}" }
            val ciphertext = cipher.doFinal(plaintext)

            val out = ByteArray(2 + iv.size + ciphertext.size)
            out[0] = FORMAT_VERSION_V1
            out[1] = iv.size.toByte()
            System.arraycopy(iv, 0, out, 2, iv.size)
            System.arraycopy(ciphertext, 0, out, 2 + iv.size, ciphertext.size)
            try {
                writeBytesAtomically(targetFile, out)
            } finally {
                Arrays.fill(out, 0.toByte())
                Arrays.fill(ciphertext, 0.toByte())
            }
        }
    }

    private fun decryptOrArchiveCorrupt(alias: String, targetFile: File): ByteArray? = synchronized(ioLock) {
        if (!targetFile.isFile) {
            return@synchronized null
        }
        try {
            val raw = targetFile.readBytes()
            if (raw.size <= HEADER_SIZE || raw[0] != FORMAT_VERSION_V1) {
                archiveCorruptFile(targetFile)
                return@synchronized null
            }
            val ivLen = raw[1].toInt() and 0xFF
            if (ivLen != IV_LEN_BYTES || raw.size <= 2 + ivLen) {
                archiveCorruptFile(targetFile)
                return@synchronized null
            }
            val iv = raw.copyOfRange(2, 2 + ivLen)
            val ciphertext = raw.copyOfRange(2 + ivLen, raw.size)
            val secretKey = getExistingAesGcmKey(alias)
            if (secretKey == null) {
                archiveCorruptFile(targetFile)
                return@synchronized null
            }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.doFinal(ciphertext)
        } catch (_: KeyPermanentlyInvalidatedException) {
            archiveCorruptFile(targetFile)
            deleteKeyStoreAlias(alias)
            null
        } catch (_: AEADBadTagException) {
            archiveCorruptFile(targetFile)
            null
        } catch (_: ProviderException) {
            archiveCorruptFile(targetFile)
            deleteKeyStoreAlias(alias)
            null
        } catch (_: GeneralSecurityException) {
            archiveCorruptFile(targetFile)
            deleteKeyStoreAlias(alias)
            null
        } catch (_: IOException) {
            archiveCorruptFile(targetFile)
            null
        }
    }

    private fun writeBytesAtomically(targetFile: File, data: ByteArray) {
        synchronized(ioLock) {
            val tmpFile = File(targetFile.parentFile, "${targetFile.name}.tmp")
            FileOutputStream(tmpFile).use { fos ->
                fos.write(data)
                fos.flush()
                fos.fd.sync()
            }
            if (!tmpFile.renameTo(targetFile)) {
                tmpFile.delete()
                throw IOException("Failed to atomically replace keystore blob: ${targetFile.name}")
            }
        }
    }

    private fun archiveCorruptFile(targetFile: File) {
        if (!targetFile.exists()) return
        val corruptFile = File(targetFile.parentFile, "${targetFile.name}.corrupt")
        if (corruptFile.exists()) {
            corruptFile.delete()
        }
        if (!targetFile.renameTo(corruptFile)) {
            targetFile.delete()
        }
    }

    private fun getExistingAesGcmKey(alias: String): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry ?: return null
        return entry.secretKey
    }

    private fun getOrCreateBiometricBoundKey(alias: String): SecretKey {
        getExistingAesGcmKey(alias)?.let { return it }
        return generateBiometricBoundKey(alias)
    }

    private fun generateBiometricBoundKey(alias: String): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(AES_KEY_BITS)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun getOrCreateUnboundKey(alias: String): SecretKey {
        getExistingAesGcmKey(alias)?.let { return it }
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(AES_KEY_BITS)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    private fun deleteKeyStoreAlias(alias: String) {
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
        } catch (_: GeneralSecurityException) {
            // Best-effort cleanup; never block master password unlock.
        } catch (_: ProviderException) {
            // Best-effort cleanup.
        } catch (_: IOException) {
            // Best-effort cleanup.
        }
    }

    companion object {
        const val ALIAS_QUICK_UNLOCK = "foliokey_quick_unlock_v2"
        const val ALIAS_SYNC_PEERS = "foliokey_sync_peers_v1"

        private const val LEGACY_ALIAS_QUICK_UNLOCK_V1 = "foliokey_quick_unlock_v1"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AES_KEY_BITS = 256
        private const val GCM_TAG_BITS = 128
        private const val IV_LEN_BYTES = 12
        private const val FORMAT_VERSION_V1: Byte = 1
        private const val FORMAT_VERSION_V2: Byte = 2
        private const val HEADER_SIZE = 2 + IV_LEN_BYTES
    }
}
