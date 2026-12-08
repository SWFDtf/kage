package de.swfdtf.kage

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.fragment.app.FragmentActivity
import java.io.File

data class VaultEntry(
    val fileName: String,
    val displayName: String,
    val extension: String,
    val inspection: KeyInspection
)

class KeyVault(private val context: Context) {
    private val vaultDir = File(context.filesDir, "vault").apply { mkdirs() }
    private val prefs = context.getSharedPreferences("kage_security_prefs", Context.MODE_PRIVATE)

    var biometricLockEnabled: Boolean
        get() = prefs.getBoolean("biometric_lock", true)
        set(value) = prefs.edit().putBoolean("biometric_lock", value).apply()

    var screenshotShieldEnabled: Boolean
        get() = prefs.getBoolean("flag_secure", true)
        set(value) = prefs.edit().putBoolean("flag_secure", value).apply()

    private fun sanitizeName(raw: String): String {
        val clean = raw.trim().replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return clean.ifBlank { "key" }
    }

    fun saveAtomic(fileName: String, bytes: ByteArray) {
        val safe = sanitizeName(fileName)
        val target = File(vaultDir, safe)
        val tmp = File(vaultDir, "$safe.tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(target)) {
            target.writeBytes(bytes)
            tmp.delete()
        }
    }

    fun readBytes(fileName: String): ByteArray {
        return File(vaultDir, fileName).readBytes()
    }

    fun deleteEntry(fileName: String) {
        val f = File(vaultDir, fileName)
        if (f.exists()) {
            // Überschreibe Schlüsseldatei vor dem Löschen mit Nullen
            val len = f.length().toInt().coerceAtMost(16 * 1024 * 1024)
            if (len > 0) {
                runCatching { f.writeBytes(ByteArray(len)) }
            }
            f.delete()
        }
    }

    fun listEntries(): List<VaultEntry> {
        val files = vaultDir.listFiles() ?: return emptyList()
        return files
            .filter { it.isFile && !it.name.endsWith(".tmp") }
            .sortedBy { it.name.lowercase() }
            .mapNotNull { file ->
                runCatching {
                    val info = KageNative.inspect(file.readBytes())
                    VaultEntry(
                        fileName = file.name,
                        displayName = file.nameWithoutExtension,
                        extension = file.extension.lowercase(),
                        inspection = info
                    )
                }.getOrNull()
            }
    }

    fun importKeyBytes(suggestedName: String, rawBytes: ByteArray): String {
        val base = sanitizeName(suggestedName.substringBeforeLast('.', suggestedName))
        return when (val info = KageNative.inspect(rawBytes)) {
            is KeyInspection.PublicInfo -> {
                val fn = "$base.pub"
                saveAtomic(fn, rawBytes)
                "Public Key '$fn' importiert (${info.fingerprint})"
            }
            is KeyInspection.SecretInfo -> {
                val secFn = "$base.sec"
                val pubFn = "$base.pub"
                saveAtomic(secFn, rawBytes)
                saveAtomic(pubFn, info.extractedPub)
                "Secret Key '$secFn' (+ '$pubFn') importiert (${info.fingerprint})"
            }
            is KeyInspection.VkageInfo -> {
                val fn = "$base.vkage"
                saveAtomic(fn, rawBytes)
                "V-KAGE-Hyperschlüssel '$fn' importiert (${info.keyId}, ${info.remainingPad} B frei)"
            }
        }
    }

    fun shareBinaryViaSheet(fileName: String, data: ByteArray, mimeType: String = "application/octet-stream") {
        val shareDir = File(context.cacheDir, "shared").apply { mkdirs() }
        // Alte temporäre Share-Dateien aufräumen
        shareDir.listFiles()?.forEach { runCatching { it.delete() } }

        val outFile = File(shareDir, sanitizeName(fileName))
        outFile.writeBytes(data)
        val uri = FileProvider.getUriForFile(context, "de.swfdtf.kage.fileprovider", outFile)

        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(intent, "Mit KAGE teilen").apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(chooser)
    }

    fun shareTextViaSheet(title: String, text: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, text)
        }
        val chooser = Intent.createChooser(intent, title).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(chooser)
    }

    fun authenticateForSecretUse(
        activity: FragmentActivity,
        reason: String,
        onAuthorized: () -> Unit,
        onError: (String) -> Unit
    ) {
        if (!biometricLockEnabled) {
            onAuthorized()
            return
        }

        val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }

        val bm = BiometricManager.from(context)
        if (bm.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            // Gerät hat keine Displaysperre/Biometrie eingerichtet -> direkt ausführen
            onAuthorized()
            return
        }

        val executor = ContextCompat.getMainExecutor(context)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onAuthorized()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError("Authentifizierung abgebrochen: $errString")
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("KAGE Schlüssel-Tresor")
            .setSubtitle(reason)
            .setAllowedAuthenticators(authenticators)
            .build()

        prompt.authenticate(info)
    }
}
