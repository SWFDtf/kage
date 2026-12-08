package de.swfdtf.kage

import java.nio.ByteBuffer
import java.nio.ByteOrder

class KageCryptoException(message: String) : Exception(message)

data class GeneratedIdentity(
    val pubBytes: ByteArray,
    val secBytes: ByteArray,
    val fingerprint: String,
    val vkageBytes: ByteArray?,
    val vkageKeyId: String?
)

sealed class KeyInspection {
    data class PublicInfo(val fingerprint: String, val version: String) : KeyInspection()
    data class SecretInfo(val fingerprint: String, val version: String, val extractedPub: ByteArray) : KeyInspection()
    data class VkageInfo(
        val keyId: String,
        val generation: Long,
        val padCursor: Long,
        val padCapacity: Long,
        val remainingPad: Long,
        val burnedUpTo: Long,
        val strictShannon: Boolean,
        val burnOnEncrypt: Boolean
    ) : KeyInspection()
}

data class EncryptResult(
    val outputBytes: ByteArray,
    val updatedVkageKey: ByteArray?,
    val regimeSummary: String
)

data class DecryptResult(
    val plaintext: ByteArray,
    val verifiedSignerFingerprint: String?,
    val signatureBadge: String?
)

data class SignResult(
    val signatureOrPackage: ByteArray,
    val updatedVkageKey: ByteArray?,
    val signerFingerprint: String
)

data class VerifyResult(
    val signerFingerprint: String,
    val layersBadge: String,
    val extractedMessage: ByteArray?
)

object KageNative {
    init {
        System.loadLibrary("hyperdim_crypt")
    }

    @JvmStatic
    external fun padNeededForLen(plaintextLen: Int, withSignature: Boolean): Int

    @JvmStatic
    private external fun generateKeypair(
        withVkage: Boolean,
        padBytes: Int,
        strictShannon: Boolean,
        burnOnEncrypt: Boolean
    ): ByteArray

    @JvmStatic
    private external fun generateVkageKey(
        padBytes: Int,
        strictShannon: Boolean,
        burnOnEncrypt: Boolean
    ): ByteArray

    @JvmStatic
    private external fun inspectKey(keyBytes: ByteArray): ByteArray

    @JvmStatic
    private external fun encryptPayload(
        recipientPub: ByteArray,
        senderSec: ByteArray,
        vkageKey: ByteArray,
        burnUsedPad: Boolean,
        armor: Boolean,
        plaintext: ByteArray
    ): ByteArray

    @JvmStatic
    private external fun decryptPayload(
        recipientSec: ByteArray,
        expectedSenderPub: ByteArray,
        vkageKey: ByteArray,
        ciphertextOrArmor: ByteArray
    ): ByteArray

    @JvmStatic
    private external fun signPayload(
        signerSec: ByteArray,
        vkageKey: ByteArray,
        attached: Boolean,
        armor: Boolean,
        message: ByteArray
    ): ByteArray

    @JvmStatic
    private external fun verifyPayload(
        signerPub: ByteArray,
        vkageKey: ByteArray,
        attached: Boolean,
        messageOrPkg: ByteArray,
        detachedSig: ByteArray
    ): ByteArray

    private fun unpackFramed(raw: ByteArray): List<ByteArray> {
        if (raw.isEmpty()) {
            throw KageCryptoException("Leere Antwort der nativen Rust-Engine")
        }
        val status = raw[0].toInt() and 0xFF
        if (status == 0) {
            val errMsg = String(raw, 1, raw.size - 1, Charsets.UTF_8)
            throw KageCryptoException(errMsg)
        }
        val fields = ArrayList<ByteArray>()
        val buf = ByteBuffer.wrap(raw, 1, raw.size - 1).order(ByteOrder.LITTLE_ENDIAN)
        while (buf.remaining() >= 4) {
            val len = buf.int
            if (len < 0 || len > buf.remaining()) {
                throw KageCryptoException("Ungültiger JNI-Antwortrahmen")
            }
            val slice = ByteArray(len)
            buf.get(slice)
            fields.add(slice)
        }
        return fields
    }

    fun createIdentity(
        withVkage: Boolean,
        padBytes: Int = 4096,
        strictShannon: Boolean = true,
        burnOnEncrypt: Boolean = false
    ): GeneratedIdentity {
        val fields = unpackFramed(generateKeypair(withVkage, padBytes, strictShannon, burnOnEncrypt))
        val vkBytes = fields.getOrNull(3)?.takeIf { it.isNotEmpty() }
        val vkId = fields.getOrNull(4)?.takeIf { it.isNotEmpty() }?.toString(Charsets.UTF_8)
        return GeneratedIdentity(
            pubBytes = fields[0],
            secBytes = fields[1],
            fingerprint = fields[2].toString(Charsets.UTF_8),
            vkageBytes = vkBytes,
            vkageKeyId = vkId
        )
    }

    fun createVkagePad(
        padBytes: Int,
        strictShannon: Boolean,
        burnOnEncrypt: Boolean
    ): Pair<ByteArray, String> {
        val fields = unpackFramed(generateVkageKey(padBytes, strictShannon, burnOnEncrypt))
        return Pair(fields[0], fields[1].toString(Charsets.UTF_8))
    }

    fun inspect(keyBytes: ByteArray): KeyInspection {
        val fields = unpackFramed(inspectKey(keyBytes))
        return when (fields[0].toString(Charsets.UTF_8)) {
            "pub" -> KeyInspection.PublicInfo(
                fingerprint = fields[1].toString(Charsets.UTF_8),
                version = fields[2].toString(Charsets.UTF_8)
            )
            "sec" -> KeyInspection.SecretInfo(
                fingerprint = fields[1].toString(Charsets.UTF_8),
                version = fields[2].toString(Charsets.UTF_8),
                extractedPub = fields[3]
            )
            "vkage" -> {
                val id = fields[1].toString(Charsets.UTF_8)
                val parts = fields[2].toString(Charsets.UTF_8).split(":")
                KeyInspection.VkageInfo(
                    keyId = id,
                    generation = parts.getOrNull(0)?.toLongOrNull() ?: 0L,
                    padCursor = parts.getOrNull(1)?.toLongOrNull() ?: 0L,
                    padCapacity = parts.getOrNull(2)?.toLongOrNull() ?: 0L,
                    remainingPad = parts.getOrNull(3)?.toLongOrNull() ?: 0L,
                    burnedUpTo = parts.getOrNull(4)?.toLongOrNull() ?: 0L,
                    strictShannon = parts.getOrNull(5) == "1",
                    burnOnEncrypt = parts.getOrNull(6) == "1"
                )
            }
            else -> throw KageCryptoException("Unbekannter Schlüsseltyp")
        }
    }

    fun encrypt(
        recipientPub: ByteArray?,
        senderSec: ByteArray?,
        vkageKey: ByteArray?,
        burnUsedPad: Boolean,
        armor: Boolean,
        plaintext: ByteArray
    ): EncryptResult {
        val fields = unpackFramed(
            encryptPayload(
                recipientPub ?: ByteArray(0),
                senderSec ?: ByteArray(0),
                vkageKey ?: ByteArray(0),
                burnUsedPad,
                armor,
                plaintext
            )
        )
        return EncryptResult(
            outputBytes = fields[0],
            updatedVkageKey = fields[1].takeIf { it.isNotEmpty() },
            regimeSummary = fields[2].toString(Charsets.UTF_8)
        )
    }

    fun decrypt(
        recipientSec: ByteArray?,
        expectedSenderPub: ByteArray?,
        vkageKey: ByteArray?,
        ciphertextOrArmor: ByteArray
    ): DecryptResult {
        val fields = unpackFramed(
            decryptPayload(
                recipientSec ?: ByteArray(0),
                expectedSenderPub ?: ByteArray(0),
                vkageKey ?: ByteArray(0),
                ciphertextOrArmor
            )
        )
        return DecryptResult(
            plaintext = fields[0],
            verifiedSignerFingerprint = fields[1].takeIf { it.isNotEmpty() }?.toString(Charsets.UTF_8),
            signatureBadge = fields[2].takeIf { it.isNotEmpty() }?.toString(Charsets.UTF_8)
        )
    }

    fun sign(
        signerSec: ByteArray,
        vkageKey: ByteArray?,
        attached: Boolean,
        armor: Boolean,
        message: ByteArray
    ): SignResult {
        val fields = unpackFramed(
            signPayload(
                signerSec,
                vkageKey ?: ByteArray(0),
                attached,
                armor,
                message
            )
        )
        return SignResult(
            signatureOrPackage = fields[0],
            updatedVkageKey = fields[1].takeIf { it.isNotEmpty() },
            signerFingerprint = fields[2].toString(Charsets.UTF_8)
        )
    }

    fun verify(
        signerPub: ByteArray,
        vkageKey: ByteArray?,
        attached: Boolean,
        messageOrPackage: ByteArray,
        detachedSig: ByteArray?
    ): VerifyResult {
        val fields = unpackFramed(
            verifyPayload(
                signerPub,
                vkageKey ?: ByteArray(0),
                attached,
                messageOrPackage,
                detachedSig ?: ByteArray(0)
            )
        )
        return VerifyResult(
            signerFingerprint = fields[0].toString(Charsets.UTF_8),
            layersBadge = fields[1].toString(Charsets.UTF_8),
            extractedMessage = fields[2].takeIf { it.isNotEmpty() }
        )
    }
}
