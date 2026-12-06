package fr.acinq.phoenix.pqb

import fr.acinq.bitcoin.ByteVector32
import fr.acinq.bitcoin.ByteVector64
import fr.acinq.bitcoin.Crypto
import fr.acinq.bitcoin.PrivateKey
import java.math.BigInteger
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object Secp {
    val N: BigInteger = BigInteger("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
    val P: BigInteger = BigInteger.TWO.pow(256) - BigInteger.TWO.pow(32) - BigInteger.valueOf(977)
    private val SEVEN = BigInteger.valueOf(7)
    private val SQRT_EXP = (P + BigInteger.ONE).shiftRight(2)

    fun isX(x: BigInteger): Boolean {
        if (x.signum() <= 0 || x >= P) return false
        val y2 = (x.pow(3) + SEVEN).mod(P)
        val y = y2.modPow(SQRT_EXP, P)
        return y.multiply(y).mod(P) == y2
    }

    fun publicKeyOf(secret: BigInteger): ByteArray = PrivateKey(secret.toFixed(32)).publicKey().value.toByteArray()

    fun signDer(msg32: ByteArray, secret: BigInteger): ByteArray {
        val compact = Crypto.sign(ByteVector32(msg32), PrivateKey(secret.toFixed(32))).toByteArray()
        return Der.encode(compact.copyOfRange(0, 32).toBigIntU(), compact.copyOfRange(32, 64).toBigIntU())
    }

    fun recoverCompressed(r: BigInteger, s: BigInteger, z: BigInteger): ByteArray {
        require(isX(r)) { "no recoverable key" }
        val sig = ByteVector64(r.toFixed(32) + s.mod(N).toFixed(32))
        return Crypto.recoverPublicKey(sig, z.mod(N).toFixed(32), 0).value.toByteArray()
    }
}

object Hashes {
    fun sha256(b: ByteArray): ByteArray = Crypto.sha256(b)
    fun sha1(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-1").digest(b)
    fun ripemd160(b: ByteArray): ByteArray = Crypto.ripemd160(b)
    fun hash160(b: ByteArray): ByteArray = Crypto.hash160(b)
    fun hash256(b: ByteArray): ByteArray = Crypto.sha256(Crypto.sha256(b))
    fun hmacSha256(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(msg)
}

object Der {
    fun encode(r: BigInteger, s: BigInteger): ByteArray {
        fun part(v: BigInteger): ByteArray {
            var b = v.toMinimalBE()
            if (b.isEmpty()) b = byteArrayOf(0)
            if (b[0].toInt() and 0x80 != 0) b = byteArrayOf(0) + b
            return byteArrayOf(0x02, b.size.toByte()) + b
        }
        val body = part(r) + part(s)
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    fun sig(r: BigInteger, s: BigInteger, hashType: Int = 1): ByteArray = encode(r, s) + hashType.toByte()

    fun isStrict(sig: ByteArray): Boolean {
        val n = sig.size
        fun u(i: Int) = sig[i].toInt() and 0xff
        if (n < 9 || n > 73 || u(0) != 0x30 || u(1) != n - 3) return false
        val lr = u(3)
        if (5 + lr >= n) return false
        val ls = u(5 + lr)
        if (lr + ls + 7 != n || u(2) != 0x02 || lr == 0 || u(4) and 0x80 != 0) return false
        if (lr > 1 && u(4) == 0 && u(5) and 0x80 == 0) return false
        if (u(lr + 4) != 0x02 || ls == 0 || u(lr + 6) and 0x80 != 0) return false
        if (ls > 1 && u(lr + 6) == 0 && u(lr + 7) and 0x80 == 0) return false
        return true
    }
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "bad hex" }
    return ByteArray(length / 2) { substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

fun String.utf8(): ByteArray = toByteArray(Charsets.UTF_8)

fun ByteArray.toBigIntU(): BigInteger = BigInteger(1, this)

fun BigInteger.toFixed(len: Int): ByteArray {
    require(signum() >= 0) { "negative" }
    val raw = toByteArray().let { if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }
    val trimmed = if (signum() == 0) ByteArray(0) else raw
    require(trimmed.size <= len) { "integer does not fit" }
    return ByteArray(len - trimmed.size) + trimmed
}

fun BigInteger.toMinimalBE(): ByteArray = if (signum() == 0) ByteArray(0) else toFixed((bitLength() + 7) / 8)

fun BigInteger.toHex32(): String = toFixed(32).toHex()

fun u32le(v: Long): ByteArray = ByteArray(4) { ((v ushr (8 * it)) and 0xff).toByte() }

fun u64le(v: Long): ByteArray = ByteArray(8) { ((v ushr (8 * it)) and 0xff).toByte() }

fun varint(n: Int): ByteArray = when {
    n < 0xfd -> byteArrayOf(n.toByte())
    n <= 0xffff -> byteArrayOf(0xfd.toByte(), (n and 0xff).toByte(), (n shr 8).toByte())
    else -> byteArrayOf(0xfe.toByte()) + u32le(n.toLong())
}
