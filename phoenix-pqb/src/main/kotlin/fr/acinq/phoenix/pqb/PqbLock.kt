package fr.acinq.phoenix.pqb

class PqbLock private constructor(val version: String, val realPuzzles: Boolean, val detail: GeneratedScript) {

    val script: ByteArray get() = detail.script
    val sha256Hex: String by lazy { Hashes.sha256(script).toHex() }
    val descriptor: String by lazy { descriptor(script) }

    companion object {
        const val CONFIG = "PQB"
        const val LATEST_VERSION = "v1"

        fun build(seed: ByteArray?, realPuzzles: Boolean = true, allowPublicSeed: Boolean = false, version: String = LATEST_VERSION): PqbLock {
            require(version == LATEST_VERSION) { "construction version $version is not available" }
            require(seed != null || allowPublicSeed) { "a null seed builds the published artefact, whose preimages are public" }
            require(seed == null || seed.size == 32) { "a vault seed is 32 bytes" }
            return PqbLock(version, realPuzzles, ScriptGenerator.build(PqbParams.V1, seed, realPuzzles))
        }

        fun vaultSeed(childEntropy: ByteArray, network: String, version: String = LATEST_VERSION, realPuzzles: Boolean = true): ByteArray {
            require(!version.contains('|') && !network.contains('|')) { "a seed binding needs fields without \"|\"" }
            val kind = if (realPuzzles) "real" else "elided"
            return Hashes.hmacSha256(childEntropy, "pqb/vault-seed|hybrid|$CONFIG|$version|$kind|$network".utf8())
        }

        fun descriptor(script: ByteArray): String {
            val d = "raw(${script.toHex()})"
            return "$d#${descriptorChecksum(d)}"
        }

        private const val INPUT = "0123456789()[],'/*abcdefgh@:\$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
        private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        private val GEN = longArrayOf(0xf5dee51989L, 0xa9fdca3312L, 0x1bab10e32dL, 0x3706b1677aL, 0x644d626ffdL)

        fun descriptorChecksum(desc: String): String {
            fun polymod(c0: Long, v: Int): Long {
                val top = c0 ushr 35
                var c = ((c0 and 0x7ffffffffL) shl 5) xor v.toLong()
                for (i in 0 until 5) if ((top ushr i) and 1L == 1L) c = c xor GEN[i]
                return c
            }
            var c = 1L
            var cls = 0
            var clsCount = 0
            for (ch in desc) {
                val pos = INPUT.indexOf(ch)
                require(pos >= 0) { "invalid descriptor character" }
                c = polymod(c, pos and 31)
                cls = cls * 3 + (pos shr 5)
                if (++clsCount == 3) {
                    c = polymod(c, cls)
                    cls = 0
                    clsCount = 0
                }
            }
            if (clsCount > 0) c = polymod(c, cls)
            repeat(8) { c = polymod(c, 0) }
            c = c xor 1L
            return String(CharArray(8) { CHARSET[((c ushr (5 * (7 - it))) and 31L).toInt()] })
        }
    }
}
