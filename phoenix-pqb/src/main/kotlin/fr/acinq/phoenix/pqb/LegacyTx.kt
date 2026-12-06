package fr.acinq.phoenix.pqb

data class TxIn(val txid: String, val vout: Int, val scriptSig: ByteArray, val sequence: Long)

data class TxOut(val value: Long, val script: ByteArray)

data class LegacyTx(val version: Long, val vin: List<TxIn>, val vout: List<TxOut>, val locktime: Long) {

    fun serialize(): ByteArray {
        var out = u32le(version) + varint(vin.size)
        for (i in vin) {
            out += i.txid.hexToBytes().reversedArray() + u32le(i.vout.toLong()) + varint(i.scriptSig.size) + i.scriptSig + u32le(i.sequence)
        }
        out += varint(vout.size)
        for (o in vout) {
            out += u64le(o.value) + varint(o.script.size) + o.script
        }
        return out + u32le(locktime)
    }

    fun txid(): String = Hashes.hash256(serialize()).reversedArray().toHex()

    fun legacySighashAll(nIn: Int, scriptCode: ByteArray): ByteArray {
        val code = ScriptOps.findAndDelete(scriptCode, byteArrayOf(0xab.toByte())).first
        val stripped = copy(vin = vin.mapIndexed { k, i -> i.copy(scriptSig = if (k == nIn) code else ByteArray(0)) })
        return Hashes.hash256(stripped.serialize() + u32le(1))
    }
}

data class Token(val pc: Int, val op: Int, val data: ByteArray?, val length: Int)

object ScriptOps {

    private fun u(b: ByteArray, i: Int) = b[i].toInt() and 0xff

    fun parse(s: ByteArray): List<Token> {
        val out = mutableListOf<Token>()
        var pc = 0
        while (pc < s.size) {
            val start = pc
            val op = u(s, pc++)
            var len = -1
            when {
                op < 0x4c -> len = op
                op == 0x4c -> len = u(s, pc++)
                op == 0x4d -> { len = u(s, pc) or (u(s, pc + 1) shl 8); pc += 2 }
                op == 0x4e -> { len = u(s, pc) or (u(s, pc + 1) shl 8) or (u(s, pc + 2) shl 16) or (u(s, pc + 3) shl 24); pc += 4 }
            }
            var data: ByteArray? = null
            if (len >= 0) {
                require(pc + len <= s.size) { "truncated push at $start" }
                data = s.copyOfRange(pc, pc + len)
                pc += len
            }
            out += Token(start, op, data, pc - start)
        }
        return out
    }

    fun findAndDelete(script: ByteArray, pattern: ByteArray): Pair<ByteArray, Int> {
        if (pattern.isEmpty()) return script to 0
        var nFound = 0
        val result = java.io.ByteArrayOutputStream()
        var pc = 0
        var pc2 = 0
        val l = script.size
        fun matchAt(p: Int): Boolean {
            if (l - p < pattern.size) return false
            for (i in pattern.indices) if (script[p + i] != pattern[i]) return false
            return true
        }
        while (true) {
            result.write(script, pc2, pc - pc2)
            while (matchAt(pc)) {
                pc += pattern.size
                nFound++
            }
            pc2 = pc
            if (pc >= l) break
            val op = u(script, pc++)
            if (op < 0x4c) {
                pc += op
            } else if (op == 0x4c) {
                if (pc >= l) break
                pc += 1 + u(script, pc)
            } else if (op == 0x4d) {
                if (pc + 1 >= l) break
                pc += 2 + (u(script, pc) or (u(script, pc + 1) shl 8))
            } else if (op == 0x4e) {
                if (pc + 3 >= l) break
                pc += 4 + (u(script, pc) or (u(script, pc + 1) shl 8) or (u(script, pc + 2) shl 16) or (u(script, pc + 3) shl 24))
            }
            if (pc > l) break
        }
        if (nFound > 0) {
            result.write(script, pc2, l - pc2)
            return result.toByteArray() to nFound
        }
        return script to 0
    }
}
