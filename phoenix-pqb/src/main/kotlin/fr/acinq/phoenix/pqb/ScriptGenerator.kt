package fr.acinq.phoenix.pqb

import java.math.BigInteger

object Op {
    const val DEPTH = 0x74
    const val DROP = 0x75
    const val TWODROP = 0x6d
    const val TWODUP = 0x6e
    const val DUP = 0x76
    const val PICK = 0x79
    const val ROLL = 0x7a
    const val TUCK = 0x7d
    const val SIZE = 0x82
    const val EQUAL = 0x87
    const val EQUALVERIFY = 0x88
    const val MIN = 0xa3
    const val RIPEMD160 = 0xa6
    const val SHA1 = 0xa7
    const val SHA256 = 0xa8
    const val HASH160 = 0xa9
    const val HASH256 = 0xaa
    const val CHECKSIG = 0xac
    const val CHECKSIGVERIFY = 0xad
    const val CHECKMULTISIG = 0xae
    const val CHECKMULTISIGVERIFY = 0xaf
    const val TRUE = 0x51

    val HASH = mapOf("ripemd160" to RIPEMD160, "sha1" to SHA1, "sha256" to SHA256, "hash160" to HASH160, "hash256" to HASH256)
}

object Push {
    fun scriptNum(v: Int): ByteArray {
        if (v == 0) return ByteArray(0)
        val neg = v < 0
        var a = Math.abs(v)
        val b = mutableListOf<Int>()
        while (a > 0) {
            b += a and 0xff
            a = a shr 8
        }
        if (b.last() and 0x80 != 0) b += if (neg) 0x80 else 0x00
        else if (neg) b[b.size - 1] = b.last() or 0x80
        return ByteArray(b.size) { b[it].toByte() }
    }

    fun data(b: ByteArray): ByteArray {
        if (b.isEmpty()) return byteArrayOf(0x00)
        val first = b[0].toInt() and 0xff
        if (b.size == 1 && first in 1..16) return byteArrayOf((0x50 + first).toByte())
        if (b.size == 1 && first == 0x81) return byteArrayOf(0x4f)
        require(b.size < 76) { "table entries must stay under OP_PUSHDATA1" }
        return byteArrayOf(b.size.toByte()) + b
    }

    fun num(v: Int): ByteArray = data(scriptNum(v))
}

class DerCollisionException(message: String) : Exception(message)

class BigSig(val sig: ByteArray, val r: BigInteger, val s: BigInteger)

class Menu(val sigs: List<ByteArray>, val comm: List<ByteArray>, val r: BigInteger, val s: List<BigInteger>, val hashOp: Int)

class Cosig(val d: BigInteger, val publicKey: ByteArray, val hash160: ByteArray)

enum class MenuR { BIG, SMALL, R1 }

data class PqbParams(
    val r: Int,
    val n: Int,
    val tList: List<Int>,
    val mList: List<Int>,
    val kList: List<Int>,
    val predicates: List<String>,
    val derOnly: List<Boolean>,
    val horsSecretBytes: Int,
    val roundGates: Int,
    val pinR1: Boolean,
    val noMsent: Boolean,
    val tailCms: Boolean,
) {
    companion object {
        val V1 = PqbParams(
            r = 2, n = 109, tList = listOf(8, 9), mList = listOf(6, 12, 4), kList = listOf(12, 16, 16),
            predicates = listOf("sha256", "sha256", "sha256"), derOnly = listOf(true, true, true),
            horsSecretBytes = 20, roundGates = 2, pinR1 = true, noMsent = true, tailCms = true,
        )
    }
}

class GeneratedScript(
    val script: ByteArray,
    val slots: List<String>,
    val wit: List<List<ByteArray>>,
    val comm: List<ByteArray>,
    val dsig: List<ByteArray>,
    val sigNonce: List<BigSig>,
    val menu: Menu,
    val rmenu: List<Menu?>,
    val rung: List<Int>,
    val tList: List<Int>,
    val realPuzzles: Boolean,
    val cosig: Cosig,
)

object ScriptGenerator {

    fun secret(seed: ByteArray?, label: String): ByteArray {
        if (seed == null) return Hashes.sha256(label.utf8())
        require(seed.size >= 32) { "seed must be at least 32 bytes of entropy" }
        return Hashes.sha256("pqb/v1|".utf8() + seed + "|$label".utf8())
    }

    fun cosigKey(sec: ByteArray): Cosig {
        val d = sec.toBigIntU().mod(Secp.N - BigInteger.ONE) + BigInteger.ONE
        val pk = Secp.publicKeyOf(d)
        return Cosig(d, pk, Hashes.hash160(pk))
    }

    val xok: List<Int> by lazy { (1 until 128).filter { Secp.isX(BigInteger.valueOf(it.toLong())) } }

    fun dummyPool(n: Int, block: Int = 0): List<Pair<Int, Int>> {
        val out = mutableListOf<Pair<Int, Int>>()
        var i = block
        while (i < xok.size) {
            for (ss in 1 until 128) {
                out += xok[i] to ss
                if (out.size == n) return out
            }
            i += 4
        }
        throw IllegalStateException("dummy signature pool exhausted")
    }

    fun bigSig(tag: String): BigSig {
        var base = Hashes.sha256("r2g4-signonce-$tag".utf8()).toBigIntU()
        base = base.setBit(255).clearBit(254)
        val s = (byteArrayOf(0x20) + Hashes.sha256("s-$tag".utf8()).copyOfRange(0, 15)).toBigIntU()
        for (d in 0L until (1L shl 17)) {
            val r = base + BigInteger.valueOf(d)
            if (r.signum() == 0 || !Secp.isX(r)) continue
            val sig = byteArrayOf(0x30, 0x35, 0x02, 0x21, 0x00) + r.toFixed(32) + byteArrayOf(0x02, 0x10) + s.toFixed(16) + byteArrayOf(0x01)
            return BigSig(sig, r, s)
        }
        throw IllegalStateException("no big sig")
    }

    fun makeMenu(tag: String, k: Int, rKind: MenuR, masterSeed: ByteArray?): Menu {
        val seed = secret(masterSeed, "r2f-menu-$tag")
        val n = Secp.N
        val p = Secp.P
        val r: BigInteger = when (rKind) {
            MenuR.R1 -> {
                val onePlusN = BigInteger.ONE + n
                require(Secp.isX(BigInteger.ONE) && !(onePlusN < p && Secp.isX(onePlusN))) { "r = 1 must have exactly two recovery points" }
                BigInteger.ONE
            }
            MenuR.SMALL -> (2 until 200).map { BigInteger.valueOf(it.toLong()) }.first { c ->
                Secp.isX(c) && c + n < p && Secp.isX(c + n) && c.toInt() !in xok
            }
            MenuR.BIG -> {
                val mod255 = BigInteger.ONE.shiftLeft(255)
                val base = Hashes.sha256("r-".utf8() + seed).toBigIntU().and(mod255 - BigInteger.ONE)
                (0L until (1L shl 18)).asSequence().map { (base + BigInteger.valueOf(it)).mod(mod255) }
                    .first { it.signum() != 0 && Secp.isX(it) && it < n }
            }
        }
        val iseed = secret(masterSeed, "r5close-indep-menu-$tag")
        val sigs = mutableListOf<ByteArray>()
        val svals = mutableListOf<BigInteger>()
        for (j in 0 until k) {
            val x = Hashes.sha256(iseed + "|$j".utf8()).toBigIntU()
            val sj = x.shiftRight(6).setBit(250)
            require(sj.signum() > 0 && sj < n) { "menu scalar out of range" }
            sigs += Der.sig(r, sj)
            svals += sj
        }
        require(sigs.map { it.size }.toSet().size == 1) { "menu lengths differ" }
        return Menu(sigs, sigs.map { Hashes.sha1(it) }, r, svals, Op.SHA1)
    }

    fun rungOps(k: Int): List<Int> = when (k) {
        0 -> listOf(Op.RIPEMD160)
        1 -> listOf(Op.HASH160)
        else -> List(k - 1) { Op.SHA256 } + Op.HASH160
    }

    fun rungApply(w: ByteArray, k: Int): ByteArray {
        var x = w
        repeat(if (k >= 1) k - 1 else 0) { x = Hashes.sha256(x) }
        return if (k >= 1) Hashes.ripemd160(Hashes.sha256(x)) else Hashes.ripemd160(x)
    }

    private class Emit(initial: List<String>) {
        val st = initial.toMutableList()
        val buf = java.io.ByteArrayOutputStream()
        val data = HashMap<String, ByteArray>()

        fun pos(slot: String): Int = st.indexOf(slot).also { require(it >= 0) { "slot not on the model stack: $slot" } }
        fun depth(slot: String): Int = st.size - 1 - pos(slot)

        fun push(slot: String, d: ByteArray) {
            buf.write(Push.data(d))
            data[slot] = d
            st += slot
        }

        fun pushConst(v: Int) {
            buf.write(Push.num(v))
            st += "#const"
        }

        fun op(code: Int) = buf.write(code)

        fun pop() = st.removeAt(st.size - 1)

        fun drop(k: Int = 1) = repeat(k) { pop() }

        fun dup(name: String? = null) {
            st += name ?: st.last()
        }

        fun moveToTop(d: Int) {
            st += st.removeAt(st.size - 1 - d)
        }

        fun rollSlot(slot: String) {
            val d = depth(slot)
            pushConst(d)
            pop()
            op(Op.ROLL)
            moveToTop(d)
        }

        fun tableFetch(sentinel: String, k: Int, name: String) {
            pop()
            val q = pos(sentinel)
            st.removeAt(q + k)
            st += name
        }

        fun constBinop(v: Int, code: Int, out: String) {
            pushConst(v)
            op(code)
            pop()
            pop()
            st += out
        }

        fun tuck() {
            op(Op.TUCK)
            st.add(st.size - 2, st.last())
        }
    }

    fun build(p: PqbParams, seed: ByteArray?, real: Boolean): GeneratedScript {
        val rounds = p.r
        val stages = rounds + 1
        require(p.tList.size == rounds && p.mList.size == stages && p.kList.size == stages && p.predicates.size == stages && p.derOnly.size == stages) { "per-stage parameter lengths" }
        require(p.derOnly.all { it } && p.noMsent && p.tailCms && p.pinR1 && p.roundGates == rounds) { "only the PQB v1 layout is ported" }
        require(p.horsSecretBytes in 20..32) { "hors_secret_bytes must be in [20, 32]" }

        val rung = List(rounds) { rounds - 1 - it }
        val sec = List(p.n) { secret(seed, "r2g4-hors-$it").copyOfRange(0, p.horsSecretBytes) }
        val wit = mutableListOf<List<ByteArray>>()
        var cur = sec
        repeat(rounds) {
            wit += cur
            cur = cur.map { Hashes.sha256(it) }
        }
        val comm = List(p.n) { rungApply(wit[0][it], rung[0]) }
        val dsig = dummyPool(p.n, 0).map { (a, b) -> Der.sig(BigInteger.valueOf(a.toLong()), BigInteger.valueOf(b.toLong())) }
        val sigNonce = List(rounds) { bigSig("round$it") }
        val cosig = cosigKey(secret(seed, "cosig-key"))
        val menu = makeMenu("pin", p.kList[0], MenuR.R1, seed)
        val rmenu: List<Menu?> = List(rounds) { r ->
            if (r < p.roundGates) makeMenu("round$r", p.kList[r + 1], if (p.mList[r + 1] in listOf(4, 12)) MenuR.SMALL else MenuR.BIG, seed) else null
        }
        val allc = (listOf(menu) + rmenu.filterNotNull()).flatMap { m -> m.comm.map { it.toHex() } }
        require(allc.toSet().size == allc.size) { "menu commitments must be distinct" }

        val slots = mutableListOf<String>()
        for (r in 0 until rounds) {
            slots += "kn$r"
            for (a in 0 until p.tList[r]) slots += "k${r}_$a"
        }
        for (r in rounds - 1 downTo 0) for (a in p.tList[r] - 1 downTo 0) slots += "pre${r}_$a"
        for (r in rounds - 1 downTo 0) for (a in p.tList[r] - 1 downTo 0) slots += "i${r}_$a"
        for (r in 0 until rounds) if (rmenu[r] != null) slots += listOf("msig$r", "midx$r")
        slots += listOf("menu_idx", "menu_sig", "knpin", "cosig_sig", "cosig_pk")

        val e = Emit(slots)
        val w = slots.size

        e.op(Op.DEPTH)
        e.st += "#depth"
        e.pushConst(w)
        e.op(Op.EQUALVERIFY); e.drop(2)

        e.op(Op.DUP); e.dup()
        e.op(Op.HASH160); e.st[e.st.size - 1] = "#cosig_hash"
        e.push("#cosig_h160", cosig.hash160)
        e.op(Op.EQUALVERIFY); e.drop(2)
        e.op(Op.CHECKSIGVERIFY); e.drop(2)

        e.op(Op.TWODUP); e.st.addAll(e.st.takeLast(2))
        e.op(Op.CHECKSIGVERIFY); e.drop(2)
        if (p.mList[0] == 2 || p.mList[0] == 4) sizeGuard(e)
        e.op(Op.HASH.getValue(p.predicates[0]))
        e.pushConst(0)
        e.op(if (real) Op.CHECKSIG else Op.EQUAL)
        e.drop(2)
        e.st += "#false"
        menu.comm.forEachIndexed { i, c -> e.push("MC_$i", c) }
        e.rollSlot("menu_idx")
        e.constBinop((e.st.size - 1) - 1 - e.pos("MC_0"), Op.MIN, "#clamped")
        e.op(Op.ROLL)
        e.tableFetch("MC_0", 0, "MC_sel")
        e.rollSlot("menu_sig")
        e.op(menu.hashOp)
        e.op(Op.EQUALVERIFY); e.drop(2)

        e.push("TSENT", byteArrayOf(1))
        for (j in 0 until p.n) {
            e.push("D_$j", dsig[j])
            e.push("C_$j", comm[j])
        }
        val q = e.pos("D_0")
        val below = if (q > 0) e.st[q - 1] else null
        val underTable = below?.let { e.data[it] }

        for (r in 0 until rounds) {
            val rm = rmenu[r]!!
            rm.comm.forEachIndexed { i, c -> e.push("MC${r}_$i", c) }
            e.push("dummy$r", ByteArray(0))
            for (a in 0 until p.tList[r]) {
                e.rollSlot("i${r}_$a")
                e.op(Op.DUP); e.dup()
                e.op(Op.PICK)
                e.pop(); e.st += "CSEL${r}_$a"
                e.rollSlot("pre${r}_$a")
                rungOps(rung[r]).forEach { e.op(it) }
                e.op(Op.EQUALVERIFY); e.drop(2)
                e.op(Op.ROLL)
                e.tableFetch("TSENT", 1, "SIG${r}_$a")
            }
            e.rollSlot("midx$r")
            val ref = "MC${r}_0"
            e.constBinop((e.st.size - 1) - 1 - e.pos(ref), Op.MIN, "#clamped")
            e.op(Op.ROLL)
            e.tableFetch(ref, 0, "MC_sel$r")
            e.rollSlot("msig$r")
            e.tuck()
            e.op(rm.hashOp)
            e.op(Op.EQUALVERIFY); e.drop(2)
            val m = p.tList[r] + 1
            e.pushConst(m)
            for (a in 0 until p.tList[r]) e.rollSlot("k${r}_$a")
            e.rollSlot("kn$r")
            if (p.mList[r + 1] == 2 || p.mList[r + 1] == 4) sizeGuard(e)
            e.op(Op.DUP); e.dup()
            e.op(Op.HASH.getValue(p.predicates[r + 1]))
            e.pushConst(0)
            if (real) {
                e.op(Op.CHECKSIG); e.drop(2)
                e.st += "#false"
                e.op(Op.DROP); e.drop(1)
            } else {
                e.op(Op.DROP); e.drop(1)
                e.op(Op.DROP); e.drop(1)
            }
            e.pushConst(m)
            val consumed = 2 * m + 3
            e.op(if (r == rounds - 1) Op.CHECKMULTISIG else Op.CHECKMULTISIGVERIFY)
            e.st.subList(e.st.size - consumed, e.st.size).clear()
            if (r == rounds - 1) e.st += "RESULT"
        }

        val script = e.buf.toByteArray()
        if (underTable == null) throw DerCollisionException("pick2: the item directly under the table ($below) is not a script constant")
        val hits = ScriptOps.parse(script).filter { it.data != null && it.data.size == 20 && Der.isStrict(it.data) }.map { it.pc }
        if (hits.isNotEmpty() || Der.isStrict(underTable)) {
            throw DerCollisionException("pick2: script constants parse as strict DER at $hits; re-derive the key material")
        }
        return GeneratedScript(script, slots, wit, comm, dsig, sigNonce, menu, rmenu, rung, p.tList, real, cosig)
    }

    private fun sizeGuard(e: Emit) {
        e.op(Op.SIZE); e.dup("#size")
        e.pushConst(33); e.pop()
        e.op(Op.EQUALVERIFY); e.drop(1)
    }
}
