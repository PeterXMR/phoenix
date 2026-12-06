package fr.acinq.phoenix.pqb

import java.math.BigInteger

data class Funding(val txid: String, val vout: Int, val amount: Long)

data class SpendOptions(
    val selection: List<List<Int>>? = null,
    val menuPick: Map<String, Int> = emptyMap(),
    val locktime: Long = 0,
    val version: Long = 2,
    val sequence: Long = 0xffffffffL,
    val pinNonce: BigInteger? = null,
    val puzzleKeys: Map<String, ByteArray> = emptyMap(),
)

class AssembledSpend(
    val tx: LegacyTx,
    val raw: ByteArray,
    val txid: String,
    val scriptSig: ByteArray,
    val z: List<BigInteger>,
    val nFound: List<Int>,
    val zCosig: BigInteger,
    val cosigSig: ByteArray,
    val selection: List<List<Int>>,
    val indices: Map<String, Int>,
    val simError: String?,
    val revealed: List<ByteArray>,
)

object Spend {
    const val PIN_LT_MIN = 500000000L
    const val PIN_LT_END = 1700000000L
    const val PIN_SEQ_MIN = 0x80000000L
    const val PIN_SEQ_MAX = 0xfffffffdL
    private val PIN_LT_N = BigInteger.valueOf(PIN_LT_END - PIN_LT_MIN)
    val PIN_NONCE_SPACE: BigInteger = BigInteger.valueOf(PIN_SEQ_MAX - PIN_SEQ_MIN + 1) * PIN_LT_N
    const val COSIG_HASHTYPE = 0x01

    fun pinFields(nonce: BigInteger): Pair<Long, Long> {
        require(nonce.signum() >= 0 && nonce < PIN_NONCE_SPACE) { "pinning nonce out of range" }
        val (q, r) = nonce.divideAndRemainder(PIN_LT_N)
        return (PIN_LT_MIN + r.toLong()) to (PIN_SEQ_MIN + q.toLong())
    }

    fun cosigSign(d: BigInteger, z: BigInteger): ByteArray = Secp.signDer(z.toFixed(32), d) + COSIG_HASHTYPE.toByte()

    fun cosigHashInScript(script: ByteArray): ByteArray {
        fun u(i: Int) = script[i].toInt() and 0xff
        require(u(4) == 0x76 && u(5) == 0xa9 && u(6) == 0x14 && u(27) == 0x88 && u(28) == 0xad) {
            "the script does not carry the co-signature where PQB puts it"
        }
        return script.copyOfRange(7, 27)
    }

    fun defaultSubsets(n: Int, tl: List<Int>): List<List<Int>> {
        require(tl.sum() <= n) { "a shared table needs n >= sum(t)" }
        val used = HashSet<Int>()
        return tl.mapIndexed { r, t ->
            val row = mutableListOf<Int>()
            var j = (7 * r + 3) % n
            var guard = 0
            while (row.size < t) {
                check(++guard <= 20 * n) { "subset generator stuck" }
                if (j % n !in used && j % n !in row) {
                    row += j % n
                    used += j % n
                }
                j = (j + 11) % n
            }
            row.sorted()
        }
    }

    private fun isIndexSlot(s: String) = (s.startsWith("i") && s.contains("_")) || s == "menu_idx" || s.startsWith("midx")

    private fun isSecretSlot(s: String) = s == "menu_sig" || s.startsWith("pre") || s.startsWith("msig") ||
        (s.contains("_u") && s.substringAfterLast("_u").all { it.isDigit() } && s.substringAfterLast("_u").isNotEmpty())

    private fun rec(r: BigInteger, s: BigInteger, z: BigInteger): ByteArray = Secp.recoverCompressed(r, s, z)

    fun assemble(lock: PqbLock, funding: Funding, outputs: List<TxOut>, o: SpendOptions = SpendOptions()): AssembledSpend {
        val res = lock.detail
        var locktime = o.locktime
        var sequence = o.sequence
        if (o.pinNonce != null) pinFields(o.pinNonce).let { (lt, seq) -> locktime = lt; sequence = seq }
        val unsigned = LegacyTx(o.version, listOf(TxIn(funding.txid, funding.vout, ByteArray(0), sequence)), outputs, locktime)
        val nIn = 0
        val rounds = res.tList.size
        val sel = o.selection ?: defaultSubsets(res.comm.size, res.tList)
        val script = res.script

        val deletions = mutableListOf<List<ByteArray>>(emptyList())
        for (r in 0 until rounds) {
            val base = if (res.rmenu[r] != null) emptyList() else listOf(res.sigNonce[r].sig)
            deletions += base + sel[r].map { res.dsig[it] }
        }
        val z = mutableListOf<BigInteger>()
        val nFound = mutableListOf<Int>()
        for (pats in deletions) {
            var code = script
            var tot = 0
            for (pat in pats) {
                val (c, k) = ScriptOps.findAndDelete(code, Push.data(pat))
                code = c
                tot += k
            }
            nFound += tot
            z += unsigned.legacySighashAll(nIn, code).toBigIntU()
        }

        val zCosig = unsigned.legacySighashAll(nIn, script).toBigIntU()
        require(Hashes.hash160(res.cosig.publicKey).contentEquals(cosigHashInScript(script))) { "the co-signature key does not match this lock" }
        val cosigSig = cosigSign(res.cosig.d, zCosig)
        val vals = HashMap<String, ByteArray>()
        vals["cosig_pk"] = res.cosig.publicKey
        vals["cosig_sig"] = cosigSig

        val menu = res.menu
        val mi0 = o.menuPick["pin"] ?: 0
        vals["menu_sig"] = menu.sigs[mi0]
        vals["knpin"] = rec(menu.r, menu.s[mi0], z[0])
        for (r in 0 until rounds) {
            val mm = res.rmenu[r]
            if (mm != null) {
                val mi = o.menuPick[r.toString()] ?: 0
                vals["msig$r"] = mm.sigs[mi]
                vals["kn$r"] = rec(mm.r, mm.s[mi], z[r + 1])
            } else {
                vals["kn$r"] = rec(res.sigNonce[r].r, res.sigNonce[r].s, z[r + 1])
            }
            sel[r].forEachIndexed { a, j ->
                val d = res.dsig[j]
                vals["k${r}_$a"] = rec(BigInteger.valueOf((d[4].toInt() and 0xff).toLong()), BigInteger.valueOf((d[7].toInt() and 0xff).toLong()), z[r + 1])
                vals["pre${r}_$a"] = res.wit[r][j]
            }
        }

        val targets = HashMap<String, ByteArray>()
        sel.forEachIndexed { r, row -> row.forEachIndexed { a, j -> targets["i${r}_$a"] = res.comm[j] } }
        targets["menu_idx"] = menu.comm[mi0]
        res.rmenu.forEachIndexed { r, mm -> if (mm != null) targets["midx$r"] = mm.comm[o.menuPick[r.toString()] ?: 0] }
        val init = res.slots.map { s -> Item(if (isIndexSlot(s)) byteArrayOf(0) else mustGet(vals, s), "sigslot:$s") }
        val sim = ScriptSim(ScriptOps.parse(script), init, ScriptSim.minResolver(targets), ScriptSim.rollResolver(targets))
        val simError = try {
            sim.run()
            null
        } catch (e: ScriptException) {
            e.message
        }
        for ((k, v) in sim.resolved) vals[k] = Push.scriptNum(v)
        for ((k, v) in o.puzzleKeys) vals[k] = v

        val scriptSig = res.slots.fold(ByteArray(0)) { acc, s -> acc + Push.data(mustGet(vals, s)) }
        val tx = unsigned.copy(vin = listOf(unsigned.vin[0].copy(scriptSig = scriptSig)))
        return AssembledSpend(
            tx = tx, raw = tx.serialize(), txid = tx.txid(), scriptSig = scriptSig, z = z, nFound = nFound,
            zCosig = zCosig, cosigSig = cosigSig, selection = sel, indices = sim.resolved.toMap(), simError = simError,
            revealed = res.slots.filter { isSecretSlot(it) }.map { mustGet(vals, it) },
        )
    }

    private fun mustGet(m: Map<String, ByteArray>, k: String): ByteArray = m[k] ?: throw IllegalStateException("no value for witness slot $k")
}
