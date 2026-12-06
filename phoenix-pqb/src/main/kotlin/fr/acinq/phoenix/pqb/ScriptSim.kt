package fr.acinq.phoenix.pqb

class ScriptException(message: String) : Exception(message)

class Item(var data: ByteArray, val origin: String = "?", val taint: Boolean = false) {
    fun copy(taint: Boolean = this.taint) = Item(data, origin, taint)
}

private class Fetch(val taint: Boolean, val pos: Int)

class ScriptSim(
    val tok: List<Token>,
    stack: List<Item>,
    private val minResolver: ((ScriptSim, Item) -> Unit)? = null,
    private val rollResolver: ((ScriptSim, Item) -> Unit)? = null,
) {
    var st: MutableList<Item> = stack.toMutableList()
    var i = 0
    private val cond = mutableListOf<Boolean>()
    val resolved = LinkedHashMap<String, Int>()
    private val fetches = mutableListOf<Fetch>()

    private fun pop(): Item = if (st.isEmpty()) throw ScriptException("INVALID_STACK_OPERATION") else st.removeAt(st.size - 1)

    fun run() {
        while (i < tok.size) step()
    }

    fun firstTaintedFetch(): Int? = fetches.firstOrNull { it.taint }?.pos

    fun step() {
        val t = tok[i++]
        val op = t.op
        if (op == 0x63 || op == 0x64 || op == 0x67 || op == 0x68) {
            val exec = cond.all { it }
            when (op) {
                0x63, 0x64 -> {
                    var v = false
                    if (exec) {
                        if (st.isEmpty()) throw ScriptException("UNBALANCED_CONDITIONAL")
                        v = castToBool(pop().data)
                        if (op == 0x64) v = !v
                    }
                    cond += v
                }
                0x67 -> {
                    if (cond.isEmpty()) throw ScriptException("UNBALANCED_CONDITIONAL")
                    cond[cond.size - 1] = !cond.last()
                }
                else -> {
                    if (cond.isEmpty()) throw ScriptException("UNBALANCED_CONDITIONAL")
                    cond.removeAt(cond.size - 1)
                }
            }
            return
        }
        if (cond.isNotEmpty() && !cond.all { it }) return
        when {
            op <= 0x4e && t.data != null -> st += Item(t.data, "script@${t.pc}")
            op == 0x4f -> st += Item(byteArrayOf(0x81.toByte()), "script@${t.pc}")
            op in 0x51..0x60 -> st += Item(Push.scriptNum(op - 0x50), "script@${t.pc}")
            else -> exec(t.pc, op)
        }
    }

    private fun need(k: Int) {
        if (st.size < k) throw ScriptException("INVALID_STACK_OPERATION")
    }

    private fun top(k: Int = 0) = st[st.size - 1 - k]

    private fun exec(pc: Int, op: Int) {
        when (op) {
            0x61 -> Unit
            0x69 -> if (!castToBool(pop().data)) throw ScriptException("VERIFY")
            0x75 -> pop()
            0x6d -> { pop(); pop() }
            0x6e -> { need(2); val a = top(1).copy(); val b = top(0).copy(); st += a; st += b }
            0x76 -> { need(1); st += top().copy() }
            0x77 -> { need(2); st.removeAt(st.size - 2) }
            0x78 -> { need(2); st += top(1).copy() }
            0x7c -> { need(2); val n = st.size; val x = st[n - 1]; st[n - 1] = st[n - 2]; st[n - 2] = x }
            0x7d -> { need(2); st.add(st.size - 2, top().copy()) }
            0x7b -> { need(3); st += st.removeAt(st.size - 3) }
            0x79, 0x7a -> {
                need(2)
                val idx = pop()
                rollResolver?.invoke(this, idx)
                val n = scriptNumValue(idx.data)
                if (n < 0 || n >= st.size) throw ScriptException("INVALID_STACK_OPERATION")
                val pos = st.size - 1 - n
                val v = st[pos]
                fetches += Fetch(idx.taint, pos)
                if (op == 0x7a) {
                    st.removeAt(pos)
                    st += v
                } else {
                    st += v.copy()
                }
            }
            0xa3, 0xa4, 0x93, 0x94 -> {
                need(2)
                val aIt = top(1)
                if (op == 0xa3 && minResolver != null && aIt.origin.startsWith("sigslot:") && !resolved.containsKey(aIt.origin.substring(8))) {
                    minResolver.invoke(this, aIt)
                }
                val b = scriptNumValue(top(0).data)
                val a = scriptNumValue(top(1).data)
                val taint = top(0).taint || top(1).taint
                pop(); pop()
                val r = when (op) {
                    0xa3 -> minOf(a, b)
                    0xa4 -> maxOf(a, b)
                    0x93 -> a + b
                    else -> a - b
                }
                st += Item(Push.scriptNum(r), "computed@$pc", if (op == 0xa3) true else taint)
            }
            0x74 -> st += Item(Push.scriptNum(st.size), "computed@$pc")
            0x82 -> { need(1); st += Item(Push.scriptNum(top().data.size), "computed@$pc") }
            0x87, 0x88 -> {
                val a = pop()
                val b = pop()
                val eq = a.data.contentEquals(b.data)
                if (op == 0x88) {
                    if (!eq) throw ScriptException("EQUALVERIFY")
                } else {
                    st += Item(if (eq) byteArrayOf(1) else ByteArray(0), "computed@$pc")
                }
            }
            0xa6, 0xa7, 0xa8, 0xa9, 0xaa -> {
                need(1)
                val f: (ByteArray) -> ByteArray = when (op) {
                    0xa6 -> Hashes::ripemd160
                    0xa7 -> Hashes::sha1
                    0xa8 -> Hashes::sha256
                    0xa9 -> Hashes::hash160
                    else -> Hashes::hash256
                }
                val t = top()
                st[st.size - 1] = Item(f(t.data), "computed@$pc", t.taint)
            }
            0xac, 0xad -> {
                pop(); pop()
                if (op == 0xac) st += Item(byteArrayOf(1), "computed@$pc")
            }
            0xae, 0xaf -> {
                val nk = scriptNumValue(top().data)
                val ns = scriptNumValue(st[st.size - (2 + nk)].data)
                val k = 3 + nk + ns
                st.subList(st.size - k, st.size).clear()
                if (op == 0xae) st += Item(byteArrayOf(1), "computed@$pc")
            }
            else -> throw ScriptException("unimplemented opcode 0x${op.toString(16)} at $pc")
        }
    }

    companion object {
        fun scriptNumValue(b: ByteArray, maxSize: Int = 4): Int {
            if (b.size > maxSize) throw ScriptException("UNKNOWN_ERROR (CScriptNum overflow)")
            if (b.isEmpty()) return 0
            var v = 0L
            for (k in b.indices.reversed()) v = v * 256 + (b[k].toInt() and 0xff)
            if (b.last().toInt() and 0x80 != 0) v = -(v - 0x80L * (1L shl (8 * (b.size - 1))))
            return v.toInt()
        }

        fun castToBool(v: ByteArray): Boolean {
            for (k in v.indices) {
                if (v[k].toInt() != 0) return !(k == v.size - 1 && (v[k].toInt() and 0xff) == 0x80)
            }
            return false
        }

        private fun uniqueTarget(sim: ScriptSim, want: ByteArray, slot: String): Int {
            val hits = sim.st.indices.filter { sim.st[it].data.contentEquals(want) && sim.st[it].origin.startsWith("script@") }
            if (hits.size != 1) throw ScriptException("resolver: $slot -> ${hits.size} candidate targets (want exactly 1)")
            return hits[0]
        }

        fun minResolver(targets: Map<String, ByteArray>): (ScriptSim, Item) -> Unit = { sim, idx ->
            val slot = idx.origin.substring(8)
            val want = targets[slot]
            if (want != null) {
                val pos = uniqueTarget(sim, want, slot)
                fun probe(value: Int): Int? {
                    val sb = ScriptSim(sim.tok, emptyList())
                    sb.st = sim.st.map { if (it === idx) Item(Push.scriptNum(value), it.origin, it.taint) else it }.toMutableList()
                    sb.i = sim.i - 1
                    repeat(24) {
                        if (sb.i >= sb.tok.size) return null
                        try {
                            sb.step()
                        } catch (e: ScriptException) {
                            return null
                        }
                        sb.firstTaintedFetch()?.let { return it }
                    }
                    return null
                }
                val p0 = probe(0) ?: throw ScriptException("resolver: probe found no tainted fetch")
                val p1 = probe(1) ?: throw ScriptException("resolver: probe found no tainted fetch")
                if (p1 - p0 != -1) throw ScriptException("resolver: unexpected slope ${p1 - p0}")
                val v = p0 - pos
                sim.resolved[slot] = v
                idx.data = Push.scriptNum(v)
            }
        }

        fun rollResolver(targets: Map<String, ByteArray>): (ScriptSim, Item) -> Unit = { sim, idx ->
            if (idx.origin.startsWith("sigslot:")) {
                val slot = idx.origin.substring(8)
                val want = targets[slot]
                if (want != null) {
                    val known = sim.resolved[slot]
                    val v = known ?: (sim.st.size - 1 - uniqueTarget(sim, want, slot)).also { sim.resolved[slot] = it }
                    idx.data = Push.scriptNum(v)
                }
            }
        }
    }
}
