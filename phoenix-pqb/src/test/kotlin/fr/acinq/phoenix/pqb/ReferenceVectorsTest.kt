package fr.acinq.phoenix.pqb

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull

class ReferenceVectorsTest {

    private val vectors: JsonObject = Json.parseToJsonElement(
        javaClass.getResource("/pqb-vectors.json")!!.readText()
    ).jsonObject

    private fun JsonElement.str(key: String): String = jsonObject[key]!!.jsonPrimitive.content

    private fun JsonElement.optSeed(): ByteArray? =
        jsonObject["seed"].takeUnless { it == null || it is JsonNull }?.jsonPrimitive?.content?.hexToBytes()

    private fun JsonElement.real(): Boolean = jsonObject["real_puzzles"]!!.jsonPrimitive.content.toBoolean()

    @Test
    fun `every script is byte-identical to the reference`() {
        val scripts = vectors["scripts"]!!.jsonArray
        assertEquals(7, scripts.size)
        for (s in scripts) {
            val lock = PqbLock.build(s.optSeed(), s.real(), allowPublicSeed = true)
            val what = "seed=${s.optSeed()?.toHex()} real=${s.real()}"
            assertEquals(s.str("script"), lock.script.toHex(), what)
            assertEquals(s.str("sha256"), lock.sha256Hex, what)
            assertEquals(s.str("cosig_pubkey"), lock.detail.cosig.publicKey.toHex(), what)
            assertEquals(s.str("cosig_hash160"), lock.detail.cosig.hash160.toHex(), what)
            assertEquals(s.str("cosig_hash160"), Spend.cosigHashInScript(lock.script).toHex(), what)
            assertFalse(lock.script.toHex().contains(s.str("cosig_pubkey")), what)
            if (s.optSeed() == null) {
                assertEquals(s.str("published"), lock.sha256Hex)
                assertEquals(s.str("descriptor"), lock.descriptor)
            }
        }
    }

    @Test
    fun `assembled spends are byte-identical to the reference`() {
        val spends = vectors["spends"]!!.jsonArray
        assertEquals(6, spends.size)
        for (c in spends) {
            val o = c.jsonObject
            val lock = PqbLock.build(c.optSeed(), c.real())
            val funding = o["funding"]!!.jsonObject.let {
                Funding(it["txid"]!!.jsonPrimitive.content, it["vout"]!!.jsonPrimitive.int, it["amount"]!!.jsonPrimitive.long)
            }
            val outputs = o["outputs"]!!.jsonArray.map {
                val pair = it.jsonArray
                TxOut(pair[0].jsonPrimitive.long, pair[1].jsonPrimitive.content.hexToBytes())
            }
            val selection = o["selection"].takeUnless { it is JsonNull }?.jsonArray?.map { row -> row.jsonArray.map { it.jsonPrimitive.int } }
            val menuPick = o["menu_pick"]!!.jsonObject.mapValues { it.value.jsonPrimitive.int }
            val pinNonce = o["pin_nonce"].takeUnless { it is JsonNull }?.jsonPrimitive?.content?.let { BigInteger(it) }
            val puzzleKeys = o["puzzle_keys"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content.hexToBytes() }
            val sp = Spend.assemble(
                lock, funding, outputs,
                SpendOptions(selection = selection, menuPick = menuPick, pinNonce = pinNonce, puzzleKeys = puzzleKeys)
            )
            val what = "real=${c.real()} sel=${selection != null} pin=$pinNonce"
            assertEquals(o["nfound"]!!.jsonArray.map { it.jsonPrimitive.int }, sp.nFound, what)
            assertEquals(o["z"]!!.jsonArray.map { it.jsonPrimitive.content }, sp.z.map { it.toHex32() }, what)
            assertEquals(c.str("z_cosig"), sp.zCosig.toHex32(), what)
            assertEquals(c.str("tx"), sp.raw.toHex(), what)
            assertEquals(c.str("txid"), sp.txid, what)
            assertNull(sp.simError, what)
            assertEquals(o["revealed"]!!.jsonArray.map { it.jsonPrimitive.content }, sp.revealed.map { it.toHex() }.sorted(), what)
            assertEquals(c.str("cosig_sig"), sp.cosigSig.toHex(), what)
        }
    }
}
