package fr.acinq.phoenix.pqb

import fr.acinq.bitcoin.Base58Check
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assume.assumeTrue
import java.math.BigDecimal
import java.math.BigInteger
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SignetRehearsalTest {

    private val rpcUrl: String? = System.getenv("PQB_SIGNET_RPC")

    private class RpcException(message: String) : Exception(message)

    private class Rpc(url: String) {
        private val uri = URI(url)
        private val auth = "Basic " + Base64.getEncoder().encodeToString(uri.userInfo.toByteArray())
        private val endpoint = URI(uri.scheme, null, uri.host, uri.port, uri.path, null, null)
        private val http = HttpClient.newHttpClient()

        fun call(method: String, vararg params: Any?, wallet: String? = null): JsonElement {
            val body = buildJsonObject {
                put("jsonrpc", "1.0")
                put("id", "pqb")
                put("method", method)
                put("params", JsonArray(params.map { toJson(it) }))
            }.toString()
            val target = if (wallet != null) endpoint.resolve("/wallet/$wallet") else endpoint
            val req = HttpRequest.newBuilder(target).header("Authorization", auth).POST(HttpRequest.BodyPublishers.ofString(body)).build()
            val res = Json.parseToJsonElement(http.send(req, HttpResponse.BodyHandlers.ofString()).body()).jsonObject
            val err = res["error"]
            if (err != null && err !is JsonNull) throw RpcException("$method: $err")
            return res["result"]!!
        }

        private fun toJson(v: Any?): JsonElement = when (v) {
            null -> JsonNull
            is JsonElement -> v
            is String -> JsonPrimitive(v)
            is Number -> JsonPrimitive(v)
            is Boolean -> JsonPrimitive(v)
            is List<*> -> JsonArray(v.map { toJson(it) })
            else -> error("unsupported rpc param $v")
        }
    }

    private fun Rpc.mineMinerDirect(address: String, rawTxs: List<String>): String {
        var last: Exception? = null
        repeat(120) {
            try {
                return call("generateblock", address, rawTxs).jsonObject["hash"]!!.jsonPrimitive.content
            } catch (e: RpcException) {
                if (e.message?.contains("Failed to make block") != true) throw e
                last = e
                Thread.sleep(1000)
            }
        }
        throw IllegalStateException("could not find a block", last)
    }

    private fun Rpc.confirmations(txid: String): Int =
        call("getrawtransaction", txid, true).jsonObject["confirmations"]?.jsonPrimitive?.int ?: 0

    private fun Rpc.rejectReason(rawHex: String): String? {
        val r = call("testmempoolaccept", listOf(rawHex)).jsonArray[0].jsonObject
        return if (r["allowed"]!!.jsonPrimitive.content.toBoolean()) null else r["reject-reason"]!!.jsonPrimitive.content
    }

    @Test
    fun `stubbed-puzzle vault is locked and spent miner-direct on the private signet`() {
        assumeTrue("set PQB_SIGNET_RPC=http://user:pass@127.0.0.1:38332 to run", rpcUrl != null)
        val rpc = Rpc(rpcUrl!!)
        assertEquals("signet", rpc.call("getblockchaininfo").jsonObject["chain"]!!.jsonPrimitive.content)

        val entropy = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val seed = PqbLock.vaultSeed(entropy, "signet", realPuzzles = false)
        val lock = PqbLock.build(seed, realPuzzles = false)
        assertEquals(4696, lock.script.size)

        val depositSecret = ScriptGenerator.secret(seed, "signet-deposit").toBigIntU().mod(Secp.N - BigInteger.ONE) + BigInteger.ONE
        val depositPub = Secp.publicKeyOf(depositSecret)
        val depositH160 = Hashes.hash160(depositPub)
        val depositAddress = Base58Check.encode(0x6f.toByte(), depositH160)
        val p2pkh = byteArrayOf(0x76, 0xa9.toByte(), 0x14) + depositH160 + byteArrayOf(0x88.toByte(), 0xac.toByte())

        val minerAddress = rpc.call("getnewaddress", wallet = "miner").jsonPrimitive.content
        val minerSpk = rpc.call("getaddressinfo", minerAddress, wallet = "miner").jsonObject["scriptPubKey"]!!.jsonPrimitive.content.hexToBytes()

        val depositTxid = rpc.call("sendtoaddress", depositAddress, BigDecimal("0.001"), wallet = "miner").jsonPrimitive.content
        rpc.call("generatetoaddress", 1, minerAddress, 1_000_000_000)
        val depositVout = rpc.call("getrawtransaction", depositTxid, true).jsonObject["vout"]!!.jsonArray
            .first { it.jsonObject["scriptPubKey"]!!.jsonObject["hex"]!!.jsonPrimitive.content == p2pkh.toHex() }
            .jsonObject["n"]!!.jsonPrimitive.int

        val vaultSats = 90_000L
        val unsignedFunding = LegacyTx(2, listOf(TxIn(depositTxid, depositVout, ByteArray(0), 0xffffffffL)), listOf(TxOut(vaultSats, lock.script)), 0)
        val fundingSig = Secp.signDer(unsignedFunding.legacySighashAll(0, p2pkh), depositSecret) + 0x01.toByte()
        val funding = unsignedFunding.copy(vin = listOf(unsignedFunding.vin[0].copy(scriptSig = Push.data(fundingSig) + Push.data(depositPub))))
        val fundingTxid = funding.txid()
        println("funding  $fundingTxid  ${funding.serialize().size} B  mempool: ${rpc.rejectReason(funding.serialize().toHex()) ?: "accepted"}")
        val fundingBlock = rpc.mineMinerDirect(minerAddress, listOf(funding.serialize().toHex()))
        assertTrue(rpc.confirmations(fundingTxid) >= 1)
        println("funding mined in $fundingBlock")

        val spend = Spend.assemble(lock, Funding(fundingTxid, 0, vaultSats), listOf(TxOut(80_000L, minerSpk)))
        assertNull(spend.simError)
        val spendReject = rpc.rejectReason(spend.raw.toHex())
        println("spend    ${spend.txid}  ${spend.raw.size} B  mempool: ${spendReject ?: "accepted"}")
        assertNotNull(spendReject, "a PQB spend must break relay policy, so it can only go miner-direct")

        val attacker = rpc.call("getnewaddress", wallet = "miner").jsonPrimitive.content
        val attackerSpk = rpc.call("getaddressinfo", attacker, wallet = "miner").jsonObject["scriptPubKey"]!!.jsonPrimitive.content.hexToBytes()
        val redirected = spend.tx.copy(vout = listOf(TxOut(80_000L, attackerSpk)))
        val redirectError = runCatching { rpc.call("generateblock", minerAddress, listOf(redirected.serialize().toHex())) }.exceptionOrNull()
        println("redirect attempt: ${redirectError?.message}")
        assertNotNull(redirectError)
        assertFalse(redirectError.message!!.contains("Failed to make block"), "the redirected spend must fail validation, not proof of work")

        val spendBlock = rpc.mineMinerDirect(minerAddress, listOf(spend.raw.toHex()))
        assertTrue(rpc.confirmations(spend.txid) >= 1)
        assertTrue(rpc.call("gettxout", fundingTxid, 0) is JsonNull)
        println("spend mined in $spendBlock")
    }
}
