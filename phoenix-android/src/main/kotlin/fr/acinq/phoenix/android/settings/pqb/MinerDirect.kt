package fr.acinq.phoenix.android.settings.pqb

import fr.acinq.phoenix.data.platformSignetHost
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket

data class MinedBlock(val block: String, val height: Int, val txids: List<String>)

class MinerDirect(private val host: String = platformSignetHost(), private val port: Int = 50010) {

    fun submit(rawTxHex: String): MinedBlock {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), 5_000)
            socket.soTimeout = 300_000
            val request = JSONObject().put("id", 1).put("method", "submit").put("params", JSONArray().put(rawTxHex))
            socket.getOutputStream().bufferedWriter().apply {
                write(request.toString())
                write("\n")
                flush()
            }
            val line = socket.getInputStream().bufferedReader().readLine() ?: throw IllegalStateException("the miner closed the connection")
            val response = JSONObject(line)
            if (response.has("error")) throw IllegalStateException(response.getString("error"))
            val result = response.getJSONObject("result")
            val txids = result.getJSONArray("txids")
            return MinedBlock(
                block = result.getString("block"),
                height = result.getInt("height"),
                txids = List(txids.length()) { txids.getString(it) },
            )
        }
    }
}
