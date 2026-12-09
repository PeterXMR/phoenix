package fr.acinq.phoenix.android.settings.pqb

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import fr.acinq.bitcoin.Bitcoin
import fr.acinq.bitcoin.ByteVector
import fr.acinq.bitcoin.ByteVector32
import fr.acinq.bitcoin.Chain
import fr.acinq.bitcoin.KeyPath
import fr.acinq.bitcoin.Satoshi
import fr.acinq.bitcoin.Script
import fr.acinq.bitcoin.Transaction
import fr.acinq.bitcoin.TxIn
import fr.acinq.bitcoin.TxOut
import fr.acinq.lightning.blockchain.electrum.FinalWallet
import fr.acinq.lightning.blockchain.electrum.UnspentItem
import fr.acinq.lightning.utils.sat
import fr.acinq.lightning.utils.sum
import fr.acinq.phoenix.PhoenixBusiness
import fr.acinq.phoenix.pqb.AssembledSpend
import fr.acinq.phoenix.pqb.Funding
import fr.acinq.phoenix.pqb.Hashes
import fr.acinq.phoenix.pqb.PqbLock
import fr.acinq.phoenix.pqb.Spend
import fr.acinq.phoenix.pqb.toHex
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.slf4j.LoggerFactory
import fr.acinq.phoenix.pqb.TxOut as PqbTxOut

class PqbVault(val lock: PqbLock, val scriptHash: ByteVector32)

sealed class PqbVaultState {
    data object Idle : PqbVaultState()
    data class Working(val label: String) : PqbVaultState()
    data class ReviewLock(val tx: Transaction, val amount: Satoshi, val fee: Satoshi) : PqbVaultState()
    data class ReviewSpend(val spend: AssembledSpend, val vaultUtxo: UnspentItem, val received: Satoshi, val fee: Satoshi, val destination: String) : PqbVaultState()
    data class Mined(val what: String, val txid: String, val block: MinedBlock) : PqbVaultState()
    data class Failed(val message: String) : PqbVaultState()
}

class PqbVaultViewModel(private val business: PhoenixBusiness, private val miner: MinerDirect = MinerDirect()) : ViewModel() {
    private val log = LoggerFactory.getLogger(this::class.java)

    val vault = MutableStateFlow<PqbVault?>(null)
    val vaultUtxos = MutableStateFlow<List<UnspentItem>?>(null)
    val state = MutableStateFlow<PqbVaultState>(PqbVaultState.Idle)

    private val handler = CoroutineExceptionHandler { _, e ->
        log.error("pqb vault error: ", e)
        state.value = PqbVaultState.Failed(e.message ?: e::class.java.simpleName)
    }

    init {
        viewModelScope.launch(Dispatchers.Default + handler) {
            val keyManager = business.walletManager.keyManager.filterNotNull().first()
            check(keyManager.chain == Chain.Signet) { "the PQB vault rehearsal only runs on signet" }
            val entropy = keyManager.privateKey(KeyPath(VAULT_KEY_PATH)).value.toByteArray()
            val seed = PqbLock.vaultSeed(entropy, NETWORK, realPuzzles = false)
            val lock = PqbLock.build(seed, realPuzzles = false)
            vault.value = PqbVault(lock, ByteVector32(Hashes.sha256(lock.script).reversedArray()))
            log.info("pqb vault ready script_size={} sha256={}", lock.script.size, lock.sha256Hex)
            business.appConfigurationManager.electrumMessages.collect { refreshVaultUtxos() }
        }
    }

    private suspend fun refreshVaultUtxos() {
        val v = vault.value ?: return
        vaultUtxos.value = business.electrumClient.getScriptHashUnspents(v.scriptHash).sortedBy { it.blockHeight }
    }

    private suspend fun finalWallet(): FinalWallet = business.peerManager.getPeer().finalWallet ?: throw IllegalStateException("the final wallet is not available")

    private fun scriptOf(address: String): ByteVector {
        val script = Bitcoin.addressToPublicKeyScript(Chain.Signet.chainHash, address).right ?: throw IllegalArgumentException("invalid address $address")
        return ByteVector(Script.write(script))
    }

    fun reset() {
        state.value = PqbVaultState.Idle
    }

    fun reviewLock(amount: Satoshi) {
        val v = vault.value ?: return
        state.value = PqbVaultState.Working("Building the lock transaction…")
        viewModelScope.launch(Dispatchers.Default + handler) {
            require(amount >= MIN_VAULT) { "lock at least $MIN_VAULT" }
            val wallet = finalWallet()
            val utxos = wallet.wallet.walletStateFlow.value.utxos.filter { it.blockHeight > 0 }
            require(utxos.isNotEmpty()) { "the final wallet has no confirmed coins" }
            val total = utxos.map { it.amount }.sum()
            val changeScript = scriptOf(wallet.finalAddress)

            fun build(fee: Satoshi): Transaction {
                val change = total - amount - fee
                val outputs = listOf(TxOut(amount, ByteVector(v.lock.script))) + if (change >= DUST) listOf(TxOut(change, changeScript)) else emptyList()
                return Transaction(2, utxos.map { TxIn(it.outPoint, ByteVector.empty, 0xfffffffdL) }, outputs, 0)
            }

            val draft = wallet.signTransaction(build(0.sat)) ?: throw IllegalStateException("could not sign the lock transaction")
            val fee = ((draft.weight() + 3) / 4 * FEERATE_SAT_PER_VBYTE).sat
            require(total >= amount + fee) { "the final wallet holds $total, the lock needs ${amount + fee}" }
            val signed = wallet.signTransaction(build(fee)) ?: throw IllegalStateException("could not sign the lock transaction")
            val paid = total - signed.txOut.map { it.amount }.sum()
            log.info("pqb lock reviewed txid={} amount={} fee={}", signed.txid, amount, paid)
            state.value = PqbVaultState.ReviewLock(signed, amount, paid)
        }
    }

    fun reviewSpend(utxo: UnspentItem) {
        val v = vault.value ?: return
        state.value = PqbVaultState.Working("Assembling the post-quantum spend…")
        viewModelScope.launch(Dispatchers.Default + handler) {
            val destination = finalWallet().finalAddress
            val destinationScript = scriptOf(destination).toByteArray()
            val funding = Funding(utxo.txid.toString(), utxo.outputIndex, utxo.value)
            val draft = Spend.assemble(v.lock, funding, listOf(PqbTxOut(utxo.value - 1_000, destinationScript)))
            val fee = draft.raw.size.toLong() * FEERATE_SAT_PER_VBYTE
            require(utxo.value - fee >= DUST.sat) { "the vault output is too small to pay for its spend" }
            val spend = Spend.assemble(v.lock, funding, listOf(PqbTxOut(utxo.value - fee, destinationScript)))
            check(spend.simError == null) { "the script simulator rejected the spend: ${spend.simError}" }
            log.info("pqb spend reviewed txid={} size={} fee={}", spend.txid, spend.raw.size, fee)
            state.value = PqbVaultState.ReviewSpend(spend, utxo, (utxo.value - fee).sat, fee.sat, destination)
        }
    }

    fun confirm() {
        val (what, rawHex, txid) = when (val s = state.value) {
            is PqbVaultState.ReviewLock -> Triple("Lock", Transaction.write(s.tx).toHex(), s.tx.txid.toString())
            is PqbVaultState.ReviewSpend -> Triple("Spend", s.spend.raw.toHex(), s.spend.txid)
            else -> return
        }
        state.value = PqbVaultState.Working("Handing the transaction to the miner…")
        viewModelScope.launch(Dispatchers.Default + handler) {
            val block = withContext(Dispatchers.IO) { miner.submit(rawHex) }
            check(txid in block.txids) { "the miner mined ${block.txids} instead of $txid" }
            log.info("pqb {} mined txid={} block={} height={}", what, txid, block.block, block.height)
            state.value = PqbVaultState.Mined(what, txid, block)
            delay(1_500)
            refreshVaultUtxos()
        }
    }

    class Factory(private val business: PhoenixBusiness) : ViewModelProvider.Factory {
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            @Suppress("UNCHECKED_CAST")
            return PqbVaultViewModel(business) as T
        }
    }

    companion object {
        const val VAULT_KEY_PATH = "m/5156'/1'/0'"
        const val NETWORK = "signet"
        const val FEERATE_SAT_PER_VBYTE = 2L
        val DUST = 546.sat
        val MIN_VAULT = 10_000.sat
    }
}
