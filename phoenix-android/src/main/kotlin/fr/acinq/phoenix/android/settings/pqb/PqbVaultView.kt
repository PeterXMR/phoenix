package fr.acinq.phoenix.android.settings.pqb

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.MaterialTheme
import androidx.compose.material.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import fr.acinq.bitcoin.Satoshi
import fr.acinq.lightning.blockchain.electrum.balance
import fr.acinq.lightning.utils.sat
import fr.acinq.phoenix.PhoenixBusiness
import fr.acinq.phoenix.android.components.ProgressView
import fr.acinq.phoenix.android.components.buttons.Button
import fr.acinq.phoenix.android.components.buttons.FilledButton
import fr.acinq.phoenix.android.components.feedback.ErrorMessage
import fr.acinq.phoenix.android.components.inputs.TextInput
import fr.acinq.phoenix.android.components.layouts.Card
import fr.acinq.phoenix.android.components.layouts.CardHeader
import fr.acinq.phoenix.android.components.layouts.DefaultScreenHeader
import fr.acinq.phoenix.android.components.layouts.DefaultScreenLayout
import fr.acinq.phoenix.android.utils.negativeColor
import fr.acinq.phoenix.utils.extensions.confirmed

@Composable
fun PqbVaultView(business: PhoenixBusiness, onBackClick: () -> Unit) {
    val vm = viewModel<PqbVaultViewModel>(factory = PqbVaultViewModel.Factory(business))
    val vault = vm.vault.collectAsState().value
    val vaultUtxos = vm.vaultUtxos.collectAsState().value
    val state = vm.state.collectAsState().value
    val finalWallet by business.peerManager.finalWallet.collectAsState()
    var finalAddress by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { finalAddress = business.peerManager.getPeer().finalWallet?.finalAddress }

    DefaultScreenLayout {
        DefaultScreenHeader(onBackClick = onBackClick, title = "Post-quantum vault")

        Card(internalPadding = PaddingValues(16.dp), modifier = Modifier.fillMaxWidth()) {
            Text(text = "Private signet rehearsal", style = MaterialTheme.typography.body2)
            Spacer(Modifier.height(6.dp))
            Text(
                text = "The hash-to-DER puzzles of this vault are stubbed, so it is not quantum-safe. Never send mainnet coins to it.",
                style = MaterialTheme.typography.caption.copy(color = negativeColor),
            )
            Spacer(Modifier.height(12.dp))
            if (vault == null) {
                ProgressView(text = "Building the vault script…", padding = PaddingValues(0.dp))
            } else {
                Label("Lock", "${vault.lock.script.size}-byte bare script, PQB ${vault.lock.version}")
                Label("Script sha256", vault.lock.sha256Hex.take(16) + "…")
            }
        }

        CardHeader(text = "Phoenix final wallet")
        Card(internalPadding = PaddingValues(16.dp), modifier = Modifier.fillMaxWidth()) {
            Label("Confirmed", finalWallet?.let { w -> w.confirmed.filter { it.blockHeight > 0 }.balance.sats() } ?: "…")
            Spacer(Modifier.height(8.dp))
            Text(text = "Fund it at", style = MaterialTheme.typography.caption)
            SelectionContainer { Text(text = finalAddress ?: "…", style = MaterialTheme.typography.body1) }
        }

        CardHeader(text = "Lock coins into the vault")
        Card(internalPadding = PaddingValues(16.dp), modifier = Modifier.fillMaxWidth()) {
            var amount by remember { mutableStateOf("100000") }
            when (state) {
                is PqbVaultState.ReviewLock -> {
                    Label("Locked in the vault", state.amount.sats())
                    Label("Miner fee", state.fee.sats())
                    Label("Size", "${state.tx.weight() / 4} vB")
                    Label("Txid", state.tx.txid.toString().take(16) + "…")
                    Spacer(Modifier.height(12.dp))
                    ConfirmRow(confirmText = "Confirm lock", onConfirm = vm::confirm, onCancel = vm::reset)
                }
                else -> {
                    TextInput(
                        text = amount,
                        onTextChange = { amount = it.filter(Char::isDigit) },
                        staticLabel = "Amount (sat)",
                        keyboardType = KeyboardType.Number,
                        enabled = state !is PqbVaultState.Working,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(12.dp))
                    FilledButton(
                        text = "Review lock",
                        enabled = vault != null && state !is PqbVaultState.Working && amount.toLongOrNull() != null,
                        onClick = { amount.toLongOrNull()?.let { vm.reviewLock(it.sat) } },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }

        CardHeader(text = "Vault coins")
        Card(internalPadding = PaddingValues(16.dp), modifier = Modifier.fillMaxWidth()) {
            when {
                vaultUtxos == null -> ProgressView(text = "Asking Electrum…", padding = PaddingValues(0.dp))
                vaultUtxos.isEmpty() -> Text(text = "Nothing locked yet.", style = MaterialTheme.typography.caption)
                state is PqbVaultState.ReviewSpend -> {
                    Label("Back to Phoenix", state.received.sats())
                    Label("Miner fee", state.fee.sats())
                    Label("Size", "${state.spend.raw.size} B, scriptSig ${state.spend.scriptSig.size} B")
                    Label("To", state.destination.take(20) + "…")
                    Spacer(Modifier.height(8.dp))
                    Text(text = "Relay policy refuses this spend, so it goes straight to the miner.", style = MaterialTheme.typography.caption)
                    Spacer(Modifier.height(12.dp))
                    ConfirmRow(confirmText = "Confirm spend", onConfirm = vm::confirm, onCancel = vm::reset)
                }
                else -> Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    vaultUtxos.forEach { utxo ->
                        Label(utxo.value.sat.sats(), "${utxo.txid.toString().take(12)}…:${utxo.outputIndex}" + if (utxo.blockHeight > 0) " @${utxo.blockHeight}" else " unconfirmed")
                        FilledButton(
                            text = "Spend back to Phoenix",
                            enabled = state !is PqbVaultState.Working,
                            onClick = { vm.reviewSpend(utxo) },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }

        when (state) {
            is PqbVaultState.Working -> ProgressView(text = state.label)
            is PqbVaultState.Failed -> ErrorMessage(header = "PQB vault", details = state.message, modifier = Modifier.fillMaxWidth())
            is PqbVaultState.Mined -> Card(internalPadding = PaddingValues(16.dp), modifier = Modifier.fillMaxWidth()) {
                Text(text = "${state.what} mined miner-direct", style = MaterialTheme.typography.body2)
                Spacer(Modifier.height(8.dp))
                Label("Block", "${state.block.height}  ${state.block.block.take(16)}…")
                SelectionContainer { Text(text = state.txid, style = MaterialTheme.typography.caption) }
            }
            else -> Unit
        }
        Spacer(Modifier.height(40.dp))
    }
}

@Composable
private fun Label(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(text = label, style = MaterialTheme.typography.caption, modifier = Modifier.weight(1f))
        Text(text = value, style = MaterialTheme.typography.body1)
    }
}

@Composable
private fun ConfirmRow(confirmText: String, onConfirm: () -> Unit, onCancel: () -> Unit) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(text = "Cancel", onClick = onCancel, modifier = Modifier.weight(1f))
        FilledButton(text = confirmText, onClick = onConfirm, modifier = Modifier.weight(1f))
    }
}

private fun Satoshi.sats(): String = "%,d sat".format(sat)
