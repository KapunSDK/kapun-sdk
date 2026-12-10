/* Copyright 2024 Ubique Innovation AG

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
 */
package org.kapunsdk.sample.wallet.feature.proximity

import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.kapunsdk.proximity.wallet.ProximityWalletState
import org.kapunsdk.sample.wallet.compose.components.QrCodeImage
import org.kapunsdk.sample.wallet.feature.scanner.QrScannerScreen
import org.kapunsdk.sample.wallet.feature.scanner.QrScannerScreenCallbacks
import org.kapunsdk.sample.wallet.feature.scanner.QrScannerViewModel

@Composable
fun ProximityScreen(
    proximityState: State<ProximityWalletState>,
    formatDemoStatus: State<String>,
    qrScannerViewModel: QrScannerViewModel,
    scannerCallbacks: QrScannerScreenCallbacks,
    onRunFormatDemoClicked: (SampleFormatDemo, String?, String?, String?, String?) -> Unit,
    onSubmitDocumentClicked: () -> Unit,
    onStartEngagementClicked: () -> Unit,
    onResetState: () -> Unit,
) {
    var showFormatDemo by remember { mutableStateOf(false) }
    Scaffold { innerPadding ->
        if (showFormatDemo) {
            FormatPresentationDemoScreen(
                status = formatDemoStatus,
                onBack = { showFormatDemo = false },
                onRun = onRunFormatDemoClicked,
            )
        } else {
            Column(Modifier.fillMaxSize().padding(innerPadding)) {
                Button(onClick = { showFormatDemo = true }) {
                    Text("Test credential formats")
                }

                AnimatedContent(
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    targetState = proximityState.value,
                    contentKey = { it.javaClass.simpleName },
                ) { state ->
                    var reverseEngagement by remember { mutableStateOf(false) }

                    Column(Modifier.fillMaxSize()) {
                        Row {
                            Button(onClick = {
                                reverseEngagement = !reverseEngagement
                            }) {
                                Text("switch engagement")
                            }
                            Button(onClick = {
                                reverseEngagement = false
                                onResetState()
                            }) {
                                Text("Reset")
                            }
                            if (!reverseEngagement) {
                                Button(onClick = {
                                    onStartEngagementClicked()
                                }) {
                                    Text("Start")
                                }
                            }
                        }

                        when (state) {
                            is ProximityWalletState.Initial, ProximityWalletState.Disconnected -> {
                                if (reverseEngagement) {
                                    QrScannerScreen(
                                        qrScannerViewModel,
                                        scannerCallbacks,
                                    )
                                } else {
                                    Text("Waiting to start engagement")
                                }
                            }

                            is ProximityWalletState.ReadyForEngagement -> {
                                QrCodeImage(
                                    state.qrCodeData,
                                    modifier =
                                        Modifier
                                            .fillMaxWidth()
                                            .aspectRatio(1f),
                                )
                            }

                            is ProximityWalletState.Connecting -> {
                                Text("Connecting to ${state.verifierName}")
                            }

                            is ProximityWalletState.Connected -> {
                                Text("Connected to ${state.verifierName}")
                            }

                            is ProximityWalletState.RequestingDocuments -> {
                                Column(Modifier.verticalScroll(rememberScrollState())) {
                                    Text("Verifier requests documents: ${state.request}", maxLines = 20)
                                    Button(onClick = onSubmitDocumentClicked) {
                                        Text("Submit document")
                                    }
                                }
                            }

                            is ProximityWalletState.SubmittingDocuments -> {
                                Text("Submitting documents to verifier")
                            }

                            is ProximityWalletState.PresentationCompleted -> {
                                Text("Verification completed")
                            }

                            is ProximityWalletState.Error -> {
                                Text(state.error.message)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FormatPresentationDemoScreen(
    status: State<String>,
    onBack: () -> Unit,
    onRun: (SampleFormatDemo, String?, String?, String?, String?) -> Unit,
) {
    var bbsCredential by remember { mutableStateOf("") }
    var bbsIssuerPublicKey by remember { mutableStateOf("") }
    var bbsIssuerId by remember { mutableStateOf("") }
    var bbsIssuerKeyId by remember { mutableStateOf("") }
    var openBadgeCredential by remember { mutableStateOf("") }

    Column(
        Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
    ) {
        Button(onClick = onBack) { Text("Back to proximity demo") }
        Text("DCQL credential format demos")
        Text(
            "Each button creates a DCQL query, selects a credential, then dispatches presentation creation through the active format registry.",
        )

        SampleFormatDemo.entries
            .filterNot { it.requiresExternalCredential }
            .forEach { format ->
                Button(onClick = { onRun(format, null, null, null, null) }) {
                    Text("Issue + present ${format.title}")
                }
            }

        Text("BBS uses an issuer-signed credential; paste one here to select and present it.")
        OutlinedTextField(
            value = bbsCredential,
            onValueChange = { bbsCredential = it },
            label = { Text("BBS credential") },
            modifier = Modifier.fillMaxWidth(),
            minLines = 2,
        )
        OutlinedTextField(
            value = bbsIssuerPublicKey,
            onValueChange = { bbsIssuerPublicKey = it },
            label = { Text("BBS issuer public key") },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = bbsIssuerId,
            onValueChange = { bbsIssuerId = it },
            label = { Text("BBS issuer ID") },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = bbsIssuerKeyId,
            onValueChange = { bbsIssuerKeyId = it },
            label = { Text("BBS issuer key ID") },
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = { onRun(SampleFormatDemo.BBS, bbsCredential, bbsIssuerPublicKey, bbsIssuerId, bbsIssuerKeyId) },
        ) {
            Text("Select + present BBS")
        }

        Text("Open Badges uses an issuer-signed Open Badge 3.0 JSON credential.")
        OutlinedTextField(
            value = openBadgeCredential,
            onValueChange = { openBadgeCredential = it },
            label = { Text("Open Badge credential JSON") },
            modifier = Modifier.fillMaxWidth(),
            minLines = 3,
        )
        Button(onClick = { onRun(SampleFormatDemo.OPEN_BADGES, openBadgeCredential, null, null, null) }) {
            Text("Select + present Open Badge")
        }

        Text(status.value)
    }
}
