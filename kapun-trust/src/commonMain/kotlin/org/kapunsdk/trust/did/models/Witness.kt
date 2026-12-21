package org.kapunsdk.trust.did.models

import kotlinx.serialization.Serializable
import org.kapunsdk.util.Value

@Serializable
data class WitnessParam(
    val threshold: Long,
    val witnesses: List<WitnessRef>,
)

@Serializable
data class WitnessRef(
    val id: String,
)

@Serializable
data class WitnessProof(
    val versionId: String,
    val proof: List<Value>,
)
