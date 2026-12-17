package org.kapunsdk

import org.kapunsdk.dcql.ClaimsQuery

data class InvalidClaimsQuery(
    val claim: ClaimsQuery,
) : Exception("Invalid claims query")
