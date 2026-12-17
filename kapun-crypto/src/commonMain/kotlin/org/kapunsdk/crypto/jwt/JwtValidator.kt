package org.kapunsdk.crypto.jwt

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import org.kapunsdk.crypto.GenericJwtVerifier
import org.kapunsdk.crypto.parseEncodedJwtHeader
import org.kapunsdk.crypto.parseEncodedJwtPayload
import org.kapunsdk.crypto.validateJwtWithJwkAndValidator
import org.kapunsdk.util.Value
import org.kapunsdk.util.extensions.get
import org.kapunsdk.util.extensions.json
import org.kapunsdk.crypto.JwtValidator as RustValidator

data class JwtValidator(
    val requiredClaims: Map<String, Value>? = null,
) : RustValidator {
    override fun validateBody(body: Value): Boolean {
        if (requiredClaims == null) {
            return true
        }
        for (entry in requiredClaims) {
            val a = body[entry.key]
            if (a != entry.value) {
                return false
            }
        }
        return true
    }

    override fun validateHeader(header: Value): Boolean = true
}

class Jwt(
    private val jwt: String,
    private val validator: JwtValidator,
    private val validityAt: Long? = null,
) {
    fun getHeader(): JsonElement {
        val h = parseEncodedJwtHeader(jwt) ?: return JsonNull
        val o = runCatching { json.parseToJsonElement(h) }.getOrNull() ?: return JsonNull
        return o
    }

    fun insecureGetPayload(): JsonElement {
        val p = parseEncodedJwtPayload(jwt) ?: return JsonNull
        val o = runCatching { json.parseToJsonElement(p) }.getOrNull() ?: return JsonNull
        return o
    }

    fun validateJwt(jwk: Value): Boolean {
        val validator = GenericJwtVerifier(jwtValidator = validator, timeOfValidity = validityAt)
        return validateJwtWithJwkAndValidator(jwt, jwk, validator)
    }

    fun validateJwtWithType(
        type: String,
        jwk: Value,
    ): Boolean {
        val validator = GenericJwtVerifier(ty = type, jwtValidator = validator, timeOfValidity = validityAt)
        return validateJwtWithJwkAndValidator(jwt, jwk, validator)
    }
}
