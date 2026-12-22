# Adding a credential format

This guide covers adding a credential format to the Kapun SDK and enabling it in a wallet. A format can be added at the DCQL layer, the wallet layer, or both, depending on the feature that needs it.

## How the format layers fit together

| Layer | Typical module | Responsibility |
| --- | --- | --- |
| Credential model and parser | `kapun-credentials` or a new `kapun-dcql-<format>` module | Parse and serialize the credential, expose claims, and identify supported DCQL format specifiers. |
| DCQL support | `kapun-dcql` and `kapun-dcql-<format>` | Match credentials to DCQL queries and build format-specific presentation tokens. |
| Wallet integration | `kapun-wallet-format-api` and `kapun-wallet-format-<format>` | Register the parser with the wallet and adapt inspection, issuance, DCQL presentation, and optional proximity behavior. |
| Application composition | The wallet application | Add the module dependency and select its provider in a `WalletCredentialFormatSet`. |

Existing modules are useful references: [SD-JWT](../kapun-dcql-sdjwt/), [mdoc](../kapun-dcql-mdoc/), [W3C SD-JWT](../kapun-dcql-w3c/), [BBS](../kapun-dcql-bbs/), and [Open Badges](../kapun-dcql-openbadges/) implement format support; their corresponding `kapun-wallet-format-*` modules connect those implementations to a wallet.

## 1. Decide what the format needs to support

Before writing a module, list the capabilities the format needs:

- **Credential parsing and DCQL matching:** needed when the SDK must recognize the credential in a query or verify a presentation.
- **Wallet storage and display:** provide inspection data such as claims, document type, validity dates, an OCA URL, or preview artwork.
- **OID4VCI issuance:** map protocol format identifiers and returned payloads to the wallet's stored metadata format ID.
- **OID4VP presentation:** create the format's presentation token for selected DCQL credentials.
- **Proximity presentation:** implement the mdoc proximity hooks only if this credential can be presented through that flow.

The wallet provider has default implementations for optional hooks. A parser-only integration does not need a wallet provider; a wallet integration can use an existing parser module.

## 2. Implement parsing and DCQL behavior

Follow the closest existing format module. A new DCQL module generally needs to:

1. Parse the serialized credential and expose its body and claim paths.
2. Implement the DCQL `CredentialLike`/`CredentialParser` behavior used by `kapun-dcql`: serialization, format specifiers, metadata matching, and claim lookup.
3. Register the parser with the shared DCQL runtime. Registration should be safe to call more than once because the runtime registry has process lifetime.
4. Implement query validation and presentation-token creation where the format supports presentations. Check the query's format identifier and disclose only requested claims.
5. Add focused tests for parsing, metadata mismatches, claim selection, and valid/invalid presentation cases.

If the format needs native Rust parsing or cryptography, place that crate under the module's `rust/` directory and use the existing UniFFI modules as examples. Add a new Kotlin Multiplatform module to `settings.gradle.kts`; add its Rust crate to the root Cargo workspace in `Cargo.toml` when it is a workspace crate. Keep target declarations and publication metadata consistent with neighboring modules.

## 3. Add a wallet format provider

Create a `kapun-wallet-format-<format>` module that depends on `kapun-wallet-format-api` and the parser/DCQL module it adapts. Implement `WalletCredentialFormatProvider`:

```kotlin
object ExampleWalletFormat : WalletCredentialFormatProvider {
    override val formatId = "example-format"
    override val metadataFormatIds = listOf("ExampleCredential")
    override val protocolFormatIds = listOf("example_vc")

    override fun register() {
        ExampleCredentialParser.register()
    }

    override fun inspect(payload: String): WalletCredentialFormatInspection? =
        runCatching {
            val credential = ExampleCredential.parse(payload)
            WalletCredentialFormatInspection(
                documentType = credential.type,
                claimsJson = credential.claimsJson,
            )
        }.getOrNull()
}
```

The parser and model names above are illustrative; replace them with the APIs for the format being added. Add `createPresentations` when the wallet should present this format through DCQL. Add `normalizePayload` only when the value stored by the wallet needs conversion before the shared parser accepts it. Implement proximity hooks only for formats that participate in that flow.

Keep the identifiers distinct in your design:

- `formatId` is the stable, unique identity of the wallet provider. It may differ from the format strings used in DCQL queries or issuance.
- `metadataFormatIds` are storage identifiers used by existing wallet records. Keep compatibility aliases here when older records use a different name.
- `protocolFormatIds` are OID4VCI format identifiers. Set them when the provider handles issuance for those identifiers.

The DCQL identifiers accepted by the parser are returned from `CredentialLike.formatSpecifiers()` in the DCQL module. Keep those aligned with the queries the wallet expects to handle.

If more than one provider can recognize a protocol or serialized payload, set `protocolFormatPriority` and/or override `resolveMetadataFormatId` so that the right provider claims it. See `SdJwtWalletFormat` and `W3cWalletFormat` for overlapping SD-JWT handling.

Use `dependencies` for provider modules that this provider requires at runtime. Those dependencies must also exist in the Gradle graph; the registry expands provider dependencies and registers them before the dependent provider.

## 4. Select the provider in the wallet application

The provider is opt-in. Add the module to the wallet application's Gradle dependencies, then include it in the app's fixed format set:

```kotlin
internal object AppWalletFormats : WalletCredentialFormatSet {
    override val providers: List<WalletCredentialFormatProvider> =
        listOf(
            ExampleWalletFormat,
            MdocWalletFormat,
        )
}
```

Pass that set to `KapunSdk.initialize`:

```kotlin
KapunSdk(context).initialize(credentialFormatSet = AppWalletFormats)
```

The [sample wallet format set](../examples/android-wallet/src/main/java/org/kapunsdk/sample/wallet/SampleWalletFormats.kt) and [sample wallet dependencies](../examples/android-wallet/build.gradle.kts) show the two pieces together. Every provider included in the set, including its declared provider dependencies, must be present in the application's build. Format registration is process-scoped: the first wallet initialization selects the format set for that process, so pass the same set to later initializations.

## 5. Connect issuance and wallet display

When supporting issuance, make sure the provider's `protocolFormatIds` match the identifiers sent by the issuer. `resolveMetadataFormatId` must return one of the provider's `metadataFormatIds` only when the payload is actually recognized. Override it when protocol IDs, payload shape, or aliases make the default inspection-based mapping ambiguous. Set `maxIssuanceBatchSize` only when the format has a real batch limit.

For useful wallet display, return the fields the wallet can consume from `inspect`: normalized claim JSON, document type, issued/expiry times, signature status, OCA URL, and preview image as applicable. A successful inspection should mean the payload is valid enough for the wallet to treat it as that format.

## 6. Verify the integration

Add tests in the new module's `commonTest` source set for parsing and format-specific behavior. For a wallet provider, cover at least:

- inspection succeeds for valid payloads and returns `null` for unrelated or malformed payloads;
- protocol identifiers map to the expected metadata ID;
- the presentation output is associated with the requested DCQL query ID;
- format dependencies register before their dependent provider;
- any supported normalization or proximity behavior.

Then check the app composition: the module is a Gradle dependency, its provider is in the `WalletCredentialFormatSet`, and the wallet initializes with that set. Existing example integrations to compare include [mdoc](../kapun-wallet-format-mdoc/src/commonMain/kotlin/org/kapunsdk/wallet/formats/mdoc/MdocWalletFormat.kt), [SD-JWT](../kapun-wallet-format-sdjwt/src/commonMain/kotlin/org/kapunsdk/wallet/formats/sdjwt/SdJwtWalletFormat.kt), and [Open Badges](../kapun-wallet-format-openbadges/src/commonMain/kotlin/org/kapunsdk/wallet/formats/openbadges/OpenBadgesWalletFormat.kt).
