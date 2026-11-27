# Kapun SDK

The Kapun SDK is a Kotlin Multiplatform toolkit for building digital-identity wallets and verifiers on Android and iOS. It includes credential formats, DCQL, issuance, presentation, wallet, cryptography, trust, proximity, and visualization modules.

The repository also contains sample Android wallet and verifier applications and an iOS sample. The samples are demonstrations and may require application-specific wallet or backend configuration.

## What it covers

- Credential formats: ISO mdoc, SD-JWT VC, W3C Verifiable Credentials, and Open Badges
- Protocols and queries: OpenID4VCI, OpenID4VP, DCQL, and BLE proximity presentation
- Building blocks for wallets, issuers, verifiers, cryptography, trust, and credential visualization

The implementations follow the relevant [OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html), [OpenID4VP](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), [ISO/IEC 18013-5](https://www.iso.org/standard/69084.html), [SD-JWT VC](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/), [DCQL](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-digital-credentials-query-la), and [Open Badges](https://www.imsglobal.org/spec/ob/v3p0/) specifications.

## Project status

The project is actively evolving. Check the [releases](https://github.com/KapunSDK/kapun-sdk/releases) for published versions; APIs and implementation details may change between releases.

This project evolved from the former Heidi SDK and is now maintained as the Kapun SDK under the KapunSDK organization. Older documentation and package references may still use the Heidi name.

## Prerequisites

- JDK 17 or newer
- Android Studio for the Android samples
- Xcode 15.4 or newer for the iOS sample

## Build the samples

### Android

```bash
./gradlew :examples:android-wallet:assembleDebug
./gradlew :examples:android-wallet:installDebug

./gradlew :examples:android-verifier:assembleDebug
./gradlew :examples:android-verifier:installDebug
```

For a faster local debug build, compile only the ABI used by the connected device:

```bash
./gradlew :examples:android-wallet:assembleDebug -PandroidAbis=arm64-v8a
```

Release builds should omit this option so that all supported Android ABIs are included.
The -PandroidAbis option is provided by the UniFFI plugin v1.2.3.

Use Android-specific Gradle tasks such as assembleDebug rather than the root build task during
app development. The root build also runs JVM targets; on macOS that includes the macOS Rust
library needed by JVM/JNA binding generation.

Rust outputs are shared between SDK modules automatically in this checkout. The root build configures
all UniFFI modules to use the visible `cargo-target` directory, which is ignored by Git and survives
Gradle's `clean` task. This means developers do not need to set `CARGO_TARGET_DIR` for normal SDK
builds. To remove the Rust cache as well, run:

```bash
./gradlew cleanCargoCache
```

The modules also share their dependency builds through the `workspace-hack` crate, which
[cargo-hakari](https://docs.rs/cargo-hakari) generates. It gives every module the same features of
each third-party crate, so Cargo builds each of them once instead of once per module. When you add,
remove or change a Rust dependency, update it and commit the result; CI fails if it is out of date:

```bash
cargo install cargo-hakari --version 0.9.39 --locked
cargo hakari manage-deps --yes  # only changes something after a crate was added to the workspace
cargo hakari generate
```

The settings, including the crates kept out of `workspace-hack` and why, are in `.config/hakari.toml`.

When the SDK is included in another KMP project, the included SDK build still uses this same
checkout-local directory. If the consumer is configured as a separate Gradle build that does not
load the SDK root build configuration, set the same absolute path in both builds:

```bash
export CARGO_TARGET_DIR="/absolute/path/to/shared/cargo-target"
./gradlew :app:assembleDebug
```

### iOS

Open `sample-ios-kapun.xcodeproj` in Xcode, select a simulator or device, and run the `sample-ios-kapun` target. Device builds require your own provisioning profile. The sample requires iOS 16 or newer.

If the build needs Android SDK information, set `ANDROID_HOME` and create a root `local.properties` file containing:

```properties
sdk.dir=/path/to/your/android/sdk
```

The sample sources are available in [`examples/android-wallet`](examples/android-wallet), [`examples/android-verifier`](examples/android-verifier), and [`sample-ios-kapun.xcodeproj`](sample-ios-kapun.xcodeproj).

## BBS support

The Gradle build on this branch omits the BBS module. The Rust wallet keeps its BBS implementation behind the opt-in Cargo feature `bbs`. W3C credentials and Open Badges are separate Kapun modules and remain enabled.

## Use the published SDK

This branch builds Kapun 1.0.3 without BBS as version `1.0.3-nobbs1`. Once the variant is available in your Maven repository, use that version for all Kapun modules in your application.

```kotlin
dependencies {
    implementation("org.kapunsdk:kapun-wallet:1.0.3-nobbs1")
}
```

## Publish locally

To publish JVM artifacts to your local Maven repository:

```bash
./gradlew publishJvmPublicationToMavenLocal
```

The resulting JVM coordinates use the `org.kapunsdk` group, for example `org.kapunsdk:kapun-trust-jvm:1.0.3-nobbs1`. Publishing all targets requires the corresponding Rust toolchains. Release signing is disabled by default.

## Get involved

Bug reports and feature requests are welcome in the [issue tracker](https://github.com/KapunSDK/kapun-sdk/issues). See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Pull requests should include tests or a short explanation when tests are not applicable.

Please report security vulnerabilities privately according to the [security policy](SECURITY.md). By participating in this project, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

This project is licensed under the Apache License 2.0. See [LICENSE](./LICENSE).
