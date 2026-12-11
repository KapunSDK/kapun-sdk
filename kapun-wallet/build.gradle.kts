import dev.oxikt.gradle.plugin.extensions.useRustUpLinker

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.kotlin.atomicfu)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.compose.multiplatform)
    alias(libs.plugins.compose.compiler)
    alias(libs.plugins.sqldelight)
    alias(libs.plugins.android.kotlin.multiplatform.library)
    alias(libs.plugins.skie)
    alias(libs.plugins.oxikt.plugin)
    alias(libs.plugins.vanniktech.publish)
    alias(libs.plugins.buildconfig)
}

// KapunSdkInfo (version + short git commit) so a build always knows exactly which SDK build it
// is - useful when comparing what a host app logs/displays against what was actually built.
// The plugin regenerates on every build by default, so the commit hash stays accurate even
// across builds with no other Kotlin/Rust changes.
val gitCommit =
    runCatching {
        providers
            .exec {
                workingDir = rootDir
                commandLine("git", "rev-parse", "--short", "HEAD")
                isIgnoreExitValue = true
            }.standardOutput.asText
            .get()
            .trim()
    }.getOrNull()?.takeIf { it.isNotEmpty() } ?: "unknown"

buildConfig {
    className("KapunSdkInfo")
    packageName("org.kapunsdk.wallet")
    useKotlinOutput { internalVisibility = false }

    buildConfigField("VERSION", project.version.toString())
    buildConfigField("GIT_COMMIT", gitCommit)
}

kotlin {
    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    sourceSets.all {
        languageSettings {
            optIn("kotlin.time.ExperimentalTime")
        }
    }

    jvmToolchain(17)

    android {
        namespace = "org.kapunsdk.wallet"
        compileSdk =
            libs.versions.android.compileSdk
                .get()
                .toInt()
        minSdk =
            libs.versions.android.minSdk
                .get()
                .toInt()

        optimization {
            consumerKeepRules.publish = true
            consumerKeepRules.file(rootProject.file("consumer-jna-rules.pro"))
        }
    }

    jvm()

    listOf(
        iosArm64(),
        iosSimulatorArm64(),
    ).forEach { iosTarget ->
        iosTarget.binaries.framework {
            baseName = "kapun-wallet"
            isStatic = true

            export(projects.kapunUtil)
            export(projects.kapunCredentialCore)
            export(projects.kapunWalletFormatApi)
            export(projects.kapunIssuance)
            export(projects.kapunPresentation)
            export(projects.kapunTrust)
            export(projects.kapunProximity)
            export(projects.kapunVisualization)
        }

        iosTarget.binaries.all {
        }

        iosTarget.compilations.configureEach {
            useRustUpLinker()
        }
    }

    sourceSets {
        all {
            languageSettings.optIn("kotlin.uuid.ExperimentalUuidApi")
        }

        commonMain.dependencies {
            api(project(":kapun-util"))
            api(project(":kapun-credential-core"))
            api(project(":kapun-dcql"))
            api(project(":kapun-wallet-format-api"))
            implementation(project(":kapun-crypto"))
            api(project(":kapun-issuance"))
            api(project(":kapun-presentation"))
            api(project(":kapun-trust"))
            api(project(":kapun-proximity"))
            api(project(":kapun-visualization"))

            implementation(libs.kotlin.coroutines)
            implementation(libs.kotlin.datetime)
            implementation(libs.kotlin.serialization)

            implementation(libs.koin.core)

            implementation(libs.skie)
            implementation(libs.sqldelight.coroutines)
            implementation(libs.ktor.client.cio)
            implementation(libs.ktor.serialization.json)
            implementation(libs.ktor.client.content.negotiation)

            implementation(libs.owf.identity)

            // Compose Resources (currently only used for tests, but doesn't work in commonTest)
            implementation("org.jetbrains.compose.runtime:runtime:${libs.versions.compose.multiplatform.get()}")
            implementation(
                "org.jetbrains.compose.components:components-resources:${libs.versions.compose.multiplatform.get()}",
            )
        }

        commonTest.dependencies {
            implementation(libs.kotlin.test)
        }

        androidMain.dependencies {
            implementation(libs.koin.android)
            implementation(libs.sqldelight.android)
            implementation("net.java.dev.jna:jna:5.18.1@aar") // Android-compatible
        }

        iosMain.dependencies {
            implementation(libs.sqldelight.native)
            implementation(libs.ktor.client.darwin)
        }
    }
}

sqldelight {
    databases {
        create("KapunDatabase") {
            packageName.set("org.kapunsdk.wallet")
        }
    }
}

skie {
    analytics {
        enabled = false
        disableUpload = true
    }
}

uniffi {
    generateFromLibrary()
}

val walletCargoFeatures =
    providers
        .gradleProperty("kapunWalletCargoFeatures")
        .map { configuredFeatures ->
            configuredFeatures
                .split(',')
                .map(String::trim)
                .filter(String::isNotEmpty)
        }.orElse(emptyList())

val frostCargoFeatureEnabled = walletCargoFeatures.get().any { it == "frost" || it == "backup" }
kotlin.sourceSets.getByName("commonMain").kotlin.srcDir(
    if (frostCargoFeatureEnabled) "src/frostMain/kotlin" else "src/defaultMain/kotlin",
)

cargo {
    packageDirectory = layout.projectDirectory.dir("rust")
    ndkVersion =
        libs.versions.android.ndk
            .get()
    // Optional Rust wallet features can be enabled with
    // -PkapunWalletCargoFeatures=frost or -PkapunWalletCargoFeatures=backup.
    features.addAll(walletCargoFeatures)
}

compose.resources {
    publicResClass = false
    packageOfResClass = "org.kapunsdk.wallet"
    generateResClass = always
}

mavenPublishing {
    coordinates(artifactId = property("ARTIFACT_ID").toString(), version = project.version.toString())
    publishToMavenCentral(true)
}
