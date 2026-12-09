plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.kotlin.multiplatform.library)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.vanniktech.publish)
}

kotlin {
    jvmToolchain(17)

    android {
        namespace = "org.kapunsdk.wallet.format.openbadges"
        compileSdk =
            libs.versions.android.compileSdk
                .get()
                .toInt()
        minSdk =
            libs.versions.android.minSdk
                .get()
                .toInt()
    }

    jvm()
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        commonMain.dependencies {
            api(project(":kapun-wallet-format-api"))
            implementation(project(":kapun-wallet-format-w3c"))
            implementation(project(":kapun-dcql-openbadges"))
            implementation(project(":kapun-credentials"))
            implementation(project(":kapun-util"))
            implementation(libs.kotlin.serialization)
        }
    }
}

mavenPublishing {
    coordinates(artifactId = property("ARTIFACT_ID").toString(), version = project.version.toString())
    publishToMavenCentral(true)
}
