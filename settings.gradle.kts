rootProject.name = "kapun-sdk"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")

pluginManagement {
    repositories {
        google {
            mavenContent {
                includeGroupAndSubgroups("androidx")
                includeGroupAndSubgroups("com.android")
                includeGroupAndSubgroups("com.google")
            }
        }
        gradlePluginPortal()
        mavenCentral()
    }

    dependencyResolutionManagement {
        repositories {
            google()
            mavenCentral()
        }
    }
}

include(":examples:android-verifier")
include(":examples:android-wallet")

include(":kapun-util")
include(":kapun-credential-core")
include(":kapun-credentials")
include(":kapun-crypto")
include(":kapun-issuance")
include(":kapun-presentation")
include(":kapun-pdf")
include(":kapun-dcql")
include(":kapun-dcql-bbs")
include(":kapun-dcql-mdoc")
include(":kapun-dcql-sdjwt")
include(":kapun-dcql-w3c")
include(":kapun-dcql-openbadges")
include(":kapun-possum")
include(":kapun-proximity")
include(":kapun-trust")
include(":kapun-visualization")
include(":kapun-wallet")
include(":kapun-wallet-format-api")
include(":kapun-wallet-format-bbs")
include(":kapun-wallet-format-mdoc")
include(":kapun-wallet-format-openbadges")
include(":kapun-wallet-format-sdjwt")
include(":kapun-wallet-format-w3c")
