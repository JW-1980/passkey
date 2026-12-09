import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.jw1980.passkey.tauri"
    compileSdk = 36

    defaultConfig {
        // The default of a Tauri application. Passkeys need Android 9 (API 28): below that the
        // plugin answers `native: false` and `unsupported` (checked at run time).
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_1_8
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.credentials:credentials:1.6.0")
    // Passkeys on Android 13 and lower go through Google Play services.
    implementation("androidx.credentials:credentials-play-services-auth:1.6.0")
    implementation(project(":tauri-android"))

    testImplementation(kotlin("test"))
}
