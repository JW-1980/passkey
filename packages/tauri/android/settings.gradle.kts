// Only used when this module is built on its own (its unit tests). Inside a Tauri application the
// application's Gradle project includes this directory as `:tauri-plugin-passkey` and supplies
// the plugin versions and `:tauri-android` itself.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
    plugins {
        id("com.android.library") version "8.13.2"
        id("org.jetbrains.kotlin.android") version "2.4.21"
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "tauri-plugin-passkey"

// The Tauri Android API. The plugin's build script copies it here from the `tauri` crate when the
// plugin is built for an Android target (`cargo build --target aarch64-linux-android`).
include(":tauri-android")
project(":tauri-android").projectDir = File(rootDir, ".tauri/tauri-api")
