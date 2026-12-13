plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.kendipaylas"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.kendipaylas"
        minSdk = 29          // Android 10+ (eski sürümle aynı)
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

// Rust → libkendi.so (her derlemede otomatik). Gerekenler (bir kez):
//   cargo install cargo-ndk
//   rustup target add aarch64-linux-android armv7-linux-androideabi
//   Android Studio → SDK Manager → SDK Tools → "NDK (Side by side)"
// cargo-ndk NDK'yı ANDROID_NDK_HOME ya da ANDROID_HOME/ndk/<sürüm> altından bulur.
val cargoNdk by tasks.registering(Exec::class) {
    workingDir = rootProject.projectDir.parentFile   // kendipaylas-rs/
    commandLine(
        "cargo", "ndk",
        "-t", "arm64-v8a", "-t", "armeabi-v7a",
        "-o", "android/app/src/main/jniLibs",
        "build", "--release", "-p", "kendi-ffi"
    )
}
tasks.named("preBuild") { dependsOn(cargoNdk) }

dependencies {
    implementation("com.google.zxing:core:3.5.3") // kılavuzdaki QR (sadece üretim, kamera yok)
}
