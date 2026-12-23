import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application") version "9.5.3"
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0"
}

val abis = (providers.gradleProperty("abis").orNull ?: "arm64-v8a armeabi-v7a")
    .split(" ").filter { it.isNotBlank() }
val gitVersion = try {
    providers.exec { commandLine("git", "describe", "--tags", "--always", "--dirty") }
        .standardOutput.asText.get().trim().ifEmpty { "dev" }
} catch (e: Exception) {
    "dev"
}
val gitVersionCode = try {
    providers.exec { commandLine("git", "log", "-1", "--format=%ct") }
        .standardOutput.asText.get().trim().toLongOrNull()?.div(60)?.toInt() ?: 1
} catch (e: Exception) {
    1
}
val rustAbis = mapOf(
    "arm64-v8a" to ("aarch64-linux-android" to "aarch64-linux-android26-clang"),
    "armeabi-v7a" to ("armv7-linux-androideabi" to "armv7a-linux-androideabi26-clang"),
    "x86_64" to ("x86_64-linux-android" to "x86_64-linux-android26-clang"),
    "x86" to ("i686-linux-android" to "i686-linux-android26-clang"),
)
val releaseKeystore = providers.environmentVariable("KEYSTORE").orNull?.takeIf { it.isNotBlank() }
val releaseKeystorePass = providers.environmentVariable("KEYSTORE_PASS").orNull
val releaseKeyAlias = providers.environmentVariable("KEY_ALIAS").orNull ?: "iroh-adb"
if (releaseKeystore != null && releaseKeystorePass == null) {
    error("KEYSTORE_PASS is required when KEYSTORE is set")
}

android {
    namespace = "org.daaku.irohadb"
    compileSdk = 37
    compileSdkMinor = 2
    buildToolsVersion = "37.0.0"
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "org.daaku.irohadb"
        minSdk = 26
        targetSdk = 37
        versionCode = gitVersionCode
        versionName = gitVersion
        ndk {
            abiFilters.addAll(abis)
        }
    }

    signingConfigs {
        if (releaseKeystore != null) {
            create("release") {
                storeFile = file(releaseKeystore)
                storePassword = releaseKeystorePass
                storeType = "pkcs12"
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeystorePass
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = if (releaseKeystore != null) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols.add("**/libiroh_adb.so")
        }
    }

    sourceSets {
        getByName("main") {
            jniLibs.directories.add(layout.buildDirectory.dir("generated/jniLibs").get().asFile.absolutePath)
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
}

val ndkDirectory = androidComponents.sdkComponents.ndkDirectory
val cargoTasks = abis.map { abi ->
    val (target, cc) = rustAbis[abi] ?: error("unknown ABI $abi")
    val upper = target.uppercase().replace('-', '_')
    val outDir = layout.buildDirectory.dir("generated/jniLibs/$abi").get().asFile
    val outFile = outDir.resolve("libiroh_adb.so")
    tasks.register<Exec>("cargoBuild${abi.replace("-", "")}") {
        group = "build"
        workingDir = projectDir
        inputs.files("main.rs", "adb.rs", "Cargo.toml", "Cargo.lock")
        outputs.file(outFile)
        commandLine("cargo", "build", "--release", "--quiet", "--target", target)
        doFirst {
            val llvm = ndkDirectory.get().asFile.resolve("toolchains/llvm/prebuilt")
                .listFiles()!!.first().resolve("bin")
            environment("CC_$target", llvm.resolve(cc).absolutePath)
            environment("AR_$target", llvm.resolve("llvm-ar").absolutePath)
            environment("CARGO_TARGET_${upper}_LINKER", llvm.resolve(cc).absolutePath)
        }
        doLast {
            outDir.mkdirs()
            copy {
                from(layout.projectDirectory.file("target/$target/release/iroh-adb"))
                into(outDir)
                rename { "libiroh_adb.so" }
            }
        }
    }
}

tasks.named("preBuild") {
    dependsOn(cargoTasks)
}
