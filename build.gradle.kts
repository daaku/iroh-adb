import java.io.File
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application") version "8.13.2"
    id("org.jetbrains.kotlin.android") version "2.2.21"
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.21"
}

val abis = (project.findProperty("abis") as String?)
    ?.split(" ")?.filter { it.isNotBlank() }
    ?: listOf("arm64-v8a", "armeabi-v7a")
val gitVersion = try {
    providers.exec { commandLine("git", "describe", "--tags", "--always", "--dirty") }
        .standardOutput.asText.get().trim().ifEmpty { "dev" }
} catch (e: Exception) {
    "dev"
}
val sdkDir = System.getenv("ANDROID_HOME")?.let(::File)
    ?: File(System.getenv("HOME") ?: System.getProperty("user.home"), "Android/Sdk")
val ndkDir = System.getenv("ANDROID_NDK_HOME")?.let(::File)
    ?: File(sdkDir, "ndk").listFiles()?.maxByOrNull { it.name }!!
val llvmDir = File(ndkDir, "toolchains/llvm/prebuilt").listFiles()!!.first().resolve("bin")
val adb = System.getenv("ADB") ?: File(sdkDir, "platform-tools/adb").path

val rustAbis = mapOf(
    "arm64-v8a" to ("aarch64-linux-android" to "aarch64-linux-android26-clang"),
    "armeabi-v7a" to ("armv7-linux-androideabi" to "armv7a-linux-androideabi26-clang"),
    "x86_64" to ("x86_64-linux-android" to "x86_64-linux-android26-clang"),
    "x86" to ("i686-linux-android" to "i686-linux-android26-clang"),
)
val keystore = System.getenv("KEYSTORE")?.takeIf { it.isNotBlank() }
val keystorePass = System.getenv("KEYSTORE_PASS")
val keyAlias = System.getenv("KEY_ALIAS") ?: "iroh-adb"
if (keystore != null && keystorePass == null) {
    error("KEYSTORE_PASS is required when KEYSTORE is set")
}

android {
    namespace = "org.daaku.irohadb"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "org.daaku.irohadb"
        minSdk = 26
        targetSdk = 36
        versionCode = (System.currentTimeMillis() / 60000L).toInt()
        versionName = gitVersion
        ndk {
            abiFilters.addAll(abis)
        }
    }

    signingConfigs {
        if (keystore != null) {
            create("release") {
                storeFile = file(keystore)
                storePassword = keystorePass
                this.keyAlias = keyAlias
                keyPassword = keystorePass
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = if (keystore != null) {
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
            jniLibs.srcDir(layout.buildDirectory.dir("generated/jniLibs"))
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.12.01"))
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.activity:activity-compose:1.12.4")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
}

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
        environment("CC_$target", "$llvmDir/$cc")
        environment("AR_$target", "$llvmDir/llvm-ar")
        environment("CARGO_TARGET_${upper}_LINKER", "$llvmDir/$cc")
        commandLine("cargo", "build", "--release", "--quiet", "--target", target)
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

val apkName = if (abis == listOf("arm64-v8a", "armeabi-v7a")) {
    "iroh-adb.apk"
} else {
    "iroh-adb-${abis.joinToString("+")}.apk"
}
val releaseApk = layout.buildDirectory.file("outputs/apk/release/iroh-adb-release.apk")
val builtApk = layout.projectDirectory.file("build/$apkName")
tasks.register("buildApk") {
    group = "build"
    description = "Builds build/$apkName"
    dependsOn("assembleRelease")
    inputs.file(releaseApk)
    outputs.file(builtApk)
    doLast {
        builtApk.asFile.parentFile.mkdirs()
        releaseApk.get().asFile.copyTo(builtApk.asFile, overwrite = true)
        println("built build/$apkName ($gitVersion, ${abis.joinToString(" ")})")
    }
}

val openApp = tasks.register<Exec>("openApp") {
    group = "install"
    dependsOn("installRelease")
    commandLine(adb, "shell", "am", "start", "-n", "org.daaku.irohadb/.MainActivity")
}
tasks.register("installAndOpen") {
    group = "install"
    dependsOn(openApp)
}
