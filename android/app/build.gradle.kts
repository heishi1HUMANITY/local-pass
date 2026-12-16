import org.gradle.api.tasks.Exec
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("app.cash.licensee")
}

val repoRoot = rootProject.file("..")
val ffiLibDir = (findProperty("localpass.ffi.libDir") as String?)
    ?: File(repoRoot, "target/debug").absolutePath
val osName = System.getProperty("os.name").lowercase()
val hostFfiLibName = when {
    osName.contains("win") -> "localpass_core_ffi.dll"
    osName.contains("mac") -> "liblocalpass_core_ffi.dylib"
    else -> "liblocalpass_core_ffi.so"
}
val hostFfiLibFile = File(ffiLibDir, hostFfiLibName)
val uniffiOutDir = layout.buildDirectory.dir("generated/source/uniffi")

val generateUniffiBindings = tasks.register<Exec>("generateUniffiBindings") {
    workingDir(repoRoot)
    inputs.file(hostFfiLibFile)
    inputs.dir(File(repoRoot, "crates/mobile-ffi/src"))
    outputs.dir(uniffiOutDir)
    commandLine(
        "cargo",
        "run",
        "--locked",
        "-p",
        "localpass-core-ffi",
        "--features",
        "bindgen-cli",
        "--bin",
        "uniffi-bindgen",
        "--",
        "generate",
        "--library",
        hostFfiLibFile.absolutePath,
        "--language",
        "kotlin",
        "--no-format",
        "--out-dir",
        uniffiOutDir.get().asFile.absolutePath
    )
}

android {
    sourceSets.getByName("main").java.srcDir(uniffiOutDir)

    namespace = "com.localpass.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.localpass.app"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }


    buildFeatures {
        compose = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
        unitTests.all {
            it.systemProperty("jna.library.path", ffiLibDir)
            it.testLogging {
                exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
            }
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

tasks.named("preBuild") { dependsOn(generateUniffiBindings) }
tasks.matching { it.name.startsWith("compile") && it.name.endsWith("Kotlin") }.configureEach {
    dependsOn(generateUniffiBindings)
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    androidTestImplementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    // Biometric authentication (StrongBox / TEE CryptoObject)
    implementation("androidx.biometric:biometric:1.1.0")

    // CameraX + ZXing for QR pairing
    val cameraXVersion = "1.4.0"
    implementation("androidx.camera:camera-core:$cameraXVersion")
    implementation("androidx.camera:camera-camera2:$cameraXVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraXVersion")
    implementation("androidx.camera:camera-view:$cameraXVersion")
    implementation("com.google.zxing:core:3.5.3")

    // UniFFI JNA runtime (16 KB page-size compatible)
    implementation("net.java.dev.jna:jna:5.17.0@aar")

    // Display-only Unicode/IDNA formatting in UI
    implementation("com.ibm.icu:icu4j:76.1")

    // Coroutines
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")

    // Unit testing
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20260719")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    testImplementation("net.java.dev.jna:jna:5.17.0")

    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
    debugImplementation("androidx.compose.ui:ui-tooling")
}

licensee {
    allow("Apache-2.0")
    allow("MIT")
    allow("BSD-2-Clause")
    allow("BSD-3-Clause")
    allow("Unicode-3.0")

    allowDependency("com.ibm.icu", "icu4j", "76.1") {
        because("Unicode-3.0 license (POM declares non-SPDX URL https://raw.githubusercontent.com/unicode-org/icu/maint/maint-76/LICENSE)")
    }
    allowUrl("https://chromium.googlesource.com/libyuv/libyuv/+/refs/heads/main/README.chromium") {
        because("BSD-3-Clause license for libyuv bundled in androidx.camera:camera-core")
    }
}
