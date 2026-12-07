plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("app.cash.licensee")
}

val publicSuffixResources = tasks.register<Sync>("publicSuffixResources") {
    from(rootProject.file("../spec/public_suffix_list.dat"))
    into(layout.buildDirectory.dir("generated/publicSuffixResources"))
}

android {
    sourceSets.getByName("main").resources.srcDir(layout.buildDirectory.dir("generated/publicSuffixResources"))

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

    kotlinOptions {
        jvmTarget = "17"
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
    }
}

tasks.named("preBuild") { dependsOn(publicSuffixResources) }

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

    // Cryptography: X25519, ChaCha20Poly1305, BLAKE2s, Argon2id, HKDF
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")

    implementation("com.ibm.icu:icu4j:76.1")

    // CBOR serialization with exact text-string map keys
    implementation("co.nstant.in:cbor:0.9")

    // Coroutines
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Unit testing
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")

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
    allowUrl("https://www.bouncycastle.org/licence.html") {
        because("MIT-equivalent Bouncy Castle Licence (dependency tracked for removal in Issue #56)")
    }
    allowUrl("https://chromium.googlesource.com/libyuv/libyuv/+/refs/heads/main/README.chromium") {
        because("BSD-3-Clause license for libyuv bundled in androidx.camera:camera-core")
    }
}
