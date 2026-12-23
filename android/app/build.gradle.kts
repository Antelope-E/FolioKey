import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val keystoreProperties = Properties()
val keystorePropertiesFile = rootProject.file("keystore.properties")
val hasReleaseKeystore = if (keystorePropertiesFile.isFile) {
    keystorePropertiesFile.inputStream().use { keystoreProperties.load(it) }
    val allPresent = listOf("storeFile", "storePassword", "keyAlias", "keyPassword").all { key ->
        !keystoreProperties.getProperty(key).isNullOrBlank()
    }
    val storeFilePath = keystoreProperties.getProperty("storeFile")
    allPresent && !storeFilePath.isNullOrBlank() && rootProject.file(storeFilePath).isFile
} else {
    false
}

val strictReleaseSigning = providers.gradleProperty("strictReleaseSigning")
    .map { it.equals("true", ignoreCase = true) }
    .getOrElse(false)
val allowDebugSigningForRelease = providers.gradleProperty("allowDebugSigningForRelease")
    .map { it.equals("true", ignoreCase = true) }
    .getOrElse(false) && !strictReleaseSigning
val isReleaseTaskRequested = gradle.startParameter.taskNames.any { rawTask ->
    val task = rawTask.substringAfterLast(':')
    task.contains("Release", ignoreCase = true) ||
        task.equals("assemble", ignoreCase = true) ||
        task.equals("bundle", ignoreCase = true) ||
        task.equals("build", ignoreCase = true)
}

android {
    namespace = "com.antelopee.foliokey"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.antelopee.foliokey"
        minSdk = 26
        targetSdk = 35
        versionCode = 6
        versionName = "1.0.0"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    signingConfigs {
        if (hasReleaseKeystore) {
            create("release") {
                storeFile = rootProject.file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = when {
                hasReleaseKeystore -> signingConfigs.getByName("release")
                allowDebugSigningForRelease -> {
                    logger.warn(
                        "WARNING: allowDebugSigningForRelease=true; release build falls back to debug signing.",
                    )
                    signingConfigs.getByName("debug")
                }
                strictReleaseSigning || isReleaseTaskRequested -> {
                    throw org.gradle.api.GradleException(
                        "Release build requires valid android/keystore.properties and an existing keystore file. Pass -PallowDebugSigningForRelease=true only for local testing.",
                    )
                }
                else -> null
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

tasks.matching { it.name.contains("Release", ignoreCase = true) }.configureEach {
    doFirst {
        if (!hasReleaseKeystore && !allowDebugSigningForRelease) {
            throw org.gradle.api.GradleException(
                "Release build requires valid android/keystore.properties and an existing keystore file.",
            )
        }
    }
}

dependencies {
    implementation("net.java.dev.jna:jna:5.17.0@aar")

    implementation(platform("androidx.compose:compose-bom:2025.05.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.fragment:fragment:1.8.9")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.datastore:datastore-preferences:1.1.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    implementation("androidx.camera:camera-core:1.4.2")
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    implementation("com.google.zxing:core:3.5.3")
}
