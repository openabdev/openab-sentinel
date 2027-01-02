plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.ttmuse.sentinel"
    compileSdk = 36

    defaultConfig {
        applicationId = providers
            .gradleProperty("sentinel.applicationId")
            .orNull
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: "com.ttmuse.sentinel"
        minSdk = 26
        targetSdk = 36
        versionCode = 2
        versionName = "0.2.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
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
        buildConfig = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
        unitTests.isIncludeAndroidResources = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.credentials:credentials:1.3.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.3.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation(platform("com.google.firebase:firebase-bom:33.7.0"))
    implementation("com.google.firebase:firebase-messaging")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.8.1")
    testImplementation("org.robolectric:robolectric:4.13")
}

if (file("google-services.json").exists()) {
    apply(plugin = "com.google.gms.google-services")
} else {
    logger.warn(
        "WARNING: apps/android/app/google-services.json is missing — " +
            "Firebase / FCM push notifications will be DISABLED in this build."
    )
    gradle.taskGraph.whenReady {
        val isReleaseBuild = allTasks.any {
            it.name.contains("Release", ignoreCase = true) &&
                (it.name.contains("assemble", ignoreCase = true) ||
                    it.name.contains("bundle", ignoreCase = true))
        }
        val allowMissingForRelease = providers
            .gradleProperty("sentinel.allowMissingGoogleServices")
            .map { it.equals("true", ignoreCase = true) }
            .getOrElse(false)
        if (isReleaseBuild && !allowMissingForRelease) {
            throw GradleException(
                "apps/android/app/google-services.json is required for Release builds " +
                    "(pass -Psentinel.allowMissingGoogleServices=true to override)."
            )
        }
    }
}
