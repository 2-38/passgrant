import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("multiplatform") version "2.2.21"
}

group = "com.passgrant"
version = "0.1.0"

kotlin {
    applyDefaultHierarchyTemplate()

    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    iosX64()
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        val commonMain = getByName("commonMain")
        getByName("commonTest") {
            dependencies {
                implementation(kotlin("test"))
            }
        }
        val androidMain = create("androidMain") {
            dependsOn(commonMain)
        }
        getByName("jvmMain") {
            dependsOn(androidMain)
        }
        getByName("jvmTest") {
            kotlin.srcDir("src/androidTest/kotlin")
        }
        getByName("iosMain")
    }
}

tasks.withType<Test>().configureEach {
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = true
    }
}
