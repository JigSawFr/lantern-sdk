plugins {
    kotlin("jvm") version "2.2.21"
}

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(kotlin("test"))
}

// The runner's JDK is the newest one; the bytecode is Java 17's, as Android's
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    // Warnings are errors, as the C and C++ builds' are
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

tasks.test {
    useJUnitPlatform()
    // The directory of liblantern_jni (-PlanternJniDir=build/jni); the tests
    // read the specification's examples from the submodule
    val jni = providers.gradleProperty("lanternJniDir")
    inputs.property("lanternJniDir", jni.orElse(""))
    doFirst {
        val dir = jni.orNull ?: error("pass -PlanternJniDir=<the directory of liblantern_jni>")
        systemProperty("java.library.path", file(dir).absolutePath)
    }
    systemProperty("lantern.examples", file("../../../spec/examples/v1").absolutePath)
    testLogging {
        events("passed", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
