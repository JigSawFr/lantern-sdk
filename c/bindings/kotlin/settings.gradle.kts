// The Kotlin binding as a Gradle build, for the CI and for a developer: it
// compiles Lantern.kt and runs its tests on the JVM against the JNI library
// (liblantern_jni, built by src/main/c). An Android app takes src/main as it
// is: the same file, the same native library built with the NDK.
rootProject.name = "lantern-kotlin"
