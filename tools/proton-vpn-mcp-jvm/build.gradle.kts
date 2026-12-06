plugins {
    kotlin("jvm") version "2.3.21"
}

repositories {
    mavenCentral()
}

// Compile the actual Android transport sources without the app's UI/Hilt graph.
// The Android APK build separately verifies these sources against android.jar.
kotlin.sourceSets.named("main") {
    kotlin.srcDir("../../app/src/main/java/com/protonvpn/android/mcp")
    kotlin.include("McpHttpServer.kt", "McpJsonReader.kt", "McpProtocol.kt", "McpSplitRuleValidation.kt")
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("com.vaadin.external.google:android-json:0.0.20131108.vaadin1")
    implementation("com.github.seancfoley:ipaddress:5.5.1")
    testImplementation(kotlin("test-junit"))
    testImplementation("junit:junit:4.13.2")
}

tasks.test {
    useJUnit()
    testLogging.events("passed", "failed", "skipped")
}
