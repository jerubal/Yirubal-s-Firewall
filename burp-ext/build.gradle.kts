plugins {
    java
}

group = "netstitch"
version = "0.1.0-alpha"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(17)
    options.encoding = "UTF-8"
}

repositories {
    mavenCentral()
}

dependencies {
    // Public Montoya API only (C5) — compatible with Burp Suite >= 2023.1 (Community & Pro).
    compileOnly("net.portswigger.burp.extensions:montoya-api:2023.1")
    testImplementation(platform("org.junit:junit-bom:5.10.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}
