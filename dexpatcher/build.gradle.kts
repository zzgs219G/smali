// DexPatcher —— dex 字节级增量编辑核心（本仓的 fork 增量模块）
//
// ── 这是什么 ──
// 「只改必须改的字节」的 dex 写入器：原文件原样拷贝 → 末尾追加新的
// code_item / class_data_item（或重建索引段）→ 原位改几个 4 字节指针 →
// 重写 map_list → 重算 checksum/signature。
// 实测对比（消费方记录）：
//   · DexPool.writeTo 重建整个池，40MB/16972 类的 dex 什么都不改也要 11.5 s
//   · 本模块的增量路径「往一个方法开头插 1 条指令」只需要动十几个字节，80 ms
//
// ── 为什么在 smali 仓库里 ──
// 上游 `google/smali` 的 `dexlib2` 子模块只负责读/写 dex 的基础设施，本模块
// 建在它之上（`api project(':dexlib2')`）。并进同一个仓库后，消费方只需
// 一个坐标（+ 可选的 `-all` 归类 jar），不必再自己拼
// `dexpatcher + kotlin-stdlib + dexlib2` 三段 classpath。
// 上游文件一行不改 —— 除 `settings.gradle` 里那一行 `include 'dexpatcher'`。
//
// ── 与上游构建的差异（必须显式覆盖的原因）──
// 根 `build.gradle` 的 `subprojects {}` 把所有子模块的 java
// sourceCompatibility/targetCompatibility 设成 **1.8**，本模块要覆盖成 **17**
// （Kotlin jvmTarget 与 Java target 不一致会直接编译失败）。
//
// ── 版本号 ──
// 本模块用自己的版本（`dexpatcher/version.env`），**不跟**根 `build.gradle`
// 的 `version = '3.0.10'`：根版本号是上游 smali 的发布版本，本模块的版本是
// 「DexPatcher 自己的能力集」，两者各自独立演进。

import java.util.Properties

plugins {
    kotlin("jvm") version "2.5.0"
    `maven-publish`
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

val releaseProps: Properties = run {
    val f = project.file("version.env")
    require(f.isFile) { "缺少 dexpatcher/version.env" }
    val p = Properties()
    f.inputStream().use { stream -> p.load(stream) }
    p
}

// 根 subprojects 里已设过 version = parent.version，这里后评估 → 以本文件为准。
version = releaseProps.getProperty("VERSION")
group = releaseProps.getProperty("GROUP_ID")

dependencies {
    // api 而非 implementation：`DexOpcodes.forBytes(): Opcodes` 让 dexlib2 的类型
    // 出现在本模块的公开签名里。
    // 用 project(':dexlib2') → 编的是**同仓源码**；发布后的 pom 会写成
    // `com.zzgs219.smali:dexlib2:3.0.10`，消费方引 dexpatcher 一个坐标就自动
    // 传递拉到我们 fork 的 dexlib2（不再是 Google Maven 那份）。
    api(project(":dexlib2"))

    testImplementation("junit:junit:4.13.2")
}

// 中文测试方法名 → HTML 报告文件名里带中文，而 Gradle 按 JVM 的文件名编码
// （由 LANG 决定的 sun.jnu.encoding）写盘：容器里 LANG 为空（POSIX/ASCII）时
// 文件名里的中文变成 ????，随后哈希报告目录报 "No such file or directory"。
// sun.jnu.encoding 无法用 -D 覆盖（它来自 locale），故关掉 HTML 报告 ——
// XML 结果（build/test-results/test）里方法名是 UTF-8，够 CI 看。
tasks.withType<Test>().configureEach {
    reports.html.required = false
    systemProperty("file.encoding", "UTF-8")
    jvmArgs("-Dfile.encoding=UTF-8")
}

// ── 发布到 CNB 组织级 Maven 制品库（与 DexPatcher 独立仓库同一坐标）──
//
// 制品库是公开的（匿名可读），但**写入**要令牌：CNB_TOKEN（云端由平台注入）
// 或本地 gradle.properties 里的 cnbArtifactsGradlePassword。
// 拿不到令牌时不在这里报错 —— 平时 `./gradlew build/test` 不该被发布配置拖累，
// 只有真跑 publish 任务才会 401。
tasks.register<Jar>("sourcesJar") {
    archiveClassifier.set("sources")
    from(sourceSets["main"].allSource)
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = releaseProps.getProperty("ARTIFACT_ID")
            from(components["java"])
            artifact(tasks.named("sourcesJar"))
            pom {
                name.set("DexPatcher")
                description.set(
                    "dex 字节级增量编辑器：只改必须改的字节，其余原样拷贝。" +
                        "读用 dexlib2（本仓库内），写自己来（DexPatcher / PoolInjector / FastInjector）。"
                )
                licenses {
                    license {
                        name.set("Apache-2.0")
                    }
                }
                // 2026-12-23 补：pom 原来只有 name/description/licenses，
                // 没有 url / scm —— Maven 生态的常规项（IDE 与依赖审计工具会看）。
                url.set("https://github.com/zzgs219G/smali")
                scm {
                    url.set("https://github.com/zzgs219G/smali")
                    connection.set("scm:git:git://github.com/zzgs219G/smali.git")
                    developerConnection.set("scm:git:https://github.com/zzgs219G/smali.git")
                }
                developers {
                    developer {
                        id.set("zzgs219G")
                        name.set("zzgs219G")
                    }
                }
            }
        }
    }
    repositories {
        // 只有在拿到令牌时才注册仓库 —— `./gradlew publish` 会往**所有**已声明
        // 的仓库推，写死会让「哪个环境都能 publish」变成「哪个环境都 publish 失败」。
        if (providers.gradleProperty("cnbArtifactsGradlePassword").isPresent ||
            !System.getenv("CNB_TOKEN").isNullOrBlank()
        ) {
            maven {
                name = "cnbMavenLibs"
                url = uri("https://maven.cnb.cool/zzgs219/maven-libs/-/packages/")
                credentials {
                    username = "cnb"
                    password = (System.getenv("CNB_TOKEN")
                        ?: providers.gradleProperty("cnbArtifactsGradlePassword").orNull).orEmpty()
                }
            }
        }
    }
}
