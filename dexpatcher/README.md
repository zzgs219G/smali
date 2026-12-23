# dexpatcher —— DexPatcher 并入本仓的增量模块

本目录是 **DexPatcher**（dex 字节级增量编辑器）并入 `google/smali` fork 后的家。
**上游文件一行不改**（除根 `settings.gradle` 的一行 `include 'dexpatcher'`、
根 `build.gradle` 的 group/无前缀/signing/CNB 仓库四处）——
上游更新只需 `git fetch upstream && git merge upstream/main`，冲突只会落在那几处。

## 它是什么

「只改必须改的字节」的 dex 写入器：原文件原样拷贝 → 末尾追加新的
code_item / class_data_item（或重建索引段）→ 原位改几个 4 字节指针 →
重写 map_list → 重算 checksum/signature。

公开能力（均已在真实 dex 上验过，详见 [docs/历史变更.md](docs/历史变更.md)）：

| 入口 | 干嘛 |
|---|---|
| `FastInjector.tryInject` | 往方法**开头**插 invoke（顺带登记 method_ids） |
| `FastInjector.tryInjectLoadLibrary` | 头插 `const-string v0,"nc"` + `System.loadLibrary` |
| `MarkNative.mark` | 把方法标 native（`access_flags`、`code_off=0`） |
| `DexClassBuilder.addClasses` | 新建类/字段/方法（含 `const-string` 回填） |
| `DexClassBuilder.addMethodsToClasses` | 给已存在的类加方法（如 `<clinit>`） |
| `DexClassBuilder.Method(tries=...)` | 新方法带 try/catch（0.1.9） |
| `PoolInjector.addMethodRefs(..., stripDebugInfo)` | 池注入 + 剥 debug_info |
| `PoolInjector.InsnPatch.insertBeforeReturn` | 每个 `return-void` 前插指令 + `registers_size`+1（支持带 try） |
| `DexEdit.replaceInsns` | 等长改写指令（**L0/L1**：等长或更短，零偏移变化） |
| `DexEdit.prependInsns` | **L2**：段内 memmove 往方法开头插指令（**不动池**，比 L3 快 4~6 倍；0.2.5 起支持带 try、0.2.7 起支持负 Δ） |
| `DexEdit.apply(edits, policy)` | **事务式**统一入口：一批 edits 一次写盘，任一失败整批失败（0.2.5） |
| `DexVerify.check` | **结构自检**（ART 的 12 条判据）。0.2.4 起 L2 调、0.2.8 起 L3 调、0.2.10 起 L0/L1 与 `MarkNative` 也调；**0.2.11 起 #4 补了 proto_ids 排序、#5 不再被 `sortedBy` 中和** |

## 怎么引（消费方）

```kotlin
// settings.gradle.kts —— 这两个坐标只在 CNB maven-libs
maven {
    url = uri("https://maven.cnb.cool/zzgs219/maven-libs/-/packages/")
    content { includeGroup("com.zzgs219.smali") }
}

// build.gradle.kts
dependencies {
    implementation("com.zzgs219.smali:dexpatcher:0.2.11")
}
```

Gradle 会经 **pom 的传递依赖** 自动拉来 `com.zzgs219.smali:dexlib2:3.0.10`（我们 fork 的那份）。
⚠️ **消费方要删掉自己的 `api(libs.smali.dexlib2)`**（Google 那份），否则同名类重复
—— 源码的 `import com.android.tools.smali.dexlib2.*` 不用改（包名没变）。

| 制品 | 坐标 | 内容 |
|---|---|---|
| dexpatcher | `com.zzgs219.smali:dexpatcher:0.2.11` | 150 class（含内部类，33 个顶层） |
| dexlib2 | `com.zzgs219.smali:dexlib2:3.0.10` | 992 class（同仓 `dexlib2/` 源码编的） |

**一模块一制品**：不要试图把 dexlib2 的 class 打进 dexpatcher 的 jar（试过，已撤回）。

### 谁在用它（**改公开 API 就要同步这三个**）

| 消费方 | 怎么用本库 | 在哪 |
|---|---|---|
| **jian_box**（Android App） | Gradle `api(libs.dexpatcher)`，坐标 `com.zzgs219.smali:dexpatcher:0.2.11` | `~/克隆仓库x/jian_box/gradle/libs.versions.toml` |
| **artifact-pipeline**（APK 加固流水线） | `tools/dexpatcher.jar` 直接放 jar + Python + Java 桥（`ProtectBridge.java`） | `~/克隆仓库x/artifact-pipeline/tools/` |
| **Dex2C** | 同上（`tools/dexpatcher.jar` + `d2cbridge/Main.java`） | `~/克隆仓库x/Dex2C/tools/` |

⚠️ **改了公开 API → 三个都要跟着改**（0.2.2 删 `DexCallInjector` 就是例子：
jian_box 71 处 / artifact-pipeline 1 处 / Dex2C 3 处）。
⚠️ **给公开 API 加「带默认值的参数」= Java 侧 breaking** → 必须 `@JvmOverloads`
（这个坑踩过 2 次：0.2.1 的 `InsnPatch`、0.2.8 的 `addMethodRefs`）→ 加完**先拿消费方
Java 桥编一遍**再发布（`javac -cp tools/dexpatcher.jar … ProtectBridge.java`）。
`ApiJavaCompatTest` 用反射守着这一点。
⚠️ jian_box **本机不能跑 gradle**（AGENTS 规定，会杀后台）→ 只能
`sh .cnb/scripts/static-check.sh`（它查不出类型错）→ 编译交给 GitHub PR 门禁。

## 与上游构建的差异（除根 build.gradle 外都在本目录内自我封闭）

| 项 | 上游 | 本模块 |
|---|---|---|
| 语言 | Java 8 | Kotlin，jvmTarget **17** |
| `version` | 根 `build.gradle` 的 `3.0.10` | `dexpatcher/version.env` 的 `VERSION` |
| `group` | `com.android.tools.smali` | `com.zzgs219.smali` |
| artifactId | 加 `smali-` 前缀 | 直接 `dexpatcher` |

根 `build.gradle` 的 `subprojects {}` 把所有子模块设成 Java 8，本模块
`build.gradle.kts` 里显式覆盖成 17 —— **别删那两行覆盖**，Kotlin jvmTarget
与 Java target 不一致会直接编译失败。

Gradle wrapper 是 **8.14.9**（上游 8.5）：Kotlin 2.5.0 的 gradle 插件只发
`gradle96` 变体 → 在 8.5 上直接报 incompatible。为什么不升到 9.x：上游 4 个子模块
在用 Gradle 9 已删除的 API（`JavaExec.main` / `idea.module.testSourceDirs`）。

## 测试

```bash
cd <smali fork 根>
./gradlew :dexpatcher:test --no-daemon   # 205 条（样本在 $TMPDIR 时 skipped=0）
```

⚠️ 样本不在时会 `assumeTrue` 跳过 13 条（找 `TestIo.sample()`：`-Dsample.dir=` →
`java.io.tmpdir` → `user.home` → 仓库根 `tmp/`）。把样本拷到 `$PREFIX/tmp/` 后
实测 **205 条全跑、skipped=0**。新增测试不许再依赖外部样本 —— 用 `SynthDex.host()` 合成。

本机（手机）不要跑 gradle —— 用 kotlinc 手编，命令见 [AGENTS.md](AGENTS.md) §1.1。

## 发布

在**仓库根**（smali fork）跑：

```bash
CNB_PUBLISH=1 bash local-build/ci.sh publish     # 需 CNB_TOKEN
```

只发 `:dexlib2` + `:dexpatcher` 两个模块（`ci.sh` 写死了）；`smali` / `baksmali` /
`util` 三个上游模块不发。完整步骤见 [docs/发布流程.md](docs/发布流程.md)。

改版本号只改 `dexpatcher/version.env` 一处（dexlib2 的版本号来自根 `build.gradle`
的 `version = '3.0.10'`）。

## 文档

| 文档 | 内容 |
|---|---|
| [AGENTS.md](AGENTS.md) | **给 AI/维护者的铁律**（改代码前先读）：验证、ART 约束、发布纪律 |
| [docs/项目结构.md](docs/项目结构.md) | **唯一权威的项目树**（仓库级+模块级+文件职责）+ 数据流图 + 术语表 |
| [docs/历史变更.md](docs/历史变更.md) | 版本史 / 已做的 / 实测数据 / 消费方状态 / 手工链 |
| [docs/报错历史.md](docs/报错历史.md) | 踩过的坑（别再踩） |
| [docs/待办.md](docs/待办.md) | 还没修的 bug / 未做的项（**§5 现在空**；§1–§4 是 0.2.11 已修完的 11 条 + 复现证据） |
| [docs/流程文档.md](docs/流程文档.md) | 怎么构建 / 测试 / 发布 / 看云端流水线 |
| [docs/架构文档.md](docs/架构文档.md) | 分层架构 + 数据流 + §3.3 的 L0–L4 设计稿（写于 2026-12-20，**当历史读**） |
| [docs/发布流程.md](docs/发布流程.md) | 制品坐标、发布入口、发布后验证、下游接入、常见问题 |

## 已知限制 / 约定（移植后原样保留）

- `DexPatcher.replaceCode` **已 `@Deprecated`**：它原地追加、违反 ART 布局约束，
  只用 `FastInjector` / `PoolInjector`。
- 包名是单层 `dexpatcher`（不嵌 `com.xixin.*`）。
- `DexFormat.kt` 是唯一允许出现魔数的地方。
- 无 `import android.*`（本模块是纯 JVM 库）。
- 测试不许依赖外部样本文件（用 `SynthDex.host()` 合成）。
