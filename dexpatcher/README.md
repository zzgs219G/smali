# dexpatcher —— DexPatcher 并入本仓的增量模块

本目录是 **DexPatcher**（dex 字节级增量编辑器）并入 `google/smali` fork 后的家。
**上游文件一行不改**（除根 `settings.gradle` 的一行 `include 'dexpatcher'`）——
上游更新只需 `git fetch upstream && git merge upstream/main`，冲突只会落在那一行。

## 它是什么

「只改必须改的字节」的 dex 写入器：原文件原样拷贝 → 末尾追加新的
code_item / class_data_item（或重建索引段）→ 原位改几个 4 字节指针 →
重写 map_list → 重算 checksum/signature。

公开能力（均已在真实 dex 上验过，详见上游仓库 `docs/待办.md`）：

| 入口 | 干嘛 |
|---|---|
| `FastInjector.tryInject` | 往方法**开头**插 invoke（顺带登记 method_ids） |
| `FastInjector.tryInjectLoadLibrary` | 头插 `const-string v0,"nc"` + `System.loadLibrary` |
| `MarkNative.mark` | 把方法标 native（`access_flags`、`code_off=0`） |
| `DexClassBuilder.addClasses` | 新建类/字段/方法（含 `const-string` 回填） |
| `DexClassBuilder.addMethodsToClasses` | 给已存在的类加方法（如 `<clinit>`） |
| `PoolInjector.addMethodRefs(..., stripDebugInfo)` | 池注入 + 剥 debug_info |
| `PoolInjector.InsnPatch.insertBeforeReturn` | 每个 `return-void` 前插指令 + `registers_size`+1 |
| `DexEdit.replaceInsns` | 等长改写指令 |

## 与上游构建的差异（都在本目录内自我封闭）

| 项 | 上游 | 本模块 |
|---|---|---|
| 语言 | Java 8 | Kotlin，jvmTarget **17** |
| `version` | 根 `build.gradle` 的 `3.0.10` | `dexpatcher/version.env` 的 `VERSION` |
| `group` | `com.android.tools.smali` | `com.zzgs219` |

根 `build.gradle` 的 `subprojects {}` 把所有子模块设成 Java 8，本模块
`build.gradle.kts` 里显式覆盖成 17 —— **别删那两行覆盖**，Kotlin jvmTarget
与 Java target 不一致会直接编译失败。

## 测试

```bash
./gradlew :dexpatcher:test          # 102 条，13 条依赖外部样本会 skip
```

⚠️ `./gradlew test` 的 `OK` 里有 13 条是 `assumeTrue` 跳过（依赖 `~/i.apk`
等样本）。新增测试不许再依赖外部样本 —— 用 `SynthDex.host()` 合成。

## 上游（本仓）已存在的问题（移植后原样保留）

- `DexPatcher.replaceCode` 已 `@Deprecated`：它原地追加、违反 ART 布局约束，
  只用 `FastInjector` / `PoolInjector`。
- 包名是单层 `dexpatcher`（不嵌 `com.xixin.*`）。
- `DexFormat.kt` 是唯一允许出现魔数的地方。
- 无 `import android.*`（本模块是纯 JVM 库）。
