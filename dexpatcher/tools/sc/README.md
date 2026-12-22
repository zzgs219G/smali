# tools/sc —— 手工验证驱动（10 个 Java 小文件）

2026-12-20 ~ 12-23 期间用来在**真实 dex** 上验证「四个注入层」的临时驱动，
原本散在 `../DexPatcher/build/sc/`（`build/` 被 gitignore → 从来没进过 git）。
并入 smali fork 时搬到这里，**顺带修了 2 处 API 漂移**（见下）。

## 为什么是 Java 而不是 Kotlin

1. **javac 不用装东西**：JDK 自带（`protect.sh:133`「javac 在 JDK 里，apktool 本来
   就要 JDK」）。kotlinc 在这台手机上**没有**——只有 Gradle 缓存里的
   `kotlin-compiler-embeddable-2.5.0.jar`（57 MB），还要凑齐 5 个 jar
   （AGENTS §1.1 说少一个就 `NoClassDefFoundError`）。
2. **消费方就是 Java**：`artifact-pipeline` 的 `ProtectBridge.java` / `MergeSmallDex.java`
   / `SmallDex.java`、Dex2C 的 `d2cbridge/Main.java` 都是 Java。
   用 Java 写驱动顺带验证了 **Java 侧能不能调**：
   - Kotlin `object` 要从 Java 用必须写 `.INSTANCE`（`FastInjector.INSTANCE.tryInject(...)`）
   - Kotlin 的默认参数在 Java 侧**没有**（得把所有参数写全）→ 这就是为什么
     这次搬过来编译失败（见下）
3. 这些是 debug 期的一次性脚本，不是库的一部分 —— 不需要在 CI 里跑。

## 文件清单

| 文件 | 验证什么 |
|---|---|
| `Step4.java` | 第①层 `FastInjector.tryInjectLoadLibrary`（头插 `const-string "nc"` + `loadLibrary`） |
| `Step3.java` | 第③层 `InsnPatch.insertBeforeReturn`（每个 `return-void` 前插 invoke + `registers_size`+1） |
| `Step3b.java` | 第③层带 prefix（`newInsns` 头插 `move-object`）+ `insertBeforeReturn` 同时给 |
| `Full.java` | 四层一次跑完：`MarkNative` → `tryInject`（javacheck）→ `loadLibrary` → `insertBeforeReturn` |
| `OnlyJc.java` | 只插 javacheck 调用点（不动 `registers_size`） |
| `AddClinit.java` | `PoolInjector.addMethods` 给已有类加 `<clinit>` |
| `TryReal.java` | 0.1.9 的 try/catch 支持（往样本 dex 加一个带 try 的类） |
| `MapChk.java` | 读 dex 的 `map_list` 里 `code_item` 计数 |
| `MC2.java` | 同上（`DexClassBuilder` 版） |
| `SkipCount.java` | JUnit `RunListener` 数 `testAssumptionFailure`（AGENTS §1.2 那个） |

## 怎么编、怎么跑

在**仓库根**（smali fork）：

```bash
# 先有合格的两个 jar（或直接用 build/classes）
KS=$(find ~/.gradle/caches -name "kotlin-stdlib-2.5.0.jar"|head -1)
JUNIT=$(find ~/.gradle/caches -name "junit-4.13.2.jar"|head -1)
HAM=$(find ~/.gradle/caches -name "hamcrest-core-1.3.jar"|head -1)
CP="dexpatcher/build/libs/dexpatcher-0.2.0.jar:dexlib2/build/libs/dexlib2-3.0.10.jar:$KS:$JUNIT:$HAM"

javac -cp "$CP" -d /tmp/sc dexpatcher/tools/sc/*.java
java  -cp "/tmp/sc:$CP" Step4 <in.dex> <类> <方法名> <签名> <so名> <out.dex>
```

⚠️ `SkipCount` 还要 `junit` + `hamcrest`（其余不依赖）。
⚠️ `MapChk` / `MC2` 只读一个 dex 并打印，不需要输出参数。

## ⚠️ 搬运时修的 2 处 API 漂移（这是重跑编译才发现的）

这些驱动写于 0.1.6/0.1.7，之后库改过签名 —— Java 侧**不会**用 Kotlin 默认值，
所以编译不过：

| 位置 | 库改动 | 修法 |
|---|---|---|
| `Full` / `Step3` / `Step3b` 的 `addMethodRefs(...)` | 0.1.8 加了第 6 个参数 `stripDebugInfo: Boolean` | 末尾补 `, false` |
| `AddClinit` 的 `new PoolInjector.NewMethod(...)` | 0.1.9 加了第 10 个参数 `tries: List<TryBlock>` | 末尾补 `, List.of()` |

**教训**：驱动放在 `build/`（gitignore）里 → 库改 API 时没人重编它们 →
漂移了也没人知道。搬进 git 之后至少要「能编过」。

## 与正式测试的关系

真正的回归在 `dexpatcher/src/test/kotlin/dexpatcher/`（102 条，JUnit）。
这里的 10 个只做「真实 dex 上手跑一次」的证据，**不进 CI**。
