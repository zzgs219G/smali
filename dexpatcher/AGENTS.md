# AGENTS.md — DexPatcher 的 AI 协作契约

> 给要改这个仓库的 AI（以及人类）。**动手前读完 §0（不到 60 行）**。
> 违反其中任何一条，改动视为无效，必须回滚。
>
> 本文件的章节号（`§0` / `§1` …）可能被文档引用；重排内容可以，
> 改编号要 `grep -rn "AGENTS" .` 把引用一并改掉。

---

## 0.0 这个目录在哪

DexPatcher 已**并入 smali fork**（`zzgs219G/smali`，上游 `google/smali`）：
`dexpatcher/` 是那个 fork 的一个子模块。

**完整项目树 → [docs/项目结构.md](docs/项目结构.md)**（唯一权威的那份：
仓库级 + 模块级 + 32 个 main 文件逐个职责 + 37 个 test 文件分类 + 数据流图 + 术语表）。

三条只要记住就行：

- **上游文件一行不改**（除 `settings.gradle` 那一行 `include 'dexpatcher'`、
  根 `build.gradle` 的 group/artifact 改写与关掉 signing、`gradle.properties` 补的几行）
  → 上游更新：`git fetch upstream && git merge upstream/main`（冲突只在那几处）。
- 制品：`com.zzgs219.smali:dexpatcher:0.2.11`（当前）+ 传递依赖
  `com.zzgs219.smali:dexlib2:3.0.10`。**版本号单一数据源 = `dexpatcher/version.env`**。
- 三个消费方（jian_box / artifact-pipeline / Dex2C）**都已升到 0.2.11**（2026-12-30）
  → 改公开 API 要同步它们（见 [README.md](README.md)「谁在用它」）。
  ✅ **没有受影响产物**（2026-12-24 核实，见 §6）。

---

## 0. 八条铁律（看完就能干活）

| # | 铁律 | 违反的代价 |
|---|---|---|
| 1 | **改完必须跑测试 + 反向验证**（§1）。改坏生产代码而测试还绿 = 假防线 | 假绿测试曾掩盖"0 条有效断言" |
| 1b | **给公开 API 加「带默认值的参数」= Java 侧 breaking** → 必须加 `@JvmOverloads`，并**先拿消费方 Java 桥编一遍**（§2.2 第一条） | 同一个坑踩过 2 次（0.2.1 的 `InsnPatch`、0.2.8 的 `addMethodRefs`）→ 各发了一个补丁版（0.2.3 / 0.2.9） |
| 2 | **`skip` 的测试 = 没有这个测试**（§1.2）。样本不在时 205 条里会有 13 条 `assume` 跳过 | `BUILD SUCCESSFUL` 时实际只跑了 16 条 |
| 3 | **ART 四条布局约束不可违反**（§2）。map 递增 / 物理顺序 / 零填充 / 同 type 连续 | 产物结构合法、dexlib2 能读，**只有真机跑才炸** |
| 4 | **不许绕过 `@Deprecated` 的 `DexPatcher.replaceCode`**（§2.2）。它产出 ART 拒收的 dex | 已知缺陷的公开入口还在那 |
| 5 | **改完 `version.env` 的版本号，就不许覆写已发布的同版本**（§4） | 版本是不可变契约，覆盖会让下游不知情拿到不同内容 |
| 6 | **发布只走 `CNB_PUBLISH=1` 或云端流水线**（§4）。不许本地手推制品库 | 同 #5 |
| 7 | **没验证的事就写"未实测"**（§5）。别把估算写得像结论 | 「L2 快 5–10 倍」曾标在文档里没测过 |
| 8 | **包名是 `dexpatcher` 单层**（§3）。别再嵌回 `com.xixin.*` | 独立库不该继承消费方的包路径 |

---

## 1. 验证：怎么证明改动是对的

### 1.1 本机编译（手机/无 gradle）

本机**不要跑 gradle**（会拉起 daemon + 编译器，内存压力杀后台）。用 kotlinc：

⚠️ 下面是**在 `dexpatcher/` 目录下**跑（`cd dexpatcher`）。
dexlib2 不是外部 jar 了 —— 它在同仓 `../dexlib2/`，先 `javac` 编它一遍
（实测 5.3s），把 `$DEXLIB` 换成那个 classes 目录。

```bash
cd dexpatcher

KC=$(find ~/.gradle/caches -name "kotlin-compiler-embeddable-2.5.0.jar"|head -1)
STD=$(find ~/.gradle/caches -name "kotlin-stdlib-2.5.0.jar"|head -1)
REF=$(find ~/.gradle/caches -name "kotlin-reflect-2.3.20.jar"|head -1)
COR=$(find ~/.gradle/caches -name "kotlinx-coroutines-core-jvm-1.8.0.jar"|head -1)
ANN=$(find ~/.gradle/caches -name "annotations-23.0.0.jar"|head -1)
JUNIT=$(find ~/.gradle/caches -name "junit-4.13.2.jar"|head -1)
HAM=$(find ~/.gradle/caches -name "hamcrest-core-1.3.jar"|head -1)

# dexlib2（同仓源码，不是外部 jar）
JSR=$(find ~/.gradle/caches -name "jsr305-3.0.2.jar"|head -1)
GUA=$(find ~/.gradle/caches -name "guava-31.1-android.jar"|head -1)
mkdir -p /tmp/dl2
javac -nowarn -cp "$JSR:$GUA" -d /tmp/dl2 \
  $(find ../dexlib2/src/main/java ../third_party/dexlib2 -name "*.java")
DEXLIB=/tmp/dl2

# main
java -cp "$KC:$STD:$REF:$COR:$ANN" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
  -no-stdlib -no-reflect -cp "$STD:$DEXLIB" -d /tmp/dp-classes -jvm-target 17 \
  $(find src/main/kotlin -name "*.kt")

# test（⚠️ 必须带 -Xfriend-paths，否则 internal 不可见）
java -cp "$KC:$STD:$REF:$COR:$ANN" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
  -no-stdlib -no-reflect -Xfriend-paths=/tmp/dp-classes \
  -cp "$STD:$DEXLIB:$JUNIT:$HAM:/tmp/dp-classes" -d /tmp/dp-test-classes -jvm-target 17 \
  $(find src/test/kotlin -name "*.kt")

# 跑（⚠️ 用 RunListener 数 skip，别信 OK (N tests)）
java -cp "/tmp/dp-classes:/tmp/dp-test-classes:$STD:$DEXLIB:$JUNIT:$HAM" \
  org.junit.runner.JUnitCore <类名...>
```

> ⚠️ `java -cp` 里 kotlinc 缺 `annotations` 会抛 `NoClassDefFoundError: org/jetbrains/annotations/NotNull`；
> 缺 `kotlin-reflect` 会抛 `NoSuchMethod`。上面 4 个 `$KC:$STD:$REF:$COR:$ANN` 缺一不可。
> `jansi` 的 `UnsatisfiedLinkError` 噪音可忽略（不影响编译）。

**或者直接跑 gradle**（CI 上就是这条，实测 BUILD SUCCESSFUL / **205 条** / skipped=0）：

```bash
cd <smali fork 根>
./gradlew :dexpatcher:test --no-daemon
```

⚠️ 本机内存吃紧时别跑 gradle；能用 kotlinc 就用 kotlinc。

### 1.2 别被 `OK (N tests)` 骗（**实测踩过**）

```bash
java ... org.junit.runner.JUnitCore <类...>    # 打印 OK (205 tests)
```
这**不代表**都跑了：`assumeTrue` 的失败在 JUnitCore 里仍是 `OK`。

**判据**：写一个 `RunListener` 数 `testAssumptionFailure`：

```java
public void testAssumptionFailure(Failure f) { skipped++; }
```
`started=205 skipped=13 failed=0` —— 这才是真相（13 条依赖 `i.apk` 等外部样本，
样本不在 → 跳过）。**新增的测试不许再依赖外部样本**（用 `SynthDex.host()` 合成）。

⚠️ **2026-12-23 起样本走 `TestIo.sample/requireSample`**：找 `-Dsample.dir=` →
`java.io.tmpdir`（Termux = `$PREFIX/tmp`）→ `user.home` → 仓库根 `tmp/`。
把样本拷到 `$PREFIX/tmp/`（4 个 apk + `n_orig.dex` + `orig.apk`）后 **205 条全跑、skipped=0**（实测）
—— 13 条 skip 不再是必然。

### 1.3 反向验证（必做）

改完一处，**故意把它改回错的**，确认测试变红，再还原。

> 实例：把 `InstructionEncoder` 的 3rc 字序改回 `[u0, start, methodIdx]`
> → `InjectionRegressionTest` 里两条 3rc 用例立刻 `FAIL`；还原后回到 `failed=0`。
> 不做这一步，不知道这些测试是不是摆设。

### 1.4 CI 侧

云端流水线在 `.cnb.yml`（仓库根，抄自 DexPatcher 仓库；PR 自动回归 / 手动构建 / 手动发布）。
**本机没法验证 `.cnb.yml` 的语法**（只能等云端跑）。改它要小心，
语法错误只在云端暴露。

⚠️ 本仓是 **CNB + GitHub 双远端**：
- `origin` → `github.com/zzgs219G/smali`（上游 fork）
- `cnb` → `cnb.cool/zzgs219/smali`
- `upstream` → `github.com/google/smali`（**只 pull，别 push**）
推代码要 `git push origin <分支> && git push cnb <分支>`。

---

## 2. ART 的硬约束（写入层的设计地基）

dex 文件被 ART 校验，违反以下任一条**产物能被 dexlib2 读、结构检查也过，但真机拒收**
（`dex_file_verifier.cc`）：

1. **map 项 offset 严格递增**（`CheckMap`）
2. **物理布局必须与 map 顺序一致**（`CheckIntraSection`）
3. **段间只能全零填充**（`CheckPadding`）
4. **同一 type 的 item 必须连续**（map 只记「起点 + 个数」）

附加（`PoolInjector` 注释里逐条踩过）：

- 各 id 表必须按规范排序（string 按 UTF-16 码元、type 按 descriptor_idx、
  proto 按 return+params、field/method 按 class/name/…、class_def 按 class_idx
  **且父类/接口先于实现**）
- 各段对齐不同：`string_data` / `class_data` / `debug_info` / `annotation_item` /
  `encoded_array` 是 1 字节对齐，其余 4 字节
- 「段内偏移 0」有歧义 → 代码里统一用「**偏移 + 1**」哨兵
- `map_list` 必须是**文件最后一项**；`file_size` 取 map 写完后的真实结束位置

### 2.1 两条写入路径（别搞混）

| 路径 | 入口 | 干嘛 |
|---|---|---|
| 实际生效 | `FastInjector.tryInject` → `PoolInjector.addMethodRefs` | 池注入 + 指令注入（**全段重排**） |
| 已废弃 | `DexPatcher.replaceCode` | 原位追加，**违反 ART 约束**，`@Deprecated` |

**`FastInjector` 的注释曾写「能增量 → DexPatcher.replaceCode」是错的**（代码走 `PoolInjector`）。

### 2.1b 公开 API 一览（给消费方用）

> ⚠️ **0.2.2 起 `DexCallInjector` 已删**：`Spec` → `FastInjector.Spec`、
> `containsClass` → `DexQuery.containsClass`、`replaceBody` / 方法不存在
> 都走 `PoolInjector`（0.2.1 起）。0.2.x 新增 4 个入口见下表最后 4 行。

| 对象 | 做什么 | 谁在用 |
|---|---|---|
| `FastInjector.tryInject` | 往方法**开头**插 invoke（顺带登记 method_ids） | jian_box、Dex2C、artifact-pipeline |
| `FastInjector.tryInjectLoadLibrary` | 头插 `const-string v0,"nc"` + `System.loadLibrary` | → artifact-pipeline 第①层 |
| `MarkNative.mark` | 把方法标 native（`access_flags|=0x100`、`code_off=0`） | Dex2C（`d2cbridge`） |
| `DexClassBuilder.addClasses` | **新建类/字段/方法**（含 `const-string` 回填） | jian_box、Dex2C |
| `DexClassBuilder.addMethodsToClasses` | 给**已存在**的类加方法（如 `<clinit>`） | → artifact-pipeline（mark-native 用） |
| `DexClassBuilder.Method(tries=...)` | **新方法带 try/catch**（0.1.9） | → artifact-pipeline（注入类可合进大 dex） |
| `PoolInjector.addMethodRefs(..., stripDebugInfo=true)` | **剥掉全部 debug_info** | → artifact-pipeline（`-s` 模式 `--no-debug-info` 不生效） |
| `DexEdit.replaceInsns` | 等长改写指令（**L0/L1**，不改长度）—— **0.2.10 起也过 `DexVerify`** | （少用） |
| `PoolInjector.InsnPatch.insertBeforeReturn` | 每个 `return-void` 前插指令 + `registers_size`+1（**支持带 try**） | → artifact-pipeline 第③层 |
| `RegisterRenumber`（internal） | `registers_size`+1 后的寄存器重编号 | 上面那条用 |
| **`FastInjector.Spec`**（0.2.2 搬来） | 一次注入的规格（ownerType/methodName/methodSignature/calls/replaceBody） | 三个消费方都传它 |
| **`DexQuery`**（0.2.2 新） | 只读查询：`classInfo` / `classNames` / `headerCounts` / `integrity` / `findClassDex` / `containsClass` | jian_box（想删它的 ClassInspector/PackIntegrity）；Dex2C 用 containsClass |
| **`Idempotency.isAlreadyInjected`**（0.2.2 新） | 「方法开头是不是已经是我们那条 invoke」（幂等判定） | jian_box（想删它的 InjectIdempotency） |
| **`FastInjector.setBodyToString`**（0.2.2 新） | 方法体 → `const-string v0, <串>` + `return-object v0` | jian_box（想删 PayloadBaker 的 dex 那半） |
| **`DexPatcher.superclassOf`**（0.2.1 新） | 取类的父类描述符（「新建方法要不要补 invoke-super」用） | `FastInjector.createMethod` 内部用 |
| **`DexEdit.prependInsns`**（0.2.4 新） | **L2 段内 memmove**：往方法开头插指令（**不动池**，比 L3 快 4~6 倍）。0.2.5 起**支持带 try**。`FastInjector.tryInject` 会先试它 | `FastInjector.tryInject` 内部用 |
| **`DexEdit.apply(edits, policy)`**（0.2.5 新） | **事务式**统一入口：一批 edits 一次写盘，任何一条做不到 → 整批失败（原 dex 不动）。`Edit`（`PrependInsns`/`ReplaceInsns`/`ReplaceMethodBody`）+ `Policy`（`EqualLengthOnly`/`MaxIncremental`） | 尚无消费方；设计稿 §3.3 的形态 |
| **`DexVerify.check`**（0.2.4 新） | ART 的 **12 条**结构判据自检（`check()` 不抛异常 / `require()` 抛）。#12 = **引用完整性**。**三条写路径都调它**：L2（0.2.4）/ L3 `PoolInjector`（0.2.8，`verifyResult=true` 默认，4 个入口都有该开关）/ `DexEdit.replaceInsns` 与 `MarkNative`（0.2.10） | 每次产物都会自检；CI 也可单独调 |
| **`DexWalk`**（0.2.4 新，internal） | 按 `map_list` 走每段 + **枚举全部绝对偏移字段** | `DexShift` / `DexVerify` 用 |
| **`DexShift`**（0.2.4 新，internal） | `replaceItem`（插入字节 + 全量偏移补丁）/ `insertGap`（对齐补偿）/ `fixChecksums` | `DexEdit` 用 |
| **`DexPoolLookup`**（0.2.4 新，internal） | 「这个引用在池里吗？下标多少？」（`methodIdx` / `stringIdx`） | L2 的前提判据 |

✅ **0.1.9 起 `DexClassBuilder` 支持 tries**（`Method.tries: List<TryBlock>`）。
默认路径**仍然**把注入类写进 `classesN+1`（这是标准做法）；合进大 dex 是
「空间足够时」的优化。带 try 的注入类（Guard/LoaderInit）现在两条路都行。
⚠️ `Method` 的 `@JvmOverloads` 不能删 —— Java 侧（Dex2C 的 d2cbridge、
artifact-pipeline 的 ProtectBridge）用的是 9 个位置参数的构造器。
改注释前先 grep 实际调用。

### 2.2 已知的陷阱（都是踩过的，别再犯）

| 陷阱 | 说明 |
|---|---|
| 3rc 字序 | `[u0, method_idx, start_reg]` —— method_idx 在**字 1**，与 35c 同位置。别按「寄存器在前」的直觉写反 |
| `code_off` 是绝对值 | `class_data_item` 里 `method_idx_diff` 是差分，但 `code_off` 是**绝对值**，不能累加 |
| `outs_size` | 插 invoke 后必须 `max(原值, 新需求的实参寄存器数)`，否则 ART 报 `outs_size too small` |
| `debug_info` | 头部插了 N 条指令，debug_info 里所有 addr（指令序号）要 +N，否则行号整体偏 N |
| `debug_info_off` | `CodeItemBuilder.build(...)` 必须把原 `debug_info_off` 传下去，默认 0 会丢行号 |
| 多条 calls | 每条 invoke 的 `method_idx` 回填位置**各自不同**（由 `InstructionEncoder` 报），不能共用一个下标 |
| `map_list` 计数 | 追加了 code_item / class_data_item，count 要 +1，且漏建项（原 map 无 code_item）也要补。⚠️「新建的 class_data / code_item」（新建类的方法 + 往已有类加的方法）也要算进去 —— 原先只算「重建的旧项」，dexlib2 读得出来、**只有 ART 拒收**（0.1.6 修） |
| **payload 要按整字查 opcode** | `0x0100 & 0xFF == 0x00` → 被当 **nop**（宽 1）→ 解码错位。用 `DexOpcodes.opcodeAt(ops, u0)`；⚠️ 判据是「低 8 位是 0 且整字是 0x0100/0x0200/0x0300」，**不能**用「≥0x100 就是 payload」（`0x1071` invoke-static 会被误判）。0.2.6 起 `BranchOffsetRemapper` / `RegisterRenumber` / `PoolInjector` 三处都改用整字查 |
| **payload 里的 target 相对 31t（不是相对 payload）** | `packed-switch-payload` / `sparse-switch-payload` 的 target 是「相对 switch 那条指令」的 int32 偏移。写成相对 payload → switch 跳错分支（dex 合法、dexlib2 能读）。新值 = 新目标 − 新 31t |
| **`DexShift` 的对齐用「下一段」** | 被替换项是**本段最后一项**时，后面是**下一段** → 按下一段的对齐（`followAlignment`），不是本段的。实测：`code_item` 后是 `class_data`（1 字节对齐）→ 按 4 算 → delta 多 2 → 自检报「走完 320 超过下一段起点 314」。另：**Δ 必须凑成 4 的倍数**（否则后面 4 对齐的段整体错位） |
| `highestRegisterUsed` 的 31c | `const-string v0` 是 **31c**（w==2）；只处理 `w==1` 与 35c/3rc 时 `registers_size` 会被算成 **0**（真实 dex 上才发现，合成 dex 没暴露）。判据用 dexlib2 的 `Format`，别手写 opcode 表 |
| 给已有类加方法 | 只能改 `class_data_item`（追加项），**类定义/字段/注解/static_values 一律不动**。⚠️ 追加项的 `method_idx_diff` 必须**重新排序**（差分非负）；⚠️ `sec.classDefs` 里的 `classIdx` 是**旧**下标 |
| try 的指令序号 | 插指令后 `try_item` 的 `start_addr`/`insn_count` 与 handler 的 `addr` 都要**按指令序号**平移（头插是单一 delta；`insertBeforeReturn` 是逐段的 addrMap）。`insn_count` 要用 `map(end)-map(start)` 重算，不是照抄 |
| `debug_info` 多点插入 | `insertBeforeReturn` 是**多点**插入（各点平移量不同）→ 无法用单一 delta 平移 → 丢掉该 code_item 的 `debug_info_off`（写 0）。⚠️ 别去删段 —— 真实 dex 里 debug_info **高度共用**（17/33/22 个方法引用同一份） |
| return-void 扫描 | 必须**按指令边界**解码，不能按 word 扫低字节 `0x0e`：`const/16 v0, 0xe` 的字面量字就是 `0x000e` |
| `insertBeforeReturn` 的新寄存器 | 必须**给那个新寄存器赋值**（`newInsns` 头插 `move-object vN, p0`）—— 不赋值就是未初始化 → ART verifier 报 `has type Undefined`。这两个字段**可以同时给**（0.1.7 起；原先互斥 → 第③层在真实 dex 上没法用） |
| 新方法的 try 异常类型 | 描述符要**同时**进字符串池（`wanted`）与 `type_ids`（`typeWanted`）——只进后者会报「字符串 Ljava/lang/Exception; 不在合并后的池里」。handler 的 `type_idx` 还得换成**重排后**的下标（`typeIdx(h.type)`） |
| `tries` 的 4 字节对齐 | 指令区**奇数个字**时要补 2 字节再放 `try_item`。不补：ART 读到的 start_addr 整体错位（实测 `expected:<0> but was:<131072>`） |
| `handler_off` 基准 | 相对 **`encoded_catch_handler_list` 起点**（含那个 uleb128 计数），不是相对第一个 handler。写错 → jadx 报 `Catch handler not found by byte offset: 6` |
| `data class` 加字段 | 会换掉 Java 侧的构造器签名 → 消费方 `NoSuchMethodError`。必须 `@JvmOverloads`（0.1.9 的 `Method.tries` 就是这么处理的） |
| `-s` 模式没有 `--no-debug-info` | `apktool d -r -s` 不反汇编 → 不解 dex → `--no-debug-info` 没机会做。实测样本仍有 887 个 debug_info |
| **段间填充不要求「正好对齐」** | ART 的 `CheckPadding` 只查「到下一段起点之间**全是 0**」，**不要求填充量最小**。实测：dexlib2 合成 dex 的 `string_data` 走到 287、下一段从 288（多 1 字节）；真实样本的 `debug_info` 走到 0x5d5c3e、下一段从 0x5d5c40（多 2 字节）—— 都合法。`DexVerify` 第一版按「必须正好落在下一段起点」写 → **对真实 dex 全量误报** |
| **ART 不查 `class_defs` 的 `class_idx` 升序** | 按 `dex_file_verifier.cc` 的 `CheckInterClassDefItem` 核过：实测样本（dex 038 / 6933 类）里 `class_idx` 有 **480 处不升序**（`androidx` 与 `android.support` 混排）却合法。ART 查的是：同 type 不重复、`superclass_idx != class_idx`、接口不含自己、**父类/接口必须先出现**（只在 **dex ≥ 037** 时查）。`PoolInjector` 注释里那句「class_idx 升序（ART 的 CheckIntraClassDefItem 逐项校验）」**是错的** |
| **`debug_info` 是 1 字节对齐的段** | 往里插字节后，段内后面的 item 与段外后面 4 字节对齐的段**全都错位**；而 1 字节对齐段里**不许塞填充**（ART 按「起点+项数」紧密遍历）→ 只能在**段尾**补零凑 4 的倍数（`DexShift.insertGap`） |
| **`readMutf8` 曾按字节当 char 拼** | 0.2.4 修。多字节 MUTF-8 会解成乱码 → 非 ASCII 方法名永远匹配不上（`codeHeader` 返回 null → 报「找不到方法」）。实测样本有 `...->l֡(ILandroid/os/Bundle;)V`。**读字符串一律用 `Mutf8Codec.readOne`** |
| **L2 的前置条件** | ① 要调的方法**已在池里**（L2 不动池）② 平移量不让 `code_off` 的 uleb128 变长 ③ ~~带 try 不行~~ → **0.2.5 起支持** ④ ~~`replaceBody` 不行~~ → **0.2.7 起支持**（`DexShift` 能处理负 Δ）。任一不满足 → `NotApplicable` → 回落 L3，**原因必须写进 note**（不许静默降级） |
| **`addrMap` 初值必须是 -1**（不是 0） | 0 与「新位置 0」冲突 —— `BranchOffsetRemapper` 靠 `< 0` 判「目标不在指令边界」（那时必须**报错**，不是静默回退） |
| **`addrMap[ii]` 要记在「插 beforeRet **之前**」** | 刻意语义：指向 `return-void` 的分支应落在**插入块的开头**（否则那条返回路径绕过注入）。改成「插完再记」→ `InsertBeforeReturnTest` 立刻红（catch 地址 5→8 变 5→11） |
| **样本放 `$TMPDIR`** | Termux = `$PREFIX/tmp`；GitHub runner = `/tmp`。**`/tmp` 在 Android 上不可写**（Permission denied）。测试按 `-Dsample.dir=` → `java.io.tmpdir` → `user.home` → 仓库根 `tmp/` 找 |
| **测不了 `.cnb.yml` 的语法**（本机） | 只能等云端。**查云端状态用 `GET https://api.cnb.cool/zzgs219/smali/-/build/status/<sn>`** —— `/build/logs/<sn>`、`/build/<sn>`、`/build/list` 一律 `{"errcode":5,"errmsg":"Resource not found."}`（2026-12-30 实测 `success`） |

---

## 3. 代码结构约束

- **单层包 `dexpatcher`**（不嵌 `com.xixin.*`）。32 个 main 文件平铺。
- **无 `import android.*`**（0 处）。这是 `java-library` 而非 `android-library` 的前提。
- 依赖：`api(project(":dexlib2"))`（**同仓源码，只用于读**）+ kotlin-stdlib。
  发布后的 pom 会写成 `com.zzgs219.smali:dexlib2:3.0.10`。
  **写字节的路径完全自研**，不要引 dexlib2 的 `DexPool.writeTo`（慢 11.5 s/40MB）。
- `DexFormat.kt` 是**唯一允许出现魔数**的地方（偏移、常量）。
- 测试不许依赖外部样本文件（`~/i.apk` 等）—— 用 `SynthDex.host()` 合成。
- ⚠️ **别把 dexlib2 的 Class 打进本模块 jar**（试过，已撤回）：
  一模块一制品 —— `dexlib2` 自己有制品，本模块通过 `api(project(":dexlib2"))`
  让消费方经传递拿到。塞进 jar 会让「dexpatcher 制品里有 985 个 dexlib2 类」，
  名字和内容对不上（用户明确反对）。

---

## 4. 发布纪律

- 版本号/坐标的**单一数据源** = `dexpatcher/version.env`（`build.gradle.kts` 读它）。
- **已发布版本不可覆写**（版本号是不可变契约）。改版本 → 发新版本号。
- `0.1.0` 已发布且**含缺陷**（多条 calls / 3rc / outs_size），
  `version.env` 里已写明「不要再用」；修复在 `0.1.1`。
- **0.2.0 = 并入 smali fork 后第一个版本**（breaking：坐标从 `com.zzgs219:dexpatcher`
  变成 `com.zzgs219.smali:dexpatcher`，dexlib2 也换成 fork 的那份）。
- 发布只走：`CNB_PUBLISH=1 bash local-build/ci.sh publish`（在**仓库根**跑）。
  令牌 `CNB_TOKEN`（云端注入）或 `gradle.properties` 的 `cnbArtifactsGradlePassword`。
- 坐标：`com.zzgs219.smali:dexpatcher:<version>` +
  `com.zzgs219.smali:dexlib2:3.0.10` @ `maven.cnb.cool/zzgs219/maven-libs`。
- ⚠️ **别发上游那 4 个模块**（smali/baksmali/util 不发，dexlib2 要发）：
  `ci.sh publish` 只跑 `:dexlib2:publish :dexpatcher:publish`。
- ⚠️ 根 `build.gradle` 的 `group` 已改成 `com.zzgs219.smali`、`signing` 被注释掉
  —— 那是 fork 的必要改动（否则与 Google 坐标撞车 + 要 GPG 私钥）。
- **别改 `.cnb.yml`** 除非必要，本机验证不了。

---

## 5. 文档规矩

**八份文档，各记各的 —— 写新东西时选对文件**：

| 文件 | 记什么 | 什么时候读它 |
|---|---|---|
| `docs/项目结构.md` | **唯一的项目树**（仓库级 + 模块级 + 文件职责）+ 数据流图 + 术语表 | 想知道「某个文件在哪 / 干什么」 |
| **`AGENTS.md`**（本文） | 契约：八条铁律、验证方法、ART 约束、发布纪律 | **动手前** |
| **`docs/待办.md`** | **还没修的 bug / 未做的项**（§1–§4 = 0.2.11 已修完的 11 条；§5 = 下一批，**现在空**） | 要干活时先看它 |
| `docs/流程文档.md` | 怎么构建 / 测试 / 发布 / 看云端流水线 | 要跑命令 |
| `docs/架构文档.md` | 分层架构 + 数据流 + 设计取舍（§3.3 的 L0–L4 设计稿） | 要改设计 |
| `docs/历史变更.md` | 版本史 / 已做的 / 实测数据 / 消费方状态 | 想知道「为什么这样 / 什么时候做的」 |
| `docs/报错历史.md` | 踩过的坑（别再踩）—— 本文 §2.2 的完整版 | 踩到怪事时先搜它 |
| `docs/发布流程.md` | 发布每一步：坐标、入口、验证、下游接入 | 要发布 |

- **`docs/待办.md`** 在 2026-12-30 删过一次（当时以为代码侧清空了），同一天做完**全量代码审查**
  查出 11 条可复现的 bug（8 P0 + 3 P1）+ 8 条次要项 → **重建**。
  → **「还没做的」一律记在 `docs/待办.md`**（别分散到别的文件）。
  ⚠️ 别再因为「看起来清空了」就删它 —— 清空时在里面写「没有待办」即可；
  删了以后再有新问题就没地方记（这次就是这么重建的）。
- **数字标注来源**：实测的写"实测 + 命令"，估算的写"未实测"。
- 改完代码同步改文档（尤其文件职责表 / 能力表）。
- ⚠️ **别把「变迁史 / 搬迁记录」写进 `架构文档.md`** —— 那份讲**现在**怎么设计；
  「以前是什么样、什么时候改的」一律放 `docs/历史变更.md`。
  （以前架构文档开头堆了一大坨「2026-12-23 的变更…」，读的人第一眼全是历史噪音。）

---

## 6. 未完成的（2026-12-30 更新）

**2026-12-30：全量代码审查查出的 11 条 bug（8 P0 + 3 P1）+ 8 条次要项 → ✅ 0.2.11 全修完**
（每条都做过反向验证；清单与复现证据留在 [docs/待办.md](docs/待办.md) §1–§4）
→ **下一批**在 [docs/待办.md](docs/待办.md) §5（现在是空的）。

✅ 三个消费方**已升 0.2.11**（2026-12-30：jian_box `dc6c9dda` / artifact-pipeline `264c389`
/ Dex2C `c376564`）。
✅ **没有「用 0.2.10 做的产物」**（2026-12-24 核实）：
带 bug 的版本区间 = 0.2.0（12-23 05:15）~ 0.2.10（12-24 01:19）。核实结果：
· artifact-pipeline 窗口内 3 次 CI → **0 个 artifact**（只跑门禁，不上传 APK）
· jian_box 窗口内 CI **0 次**
· Dex2C 窗口内 11 次 CI → 全是「换 jar + 跑测试」，没产 APK
· 本地盘（`/storage/emulated/0` + `$HOME`）窗口内**没有任何新 apk/dex**
→ **不用重新生成任何产物**。⚠️ 但如果在别处（CI/服务器）用那批版本出过包，那批要重跑。

**没有未做的了** —— 最后两条「要人去网页点」的也已办完（见文末）。已做的一切在 `docs/历史变更.md`。

历史摘要（都已 ✅ —— 留着是为了查「什么时候做的」）：

| 项 | 状态 |
|---|---|
| Dex2C 接字节层 | ✅ 已接（整条链 45.8s → 13.9s） |
| `InsnPatch` 的 string_idx 回填 | ✅ 0.1.5 |
| `FastInjector.tryInjectLoadLibrary` | ✅ 0.1.5（第①层的公开入口） |
| try/catch 支持 | ✅ 0.1.5 |
| artifact-pipeline 接字节层 | ✅ `4cf43f2` 起：STEP5 走字节层 |
| 并入 smali fork（0.2.0） | ✅ 坐标 `com.zzgs219.smali:dexpatcher` + `:dexlib2:3.0.10` |
| 三个消费方切换 | ✅（现在都在 **0.2.11**） |
| **L0/L1/L2 分级增量（§3.3）** | ✅ **0.2.4 → 0.2.7**（L2 段内 memmove；带 try、负 Δ 都支持） |
| **结构自检（`DexVerify` 12 条）** | ✅ **0.2.4**（L2）→ **0.2.8**（L3）→ **0.2.10**（L0/L1 + `MarkNative`） |
| **payload 伪指令（`31t`）** | ✅ **0.2.6** |
| **`DexEdit.apply` 事务式入口** | ✅ **0.2.5** |
| **全量代码审查的 11 条 bug（8 P0 + 3 P1）** | ✅ **0.2.11**（35c 的 A 字段 / width 表漏 139 opcode / 10t 符号扩展 / ensureProto / flat / 12b 多点 Δ / interfaces / ins_size；`DexVerify` #5 永真 + #4 无 proto）—— 清单见 `docs/待办.md` |
| GitHub Packages 发布 | ⏸ **暂不做**（用户 2026-12-23 决定） |

**最后两条已办完**（2026-12-24 用户去做 + 我核实）：

1. ✅ **老 DexPatcher 独立仓库**：CNB `cnb.cool/zzgs219/DexPatcher` **已归档**
   （页面：「The repository has been archived and is now in read-only mode」）。
   ⚠️ **GitHub `zzgs219G/DexPatcher` 仍报 `archived=false`**（API 说 `updated_at=12-20` 没动）
   —— 若用户以为两边都归了，GitHub 那边可能没成功，要再看一眼。
2. ✅ **`com.zzgs219:probe-scope-test:0.0.1` 假包已删**（maven-metadata 与 0.0.1 的 pom 都 HTTP 404）。

→ **待办已清空**（`docs/待办.md` §5 是空的）。
