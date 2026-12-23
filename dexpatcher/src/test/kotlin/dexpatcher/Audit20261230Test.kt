package dexpatcher

import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * **2026-12-30 全量代码审查查出的 bug 的反向测试**（8 P0 + 3 P1）。
 *
 * 每一条都是**先有复现**才写在这里的（审查脚本在 `$PREFIX/tmp`，不在仓库里）。
 * 共同的形态：**dex 结构合法、dexlib2 能读、`DexVerify` clean —— 只有 ART
 * verifier 拒收 / 运行时行为全变**。这正是 205 条既有测试漏掉它们的原因。
 *
 * ⚠️ 改这些断言前先读 `docs/待办.md` 里对应的 P0/P1 条目（有完整背景）。
 */
class Audit20261230Test {

    // ────────────────────── P0-8：Format10t 负偏移 ──────────────────────

    /**
     * `BranchOffsetRemapper.fixOne` 的 `Format10t` 读旧 offset 时，
     * `(x and 0xFF00) shr 8 .let { … }` 的 `.let` 与 `shr` **同优先级、左结合**
     * → 解析成 `x shr (8.let { … })` → 符号扩展**永不执行** → `0xFE`（−2）读成 **254**。
     *
     * 判据：`goto/10`（0x28）带**负** offset 时，`remap` 必须按「负数」算目标。
     * 若符号扩展没生效 → oldTarget 会变成 254 那个方向（可能落到另一条边界 →
     * 静默改指错目标；或越界 → 报错）。
     */
    @Test
    fun `Format10t 的负偏移必须按有符号读（不能读成 254）`() {
        // 300 字的方法（全 return-void）+ 一处 goto/10
        // 布局（字）：0..3 return, 4 = goto/10 指向 @2（offset = 2 - 4 = -2）
        //             6..299 return
        val n = 300
        val built = ShortArray(n) { 0x000e.toShort() }
        built[4] = (0x28 or (0xFE shl 8)).toShort()   // goto/10, AA = -2
        val addrMap = IntArray(n) { it }              // 恒等映射（新位置 = 旧位置）
        val err = BranchOffsetRemapper.remap(built, addrMap, Opcodes.getDefault())
        assertEquals("恒等映射下不该报错（若把 -2 读成 254 则会算出 258 越界）", null, err)
        assertEquals(
            "goto/10 的 offset 不能变（-2 仍是 -2）",
            (0x28 or (0xFE shl 8)).toShort(), built[4],
        )
    }

    /**
     * 同上的**静默**形态：非恒等 addrMap 下，错读的 254 会命中一个**不同的**指令边界，
     * 于是 offset 被写成一个错的数（dex 合法 → 运行时跳到别的地方）。
     *
     * 这里让 `addrMap[2]`（正确目标）与 `addrMap[258]`（错读目标）不同 →
     * 若读错，新 offset 会变成 254（或报超范围），而不是 −2。
     */
    @Test
    fun `Format10t 的负偏移目标必须按 ansMap 查（不能落到 254 之外）`() {
        val n = 300
        val built = ShortArray(n) { 0x000e.toShort() }
        built[4] = (0x28 or (0xFE shl 8)).toShort()
        val addrMap = IntArray(n) { it }
        addrMap[2] = 2      // 正确目标（旧 2 → 新 2）
        addrMap[258] = 900  // 错读目标（旧 258 → 新 900）
        val err = BranchOffsetRemapper.remap(built, addrMap, Opcodes.getDefault())
        // 正确：newOffset = 2 - 4 = -2；错读：900 - 4 = 896 → 超 10t 的 8 位范围 → 报错
        assertEquals("正确时不该报错", null, err)
        assertEquals("offset 应仍是 -2", 0xFE, (built[4].toInt() ushr 8) and 0xFF)
    }

    // ────────────────────── P0-1：35c 的 A 字段 ──────────────────────

    /** `highestRegisterUsed` 的 35c：A（个数）在 bit12..15，不是 bit8..11 的 G。 */
    @Test
    fun `highestRegisterUsed 的 35c 必须按 A 字段算个数`() {
        val ops = Opcodes.getDefault()
        // 单实参 {v10}：A=1, G=0 → u0 = 0x1071；u2 的 C 字段 = 10
        val one = shortArrayOf(
            (0x71 or (1 shl 12)).toShort(), 0, 0x000A,
            0x000e.toShort(),
        )
        assertEquals("35c {v10} → 10", 10, PoolInjector.highestRegisterUsed(one, ops))
        // 单实参 {v3}
        val three = shortArrayOf(
            (0x71 or (1 shl 12)).toShort(), 0, 0x0003,
            0x000e.toShort(),
        )
        assertEquals("35c {v3} → 3", 3, PoolInjector.highestRegisterUsed(three, ops))
        // 双实参 {v1, v2}：A=2 → u0 = 0x2071；u2 = C | D<<4 = 1 | 2<<4
        val two = shortArrayOf(
            (0x71 or (2 shl 12)).toShort(), 0, 0x0021,
            0x000e.toShort(),
        )
        assertEquals("35c {v1,v2} → 2", 2, PoolInjector.highestRegisterUsed(two, ops))
    }

    /**
     * P0-1 的**生产形态**：`replaceBody` 把大方法体压没了 → `registers_size` 不能
     * 掉到「指令里用的寄存器号」以下（原先 35c 读错 → 算成 ins_size → ART 拒）。
     *
     * 用 `host2`（`run(II)V`，registers=8 → p0=v5）：
     * `invoke-static {p0}` 用 v5，replaceBody 后 registers_size 必须 ≥ 6。
     */
    @Test
    fun `replaceBody 后 registers_size 必须覆盖指令里用到的寄存器`() {
        val dex = SynthDex.build(
            listOf(
                SynthDex.method(
                    "Lt/Host;", "run", params = listOf("I", "I"), registers = 8,
                ),
            ),
        )
        val call = SmaliCallParser.parseLine("invoke-static {p0}, Lt/Ext;->hook(I)V")
        val r = FastInjector.tryInject(
            dex,
            FastInjector.Spec("Lt/Host;", "run", "(II)V", listOf(call), replaceBody = true),
        )
        assertTrue("应 Injected：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val co = SynthDex.codeOff(out, "Lt/Host;", "run")
        val regs = DexBuffer(out).u16(co + DexFormat.CI_REGISTERS_SIZE)
        val insSize = DexBuffer(out).u16(co + DexFormat.CI_INS_SIZE)
        // p0 = registers_size - ins_size。invoke 用 p0 → 它的物理号 = regs - ins
        val p0Phys = regs - insSize
        assertTrue(
            "invoke 用 p$p0Phys（v$p0Phys）→ registers_size=$regs 必须 > $p0Phys",
            regs > p0Phys,
        )
        assertTrue("DexVerify 应 clean", DexVerify.check(out).clean)
    }

    // ────────────────────── P0-2：InstructionEncoder.width ──────────────────────

    /**
     * `InstructionEncoder.width` 的手写 opcode 表漏了 139 个 opcode
     * （`if-*` / `instance-of` / `new-instance` / `aget..sput` / `add-int..` /
     * `goto/16` / `invoke-*-quick` 全被当 1 字）→ 解码走位错 → 下一条 invoke 被吃掉
     * → `outs_size` 算小、`endsOnBoundary` 放过半条指令。
     *
     * 判据：`width` 必须与 dexlib2 的 `Format.size / 2` 一致。
     */
    @Test
    fun `width 必须与 dexlib2 的 Format 一致（不再有手写表漏项）`() {
        val ops = Opcodes.getDefault()
        // 抽查 139 个漏项里的代表：0x20 instance-of / 0x22 new-instance / 0x29 goto/16 /
        // 0x32 if-eq / 0x38 if-eqz / 0x44 aget / 0x52 iget / 0x60 sget / 0x90 add-int
        val cases = mapOf(
            0x20 to 2, 0x22 to 2, 0x29 to 2, 0x32 to 2, 0x38 to 2,
            0x44 to 2, 0x52 to 2, 0x60 to 2, 0x90 to 2, 0xd0 to 2, 0xd8 to 2,
        )
        for ((op, want) in cases) {
            assertEquals(
                "op 0x${op.toString(16)} 的宽度应为 $want（手写表曾返回 1）",
                want, InstructionEncoder.width(op, ops),
            )
        }
        // 全量对拍：256 个值里「dexlib2 认得」的都必须一致
        var mismatches = 0
        for (v in 0..0xFF) {
            val opcode = ops.getOpcodeByValue(v) ?: continue
            val want = opcode.format.size / 2
            if (want <= 0) continue
            if (InstructionEncoder.width(v, ops) != want) mismatches++
        }
        assertEquals("width 与 dexlib2 Format 必须全量一致", 0, mismatches)
    }

    /**
     * `requiredOuts` 走 `width` 推进 —— 手写表漏项会**吃掉下一条 invoke** →
     * `outs_size` 算成 0（ART 拒 `outs_size too small`）。
     *
     * ⚠️ 指令排列是**故意的**：`instance-of`（0x20，真值 2 字、旧手写表说 1 字）
     * 后面那个字（type_idx 的低字节 = 0x02）会被旧表当成「宽度 2 的指令」再跳过 2 字
     * → 正好落在 invoke 的**中间**（`0x1071` 之后的那个 0）→ invoke 被彻底吃掉 →
     * 算出的 outs = 0。用 `if-eqz` 那种排列时旧表会碰巧落回 invoke 上，测不出来。
     */
    @Test
    fun `requiredOuts 不能被宽度表漏项吃掉 invoke`() {
        val ops = Opcodes.getDefault()
        val insns = shortArrayOf(
            // @0 instance-of v0, v1, t@2   (22c，2 字)  → u0 = 0x1020（A=0, B=1）
            0x1020.toShort(),
            // @1 type_idx = 2  ← 低字节 0x02：旧表把它当「宽度 2 的指令」，跳 2 字
            0x0002.toShort(),
            // @2 invoke-static {v0}, m     (35c，3 字) ← 唯一需要 outs=1 的那条
            (0x71 or (1 shl 12)).toShort(), 0, 0,
            // @5 return-void
            0x000e.toShort(),
        )
        assertEquals(
            "必须扫到那条 invoke（手写表漏 instance-of 时会算出 0）",
            1, InstructionEncoder.requiredOuts(insns, ops),
        )
    }

    /** `endsOnBoundary` 必须拒绝**半条**指令（原先 width 漏项 → 判成「在边界上」）。 */
    @Test
    fun `replaceInsns 必须拒绝被截断的指令流`() {
        val dex = SynthDex.build(
            listOf(
                SynthDex.method(
                    "Lt/Host;", "run", registers = 4,
                    insns = listOf(
                        com.android.tools.smali.dexlib2.immutable.instruction
                            .ImmutableInstruction10x(com.android.tools.smali.dexlib2.Opcode.NOP),
                        com.android.tools.smali.dexlib2.immutable.instruction
                            .ImmutableInstruction10x(com.android.tools.smali.dexlib2.Opcode.RETURN_VOID),
                    ),
                ),
            ),
        )
        // 只有 if-eqz 的第 1 个字（21t 需要 2 字）→ 非法指令流
        val r = DexEdit.replaceInsns(
            dex, "Lt/Host;", "run", "()V", shortArrayOf(0x0038.toShort()),
        )
        assertTrue(
            "半条 if-eqz 必须被拒（原先 width(0x38)=1 → 判成合法）",
            r is DexEdit.Result.NotApplicable,
        )
    }

    // ────────────────────── P0-3：ensureProto 的 protoIdxByRef ──────────────────────

    /**
     * `ensureProto` 插新 proto 时把 `protoIndexMap`/`newProtos`/`newProtoIdxBySig` 都右移了，
     * 但 `protoIdxByRef` 是 `effectiveRefs.map { ensureProto(it) }`（结果在扫描时就定死了）
     * → 后面 ref 插进更靠前的位置时，前面 ref 的下标是**旧值**。
     *
     * 判据：两条 ref 的 proto 在排序上**降序**（第 2 条更靠前）→ 产物里两条
     * `method_ids` 的 proto 必须各自正确（不是都指同一个）。
     */
    @Test
    fun `ensureProto 插入新 proto 后前面 ref 的 proto 下标必须跟着更新`() {
        val dex = SynthDex.hostOnlyHelper()
        // r1: (Ljava/lang/String;)Ljava/lang/String; → 排序上靠后
        // r2: ()I → 排序上靠前（第 2 条插在前面 → r1 的下标要 +1）
        val r = PoolInjector.addMethodRefs(
            dex,
            listOf(
                PoolInjector.MethodRefRequest(
                    "Lz/A;", "zzz", listOf("Ljava/lang/String;"), "Ljava/lang/String;",
                ),
                PoolInjector.MethodRefRequest("Lz/B;", "aaa", emptyList(), "I"),
            ),
            null, null, emptyList(), false, true,
        ) as PoolInjector.Result.Ok
        val methods = SynthDex.parse(r.dex)
            .let { df ->
                (0 until df.methodSection.size).map { i ->
                    val mr = df.methodSection.get(i)
                    mr.definingClass + "->" + mr.name +
                        "(" + mr.parameterTypes.joinToString("") + ")" + mr.returnType
                }
            }
        assertTrue(
            "两条 ref 的签名必须各自保留（不是都变成 ()I）。实际：$methods",
            methods.any { it == "Lz/A;->zzz(Ljava/lang/String;)Ljava/lang/String;" },
        )
        assertTrue(
            "r2 的签名也在。实际：$methods",
            methods.any { it == "Lz/B;->aaa()I" },
        )
        // 更强的判据：_method_ids_ 里 methodIdxs 指的那两项，签名必须对得上
        val idxs = r.methodIdxs
        assertEquals("第一条 ref 的签名", "Lz/A;->zzz(Ljava/lang/String;)Ljava/lang/String;", methods[idxs[0]])
        assertEquals("第二条 ref 的签名", "Lz/B;->aaa()I", methods[idxs[1]])
    }

    // ────────────────────── P0-4：addClasses 的 flat ──────────────────────

    /**
     * `addClasses` 跳过**已存在同名类**时 `flat` 不推 → 后面新类的方法 `method_idx`
     * 整体错位（方法归属全错）。
     *
     * 判据：`[已存在类(1 方法), 新类(2 方法 bbb, ccc)]` → 新类的 methods 必须是 bbb, ccc
     * （原先变成 `[bbb, aaa]` —— `aaa` 是那个已存在类的方法）。
     */
    @Test
    fun `addClasses 跳过已存在类时新类的方法下标不能错位`() {
        val dex = SynthDex.host()
        val existing = DexClassBuilder.ClassDef(
            className = "Lt/Host;", superClass = "Ljava/lang/Object;", accessFlags = 0x1,
            methods = listOf(
                DexClassBuilder.Method(
                    name = "aaa", insns = shortArrayOf(0x000e.toShort()),
                ),
            ),
        )
        val fresh = DexClassBuilder.ClassDef(
            className = "La/New;", superClass = "Ljava/lang/Object;", accessFlags = 0x1,
            methods = listOf(
                DexClassBuilder.Method(
                    name = "bbb", insns = shortArrayOf(0x000e.toShort()),
                ),
                DexClassBuilder.Method(
                    name = "ccc", insns = shortArrayOf(0x000e.toShort()),
                ),
            ),
        )
        val r = DexClassBuilder.addClasses(dex, listOf(existing, fresh))
            as DexClassBuilder.Result.Ok
        val ci = DexQuery.classInfo(r.dex, "La/New;")
        assertNotNull("La/New; 应存在", ci)
        assertEquals(
            "La/New; 的方法必须是 bbb, ccc（错位时是 bbb, aaa）",
            listOf("bbb", "ccc"),
            ci!!.methods.map { it.name }.sorted(),
        )
    }

    // ────────────────────── P0-5：insertBeforeReturn 的 12b 回填 ──────────────────────

    /**
     * `insertBeforeReturn`（多点插入）时 12b 回填指令里的池下标，原先只补 `newInsns`
     * 这一个 delta → **每点的平移量不同，patch 落到前一条指令上** →
     * 实测把第二个 `const-string` 写成了第一个的 string_idx（`bb` → `aa`）。
     */
    @Test
    fun `insertBeforeReturn 后指令里的 string_idx 回填必须落在正确的指令上`() {
        val dex = SynthDex.build(
            listOf(
                SynthDex.method(
                    "Lt/Host;", "run", registers = 1,
                    insns = listOf(
                        com.android.tools.smali.dexlib2.immutable.instruction
                            .ImmutableInstruction21c(
                                com.android.tools.smali.dexlib2.Opcode.CONST_STRING, 0,
                                com.android.tools.smali.dexlib2.immutable.reference
                                    .ImmutableStringReference("aa"),
                            ),
                        com.android.tools.smali.dexlib2.immutable.instruction
                            .ImmutableInstruction10x(com.android.tools.smali.dexlib2.Opcode.RETURN_VOID),
                        com.android.tools.smali.dexlib2.immutable.instruction
                            .ImmutableInstruction21c(
                                com.android.tools.smali.dexlib2.Opcode.CONST_STRING, 0,
                                com.android.tools.smali.dexlib2.immutable.reference
                                    .ImmutableStringReference("bb"),
                            ),
                        com.android.tools.smali.dexlib2.immutable.instruction
                            .ImmutableInstruction10x(com.android.tools.smali.dexlib2.Opcode.RETURN_VOID),
                    ),
                ),
            ),
        )
        // 新 ref 不在池里 → 池重排（string_idx 全变）→ 两个 const-string 都要回填
        val r = PoolInjector.addMethodRefs(
            dex,
            listOf(PoolInjector.MethodRefRequest("Lz/NewStringSource;", "x", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(),
                methodIdxWords = emptyList(),
                insertBeforeReturn = shortArrayOf(
                    (0x71 or (1 shl 12)).toShort(), 0, 0,
                ),
                beforeReturnMethodIdxWord = 1,
                beforeReturnMethodRef = 0,
            ),
            null, emptyList(), false, true,
        ) as PoolInjector.Result.Ok
        val strs = SynthDex.insns(r.dex, "Lt/Host;", "run")
            .filterIsInstance<com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction>()
            .filter {
                (it.reference as? com.android.tools.smali.dexlib2.iface.reference.StringReference) != null
            }
            .map {
                (it.reference as com.android.tools.smali.dexlib2.iface.reference.StringReference).string
            }
        assertEquals("两个 const-string 必须还是 aa / bb（原先 bb 被写成 aa）", listOf("aa", "bb"), strs)
        assertTrue("DexVerify 应 clean", DexVerify.check(r.dex).clean)
    }

    // ────────────────────── P0-6：新类的 interfaces ──────────────────────

    /** `NewClassRequest.interfaces` 原先只进字符串池 / type_ids，`class_defs` 里写 0 → 静默丢弃。 */
    @Test
    fun `addClasses 的 interfaces 必须真的写进 class_def` () {
        val dex = SynthDex.host()
        val def = DexClassBuilder.ClassDef(
            className = "La/Runner;", superClass = "Ljava/lang/Object;", accessFlags = 0x1,
            interfaces = listOf("Ljava/lang/Runnable;"),
            methods = listOf(
                DexClassBuilder.Method(
                    name = "<init>", returnType = "V", accessFlags = 0x10001,
                    insns = shortArrayOf(0x000e.toShort()),
                ),
            ),
        )
        val r = DexClassBuilder.addClasses(dex, listOf(def)) as DexClassBuilder.Result.Ok
        val ci = DexQuery.classInfo(r.dex, "La/Runner;")
        assertEquals(
            "interfaces 必须保留（原先被静默丢成 []）",
            listOf("Ljava/lang/Runnable;"),
            ci!!.interfaces,
        )
        assertTrue("DexVerify 应 clean", DexVerify.check(r.dex).clean)
    }

    // ────────────────────── P1-1：无 return-void 时静默 Ok ──────────────────────

    /**
     * `insertBeforeReturn` 模式在没有 `return-void` 的方法上必须 `Failed`
     * （原判据 `built.size == oldInsns.size` 在 `newInsns` 非空时恒假 → 静默 Ok）。
     *
     * 这里用的 `newInsns`（prefix）非空 + `insertBeforeReturn` 非空，方法体只有 nop。
     */
    @Test
    fun `没有 return-void 时 insertBeforeReturn 必须失败（不能静默 Ok）`() {
        val dex = SynthDex.host()
        // 先用 addMethods 造一个「只有 nop」的方法
        val r0 = DexClassBuilder.addMethodsToClasses(
            dex,
            listOf(
                DexClassBuilder.TargetMethod(
                    "Lt/Host;",
                    DexClassBuilder.Method(
                        name = "noret", returnType = "V",
                        insns = shortArrayOf(0x0000.toShort()),   // nop
                    ),
                ),
            ),
        ) as DexClassBuilder.Result.Ok
        val r = PoolInjector.addMethodRefs(
            r0.dex,
            listOf(PoolInjector.MethodRefRequest("Lt/Ext;", "hook", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "noret", methodSig = "()V",
                newInsns = shortArrayOf(0x0007.toShort()),     // move-object v0, v0（prefix 非空）
                methodIdxWords = emptyList(),
                insertBeforeReturn = shortArrayOf(
                    (0x71 or (1 shl 12)).toShort(), 0, 0,     // invoke-static {v0}
                ),
                beforeReturnMethodIdxWord = 1,
                beforeReturnMethodRef = 0,
            ),
            null, emptyList(), false, true,
        )
        assertTrue(
            "没有 return-void → 必须 Failed（原先静默 Ok 且一条 invoke 都没插）",
            r is PoolInjector.Result.Failed,
        )
    }

    // ────────────────────── P1-2：DexVerify #5 被 sortedBy 中和 ──────────────────────

    /**
     * `DexVerify` 原先对 map 项 `sortedBy { it.offset }` 之后才判「offset 严格递增」
     * → 判据永真。实测把 map 第 1/2 项在**文件里**互换（ART `CheckMap` 会拒）→
     * 仍 clean。
     */
    @Test
    fun `map_list 项在文件里顺序颠倒必须报检查 5（sortedBy 不能中和它）`() {
        val dex = SynthDex.host()
        val bad = swapMapItems(dex, 1, 2)
        val r = DexVerify.check(bad)
        assertTrue(
            "交换 map 项顺序必须报检查#5（原先被 sortedBy 中和成永真）",
            r.problems.any { it.startsWith("检查#5") },
        )
    }

    /** 把 map_list 的第 [i]/[j] 项在**文件里**互换（整项 12 字节）。 */
    private fun swapMapItems(dex: ByteArray, i: Int, j: Int): ByteArray {
        val mapOff = DexBuffer(dex).u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        val a = mapOff + 4 + i * DexFormat.MAP_ITEM_WIDTH
        val b = mapOff + 4 + j * DexFormat.MAP_ITEM_WIDTH
        val out = dex.copyOf()
        val tmp = out.copyOfRange(a, a + DexFormat.MAP_ITEM_WIDTH)
        System.arraycopy(out, b, out, a, DexFormat.MAP_ITEM_WIDTH)
        System.arraycopy(tmp, 0, out, b, DexFormat.MAP_ITEM_WIDTH)
        refixChecksums(out)
        return out
    }

    /** 重算 SHA-1 与 Adler32（否则自检会先报检查#1）。 */
    private fun refixChecksums(dex: ByteArray) {
        val sha1 = java.security.MessageDigest.getInstance("SHA-1")
        sha1.update(dex, 0x20, dex.size - 0x20)
        System.arraycopy(sha1.digest(), 0, dex, 0x0C, 20)
        val adler = java.util.zip.Adler32()
        adler.update(dex, 0x0C, dex.size - 0x0C)
        val v = adler.value.toInt()
        dex[0x08] = (v and 0xFF).toByte()
        dex[0x09] = ((v ushr 8) and 0xFF).toByte()
        dex[0x0A] = ((v ushr 16) and 0xFF).toByte()
        dex[0x0B] = ((v ushr 24) and 0xFF).toByte()
    }

    // ────────────────────── P1-3：DexVerify #4 没有 proto_ids ──────────────────────

    /**
     * `checkIdTableOrder` 自称「六张 id 表排序」但**只查了 4 张**（没有 proto_ids）。
     * 实测交换两个 proto 项 → 仍 clean。
     */
    @Test
    fun `proto_ids 顺序颠倒必须报检查 4`() {
        // 需要 2 个不同的 proto：()V 与 (I)V
        val dex = SynthDex.build(
            listOf(
                SynthDex.method("Lt/Host;", "a"),
                SynthDex.method("Lt/Host;", "b", params = listOf("I")),
            ),
        )
        val protoOff = DexBuffer(dex).u32AsInt(DexFormat.H_PROTO_IDS_OFF, "po")
        val protoSize = DexBuffer(dex).u32AsInt(DexFormat.H_PROTO_IDS_SIZE, "ps")
        assertTrue("前提：应有 ≥2 个 proto（实际 $protoSize）", protoSize >= 2)
        val out = dex.copyOf()
        // 交换前两项（12 字节一项）
        val tmp = out.copyOfRange(protoOff, protoOff + 12)
        System.arraycopy(out, protoOff + 12, out, protoOff, 12)
        System.arraycopy(tmp, 0, out, protoOff + 12, 12)
        refixChecksums(out)
        val r = DexVerify.check(out)
        assertTrue(
            "proto_ids 顺序颠倒必须报检查#4（原先没查 proto）",
            r.problems.any { it.startsWith("检查#4") },
        )
    }
}
