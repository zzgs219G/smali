package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [PoolInjector.AddMethodRequest]：**往已存在的类里加方法**。
 *
 * 场景（artifact-pipeline 的 `--dex2c` 路径）：`mark-native` 把转译过的
 * 方法标成 native 后，还要给这些类插 `System.loadLibrary("nc")`（在 `<clinit>` 里）。
 * 但多数类**没有 `<clinit>`**（实测样本 3 个转译类里 2 个没有）→ 必须新建一个。
 *
 * 与 [DexClassBuilderTest]（新建整个类）的区别：目标类已存在 →
 * class_defs / 字段 / 注解 / static_values **都不能动**，只改 class_data_item。
 */
class AddMethodToExistingClassTest {

    private val RETURN_VOID: Short = 0x0e

    @Test
    fun `给已有类加一个 clinit 方法（类原来没有 clinit）`() {
        val dex = SynthDex.hostNoClinit()
        val before = SynthDex.parse(dex).classes.first { it.type == "Lt/Host;" }
        assertTrue("前置：该类应没有 <clinit>",
            before.methods.none { it.name == "<clinit>" })

        val r = PoolInjector.addMethods(
            dex,
            listOf(
                PoolInjector.AddMethodRequest(
                    className = "Lt/Host;",
                    method = PoolInjector.NewMethod(
                        name = "<clinit>",
                        accessFlags = 0x10008,     // static constructor
                        insns = shortArrayOf(RETURN_VOID),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex

        val after = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
        val clinit = after.methods.firstOrNull { it.name == "<clinit>" }
        assertNotNull("产物里应出现 <clinit>", clinit)
        assertEquals("access_flags 应保留", 0x10008, clinit!!.accessFlags)
        assertNotNull("<clinit> 应有方法体", clinit.implementation)

        // 原方法必须都还在（不能因为加了方法把别的弄丢）
        val names = after.methods.map { it.name }.toSet()
        assertTrue("原方法应都在：$names", names.containsAll(listOf("helper", "run")))
    }

    @Test
    fun `加了 clinit 之后原方法的 code_off 仍然有效`() {
        val dex = SynthDex.hostNoClinit()
        val r = PoolInjector.addMethods(
            dex,
            listOf(
                PoolInjector.AddMethodRequest(
                    "Lt/Host;",
                    PoolInjector.NewMethod(
                        name = "<clinit>", accessFlags = 0x10008,
                        insns = shortArrayOf(RETURN_VOID),
                    ),
                ),
            ),
        ) as PoolInjector.Result.Ok

        // helper 的原指令还在（dexlib2 解析能走通 = code_off 链正确）
        val insns = SynthDex.insns(r.dex, "Lt/Host;", "helper")
        assertTrue("helper 应有指令", insns.isNotEmpty())
        // run 的原指令也还在
        val runInsns = SynthDex.insns(r.dex, "Lt/Host;", "run")
        assertTrue("run 应有指令", runInsns.isNotEmpty())
    }

    @Test
    fun `带 const-string 的新方法：string_idx 回填成新池下标`() {
        val dex = SynthDex.hostNoClinit()
        // <clinit>: const-string v0, "nc" ; invoke-static {v0}, System.loadLibrary ; return-void
        // ⚠️ 字位置要数准：const-string 占 2 字(0,1)（string_idx 在字 1），
        //    invoke-static 的 unit0 在字 2、**method_idx 在字 3**、寄存器在字 4
        val insns = shortArrayOf(
            (0x1a or (0 shl 8)).toShort(), 0,      // const-string v0, <待回填>
            (0x71 or (1 shl 12)).toShort(), 0, 0,  // invoke-static {v0}, <待回填>
            RETURN_VOID,
        )
        val r = PoolInjector.addMethods(
            dex,
            listOf(
                PoolInjector.AddMethodRequest(
                    "Lt/Host;",
                    PoolInjector.NewMethod(
                        name = "<clinit>",
                        accessFlags = 0x10008,
                        insns = insns,
                        methodIdxWords = listOf(3),
                        methodIdxRefs = listOf(0),      // → extraRefs[0] = System.loadLibrary
                        stringIdxWords = listOf(1),
                        stringIdxRefs = listOf(0),
                    ),
                ),
            ),
            strings = listOf("nc"),
            extraRefs = listOf(
                PoolInjector.MethodRefRequest(
                    "Ljava/lang/System;", "loadLibrary",
                    listOf("Ljava/lang/String;"), "V",
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex

        val clinit = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "<clinit>" }
        val list = clinit.implementation!!.instructions.toList()
        val cs = list[0] as com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
        assertEquals("const-string 应指向 nc",
            "nc",
            (cs.reference as com.android.tools.smali.dexlib2.iface.reference.StringReference).string)
        assertEquals("invoke 应指向 System.loadLibrary",
            "Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V",
            SynthDex.refName(list[1]))
    }

    @Test
    fun `目标类不存在 → Failed 且原因明确`() {
        val dex = SynthDex.hostNoClinit()
        val r = PoolInjector.addMethods(
            dex,
            listOf(
                PoolInjector.AddMethodRequest(
                    "Lt/Nope;",
                    PoolInjector.NewMethod(
                        name = "<clinit>", accessFlags = 0x10008,
                        insns = shortArrayOf(RETURN_VOID),
                    ),
                ),
            ),
        )
        assertTrue("应 Failed，实际 $r", r is PoolInjector.Result.Failed)
        assertTrue(
            "原因应提到类不存在",
            (r as PoolInjector.Result.Failed).reason.contains("不存在"),
        )
    }

    @Test
    fun `方法名可以是普通 static 方法（进 direct 段）`() {
        val dex = SynthDex.hostNoClinit()
        val r = PoolInjector.addMethods(
            dex,
            listOf(
                PoolInjector.AddMethodRequest(
                    "Lt/Host;",
                    PoolInjector.NewMethod(
                        name = "mynative",
                        accessFlags = 0x109,   // public static native
                        insns = null,          // native → code_off = 0
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex
        val m = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "mynative" }
        assertEquals("应是 native", 0x109, m.accessFlags)
        assertEquals("native 应无方法体", null, m.implementation)
    }

    @Test
    fun `产物能被 dexlib2 完整解析（map 计数与结构一致）`() {
        val dex = SynthDex.hostNoClinit()
        val r = PoolInjector.addMethods(
            dex,
            listOf(
                PoolInjector.AddMethodRequest(
                    "Lt/Host;",
                    PoolInjector.NewMethod(
                        name = "<clinit>", accessFlags = 0x10008,
                        insns = shortArrayOf(RETURN_VOID),
                    ),
                ),
            ),
        ) as PoolInjector.Result.Ok
        val df = SynthDex.parse(r.dex)
        assertEquals("类集合不变", setOf("Lt/Host;"), df.classes.map { it.type }.toSet())
    }

    /**
     * map 的 `code_item` 计数必须覆盖新增方法的 code_item。
     *
     * 历史事故（[MapCountConsistencyTest] 头注）：计数比实际少 → ART 拒收，
     * 而 dexlib2 读得出来、结构断言也发现不了。
     */
    @Test
    fun `map 的 code_item 计数包含新增方法的 code_item`() {
        val dex = SynthDex.hostNoClinit()
        val before = mapCodeItems(dex)
        val r = PoolInjector.addMethods(
            dex,
            listOf(
                PoolInjector.AddMethodRequest(
                    "Lt/Host;",
                    PoolInjector.NewMethod(
                        name = "<clinit>", accessFlags = 0x10008,
                        insns = shortArrayOf(RETURN_VOID),
                    ),
                ),
            ),
        ) as PoolInjector.Result.Ok
        val after = mapCodeItems(r.dex)
        assertEquals("新增一个有方法体的方法 → map code_item 计数应 +1", before + 1, after)
    }

    private fun mapCodeItems(d: ByteArray): Int {
        val buf = DexBuffer(d)
        val mapOff = buf.u32AsInt(DexFormat.H_MAP_OFF, "map")
        val cnt = buf.u32AsInt(mapOff, "cnt")
        repeat(cnt) { i ->
            val o = mapOff + 4 + i * DexFormat.MAP_ITEM_WIDTH
            if (buf.u16(o) == DexFormat.TYPE_CODE_ITEM) return buf.u32AsInt(o + 4, "size")
        }
        return -1
    }

    /**
     * ⚠️ `registers_size` 必须算对：`const-string v0` 是 **31c**（`w == 2`），
     * `highestRegisterUsed` 原先没有 AA|op 的 w==2 分支 → max 恒 -1 → `registers_size = 0`
     * 而指令里明明用了 v0。
     *
     * 【为什么必须钉住】产物 **dex 合法、dexlib2 能读**，只有 ART 校验器会拒收
     * （`registers_size 0` 不够用）。合成 dex 上的旧用例看不出来 ——
     * 是在真实 dex 上跑才发现的。
     */
    @Test
    fun `const-string 新方法的 registers_size 必须够用`() {
        val dex = SynthDex.hostNoClinit()
        val insns = shortArrayOf(
            (0x1a or (0 shl 8)).toShort(), 0,      // const-string v0, <待回填>
            (0x71 or (1 shl 12)).toShort(), 0, 0,  // invoke-static {v0}, <待回填>
            RETURN_VOID,
        )
        val r = PoolInjector.addMethods(
            dex,
            listOf(
                PoolInjector.AddMethodRequest(
                    "Lt/Host;",
                    PoolInjector.NewMethod(
                        name = "<clinit>", accessFlags = 0x10008, insns = insns,
                        methodIdxWords = listOf(3), methodIdxRefs = listOf(0),
                        stringIdxWords = listOf(1), stringIdxRefs = listOf(0),
                    ),
                ),
            ),
            strings = listOf("nc"),
            extraRefs = listOf(
                PoolInjector.MethodRefRequest(
                    "Ljava/lang/System;", "loadLibrary",
                    listOf("Ljava/lang/String;"), "V",
                ),
            ),
        ) as PoolInjector.Result.Ok
        val m = SynthDex.parse(r.dex).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "<clinit>" }
        assertEquals(
            "用了 v0 → registers_size 至少 1（原先算成 0）",
            1, m.implementation!!.registerCount,
        )
        // ⚠️ 原先这里是 `assertEquals("static 方法 → ins_size 0", 0, 0)` —— **恒真断言**
        //    （两边都是字面量 0，从没检查过那个方法）。2026-12-30 审查修掉：
        //    真去读产物里的 ins_size（static 方法 = 0）。
        assertEquals(
            "static 方法 → ins_size 0（真读产物，不是恒真断言）",
            0, insSizeOf(r.dex, "Lt/Host;", "<clinit>"),
        )
    }

    /** 读产物里某个方法的 `ins_size`（`code_item` 头 +2 的 u16）。 */
    private fun insSizeOf(dex: ByteArray, cls: String, name: String): Int {
        val m = SynthDex.parse(dex).classes.first { it.type == cls }
            .methods.first { it.name == name }
        val co = SynthDex.codeOff(dex, cls, name)
        return DexBuffer(dex).u16(co + DexFormat.CI_INS_SIZE)
    }

    /**
     * ⚠️⚠️ **35c 的 A 字段（寄存器个数）在 unit0 的 bit12..15**，G（第 5 个寄存器）在 bit8..11。
     * `highestRegisterUsed` 曾写 `val cnt = (u0 ushr 8) and 0xF`（读到 G，多数为 0）
     * → 循环一次不跑 → 返回 **-1** → `registers_size` 被算成 `ins_size`（小）→
     * 指令里用的寄存器号**超出** registers_size → ART verifier 拒收
     * （`invalid reg index`）。dex 合法、dexlib2 能读、`DexVerify` clean。
     *
     * 实测（2026-12-30 审查）：真实 dex 上 `FastInjector.tryInject(replaceBody=true)`
     * 把 `xiApplication.onCreate`（regs=11）压成 regs=1，而指令仍用 v10。
     * 90 组 (regs, ins) 排列里 90 组全算错 —— 只有 31c 的那条用例覆盖不到它。
     */
    @Test
    fun `highestRegisterUsed 的 35c 必须按 A 字段算个数（不能读成 G）`() {
        val ops = com.android.tools.smali.dexlib2.Opcodes.getDefault()
        // invoke-static {v10}（A=1, G=0）→ u0 = 0x1071, u2 = C = 10（低 nibble）
        //   ⚠️ 10 需要 4 位以上，35c 的 C 只有 4 位 → v10 得放 D? 不，C 是低 nibble，
        //   10 = 0xA 仍在 4 位内（0..15）→ 用 C=10。
        val insns = shortArrayOf(
            (0x71 or (1 shl 12)).toShort(), 0, 0x000A, // invoke-static {v10}
            (0x0e).toShort(),                          // return-void
        )
        assertEquals(
            "35c {v10} → 最大寄存器号 10（A 读成 G 会返回 -1）",
            10, PoolInjector.highestRegisterUsed(insns, ops),
        )
        // 双实参 {v1, v2}：A=2 → u0 = 0x2071；u2 = C | D<<4 = 1 | 2<<4 = 0x21
        val two = shortArrayOf(
            (0x71 or (2 shl 12)).toShort(), 0, 0x0021,
            (0x0e).toShort(),
        )
        assertEquals("35c {v1,v2} → 2", 2, PoolInjector.highestRegisterUsed(two, ops))
    }

    /**
     * ⚠️ 新方法的 `ins_size` 必须按 **`J`/`D` 各占 2 个寄存器**算
     * （`MethodUtil.getParameterRegisterCount`）—— 不是 `paramTypes.size`。
     * 原先写 `m.paramTypes.size + (if isStatic 0 else 1)` → `(I, J)` 算出 3（应 4）
     * → ins_size / registers_size 都偏小 → ART 拒。
     */
    @Test
    fun `新方法的 ins_size 必须按 J 和 D 各占 2 个寄存器算`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addMethodsToClasses(
            dex,
            listOf(
                DexClassBuilder.TargetMethod(
                    "Lt/Host;",
                    // 非 static 的 (I, J) → this(1) + I(1) + J(2) = 4
                    DexClassBuilder.Method(
                        name = "wide", paramTypes = listOf("I", "J"), returnType = "V",
                        accessFlags = 0x1, insns = shortArrayOf(RETURN_VOID),
                    ),
                ),
            ),
        ) as DexClassBuilder.Result.Ok
        assertEquals(
            "ins_size = this(1) + I(1) + J(2) = 4（原先算出 3）",
            4, insSizeOf(r.dex, "Lt/Host;", "wide"),
        )
    }

    /** 走**公开入口** [DexClassBuilder.addMethodsToClasses]（`PoolInjector` 是 internal）。 */
    @Test
    fun `公开入口 DexClassBuilder_addMethodsToClasses 可用`() {
        val dex = SynthDex.hostNoClinit()
        val r = DexClassBuilder.addMethodsToClasses(
            dex,
            listOf(
                DexClassBuilder.TargetMethod(
                    "Lt/Host;",
                    DexClassBuilder.Method(
                        name = "<clinit>", accessFlags = 0x10008,
                        insns = shortArrayOf(RETURN_VOID),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val out = (r as DexClassBuilder.Result.Ok).dex
        val m = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
            .methods.firstOrNull { it.name == "<clinit>" }
        assertNotNull("产物里应出现 <clinit>", m)
    }
}
