package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [PoolInjector.InsnPatch.insertBeforeReturn]：在每个 `return-void` **之前**插入指令
 * （artifact-pipeline 第③层兜底 `inject-direct-load.py` 的字节层等价）。
 *
 * 关键判据：
 * 1. **每个** return-void 前都插了（不是只插最后一个 —— Compose 的 onCreate 有多条返回路径）
 * 2. `registers_size` +1（新增一个局部寄存器）
 * 3. 原指令里参数区寄存器号整体 +1（见 [RegisterRenumber]）
 * 4. 插入的 invoke 的 method_idx 被正确回填
 */
class InsertBeforeReturnTest {

    /** 造一条 `invoke-static {v0}, <待回填>` (35c, 3 字)。 */
    private fun invokeStaticV0(): ShortArray = shortArrayOf(
        // 35c: op | G<<8 | A<<12 —— 1 个寄存器（A=1），G=0
        (0x71 or (1 shl 12)).toShort(),
        0,          // method_idx 占位（要回填）
        (0).toShort(),   // C = v0
    )

    @Test
    fun `每个 return-void 前都插入了指令（不是只插最后一个）`() {
        val dex = SynthDex.hostTwoReturns()
        val before = SynthDex.insns(dex, "Lt/Host;", "run")
        assertEquals("前置：应有 2 个 return-void",
            2, before.count { it.opcode.name == "return-void" })

        val r = PoolInjector.addMethodRefs(
            dex,
            refs = listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            insnPatch = PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(),
                methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStaticV0(),
                beforeReturnMethodIdxWord = 1,
                beforeReturnMethodRef = 0,
            ),
        )
        assertTrue("应成功：$r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex

        val after = SynthDex.insns(out, "Lt/Host;", "run")
        assertEquals("插入后应有 2 个 return-void 不变",
            2, after.count { it.opcode.name == "return-void" })
        assertEquals("应有 2 条 invoke-static（每个 return 前一条）",
            2, after.count { it.opcode.name == "invoke-static" })
        // 顺序：nop, invoke, return, nop, invoke, return
        val names = after.map { it.opcode.name }
        assertEquals(
            listOf("nop", "invoke-static", "return-void", "nop", "invoke-static", "return-void"),
            names,
        )
    }

    @Test
    fun `registers_size 被加了 1`() {
        val dex = SynthDex.hostTwoReturns(registers = 4)
        val co = SynthDex.codeOff(dex, "Lt/Host;", "run")
        val oldRegs = DexBuffer(dex).u16(co + DexFormat.CI_REGISTERS_SIZE)
        assertEquals(4, oldRegs)

        val r = PoolInjector.addMethodRefs(
            dex, listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(), methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStaticV0(),
                beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
            ),
        ) as PoolInjector.Result.Ok
        val co2 = SynthDex.codeOff(r.dex, "Lt/Host;", "run")
        assertEquals("registers_size 应 +1", 5, DexBuffer(r.dex).u16(co2 + DexFormat.CI_REGISTERS_SIZE))
    }

    @Test
    fun `插入的 invoke 的 method_idx 被回填成 helper`() {
        val dex = SynthDex.hostTwoReturns()
        val r = PoolInjector.addMethodRefs(
            dex, listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(), methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStaticV0(),
                beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
            ),
        ) as PoolInjector.Result.Ok

        val after = SynthDex.insns(r.dex, "Lt/Host;", "run")
        val invokes = after.filter { it.opcode.name == "invoke-static" }
        assertEquals(2, invokes.size)
        invokes.forEach { ins ->
            assertEquals("应指向 Lt/Host;->helper()V", "Lt/Host;->helper()V", SynthDex.refName(ins))
        }
    }

    /**
     * `insertBeforeReturn` 会**丢弃**目标方法的 debug_info。
     *
     * 2026-12-20 行为变更：原先是直接 `Failed`（debug_info 的 addr 是指令序号，
     * 多点插入要分段平移）。实测 `apktool d -r -s`（不反汇编）时
     * `--no-debug-info` **不生效** —— 真实样本 dex 仍有 887 个 debug_info，
     * `xiApplication.onCreate` 带 502 个 debug item。所以「丢弃」是必须的路径。
     *
     * 判据：产物里该方法的 `debug_info_off == 0`（行号没了，但不会说谎），
     * 其它方法的 debug_info **不受影响**。
     */
    @Test
    fun `带 debug_info 的方法被丢弃 debug_info（不再 Failed）`() {
        val dex = SynthDex.host()   // host() 默认带 2 行 debug_info
        val r = PoolInjector.addMethodRefs(
            dex, listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(), methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStaticV0(),
                beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
            ),
        )
        assertTrue("应成功，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex
        assertEquals(
            "目标方法的 debug_info_off 应被清成 0",
            0, SynthDex.debugInfoOff(out, "Lt/Host;", "run"),
        )
        assertNotNull("产物应能被 dexlib2 解析", SynthDex.parse(out))
    }

    @Test
    fun `产物能被 dexlib2 完整解析`() {
        val dex = SynthDex.hostTwoReturns()
        val r = PoolInjector.addMethodRefs(
            dex, listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(), methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStaticV0(),
                beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
            ),
        ) as PoolInjector.Result.Ok
        assertNotNull("dexlib2 应能解析", SynthDex.parse(r.dex))
    }

    /**
     * ⚠️ 必须**按指令边界**扫 return-void，不能按 word 扫低字节 0x0e。
     *
     * 首版按 word 扫：`const/16 v0, 0xe` 的**字面量字**恰好是 0x000e →
     * 在那里误插 3 个字，把整条指令切成两半。
     * 产物 dex 合法、dexlib2 能读，**只有运行时才炸**。
     */
    @Test
    fun `操作数里出现 0x0e 时不会误插`() {
        val dex = SynthDex.hostReturnWith0eOperand()
        val r = PoolInjector.addMethodRefs(
            dex, listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(), methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStaticV0(),
                beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
            ),
        )
        assertTrue("应成功，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex
        val after = SynthDex.insns(out, "Lt/Host;", "run")
        assertEquals("只应有 1 条 invoke-static（真的那个 return 前）",
            1, after.count { it.opcode.name == "invoke-static" })
        val names = after.map { it.opcode.name }
        assertEquals(
            "指令流应是 const/16 → invoke-static → return-void（const/16 没被切开）",
            listOf("const/16", "invoke-static", "return-void"), names,
        )
    }

    @Test
    fun `方法里没有 return-void → Failed 且原因明确`() {
        val dex = SynthDex.hostNoReturn()
        val r = PoolInjector.addMethodRefs(
            dex, listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(), methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStaticV0(),
                beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
            ),
        )
        assertTrue("应 Failed，实际 $r", r is PoolInjector.Result.Failed)
        assertTrue(
            "原因应提到 return-void",
            (r as PoolInjector.Result.Failed).reason.contains("return-void"),
        )
    }

    /**
     * 目标方法**带 try/catch**（真实 dex 的 `xiApplication.onCreate` 有 8 个）：
     * 必须能插，且 try 的指令区间要跟着挪。
     *
     * 实测（2026-12-20）：`insertBeforeReturn` 原先直接 Failed。
     * 真实 dex 上那条路走不通 —— 而 artifact-pipeline 的解包入口
     * （`xiApplication.onCreate`）恰恰带 8 个 try。
     *
     * 判据：try 的 `start_addr` 没变（插点在区间开头之后），
     * `insn_count` 从 4 → 7（+3 字），catch 处理器地址也跟着挪。
     */
    @Test
    fun `带 try 的方法能插，且 try 区间跟着挪`() {
        val dex = SynthDex.hostTryWithReturn()
        val before = SynthDex.parse(dex).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
            .tryBlocks.toList()
        assertEquals("前置：应有 1 个 try 块", 1, before.size)
        assertEquals("前置：insn_count 应为 4", 4, before[0].codeUnitCount)

        val r = PoolInjector.addMethodRefs(
            dex, listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(), methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStaticV0(),
                beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
            ),
        )
        assertTrue("应成功（带 try 也能插），实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex

        val after = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
        val tries = after.tryBlocks.toList()
        assertEquals("try 块数应不变", 1, tries.size)
        assertEquals("start_addr 应仍为 0", 0, tries[0].startCodeAddress)
        assertEquals(
            "insn_count 应 4 → 7（try 区间内那个 return 前插了 3 字）",
            7, tries[0].codeUnitCount,
        )
        // catch 处理器的地址也要跟着挪：原 5 → 新 8
        assertEquals(
            "catch 处理器地址应 5 → 8",
            8, tries[0].exceptionHandlers.first().handlerCodeAddress,
        )
    }

    /**
     * ⚠️ **`newInsns`（方法头插）与 `insertBeforeReturn` 必须能同时给**。
     *
     * 这是 artifact-pipeline 第③层（`inject-direct-load.py`）的真实形态：
     * ```
     * 方法头:   move-object vN, p0          ← 头插（newInsns）
     * 每个 return 前: invoke-static {vN}, LoaderInit->load(Context)V
     * ```
     * 没有那行 `move-object`，返回前读的 `vN` 就是**未初始化**的寄存器 →
     * ART verifier 报 `register vN has type Undefined but expected Reference: ...`
     * （dex 合法、dexlib2 能读，**只有运行时才炸**）。
     *
     * 2026-12-21：原先这两者被写成互斥（`Failed("不能同时给")`）。
     */
    @Test
    fun `newInsns 头插与 insertBeforeReturn 可以同时给（第③层的真实形态）`() {
        val dex = SynthDex.hostTwoReturns(registers = 4)
        // move-object v4, p0  →  opcode 0x07（12x: A|B nibbles）
        //   registers_size 4 → +1 后 5；ins_size=1（实例方法的 this）
        //   p0 = v(5-1) = v4 → 新寄存器正好是 v4（+1 后的最后一个局部）
        val moveObject = shortArrayOf((0x07 or (0 shl 4) or (4 shl 8)).toShort())
        // invoke-static {v4}（35c：A=1 个寄存器，C=4）
        val invokeV4 = shortArrayOf(
            (0x71 or (1 shl 12)).toShort(), 0, (4).toShort(),
        )

        val r = PoolInjector.addMethodRefs(
            dex,
            refs = listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            insnPatch = PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = moveObject,
                methodIdxWords = emptyList(),
                insertBeforeReturn = invokeV4,
                beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
            ),
        )
        assertTrue("应成功，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex

        val insns = SynthDex.insns(out, "Lt/Host;", "run")
        assertEquals("应有一条 move-object 头插", 1, insns.count { it.opcode.name == "move-object" })
        assertEquals("第 1 条应是 move-object", "move-object", insns.first().opcode.name)
        assertEquals("应有 2 条 invoke-static（每个 return 前一条）",
            2, insns.count { it.opcode.name == "invoke-static" })
        // move-object 的目标寄存器 = insertBeforeReturn 里用的那个
        val mv = insns.first() as com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
        val invoke = insns.first { it.opcode.name == "invoke-static" }
            as com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
        assertEquals("move-object 的目标寄存器应等于 invoke 用的寄存器",
            mv.getRegisterA(), invoke.getRegisterC())
    }
}
