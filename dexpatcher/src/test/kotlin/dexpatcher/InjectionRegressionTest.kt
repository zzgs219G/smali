package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 增量注入的回归测试 —— **全部跑合成 dex，不依赖任何外部样本 APK**。
 *
 * 每条用例都对应一处「结构合法、dexlib2 能读，但真机跑才炸」的缺陷：
 *
 * | 用例 | 钉住的缺陷 |
 * |---|---|
 * | 多条 calls 各自回填 method_idx | P0-4a：只登记第一条，其余 invoke 的 method_idx 留 0 |
 * | 3rc 的 method_idx 写在字 2 | P0-4b：写死字 1 → 写进「起始寄存器」字段 |
 * | 插入 invoke 后 outs_size 重算 | P0-5：原样透传 → ART 报 `outs_size too small` |
 * | 注入后 debug_info_off 仍指向原项 | P1-1：`build()` 不传 debugInfoOff → 丢行号 |
 * | 注入过程不写磁盘诊断文件 | P1-5：往 `~/diag-*.txt` 写 |
 */
class InjectionRegressionTest {

    // ────────────────────────── P0-4a ──────────────────────────

    /**
     * 两条 calls 必须各自指向**自己**的目标方法。
     *
     * 缺陷面貌：`FastInjector` 的 `ref` 取 `spec.calls.first()`、
     * `encoded` 里所有 method_idx 都占位 0、回填时只改一个字下标 →
     * 第 2 条 invoke 的 `method_idx = 0`，指向池里第 0 个方法（随机别的函数）。
     */
    @Test
    fun `多条 calls 的每条 invoke 都指向自己的方法`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            ownerType = "Lt/Host;",
            methodName = "run",
            methodSignature = "()V",
            calls = SmaliCallParser.parseAll(
                """
                invoke-static {}, Lt/Ext;->first()V
                invoke-static {}, Lt/Ext;->second()V
                invoke-static {}, Lt/Ext;->third(I)V
                """.trimIndent()
            ).first,
        )
        assertEquals("夹具应解析出 3 条 call", 3, spec.calls.size)

        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val refs = SynthDex.insns(out, "Lt/Host;", "run").mapNotNull { SynthDex.refName(it) }
        assertEquals(
            "三条 invoke 必须各自指向自己的方法（第 2/3 条若留 0 就会指向池里第 0 个方法）",
            listOf("Lt/Ext;->first()V", "Lt/Ext;->second()V", "Lt/Ext;->third(I)V"),
            refs.take(3),
        )
        // 原指令必须还在后面（不能只留新指令）
        assertTrue(
            "原指令丢了：$refs",
            refs.contains("Lt/Host;->helper()V"),
        )
    }

    /** 同一条引用出现两次时，两条 invoke 都指同一个 method_idx，且池里只有一条。 */
    @Test
    fun `重复的调用共用同一个 method_idx`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll(
                "invoke-static {}, Lt/Ext;->same()V\ninvoke-static {}, Lt/Ext;->same()V"
            ).first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val refs = SynthDex.insns(out, "Lt/Host;", "run").mapNotNull { SynthDex.refName(it) }
        assertEquals("两条 invoke 都应指向同一个方法", 2, refs.count { it == "Lt/Ext;->same()V" })

        // method_ids 里只能有一条 Lt/Ext;->same()V（重复会破坏严格递增）
        val methodRefs = SynthDex.parse(out).methodSection
            .map { "${it.definingClass}->${it.name}(${it.parameterTypes.joinToString("")})${it.returnType}" }
        assertEquals(
            "method_ids 里出现了重复条目（ART 会报 Out-of-order method_ids）",
            1, methodRefs.count { it == "Lt/Ext;->same()V" },
        )
    }

    /**
     * 被调方法**已在池里**时要复用它的下标，不许重复追加。
     *
     * 产物里若出现两条相同的 `(class, name, proto)`，`method_ids` 就不再严格递增，
     * ART 报 `Out-of-order method_ids`。这里调用宿主自己的 `Lt/Host;->helper()V`
     * （夹具里本来就有它，池里已有）。
     */
    @Test
    fun `调用池里已有的方法时复用下标而不重复追加`() {
        val dex = SynthDex.host()
        val beforeCount = SynthDex.parse(dex).methodSection.size

        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Host;->helper()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val after = SynthDex.parse(out).methodSection
            .map { "${it.definingClass}->${it.name}(${it.parameterTypes.joinToString("")})${it.returnType}" }
        assertEquals("池里已有的方法不该被再追加一条", beforeCount, after.size)
        assertEquals(
            "method_ids 出现重复条目（ART: Out-of-order method_ids）",
            1, after.count { it == "Lt/Host;->helper()V" },
        )
        // 注入的 invoke 也必须指向它（下标复用得对）
        val refs = SynthDex.insns(out, "Lt/Host;", "run").mapNotNull { SynthDex.refName(it) }
        assertEquals(
            "注入的 invoke 应指向 helper（原指令里那条也是它）",
            2, refs.count { it == "Lt/Host;->helper()V" },
        )
    }

    /** 同签名、不同 owner 的两条调用：共用同一个 proto，但 method_ids 各有一条。 */
    @Test
    fun `同签名不同 owner 的两条调用共享 proto 但各有自己的 method_idx`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll(
                """
                invoke-static {v1}, Lt/A;->f(I)V
                invoke-static {v1}, Lt/B;->f(I)V
                """.trimIndent()
            ).first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val df = SynthDex.parse(out)
        val refs = SynthDex.insns(out, "Lt/Host;", "run").mapNotNull { SynthDex.refName(it) }
        assertEquals(
            "两条 invoke 应各指向自己的 owner",
            listOf("Lt/A;->f(I)V", "Lt/B;->f(I)V"), refs.take(2),
        )
        // (I)V 的 proto 只该有一条（重复会破坏 proto_ids 的严格递增）
        val protos = df.protoSection
            .map { "(${it.parameterTypes.joinToString("")})${it.returnType}" }
            .filter { it == "(I)V" }
        assertEquals("同签名的 proto 不该重复", 1, protos.size)
    }

    // ────────────────────────── P0-4b ──────────────────────────

    /**
     * 3rc（/range）的字序：`[op|AA, method_idx, start_reg]`。
     *
     * 【这里比审核报告说的更严重】报告说「回填下标写死 1、而 3rc 的索引在字 2」。
     * 实测（dexlib2 的 `DexBackedInstruction3rc`：`getReference()` 读 +2、
     * `getStartRegister()` 读 +4）跟 `DexPool` 自己的输出都表明：
     * **3rc 的 method_idx 就在字 1**，与 35c 同位置；
     * 真正写反的是 `InstructionEncoder` 自己 —— 它按「寄存器在前」的直觉
     * 排成了 `[u0, start_reg, method_idx]`。
     *
     * 所以只改回填位置是治不好的：编码器产出的字序本身就是错的。
     * 这条用例同时钉住「编码器字序」与「回填后 dexlib2 读出来对」。
     */
    @Test
    fun `3rc 形态的 method_idx 在字 1 起始寄存器在字 2`() {
        // registers=24 → v20..v23 都 > v15；ins_size=1（只剩 this）
        val dex = SynthDex.host(registers = 24, debug = false)
        val call = SmaliCallParser.parseLine(
            "invoke-static {v20, v21, v22, v23}, Lt/Ext;->wide(IIII)V"
        )
        val spec = FastInjector.Spec("Lt/Host;", "run", "()V", listOf(call))

        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val insns = SynthDex.insns(out, "Lt/Host;", "run")
        val first = insns.first()
        val fmt = first.opcode.format?.name ?: ""
        assertTrue(
            "寄存器 >v15 的调用应升成 3rc（实际格式 $fmt）",
            fmt.startsWith("Format3rc"),
        )
        // dexlib2 的 getStartRegister() / getReference() 是权威值
        val r3rc = first as com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc
        assertEquals(
            "起始寄存器字段被新 method_idx 覆盖了（字序写反）",
            20, r3rc.startRegister,
        )
        assertEquals("寄存器个数应为 4", 4, r3rc.registerCount)
        assertEquals(
            "3rc 的 method_idx 没回填（仍是占位 0）",
            "Lt/Ext;->wide(IIII)V", SynthDex.refName(first),
        )
    }

    /**
     * 35c 与 3rc 的 method_idx 都在**字 1**（dex 格式与 dexlib2 的读取都如此）。
     *
     * 这条用例是 P0-4b 的真正判据：编码器自己有没有把起始寄存器塞进字 1。
     */
    @Test
    fun `3rc 与 35c 的 method_idx 都在字 1`() {
        val c35 = SmaliCallParser.parseLine("invoke-static {}, Lt/Ext;->a()V")
        val r35 = InstructionEncoder.encode(c35, 7, 4, 1)
        assertTrue(r35 is InstructionEncoder.Result.Ok)
        r35 as InstructionEncoder.Result.Ok
        assertEquals("35c 的索引在字 1", 1, r35.methodIdxWord)
        assertEquals("35c 字 1 应写 methodIdx", 7, r35.insns[1].toInt())

        val c3rc = SmaliCallParser.parseLine("invoke-static {v20, v21, v22, v23}, Lt/Ext;->a()V")
        val r3 = InstructionEncoder.encode(c3rc, 7, 24, 1)
        assertTrue(r3 is InstructionEncoder.Result.Ok)
        r3 as InstructionEncoder.Result.Ok
        assertEquals("3rc 的索引也在字 1", 1, r3.methodIdxWord)
        assertEquals("3rc 字 1 应是 methodIdx（不是起始寄存器）", 7, r3.insns[1].toInt())
        assertEquals("3rc 字 2 才是起始寄存器", 20, r3.insns[2].toInt())
        assertEquals("AA（寄存器个数）应在字 0 高 8 位", 4, (r3.insns[0].toInt() ushr 8) and 0xFF)
        assertTrue("这条应被判为 /range 形态", r3.usedRange)
    }

    // ────────────────────────── P0-5 ──────────────────────────

    /**
     * 插入 invoke 后 `outs_size` 必须重算。
     *
     * 缺陷面貌：重建 code_item 时 `outs_size` 原样透传（`src.u16(co + CI_OUTS_SIZE)`）。
     * 原方法没调用过带参方法（outs_size=0），插进 `invoke-static {p0, p0}` 之后
     * ART 校验器直接拒收（`outs_size too small`）。
     */
    @Test
    fun `插入带参 invoke 后 outs_size 不得小于实参个数`() {
        // 宿主方法 registers=4 / ins_size=1（只有 this）→ p0 落在 v3，没别的参数
        val dex = SynthDex.host(registers = 4, debug = false)
        assertEquals("夹具的前提：原方法 outs_size 应为 0", 0, SynthDex.outsSize(dex, "Lt/Host;", "run"))

        val call = SmaliCallParser.parseLine("invoke-static {v1, v1, v1}, Lt/Ext;->three(III)V")
        val spec = FastInjector.Spec("Lt/Host;", "run", "()V", listOf(call))
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        assertEquals(
            "outs_size 没重算（ART 会报 outs_size too small）",
            3, SynthDex.outsSize(out, "Lt/Host;", "run"),
        )
    }

    /** 原方法 outs_size 已经够大时不许被改小。 */
    @Test
    fun `outs_size 取原值与新需求的较大者`() {
        val insns = shortArrayOf(
            (0x6E or (1 shl 12)).toShort(), 0, 0,   // invoke-virtual {v0}
            (0x71 or (5 shl 12)).toShort(), 0, 0,   // invoke-static {v0..v4}
            0x0E00.toShort(),                        // return-void
        )
        assertEquals(
            "应取最大实参个数", 5,
            InstructionEncoder.requiredOuts(insns, com.android.tools.smali.dexlib2.Opcodes.getDefault()),
        )
        assertEquals(
            "空指令序列需求为 0", 0,
            InstructionEncoder.requiredOuts(
                shortArrayOf(), com.android.tools.smali.dexlib2.Opcodes.getDefault()
            ),
        )
    }

    // ────────────────────────── P1-1 ──────────────────────────

    /**
     * 注入后 `debug_info_off` 必须仍指向原 debug_info 项。
     *
     * 缺陷面貌：`CodeItemBuilder.build(regs, ins, outs, insns)` 没传第 5 参
     * （默认 0），而那个参数的头注释明写「必须原样保留」→ 行号 / 局部变量表直接丢。
     */
    @Test
    fun `注入后 debug_info_off 仍指向有效的 debug_info`() {
        val dex = SynthDex.host(debug = true)
        val beforeDbg = SynthDex.debugInfoOff(dex, "Lt/Host;", "run")
        assertNotEquals("夹具的前提：原方法应带 debug_info", 0, beforeDbg)

        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Ext;->a()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val afterDbg = SynthDex.debugInfoOff(out, "Lt/Host;", "run")
        assertNotEquals("新 code_item 的 debug_info_off 变成 0（行号信息丢了）", 0, afterDbg)
        assertEquals(
            "区间应仍落在文件内",
            true, afterDbg in 1 until out.size,
        )
        // dexlib2 解析 debugItems：至少还能读出行号（解码成功即说明偏移有效）
        val cls = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
        val impl = cls.methods.first { it.name == "run" }.implementation!!
        val lines = impl.debugItems.filterIsInstance<
            com.android.tools.smali.dexlib2.iface.debug.LineNumber
            >()
        assertTrue("debugItems 读不出行号，说明 debug_info 偏移失效", lines.isNotEmpty())
    }

    /**
     * 注入点在最前面 → debug_info 里的 `addr`（指令序号）必须整体后移。
     *
     * 缺陷面貌（架构文档 P0-6）：新 code_item 头部的 `debug_info_off` 照搬原项，
     * 而原 debug 状态机的 addr 是按**原**指令序号记的。插了 N 条指令后，
     * 「第 2 条指令对应第 43 行」变成「第 2 条指令（现在是注入的 invoke）对应 43 行」，
     * 堆栈行号全部前移 N 行 —— 这比没行号更糟，它会**说谎**。
     *
     * 判据：dexlib2 读回的 `LineNumber.codeAddress` 应等于「原序号 + 插入指令数」。
     */
    @Test
    fun `注入后行号跟着指令一起后移`() {
        val dex = SynthDex.host(debug = true)
        val beforeLines = SynthDex.parse(dex).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
            .debugItems.filterIsInstance<com.android.tools.smali.dexlib2.iface.debug.LineNumber>()
            .map { it.codeAddress to it.lineNumber }
        assertTrue("夹具的前提：原方法应带行号", beforeLines.isNotEmpty())

        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll(
                "invoke-static {}, Lt/Ext;->a()V\ninvoke-static {}, Lt/Ext;->b()V"
            ).first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val afterLines = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
            .debugItems.filterIsInstance<com.android.tools.smali.dexlib2.iface.debug.LineNumber>()
            .map { it.codeAddress to it.lineNumber }

        // 插了 2 条 invoke（35c，各 3 字）→ 原指令整体后移 6 个字
        val shift = 6
        assertEquals(
            "行号条目数应不变（debug_info 被保留）",
            beforeLines.size, afterLines.size,
        )
        beforeLines.zip(afterLines).forEach { (b, a) ->
            assertEquals("行号应不变", b.second, a.second)
            assertEquals(
                "第 ${b.second} 行的 addr 应后移 $shift 个字（实际 ${a.first - b.first}）",
                b.first + shift, a.first,
            )
        }
    }

    // ────────────────────────── P1-5 ──────────────────────────

    /** 注入过程不许往磁盘写诊断文件（旧实现写 `~/diag-patch2.txt` / `diag-hit.txt`）。 */
    @Test
    fun `注入过程不写磁盘诊断文件`() {
        val home = System.getProperty("user.home")
        val diag1 = java.io.File("/data/data/com.termux/files/home/diag-patch2.txt")
        val diag2 = java.io.File("/data/data/com.termux/files/home/diag-hit.txt")
        val pre1 = diag1.exists()
        val pre2 = diag2.exists()
        val preHome = java.io.File(home).list()?.toSet() ?: emptySet()

        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Ext;->a()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)

        assertEquals("不应新建 diag-patch2.txt", pre1, diag1.exists())
        assertEquals("不应新建 diag-hit.txt", pre2, diag2.exists())
        val postHome = java.io.File(home).list()?.toSet() ?: emptySet()
        assertEquals(
            "注入过程往 \$HOME 新建了文件：${(postHome - preHome).take(5)}",
            emptySet<String>(), postHome - preHome,
        )
    }

    // ────────────────────────── 其它（含 no-op 与不适用分支） ──────────────────────────

    /** 注入不适用时要给出原因，而不是抛异常。 */
    @Test
    fun `replaceBody 模式走增量路径（0_2_0 起不再 NotApplicable）`() {
        // ⚠️ 2026-12-23 改：replaceBody 现在支持了（PoolInjector.InsnPatch.replaceBody）。
        //    这条原来断言「返回 NotApplicable」—— 那时确实不支持。
        //    现在的判据：应 Injected，且方法体只剩注入指令 + 兜底 return。
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Ext;->a()V").first,
            replaceBody = true,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("replaceBody 应走增量了，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val insns = SynthDex.insns(out, "Lt/Host;", "run")
        assertEquals("只剩注入的 invoke + 兜底 return", 2, insns.size)
        assertEquals("末条应是 return-void", "return-void", insns[1].opcode.name)
    }

    /** 目标方法不存在 → NotApplicable（需要新建方法，得走全量）。 */
    @Test
    fun `目标方法不存在时走增量新建（0_2_0 起不再 NotApplicable）`() {
        // ⚠️ 2026-12-23 改：§1.3 ② 做了 —— 方法不存在不再退回 DexCallInjector 全量。
        //    现在走 `PoolInjector.addMethods` 新建（自研）。
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "noSuchMethod", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Ext;->a()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应走增量新建了，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val insns = SynthDex.insns(out, "Lt/Host;", "noSuchMethod")
        // 父类是 Object → 不补 super；所以 = 1 条 invoke + 1 条 return
        assertTrue("至少要有注入的 invoke 和兜底 return", insns.size >= 2)
        assertEquals("末条应是 return-void", "return-void", insns.last().opcode.name)
    }

    /** 注入是幂等的：同一 spec 跑两遍，产物都能解析，且调用各出现一次。 */
    @Test
    fun `同一注入跑两遍不产生重复的 method_ids`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Ext;->a()V").first,
        )
        val r1 = FastInjector.tryInject(dex, spec) as FastInjector.Result.Injected
        val r2 = FastInjector.tryInject(r1.dex, spec)
        assertTrue("第二遍应仍能注入（方法已在池里，走复用分支），实际：$r2",
            r2 is FastInjector.Result.Injected)
        val out = (r2 as FastInjector.Result.Injected).dex

        val methodRefs = SynthDex.parse(out).methodSection
            .map { "${it.definingClass}->${it.name}(${it.parameterTypes.joinToString("")})${it.returnType}" }
        assertEquals(
            "跑两遍后 method_ids 出现了重复条目",
            1, methodRefs.count { it == "Lt/Ext;->a()V" },
        )
        val refs = SynthDex.insns(out, "Lt/Host;", "run").mapNotNull { SynthDex.refName(it) }
        assertEquals(
            "两遍注入应各插一条 invoke-static a()",
            2, refs.count { it == "Lt/Ext;->a()V" },
        )
    }

    /** 产物必须是 dexlib2 能完整解析的（结构自洽的最低门槛）。 */
    @Test
    fun `注入产物能被 dexlib2 完整解析`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll(
                "invoke-static {}, Lt/Ext;->a()V\ninvoke-virtual {p0}, Lt/Ext;->b()V"
            ).first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val df = SynthDex.parse(out)
        assertNotNull(df)
        assertEquals("类集合不应变化", setOf("Lt/Host;"), df.classes.map { it.type }.toSet())
        // checksum / signature 必须重算过（dexlib2 会校验 checksum）
        assertTrue("文件太小不像 dex", out.size > DexFormat.HEADER_SIZE)
    }

    /**
     * **带 try/catch 的方法做头插**：try 区间必须跟着平移。
     *
     * 2026-12-20：原先 `FastInjector.tryInject` 遇 try 就 `NotApplicable`
     * （注释写「带 try/catch 的方法需要重算 try_item 偏移」）。
     * 真实 dex 上那条路走不通 —— `xiApplication.onCreate`（第①层注入点）
     * 实测带 8 个 try。
     *
     * 判据：try 的 `start_addr` 与 `insn_count` 都 +3（35c 一条 = 3 字），
     * catch 处理器地址也 +3。
     */
    @Test
    fun `带 try 的方法做头插时 try 区间跟着平移`() {
        val dex = SynthDex.hostTryWithReturn()
        val before = SynthDex.parse(dex).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
            .tryBlocks.toList()
        assertEquals("前置：1 个 try 块", 1, before.size)
        assertEquals("前置：start 0", 0, before[0].startCodeAddress)
        assertEquals("前置：count 4", 4, before[0].codeUnitCount)

        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Ext;->a()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("带 try 也应能注入成功，实际：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val after = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
        val tries = after.tryBlocks.toList()
        assertEquals("try 块数不变", 1, tries.size)
        assertEquals("start_addr 0 → 3（头插 3 字）", 3, tries[0].startCodeAddress)
        assertEquals("insn_count 不变（起点和终点同平移）", 4, tries[0].codeUnitCount)
        assertEquals(
            "catch 处理器地址 5 → 8",
            8, tries[0].exceptionHandlers.first().handlerCodeAddress,
        )
    }
}
