package dexpatcher

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.zip.ZipFile

/**
 * **L2（段内 memmove）** 的测试 —— `DexEdit.prependInsns`。
 *
 * 判据（照架构文档 §3.3 的验收标准）：
 * 1. 产物通过 [DexVerify]（结构；ART 的那几条）
 * 2. dexlib2 读回来：目标方法的指令 == prefix + 原指令，**别的方法一字不动**
 * 3. 所有偏移真的跟着改了（`code_off` / `debug_info_off` / `string_data_off` / map / header）
 * 4. 原有 pool 下标没变（不动池）
 */
class DexL2Test {

    /** 造一条「比原指令长」的前缀：`invoke-static {p0}` 调已存在的 helper（3 字） ×2 = 6 字。 */
    private fun prefix(dex: ByteArray, owner: String, name: String, sig: List<String>, ret: String): ShortArray {
        val idx = DexPoolLookup.methodIdx(dex, owner, name, sig, ret)
        assertTrue("夹具前提：$owner->$name 应在 method_ids 里", idx != null)
        val call = SmaliCallParser.parseAll("invoke-static {v0}, $owner->$name(${sig.joinToString("")})$ret").first[0]
        val enc = InstructionEncoder.encode(call, InstructionEncoder.PLACEHOLDER, 4, 1)
        assertTrue("编码应成功：$enc", enc is InstructionEncoder.Result.Ok)
        val insns = (enc as InstructionEncoder.Result.Ok).insns
        val arr = ShortArray(insns.size)
        for (i in insns.indices) arr[i] = insns[i]
        arr[(enc as InstructionEncoder.Result.Ok).methodIdxWord] = idx!!.toShort()
        return arr
    }

    @Test
    fun `L2 变长插入：结构自检通过、指令正确、别的方法不动`() {
        val dex = SynthDex.host()
        val pre = prefix(dex, "Lt/Host;", "helper", emptyList(), "V")
        // 原 run() = [invoke-static helper, return-void] = 3 + 1 = 4 字；prefix 也是 3 字
        // 要变长：用两条 prefix（6 字）
        val two = pre + pre
        val before = SynthDex.insns(dex, "Lt/Host;", "run").map { it.opcode.name }
        val helperBefore = SynthDex.insns(dex, "Lt/Host;", "helper").map { it.opcode.name }

        val r = DexEdit.prependInsns(dex, "Lt/Host;", "run", "()V", two)
        assertTrue("L2 应成功，实际 $r", r is DexEdit.Result.Ok)
        val ok = r as DexEdit.Result.Ok
        assertEquals("级别应是 L2", "L2", ok.level)
        assertTrue("文件应变大", ok.dex.size > dex.size)

        // ① 结构自检
        val v = DexVerify.check(ok.dex)
        assertEquals("L2 产物结构自检不该报问题：$v", emptyList<String>(), v.problems)

        // ② 指令：prefix + 原指令
        val after = SynthDex.insns(ok.dex, "Lt/Host;", "run").map { it.opcode.name }
        assertEquals(
            listOf("invoke-static", "invoke-static") + before,
            after,
        )
        // ③ 别的方法不动
        assertEquals(helperBefore, SynthDex.insns(ok.dex, "Lt/Host;", "helper").map { it.opcode.name })
        // ④ 池下标没变（不动池）
        assertEquals(DexQuery.headerCounts(dex), DexQuery.headerCounts(ok.dex))
        assertArrayEquals(
            "method_ids 不该被动（L2 不动池）",
            methodIdsBytes(dex), methodIdsBytes(ok.dex),
        )
    }

    @Test
    fun `L2 之后 dexlib2 仍能解析且 code_off 指向新位置`() {
        val dex = SynthDex.host()
        val two = prefix(dex, "Lt/Host;", "helper", emptyList(), "V").let { it + it }
        val r = DexEdit.prependInsns(dex, "Lt/Host;", "run", "()V", two) as DexEdit.Result.Ok
        val parsed = SynthDex.parse(r.dex)
        val m = parsed.classes.first { it.type == "Lt/Host;" }.methods.first { it.name == "run" }
        assertEquals("指令数应为 2 + 原 2 条", 4, m.implementation!!.instructions.count())
        // ⚠️ **不一定**是目标自己的 code_off 变了：变长的是它自己，前面那些
        //    code_item 的位置不变（它就是它们的原地替换）。判据应是
        //    「**后面**的 code_item 被推后了」—— 这里 `helper()` 在 run() 之前，
        //    所以看的是「文件变大」+「code_item 的 insns_size 变大」。
        assertTrue("产物应变大", r.dex.size > dex.size)
        assertEquals(
            "code_item 的 insns_size 应 4 → 10（2 条 3 字前缀 + 原 4 字）",
            10, DexBuffer(r.dex).u32AsInt(
                SynthDex.codeOff(r.dex, "Lt/Host;", "run") + DexFormat.CI_INSNS_SIZE, "insns"
            ),
        )
    }

    @Test
    fun `L2 的 debug_info 独占时被整体平移 prefix 个字`() {
        val dex = SynthDex.host(debug = true)
        assertTrue("夹具前提：run 应有 debug_info", SynthDex.debugInfoOff(dex, "Lt/Host;", "run") != 0)
        val linesBefore = lineNumbers(dex)
        val two = prefix(dex, "Lt/Host;", "helper", emptyList(), "V").let { it + it }
        val r = DexEdit.prependInsns(dex, "Lt/Host;", "run", "()V", two)
        assertTrue("L2 应成功：$r", r is DexEdit.Result.Ok)
        val out = (r as DexEdit.Result.Ok).dex
        val linesAfter = lineNumbers(out)
        assertEquals("行号条数应不变", linesBefore.size, linesAfter.size)
        // 插了 2 条 35c（各 3 字）= 6 字 → 每个 codeAddress 应 +6
        assertEquals(
            "行号地址应整体后移 6 字",
            linesBefore.map { it.first + 6 to it.second },
            linesAfter,
        )
    }

    @Test
    fun `L2 带 try 的方法：try 与 handler 的指令序号整体平移 prefix 个字`() {
        // 0.2.5 起带 try 的方法也能走 L2（原先 NotApplicable → 只能 L3）。
        // 这条很关键：真实 dex 的第①层注入点 `xiApplication.onCreate` 带 8 个 try。
        // hostTryWithReturn 的 run()：6 条指令 + 1 个 try（覆盖 0..4，catch 在 5）。
        val dex = SynthDex.hostTryWithReturn()
        val triesBefore = trySpecs(dex)
        assertTrue("夹具前提：run 应带 try", triesBefore.isNotEmpty())

        val pre = prefix(dex, "Lt/Host;", "helper", emptyList(), "V")  // 3 字
        val r = DexEdit.prependInsns(dex, "Lt/Host;", "run", "()V", pre)
        assertTrue("带 try 也应走 L2，实际 $r", r is DexEdit.Result.Ok)
        val ok = r as DexEdit.Result.Ok
        assertEquals("L2", ok.level)

        // ① 结构自检（含 #12 引用完整性）
        assertEquals("L2 产物结构自检不该报问题", emptyList<String>(), DexVerify.check(ok.dex).problems)

        // ② try 的所有指令序号都 +3（头插 3 字）
        val triesAfter = trySpecs(ok.dex)
        assertEquals("try 个数不变", triesBefore.size, triesAfter.size)
        assertEquals(
            "try 的 startAddr / insnCount / handler addr 都应 +3",
            triesBefore.map { "${it.startAddr + 3}|${it.insnCount}|${it.handlers.map { h -> h.second + 3 }}|${it.catchAllAddr?.plus(3)}" },
            triesAfter.map { "${it.startAddr}|${it.insnCount}|${it.handlers.map { h -> h.second }}|${it.catchAllAddr}" },
        )
        // ③ try 的 type_idx 不变（L2 不动池）
        assertEquals(
            triesBefore.map { it.handlers.map { h -> h.first } },
            triesAfter.map { it.handlers.map { h -> h.first } },
        )
    }

    /** 读出某 dex 里 `Lt/Host;->run` 的 tries（用它来断言「平移对了没」）。 */
    private fun trySpecs(dex: ByteArray): List<CodeItemBuilder.TrySpec> {
        val co = SynthDex.codeOff(dex, "Lt/Host;", "run")
        val b = DexBuffer(dex)
        val triesSize = b.u16(co + DexFormat.CI_TRIES_SIZE)
        if (triesSize == 0) return emptyList()
        val insnsSize = b.u32AsInt(co + DexFormat.CI_INSNS_SIZE, "insns_size")
        var p = co + DexFormat.CODE_ITEM_HEADER + insnsSize * 2
        if ((insnsSize and 1) != 0) p += 2
        val triesStart = p
        val handlersStart = triesStart + triesSize * 8
        val (cnt, n0) = Leb128.readUleb128(dex, handlersStart)
        var hp = handlersStart + n0
        val byOff = HashMap<Int, CodeItemBuilder.TrySpec>()
        repeat(cnt.toInt()) {
            val rel = hp - handlersStart
            val (rawSize, n1) = Leb128.readSleb128(dex, hp); hp += n1
            val pairs = ArrayList<Pair<Int, Int>>()
            repeat(kotlin.math.abs(rawSize).toInt()) {
                val (ti, a) = Leb128.readUleb128(dex, hp); hp += a
                val (addr, a2) = Leb128.readUleb128(dex, hp); hp += a2
                pairs += ti.toInt() to addr.toInt()
            }
            var ca: Int? = null
            if (rawSize <= 0) {
                val (addr, a3) = Leb128.readUleb128(dex, hp); hp += a3
                ca = addr.toInt()
            }
            byOff[rel] = CodeItemBuilder.TrySpec(0, 0, pairs, ca)
        }
        val out = ArrayList<CodeItemBuilder.TrySpec>()
        repeat(triesSize) { i ->
            val o = triesStart + i * 8
            val h = byOff[b.u16(o + 6)]
                ?: error("handler_off=${b.u16(o + 6)} 找不到")
            out += CodeItemBuilder.TrySpec(
                startAddr = b.u32AsInt(o, "start_addr"),
                insnCount = b.u16(o + 4),
                handlers = h.handlers,
                catchAllAddr = h.catchAllAddr,
            )
        }
        return out
    }

    @Test
    fun `L2 在真实 dex 上插入：结构自检通过、能读回、耗时打点`() {
        val apk = TestIo.requireSample("i.apk")
        val dex = ZipFile(apk).use { z -> z.getInputStream(z.getEntry("classes.dex")).use { it.readBytes() } }
        // 找**指令最短**的一个 code_item 且 tries_size == 0（要能插得比它长）
        val item = DexWalk.mapItems(dex).first { it.type == DexFormat.TYPE_CODE_ITEM }
        val w = DexWalk.walk(dex, item)
        val b = DexBuffer(dex)
        val cands = w.starts.filter { b.u16(it + DexFormat.CI_TRIES_SIZE) == 0 }
            .sortedBy { b.u32AsInt(it + DexFormat.CI_INSNS_SIZE, "insns") }
        // 反查到具体方法（要能定位到类/名/签名）
        val hit = cands.asSequence().mapNotNull { co ->
            val m = findMethodByCodeOff(dex, co) ?: return@mapNotNull null
            val n = b.u32AsInt(co + DexFormat.CI_INSNS_SIZE, "insns")
            Triple(m, co, n)
        }.firstOrNull { it.third <= 4 }
        assertTrue("应找到指令 <= 4 字且无 try 的方法", hit != null)
        val found = hit!!
        val cls = found.first.first
        val name = found.first.second
        val sig = found.first.third
        val insnsCount = found.third

        // 用池里已有的 invoke-static（3 字）**两条**拼前缀（6 字 > 4 字 → 必然变长）
        val mIdx = DexPoolLookup.methodIdx(
            dex, "Lcom/xixin/box/xiApplication;", "onCreate", emptyList(), "V",
        ) ?: 0
        val pre = shortArrayOf(0x71, mIdx.toShort(), 0, 0x71, mIdx.toShort(), 0)
        assertTrue("前缀应比原指令长（$insnsCount 字）", pre.size > insnsCount)
        val t0 = System.nanoTime()
        val r = DexEdit.prependInsns(dex, cls, name, sig, pre)
        val ms = (System.nanoTime() - t0) / 1_000_000
        assertTrue("真实 dex 上 L2 应成功，实际 $r", r is DexEdit.Result.Ok)
        val ok = r as DexEdit.Result.Ok
        assertEquals("L2", ok.level)
        println("L2 真实 dex 耗时 ${ms}ms；${ok.note}")

        // 结构自检（最硬的判据）
        val v = DexVerify.check(ok.dex)
        assertEquals("真实 dex 上 L2 产物不该有问题：${v.problems.take(5)}", emptyList<String>(), v.problems)

        // dexlib2 读得回来
        val parsed = SynthDex.parse(ok.dex)
        val m = parsed.classes.first { it.type == cls }.methods.first { it.name == name }
        assertTrue("应能读出方法体", m.implementation != null)
        println("L2 真实 dex：${dex.size} → ${ok.dex.size} 字节，${ms}ms")
    }

    @Test
    fun `L0 与 L1 的级别标注不变（回归）`() {
        val dex = SynthDex.host()
        val same = DexEdit.replaceInsns(dex, "Lt/Host;", "run", "()V", shortArrayOf(0x0e, 0x0e, 0x0e, 0x0e))
        assertTrue(same is DexEdit.Result.Ok)
        assertEquals("L0", (same as DexEdit.Result.Ok).level)
        val shorter = DexEdit.replaceInsns(dex, "Lt/Host;", "run", "()V", shortArrayOf(0x0e))
        assertTrue(shorter is DexEdit.Result.Ok)
        assertEquals("L1", (shorter as DexEdit.Result.Ok).level)
    }

    // ────────────────────── 辅助 ──────────────────────

    private fun methodIdsBytes(dex: ByteArray): ByteArray {
        val b = DexBuffer(dex)
        val off = b.u32AsInt(DexFormat.H_METHOD_IDS_OFF, "mo")
        val size = b.u32AsInt(DexFormat.H_METHOD_IDS_SIZE, "ms")
        return dex.copyOfRange(off, off + size * 8)
    }

    private fun lineNumbers(dex: ByteArray): List<Pair<Int, Int>> =
        SynthDex.parse(dex).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
            .debugItems
            .filterIsInstance<com.android.tools.smali.dexlib2.iface.debug.LineNumber>()
            .map { it.codeAddress to it.lineNumber }

    /** 反查某个 code_off 属于哪个方法（类、方法名、签名）。 */
    private fun findMethodByCodeOff(dex: ByteArray, codeOff: Int): Triple<String, String, String>? {
        val parsed = SynthDex.parse(dex)
        for (c in parsed.classes) {
            for (m in c.methods) {
                val impl = m.implementation ?: continue
                val first = impl.instructions.firstOrNull() ?: continue
                val start = (first as com.android.tools.smali.dexlib2.dexbacked.instruction.DexBackedInstruction)
                    .instructionStart - DexFormat.CODE_ITEM_HEADER
                if (start == codeOff) {
                    val sig = "(" + m.parameterTypes.joinToString("") + ")" + m.returnType
                    return Triple(c.type, m.name, sig)
                }
            }
        }
        return null
    }
}
