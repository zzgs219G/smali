package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.zip.ZipFile

/**
 * [FastInjector] 的**分级**行为：先 L2（不动池），不行才 L3（池注入 + 全段重排）。
 *
 * 判据是「池有没有被动」—— 这是 L2 与 L3 最本质的区别：
 * - L2：`method_ids` / `string_ids` 一个字节都不变（要调的方法**已在池里**）
 * - L3：池被重排（新条目插进去 → 六张 id 表全重写）
 */
class FastInjectorLevelTest {

    private fun methodIds(dex: ByteArray): ByteArray {
        val b = DexBuffer(dex)
        val off = b.u32AsInt(DexFormat.H_METHOD_IDS_OFF, "mo")
        val size = b.u32AsInt(DexFormat.H_METHOD_IDS_SIZE, "ms")
        return dex.copyOfRange(off, off + size * 8)
    }

    private fun stringIds(dex: ByteArray): ByteArray {
        val b = DexBuffer(dex)
        val off = b.u32AsInt(DexFormat.H_STRING_IDS_OFF, "so")
        val size = b.u32AsInt(DexFormat.H_STRING_IDS_SIZE, "ss")
        return dex.copyOfRange(off, off + size * 4)
    }

    @Test
    fun `调用池里已有的方法时走 L2：池一个字节都没动`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Host;->helper()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功：$r", r is FastInjector.Result.Injected)
        val ok = r as FastInjector.Result.Injected
        assertTrue("note 应说明走了 L2：${ok.note}", ok.note.startsWith("L2 段内 memmove"))
        assertTrue("method_ids 不该被动（L2 不动池）", methodIds(dex).contentEquals(methodIds(ok.dex)))
        assertTrue("string_ids 不该被动", stringIds(dex).contentEquals(stringIds(ok.dex)))
        // 指令插进去了
        val after = SynthDex.insns(ok.dex, "Lt/Host;", "run").map { it.opcode.name }
        assertEquals(listOf("invoke-static", "invoke-static", "return-void"), after)
        // 结构自检
        assertEquals(emptyList<String>(), DexVerify.check(ok.dex).problems)
    }

    @Test
    fun `要调的方法不在池里时回落 L3，且 note 里说明 L2 为什么没采用`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {p0}, Lt/Ext;->inject()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功：$r", r is FastInjector.Result.Injected)
        val ok = r as FastInjector.Result.Injected
        assertTrue("note 应说明 L2 未采用的原因：${ok.note}", ok.note.contains("L2 未采用"))
        assertTrue("原因应提到池：${ok.note}", ok.note.contains("不在池里"))
        // L3 真的动了池
        assertTrue("L3 应重排池（method_ids 变长）", methodIds(ok.dex).size > methodIds(dex).size)
    }

    @Test
    fun `replaceBody 现在也走 L2（0_2_7 起 DexShift 支持变短）`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Host;->helper()V").first,
            replaceBody = true,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功：$r", r is FastInjector.Result.Injected)
        val ok = r as FastInjector.Result.Injected
        assertTrue("replaceBody 也应走 L2：${ok.note.take(120)}", ok.note.startsWith("L2 段内 memmove"))
        assertEquals("产物结构自检应通过", emptyList<String>(), DexVerify.check(ok.dex).problems)
        // 方法体被清空成「注入的 invoke + 兜底 return」
        assertEquals(
            listOf("invoke-static", "return-void"),
            SynthDex.insns(ok.dex, "Lt/Host;", "run").map { it.opcode.name },
        )
        // replaceBody 语义：丢 tries 与 debug_info
        val co = SynthDex.codeOff(ok.dex, "Lt/Host;", "run")
        assertEquals("replaceBody 应丢 tries", 0, DexBuffer(ok.dex).u16(co + DexFormat.CI_TRIES_SIZE))
        assertEquals("replaceBody 应丢 debug_info", 0, DexBuffer(ok.dex).u32AsInt(co + DexFormat.CI_DEBUG_INFO_OFF, "dbg"))
    }

    @Test
    fun `带 try 的方法现在也走 L2（0_2_5 起）且结构自检通过`() {
        // 0.2.5 之前：带 try → NotApplicable → 只能 L3。
        // 真实 dex 的第①层注入点 `xiApplication.onCreate` 带 8 个 try
        // → 之前那种方法注定慢（529ms）。现在能走 L2（83ms）。
        val dex = SynthDex.hostTryWithReturn()
        val spec = FastInjector.Spec(
            "Lt/Host;", "run", "()V",
            SmaliCallParser.parseAll("invoke-static {}, Lt/Host;->helper()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("应注入成功：$r", r is FastInjector.Result.Injected)
        val ok = r as FastInjector.Result.Injected
        assertTrue("带 try 也应走 L2：${ok.note.take(120)}", ok.note.startsWith("L2 段内 memmove"))
        assertTrue("method_ids 不该被动（L2 不动池）", methodIds(dex).contentEquals(methodIds(ok.dex)))
        // 产物结构合法（DexVerify 12 条，含 #12 引用完整性）
        assertEquals(emptyList<String>(), DexVerify.check(ok.dex).problems)
    }

    @Test
    fun `真实 dex 上调用池里已有的方法也走 L2（比 L3 快）`() {
        val apk = TestIo.requireSample("i.apk")
        val dex = ZipFile(apk).use { z -> z.getInputStream(z.getEntry("classes.dex")).use { it.readBytes() } }
        // 目标方法要满足 L2 的前提：**不带 try**。
        // ⚠️ 别拿 `xiApplication.onCreate()` 当目标 —— 它带 8 个 try（第①层注入点），
        //    正是「L2 必须拒绝」的例子。
        // 这里用 `Landroidx/core/app/RemoteActionCompatParcelizer;-><init>()V`：
        // 实测样本里它有 4 字指令、tries_size == 0。
        val cls = "Landroidx/core/app/RemoteActionCompatParcelizer;"
        val name = "<init>"
        val sig = "()V"
        // 池里已有的 static 方法：拿 `xiApplication.onCreate()V` 当「被调方法」
        val idx = DexPoolLookup.methodIdx(dex, "Lcom/xixin/box/xiApplication;", "onCreate", emptyList(), "V")
        assertTrue("夹具前提：样本里应有 xiApplication.onCreate()V", idx != null)

        val spec = FastInjector.Spec(
            cls, name, sig,
            SmaliCallParser.parseAll(
                "invoke-static {}, Lcom/xixin/box/xiApplication;->onCreate()V"
            ).first,
        )
        val t0 = System.nanoTime()
        val r = FastInjector.tryInject(dex, spec)
        val ms = (System.nanoTime() - t0) / 1_000_000
        assertTrue("应注入成功：$r", r is FastInjector.Result.Injected)
        val ok = r as FastInjector.Result.Injected
        println("真实 dex 上 tryInject 耗时 ${ms}ms ｜ ${ok.note.take(200)}")
        assertTrue("真实 dex 上应走 L2：${ok.note.take(300)}", ok.note.startsWith("L2 段内 memmove"))
        assertEquals("L2 产物结构自检应通过", emptyList<String>(), DexVerify.check(ok.dex).problems)
        assertTrue("method_ids 不该被动", methodIds(dex).contentEquals(methodIds(ok.dex)))
    }
}
