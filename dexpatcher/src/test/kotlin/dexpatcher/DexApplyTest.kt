package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [DexEdit.apply] —— 架构文档 §3.3 的**事务式统一入口**。
 *
 * 判据：
 * 1. 一批 edits 一次写盘，逐条按顺序应用
 * 2. 任何一条做不到 → **整批失败、原 dex 一个字节不动**（事务）
 * 3. `level` = 各条里最深的那一级
 * 4. `policy = EqualLengthOnly` 时，需要 L2 的 edit **明确失败**（不静默降级）
 */
class DexApplyTest {

    private fun t(cls: String, name: String, sig: String) = DexEdit.Edit.Target(cls, name, sig)

    /** 调池里已有的 `Lt/Host;->helper()V`（35c，3 字）。 */
    private fun helperCallIdx(dex: ByteArray): Int {
        val i = DexPoolLookup.methodIdx(dex, "Lt/Host;", "helper", emptyList(), "V")
        assertTrue("夹具前提：helper()V 应在池里", i != null)
        return i!!
    }

    /** 一条 `invoke-static {}`（3 字）+ method_idx 填好。 */
    private fun invokeHelper(dex: ByteArray): ShortArray =
        shortArrayOf(0x71, helperCallIdx(dex).toShort(), 0)

    @Test
    fun `单条 PrependInsns 走 L2 并返回 L2 级别`() {
        val dex = SynthDex.host()
        val r = DexEdit.apply(
            dex,
            listOf(DexEdit.Edit.PrependInsns(t("Lt/Host;", "run", "()V"), invokeHelper(dex))),
        )
        assertTrue("应成功：$r", r is DexEdit.Applied.Ok)
        val ok = r as DexEdit.Applied.Ok
        assertEquals("PrependInsns 只能 L2", DexEdit.Level.L2, ok.level)
        assertEquals(emptyList<String>(), DexVerify.check(ok.dex).problems)
        val after = SynthDex.insns(ok.dex, "Lt/Host;", "run").map { it.opcode.name }
        assertEquals(listOf("invoke-static", "invoke-static", "return-void"), after)
    }

    @Test
    fun `单条 ReplaceInsns 等长 → L0，更短 → L1`() {
        val dex = SynthDex.host()
        // run() 原本 4 字（invoke-static 3 + return-void 1）
        val l0 = DexEdit.apply(
            dex,
            listOf(DexEdit.Edit.ReplaceInsns(t("Lt/Host;", "run", "()V"), shortArrayOf(0x0e, 0x0e, 0x0e, 0x0e))),
        )
        assertTrue("应成功：$l0", l0 is DexEdit.Applied.Ok)
        assertEquals("等长 = L0", DexEdit.Level.L0, (l0 as DexEdit.Applied.Ok).level)

        val l1 = DexEdit.apply(
            dex,
            listOf(DexEdit.Edit.ReplaceInsns(t("Lt/Host;", "run", "()V"), shortArrayOf(0x0e))),
        )
        assertTrue("应成功：$l1", l1 is DexEdit.Applied.Ok)
        assertEquals("更短 = L1", DexEdit.Level.L1, (l1 as DexEdit.Applied.Ok).level)
    }

    @Test
    fun `一批多条 edits：逐条按顺序应用，level 取最深的那级`() {
        val dex = SynthDex.host()
        // ① run() 等长改（L0）② helper() 头插（L2）
        val r = DexEdit.apply(
            dex,
            listOf(
                DexEdit.Edit.ReplaceInsns(t("Lt/Host;", "run", "()V"), shortArrayOf(0x0e, 0x0e, 0x0e, 0x0e)),
                DexEdit.Edit.PrependInsns(t("Lt/Host;", "helper", "()V"), invokeHelper(dex)),
            ),
        )
        assertTrue("应成功：$r", r is DexEdit.Applied.Ok)
        val ok = r as DexEdit.Applied.Ok
        assertEquals("最深 = L2", DexEdit.Level.L2, ok.level)
        assertTrue("note 里应有 2 条记录：${ok.note}", ok.note.contains("edit#1") && ok.note.contains("edit#2"))
        assertEquals(emptyList<String>(), DexVerify.check(ok.dex).problems)
        // 两条都生效了
        assertEquals(
            "第 1 条（ReplaceInsns 等长）应把 run() 换成 4 条 return-void",
            listOf("return-void", "return-void", "return-void", "return-void"),
            SynthDex.insns(ok.dex, "Lt/Host;", "run").map { it.opcode.name },
        )
        assertEquals(
            listOf("invoke-static", "return-void"),
            SynthDex.insns(ok.dex, "Lt/Host;", "helper").map { it.opcode.name },
        )
    }

    @Test
    fun `事务性：第 2 条做不到时整批失败，原 dex 一个字节不动`() {
        val dex = SynthDex.host()
        val before = dex.copyOf()
        val r = DexEdit.apply(
            dex,
            listOf(
                // 第 1 条能成（L0）
                DexEdit.Edit.ReplaceInsns(t("Lt/Host;", "run", "()V"), shortArrayOf(0x0e, 0x0e, 0x0e, 0x0e)),
                // 第 2 条做不到：方法不存在
                DexEdit.Edit.PrependInsns(t("Lt/Host;", "nope", "()V"), invokeHelper(dex)),
            ),
        )
        assertTrue("应失败：$r", r is DexEdit.Applied.Failed)
        val fail = r as DexEdit.Applied.Failed
        assertTrue("reason 应提第 2 条：${fail.reason}", fail.reason.contains("第 2 条"))
        assertTrue("tried 应有 2 条：${fail.tried}", fail.tried.size >= 2)
        // ⚠️ 事务：原 dex 没被改（我们只是读它，但确认这一点是测试的目的）
        assertTrue("原 dex 不该被改动", dex.contentEquals(before))
    }

    @Test
    fun `policy=EqualLengthOnly 时，需要 L2 的 edit 明确失败（不静默降级）`() {
        val dex = SynthDex.host()
        val r = DexEdit.apply(
            dex,
            listOf(DexEdit.Edit.PrependInsns(t("Lt/Host;", "run", "()V"), invokeHelper(dex))),
            policy = DexEdit.Policy.EqualLengthOnly,
        )
        assertTrue("应失败：$r", r is DexEdit.Applied.Failed)
        val fail = r as DexEdit.Applied.Failed
        assertTrue("reason 应提 policy：${fail.reason}", fail.reason.contains("EqualLengthOnly"))
        assertTrue(
            "tried 应说明 policy 只允许 L0/L1",
            fail.tried.any { it.first == "EqualLengthOnly" && it.second.contains("L0/L1") },
        )
    }

    @Test
    fun `policy=MaxIncremental 时 L2 允许（默认值）`() {
        val dex = SynthDex.host()
        val r = DexEdit.apply(
            dex,
            listOf(DexEdit.Edit.PrependInsns(t("Lt/Host;", "run", "()V"), invokeHelper(dex))),
            // 不传 policy → 默认 MaxIncremental
        )
        assertTrue("默认 policy 应允许 L2：$r", r is DexEdit.Applied.Ok)
    }

    @Test
    fun `edits 为空时明确失败（不是空成功）`() {
        val dex = SynthDex.host()
        val r = DexEdit.apply(dex, emptyList())
        assertTrue("应失败：$r", r is DexEdit.Applied.Failed)
        assertTrue((r as DexEdit.Applied.Failed).reason.contains("为空"))
    }

    @Test
    fun `ReplaceMethodBody 走 L2 且 tries 被丢掉`() {
        val dex = SynthDex.hostTryWithReturn()
        // run() 带 1 个 try、6 字指令；replaceBody 只留 4 字（invoke + return）
        val insns = shortArrayOf(0x71, helperCallIdx(dex).toShort(), 0, 0x0e)
        val r = DexEdit.apply(
            dex,
            listOf(DexEdit.Edit.ReplaceMethodBody(t("Lt/Host;", "run", "()V"), insns)),
        )
        // ⚠️ 0.2.7 起 replaceBody **能走 L2 了**（DexShift 支持变短 Δ<0）。
        //    在此之前：replaceBody 必然变短 → DexShift 拒绝 → NotApplicable。
        assertTrue("replaceBody 现在应走 L2 成功：$r", r is DexEdit.Applied.Ok)
        val ok = r as DexEdit.Applied.Ok
        assertEquals(DexEdit.Level.L2, ok.level)
        val co = SynthDex.codeOff(ok.dex, "Lt/Host;", "run")
        assertEquals("replaceBody 应丢 tries", 0, DexBuffer(ok.dex).u16(co + DexFormat.CI_TRIES_SIZE))
        assertEquals("产物结构自检应通过", emptyList<String>(), DexVerify.check(ok.dex).problems)
        // 新方法体就是给的那 2 条指令
        assertEquals(
            listOf("invoke-static", "return-void"),
            SynthDex.insns(ok.dex, "Lt/Host;", "run").map { it.opcode.name },
        )
        // 变短了（文件小了）
        assertTrue("replaceBody 变短 → 文件应变小：${dex.size} → ${ok.dex.size}", ok.dex.size < dex.size)
    }
}
