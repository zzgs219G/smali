package dexpatcher

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [DexEdit] 的等长改写（架构文档 §3.3 的 L0 / L1）。
 *
 * 判据在「字节级」：改完的 dex 必须
 *  - 能被 dexlib2 解析（结构自洽）
 *  - 原方法指令变成新指令，**其余方法的指令一字不动**
 *  - 文件长度、所有偏移不变（`insns_size` 不变 → 零偏移变化）
 *  - checksum / signature 重算正确
 *
 * 全部用合成 dex（[SynthDex]），不依赖外部样本。
 */
class DexEditTest {

    private fun insnsOf(dex: ByteArray, cls: String, name: String): List<String> =
        SynthDex.insns(dex, cls, name).map { it.opcode.name }

    @Test
    fun `L0 等长改写：条数相同，只换指令，偏移与长度不变`() {
        val dex = SynthDex.host()
        // 原 run() = [invoke-static helper, return-void]（3 + 1 = 4 字）
        val newInsns = shortArrayOf(
            // invoke-static {} Lt/Host;->helper()V  —— 与原来同长（3 字），但也合法
            0x71, // invoke-static（35c，无寄存器，A=0）
            0x00,
            0x00,
            0x0e, // return-void
        )
        val r = DexEdit.replaceInsns(dex, "Lt/Host;", "run", "()V", newInsns)
        assertTrue("应成功，实际 $r", r is DexEdit.Result.Ok)
        val ok = r as DexEdit.Result.Ok
        assertEquals("条数相同应报 L0", "L0", ok.level)
        assertEquals("不该补 nop", 0, ok.padded)
        assertEquals("文件长度必须不变", dex.size, ok.dex.size)

        // dexlib2 能解析 + 指令数不变
        assertNotNull(SynthDex.parse(ok.dex))
        assertEquals(2, SynthDex.insns(ok.dex, "Lt/Host;", "run").size)

        // checksum/signature 已重算
        val adler = java.util.zip.Adler32()
        adler.update(ok.dex, 0x0C, ok.dex.size - 0x0C)
        val sum = adler.value
        assertEquals("Adler32 未重算", sum, DexBuffer(ok.dex).u32(0x08))
    }

    @Test
    fun `L1 更短指令用 nop 补平：条数变少但 insns_size 不变`() {
        val dex = SynthDex.host()
        val before = insnsOf(dex, "Lt/Host;", "run")
        assertEquals("前置：原 run 有 2 条指令", listOf("invoke-static", "return-void"), before)

        // 只要一条 return-void（1 字），原 4 字 → 补 3 个 nop
        val newInsns = shortArrayOf(0x0e)
        val r = DexEdit.replaceInsns(dex, "Lt/Host;", "run", "()V", newInsns)
        assertTrue("应成功，实际 $r", r is DexEdit.Result.Ok)
        val ok = r as DexEdit.Result.Ok
        assertEquals("更短应报 L1", "L1", ok.level)
        assertEquals("应补 3 个 nop", 3, ok.padded)
        assertEquals("文件长度不变", dex.size, ok.dex.size)

        // dexlib2 看到的是 4 条指令（1 return-void + 3 nop）
        val after = SynthDex.insns(ok.dex, "Lt/Host;", "run").map { it.opcode.name }
        assertEquals(listOf("return-void", "nop", "nop", "nop"), after)
    }

    @Test
    fun `原方法带 try 块时返回 NotApplicable 而不是硬改`() {
        // 带 try 的合成 dex 不易造 —— 用真实的「带 try 的 dex」难找；
        // 这里改为：把 tries_size 字段手工置 1（结构非法但足以触发判据），
        // 验证 DexEdit 在动手之前就拒绝。
        val dex = SynthDex.host()
        val co = SynthDex.codeOff(dex, "Lt/Host;", "run")
        val patched = dex.copyOf()
        patched[co + DexFormat.CI_TRIES_SIZE] = 1
        patched[co + DexFormat.CI_TRIES_SIZE + 1] = 0
        val r = DexEdit.replaceInsns(patched, "Lt/Host;", "run", "()V", shortArrayOf(0x0e))
        assertTrue("应返回 NotApplicable，实际 $r", r is DexEdit.Result.NotApplicable)
        assertTrue((r as DexEdit.Result.NotApplicable).reason.contains("try"))
    }

    @Test
    fun `新指令比原有的长时返回 NotApplicable（需 L2-L3）`() {
        val dex = SynthDex.host()
        // 造一条 8 字的新指令序列（远超原 4 字）
        val tooLong = shortArrayOf(0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e)
        val r = DexEdit.replaceInsns(dex, "Lt/Host;", "run", "()V", tooLong)
        assertTrue("应返回 NotApplicable，实际 $r", r is DexEdit.Result.NotApplicable)
        assertTrue((r as DexEdit.Result.NotApplicable).reason.contains("L2"))
    }

    @Test
    fun `新指令落在指令中间（非法边界）时拒绝`() {
        val dex = SynthDex.host()
        // 0x71 invoke-static 3 字 —— 只给 2 字就切在指令中间
        val r = DexEdit.replaceInsns(dex, "Lt/Host;", "run", "()V", shortArrayOf(0x71, 0x00))
        assertTrue("应返回 NotApplicable，实际 $r", r is DexEdit.Result.NotApplicable)
    }

    @Test
    fun `改完之后其他方法的指令不受影响`() {
        val dex = SynthDex.host()
        val helperBefore = insnsOf(dex, "Lt/Host;", "helper")
        val r = DexEdit.replaceInsns(dex, "Lt/Host;", "run", "()V", shortArrayOf(0x0e))
        assertTrue(r is DexEdit.Result.Ok)
        val helperAfter = insnsOf((r as DexEdit.Result.Ok).dex, "Lt/Host;", "helper")
        assertEquals("helper() 的指令不该被动", helperBefore, helperAfter)
    }
}
