package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [PoolInjector.addMethodRefs] 的 `stripDebugInfo`：**剥掉全部 debug_info**。
 *
 * 为什么需要（2026-12-20 实测）：`apktool d -r -s`（不反汇编）时
 * `--no-debug-info` **不生效** —— 样本 dex 仍有 887 个 debug_info
 * （`xiApplication.onCreate` 带 502 个）。想跟 `-r --no-debug-info` 的产物
 * 体积对齐（差 ~65KB）就在字节层剥掉。
 */
class StripDebugInfoTest {

    @Test
    fun `stripDebugInfo=true 后所有 code_item 的 debug_info_off 变 0`() {
        val dex = SynthDex.host()   // host() 默认带 2 行 debug_info
        assertEquals("前置：run 的 debug_info_off 应非 0",
            true, SynthDex.debugInfoOff(dex, "Lt/Host;", "run") != 0)

        val r = PoolInjector.addMethodRefs(
            dex,
            refs = listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            stripDebugInfo = true,
        )
        assertTrue("应成功，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex

        assertEquals(
            "stripDebugInfo → run 的 debug_info_off 应为 0",
            0, SynthDex.debugInfoOff(out, "Lt/Host;", "run"),
        )
        assertNotNull("产物 dexlib2 应能解析", SynthDex.parse(out))
    }

    @Test
    fun `stripDebugInfo 缺省（false）时不剥 —— 行长仍保留`() {
        val dex = SynthDex.host()
        val before = SynthDex.debugInfoOff(dex, "Lt/Host;", "run")

        val r = PoolInjector.addMethodRefs(
            dex,
            refs = listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
        ) as PoolInjector.Result.Ok
        val after = SynthDex.debugInfoOff(r.dex, "Lt/Host;", "run")
        assertTrue("缺省不剥 → debug_info_off 仍非 0（实际 $after）", after != 0)
    }

    @Test
    fun `stripDebugInfo 后 map 里没有 debug_info 段（count=0 就不写项）`() {
        val dex = SynthDex.host()
        val r = PoolInjector.addMethodRefs(
            dex,
            refs = listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            stripDebugInfo = true,
        ) as PoolInjector.Result.Ok
        val out = r.dex
        // 数 map 里有没有 0x2003
        val buf = DexBuffer(out)
        val mapOff = buf.u32AsInt(DexFormat.H_MAP_OFF, "map")
        val cnt = buf.u32AsInt(mapOff, "cnt")
        var hasDbg = false
        repeat(cnt) { i ->
            val o = mapOff + 4 + i * DexFormat.MAP_ITEM_WIDTH
            if (buf.u16(o) == DexFormat.TYPE_DEBUG_INFO_ITEM) hasDbg = true
        }
        assertTrue("stripDebugInfo 后 map 不应有 debug_info 段", !hasDbg)
    }
}
