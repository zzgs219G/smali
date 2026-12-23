package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [FastInjector.setBodyToString]（§1.5 C，2026-12-23）。
 *
 * 判据：
 * ① 合成 dex 上 setBodyToString → 读回方法体正好 2 条指令
 *    （CONST_STRING + RETURN_OBJECT）
 * ② 原方法有 try 时也成功（tries 被丢掉，产物合法）
 * ③ 方法不存在 → 报错（不是静默）
 * ④ 写完自检：value 的字节在产物里能找到
 */
class SetBodyToStringTest {

    private fun bodyOf(dex: ByteArray, cls: String, name: String): List<String> =
        SynthDex.insns(dex, cls, name).map { it.opcode.name }

    @Test
    fun `方法体变成 const-string + return-object（正好 2 条）`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.setBodyToString(
            dex, "Lt/Host;", "run", "()V", "{\"k\":\"v\"}",
        )
        assertTrue("应 Injected，实际 $r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val ops = bodyOf(out, "Lt/Host;", "run")
        assertEquals("应正好 2 条指令（const-string + return-object）", 2, ops.size)
        assertEquals("第 1 条应是 const-string", "const-string", ops[0])
        assertEquals("第 2 条应是 return-object（**不是** return-void）", "return-object", ops[1])
    }

    @Test
    fun `原方法带 try 时也成功（tries 被丢掉）`() {
        val dex = SynthDex.hostTryWithReturn()
        val coB = SynthDex.codeOff(dex, "Lt/Host;", "run")
        assertTrue("前提：原方法带 try", DexBuffer(dex).u16(coB + DexFormat.CI_TRIES_SIZE) > 0)

        val r = FastInjector.setBodyToString(dex, "Lt/Host;", "run", "()V", "hello")
        assertTrue("应 Injected，实际 $r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val coA = SynthDex.codeOff(out, "Lt/Host;", "run")
        assertEquals(
            "tries 应被丢掉（写 0）",
            0, DexBuffer(out).u16(coA + DexFormat.CI_TRIES_SIZE),
        )
        // 产物仍能被 dexlib2 解析
        val df = SynthDex.parse(out)
        assertTrue(df.classes.isNotEmpty())
    }

    @Test
    fun `方法不存在要报错（不是静默）`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.setBodyToString(dex, "Lt/Host;", "noSuchMethod", "()V", "x")
        assertTrue("应 NotApplicable，实际 $r", r is FastInjector.Result.NotApplicable)
        val reason = (r as FastInjector.Result.NotApplicable).reason
        assertTrue("原因应说清「不存在」", reason.contains("不存在") || reason.contains("noSuchMethod"))
    }

    @Test
    fun `写完自检——value 的字节在产物里能找到`() {
        val dex = SynthDex.host(debug = false)
        val value = "{\"api\":\"https://example.com\"}"
        val r = FastInjector.setBodyToString(dex, "Lt/Host;", "run", "()V", value)
            as FastInjector.Result.Injected
        val needle = value.toByteArray(Charsets.UTF_8)
        // 在字节层找（不经过字符串解码）
        var found = false
        outer@ for (i in 0..r.dex.size - needle.size) {
            for (j in needle.indices) {
                if (r.dex[i + j] != needle[j]) continue@outer
            }
            found = true
            break
        }
        assertTrue("value 的 UTF-8 字节应在产物里（MUTF-8 对 ASCII 一致）", found)
    }

    @Test
    fun `中文 value 的 MUTF-8 编码也能找到（自检不许用 ISO_8859_1）`() {
        val dex = SynthDex.host(debug = false)
        val value = "中文配置"
        val r = FastInjector.setBodyToString(dex, "Lt/Host;", "run", "()V", value)
        // MUTF-8 与 UTF-8 对 BMP 内的中文（3 字节）一致 → 自检应过
        assertTrue("应 Injected，实际 $r", r is FastInjector.Result.Injected)
    }

    @Test
    fun `registers_size 至少是 1（v0 要存在）`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.setBodyToString(dex, "Lt/Host;", "run", "()V", "x")
            as FastInjector.Result.Injected
        val co = SynthDex.codeOff(r.dex, "Lt/Host;", "run")
        val regs = DexBuffer(r.dex).u16(co + DexFormat.CI_REGISTERS_SIZE)
        assertTrue("registers_size 应 >= 1（v0），实际 $regs", regs >= 1)
    }
}
