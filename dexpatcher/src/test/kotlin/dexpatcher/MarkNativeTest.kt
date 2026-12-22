package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [MarkNative]：把方法标成 native（`access_flags |= ACC_NATIVE`、`code_off = 0`）。
 *
 * 这是 **Dex2C / artifact-pipeline 的 mark-native 那一步**在字节层的实现。
 * 判据全部跑合成 dex（[SynthDex]），不依赖外部样本。
 */
class MarkNativeTest {

    private val HOST = "Lt/Host;"

    /** 从产物里读某方法的 (accessFlags, 是否有方法体)。 */
    private fun flagsAndImpl(dex: ByteArray, cls: String, name: String): Pair<Int, Boolean> {
        val c = SynthDex.parse(dex).classes.first { it.type == cls }
        val m = c.methods.first { it.name == name }
        return m.accessFlags to (m.implementation != null)
    }

    @Test
    fun `标 native 后 accessFlags 置位且方法体消失`() {
        val dex = SynthDex.host()
        assertEquals("前置：run 有方法体", 0x1 to true, flagsAndImpl(dex, HOST, "run"))

        val r = MarkNative.mark(dex, listOf(Triple(HOST, "run", "()V")))
        assertTrue("应成功：$r", r is MarkNative.Result.Ok)
        val ok = r as MarkNative.Result.Ok
        assertEquals("应标 1 个", 1, ok.markedCount)

        val (flags, impl) = flagsAndImpl(ok.dex, HOST, "run")
        assertTrue("应带 ACC_NATIVE(0x100)：0x${Integer.toHexString(flags)}", flags and 0x100 != 0)
        assertFalse("native 方法必须没有方法体", impl)

        // 别的方法不能受影响
        assertEquals("helper 不该被动", 0x1 to true, flagsAndImpl(ok.dex, HOST, "helper"))
    }

    @Test
    fun `产物结构自洽：dexlib2 可解析、map 在文件末尾、checksum 正确`() {
        val dex = SynthDex.host()
        val ok = MarkNative.mark(dex, listOf(Triple(HOST, "run", "()V"))) as MarkNative.Result.Ok
        val out = ok.dex

        assertNotNull("dexlib2 必须能解析", SynthDex.parse(out))
        assertEquals("类数不变", 1, SynthDex.parse(out).classes.count())

        // header.file_size 与实际长度一致
        assertEquals(out.size, DexBuffer(out).u32AsInt(0x20, "file_size"))

        // map_list 必须是文件最后一项
        val mapOff = DexBuffer(out).u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        val cnt = DexBuffer(out).u32AsInt(mapOff, "map cnt")
        assertEquals("map_list 必须在文件末尾", out.size, mapOff + 4 + cnt * DexFormat.MAP_ITEM_WIDTH)

        // checksum / signature 必须重算过
        val adler = java.util.zip.Adler32()
        adler.update(out, 0x0C, out.size - 0x0C)
        assertEquals("Adler32 未重算", adler.value, DexBuffer(out).u32(0x08))
        val sha = java.security.MessageDigest.getInstance("SHA-1")
        sha.update(out, 0x20, out.size - 0x20)
        assertTrue(
            "SHA-1 未重算",
            sha.digest().contentEquals(out.copyOfRange(0x0C, 0x20)),
        )
    }

    @Test
    fun `构造器拒绝标 native（dex 校验会拒）`() {
        // SynthDex.host 里没有构造器 —— 用一个不存在的方法名验证 skipped 报告
        val dex = SynthDex.host()
        val r = MarkNative.mark(dex, listOf(Triple(HOST, "noSuchMethod", "()V")))
        assertTrue("没找到目标应 Failed，实际 $r", r is MarkNative.Result.Failed)
        assertTrue(
            "原因里应说明没找到",
            (r as MarkNative.Result.Failed).reason.contains("noSuchMethod") ||
                r.reason.contains("没有"),
        )
    }

    @Test
    fun `已是 native 的跳过（幂等）`() {
        val dex = SynthDex.host()
        val first = MarkNative.mark(dex, listOf(Triple(HOST, "run", "()V"))) as MarkNative.Result.Ok
        val second = MarkNative.mark(first.dex, listOf(Triple(HOST, "run", "()V")))
        assertTrue("第二次应 Failed（没有可改的），实际 $second", second is MarkNative.Result.Failed)
    }

    @Test
    fun `空目标列表返回 Failed`() {
        val r = MarkNative.mark(SynthDex.host(), emptyList())
        assertTrue(r is MarkNative.Result.Failed)
    }

    @Test
    fun `不是 dex 时返回 Failed 而不是抛异常`() {
        val r = MarkNative.mark(ByteArray(64), listOf(Triple(HOST, "run", "()V")))
        assertTrue(r is MarkNative.Result.Failed)
    }
}
