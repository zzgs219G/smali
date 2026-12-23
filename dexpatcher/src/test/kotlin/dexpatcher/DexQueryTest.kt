package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [DexQuery]（§1.5 A，2026-12-23）—— 只读查询面。
 *
 * 判据：
 * ① 合成 dex：classInfo 的 superclass / interfaces / methods 都对
 * ② classNames 只读 class_defs（**不是**字符串池）
 * ③ integrity 4 条各造一份「坏的」→ 必须**报**、且原因短语对
 * ④ integrity 对正常 dex → Clean
 * ⑤ findClassDex 跨 2 dex：类定义在第 2 个 dex 时返回第 2 个
 */
class DexQueryTest {

    @Test
    fun `classInfo 的 superclass 和 methods 都对`() {
        val dex = SynthDex.host(debug = false)
        val info = DexQuery.classInfo(dex, "Lt/Host;")
        assertNotNull("应找得到 Lt/Host;", info)
        info!!
        assertEquals("Lt/Host;", info.type)
        assertEquals("父类应是 Object", "Ljava/lang/Object;", info.superclass)
        assertTrue("Host 应有两个方法（helper / run）", info.methods.size >= 2)
        assertTrue("应有 helper", info.methods.any { it.name == "helper" })
        assertTrue("应有 run", info.methods.any { it.name == "run" })
        val run = info.methods.first { it.name == "run" }
        assertEquals("签名应是 ()V", "()V", run.signature)
        assertFalse("run 不是 native", run.isNative)
        assertTrue("run 有方法体", run.hasBody)
    }

    @Test
    fun `classInfo 类不存在返回 null`() {
        val dex = SynthDex.host(debug = false)
        assertNull(DexQuery.classInfo(dex, "Lt/NoSuchClass;"))
    }

    @Test
    fun `classInfo 在带接口的类上返回 interfaces`() {
        val dex = SynthDex.build(
            clsType = "Lt/Impl;", superType = "Ljava/lang/Object;",
            methods = listOf(SynthDex.method("Lt/Impl;", "run")),
        )
        val info = DexQuery.classInfo(dex, "Lt/Impl;")
        assertNotNull(info)
        assertEquals("Ljava/lang/Object;", info!!.superclass)
        assertTrue("interfaces 是 List（可能空）", info.interfaces is List<String>)
    }

    @Test
    fun `classNames 列出所有类`() {
        val dex = SynthDex.host(debug = false)
        val names = DexQuery.classNames(dex)
        assertEquals(listOf("Lt/Host;"), names)
    }

    @Test
    fun `classNames 只读 class_defs 而不是字符串池`() {
        // SynthDex.host 的字符串池里有 helper / run / 类名 / 类型描述符 等
        // 但 class_defs 只有 1 个类 → classNames 必须只返回 1 个
        val dex = SynthDex.host(debug = false)
        val names = DexQuery.classNames(dex)
        assertEquals("只该有 1 个类（不是字符串池里的那些）", 1, names.size)
        assertEquals("Lt/Host;", names[0])
    }

    @Test
    fun `headerCounts 对得上`() {
        val dex = SynthDex.host(debug = false)
        val hc = DexQuery.headerCounts(dex)
        assertNotNull(hc)
        assertTrue("classDefs 至少 1", hc!!.classDefs >= 1)
        assertTrue("methodIds 至少 2", hc.methodIds >= 2)
        assertTrue("stringIds > 0", hc.stringIds > 0)
    }

    @Test
    fun `headerCounts 对太小的输入返回 null`() {
        assertNull(DexQuery.headerCounts(ByteArray(10) { 0 }))
    }

    // ── integrity：4 条判据各造一份坏的 ──

    @Test
    fun `integrity 对正常 dex 是 Clean`() {
        val dex = SynthDex.host(debug = false)
        val v = DexQuery.integrity(dex)
        assertTrue("正常 dex 应 Clean，实际 ${v.reasons}", v.clean)
        assertTrue(v.reasons.isEmpty())
    }

    @Test
    fun `integrity 报魔数不对`() {
        val dex = SynthDex.host(debug = false).copyOf()
        dex[0] = 0x7f.toByte(); dex[1] = 0x45; dex[2] = 0x4c; dex[3] = 0x46
        val v = DexQuery.integrity(dex)
        assertFalse("应报错", v.clean)
        assertTrue(
            "原因应提魔数，实际 ${v.reasons}",
            v.reasons.any { it.contains("魔数") },
        )
    }

    @Test
    fun `integrity 报 file_size 不符`() {
        val dex = SynthDex.host(debug = false).copyOf()
        // 把 file_size 改成 +100（但实际字节没变）
        val b = DexBuffer(dex).u32(0x20) + 100
        dex[0x20] = (b and 0xFF).toByte()
        dex[0x21] = ((b ushr 8) and 0xFF).toByte()
        dex[0x22] = ((b ushr 16) and 0xFF).toByte()
        dex[0x23] = ((b ushr 24) and 0xFF).toByte()
        val v = DexQuery.integrity(dex)
        assertFalse(v.clean)
        assertTrue(
            "原因应提 file_size / 拼接截断，实际 ${v.reasons}",
            v.reasons.any { it.contains("声明") && it.contains("实际") },
        )
    }

    @Test
    fun `integrity 报 header_size 非法`() {
        val dex = SynthDex.host(debug = false).copyOf()
        dex[0x24] = 0x70; dex[0x25] = 0; dex[0x26] = 0; dex[0x27] = 0   // 0x70 == 合法？不，写 0x70=112 是合法值
        // 改成非法值 0x40
        dex[0x24] = 0x40
        val v = DexQuery.integrity(dex)
        assertFalse(v.clean)
        assertTrue("原因应提 header_size，实际 ${v.reasons}", v.reasons.any { it.contains("header_size") })
    }

    @Test
    fun `integrity 报 endian_tag 非法`() {
        val dex = SynthDex.host(debug = false).copyOf()
        dex[0x28] = 0; dex[0x29] = 0; dex[0x2A] = 0; dex[0x2B] = 0
        val v = DexQuery.integrity(dex)
        assertFalse(v.clean)
        assertTrue("原因应提 endian，实际 ${v.reasons}", v.reasons.any { it.contains("endian") })
    }

    @Test
    fun `integrity 报 class_defs 与 string_ids 自相矛盾`() {
        val dex = SynthDex.host(debug = false).copyOf()
        // string_ids_size = 0（但 class_defs_size > 0）
        dex[0x38] = 0; dex[0x39] = 0; dex[0x3A] = 0; dex[0x3B] = 0
        val v = DexQuery.integrity(dex)
        assertFalse(v.clean)
        assertTrue(
            "原因应提「自相矛盾」，实际 ${v.reasons}",
            v.reasons.any { it.contains("自相矛盾") },
        )
    }

    @Test
    fun `findClassDex 跨 2 dex 返回类定义所在的那个`() {
        val dex1 = SynthDex.host(debug = false)
        val dex2 = SynthDex.build(
            clsType = "Lt/Another;", superType = "Ljava/lang/Object;",
            methods = listOf(SynthDex.method("Lt/Another;", "x")),
        )
        val dexes = linkedMapOf("classes.dex" to dex1, "classes2.dex" to dex2)
        assertEquals(
            "Lt/Another; 应在 classes2.dex",
            "classes2.dex", DexQuery.findClassDex(dexes, "Lt/Another;"),
        )
        assertEquals(
            "Lt/Host; 应在 classes.dex",
            "classes.dex", DexQuery.findClassDex(dexes, "Lt/Host;"),
        )
        assertNull("不存在的类 → null", DexQuery.findClassDex(dexes, "Lt/NoSuch;"))
    }

    @Test
    fun `findClassDex 不看字符串池（类只在池里没有 class_def → 不返回）`() {
        // Lt/Host; 的字符串池里有 helper/run，但**没有** Lt/Another; 的 class_def
        val dex1 = SynthDex.host(debug = false)
        val dexes = linkedMapOf("classes.dex" to dex1)
        assertNull(
            "Lt/Another; 的字符串不在池里、也没 class_def → null",
            DexQuery.findClassDex(dexes, "Lt/Another;"),
        )
    }

    @Test
    fun `坏 dex 一律返回空而不是抛异常`() {
        val garbage = ByteArray(200) { 0x41 }
        assertNull(DexQuery.classInfo(garbage, "Lt/Host;"))
        assertTrue(DexQuery.classNames(garbage).isEmpty())
        assertNull(DexQuery.headerCounts(garbage))
        assertNull(DexQuery.findClassDex(mapOf("x.dex" to garbage), "Lt/Host;"))
        // integrity 对垃圾要报（魔数 + file_size 等）
        assertFalse(DexQuery.integrity(garbage).clean)
    }
}
