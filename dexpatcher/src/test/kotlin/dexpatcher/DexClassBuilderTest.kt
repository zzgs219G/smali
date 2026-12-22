package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [DexClassBuilder]：新建类 / 字段 / 方法。
 *
 * 消费方需要它：**Dex2C** 注入 `DccApplication` 加载器、**artifact-pipeline**
 * 注入字符串解密桩类。以前只能 apktool 解包 → 写 smali → 回编（13.2 s/趟）。
 *
 * 判据全跑合成 dex（[SynthDex]）。
 */
class DexClassBuilderTest {

    private val HOST = "Lt/Host;"

    private fun classesOf(dex: ByteArray): List<String> =
        SynthDex.parse(dex).classes.map { it.type }.toList()

    @Test
    fun `新建空类 + 两个方法（一个带 return-void 一个 native）`() {
        val dex = SynthDex.host()
        val before = classesOf(dex)

        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/DccApplication;",
                    superClass = "Landroid/app/Application;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "<init>",
                            accessFlags = 0x10001,          // public constructor
                            insns = shortArrayOf(0x0e),    // return-void
                        ),
                        DexClassBuilder.Method(
                            name = "init",
                            accessFlags = 0x10009,          // public static native
                            insns = null,                   // 无方法体 → code_off = 0
                        ),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val ok = r as DexClassBuilder.Result.Ok

        val after = classesOf(ok.dex)
        assertEquals("应多一个类", before.size + 1, after.size)
        assertTrue("新类存在", after.contains("Lamimo/dcc/DccApplication;"))
        assertTrue("宿主类还在", after.contains(HOST))
    }

    @Test
    fun `新类的方法能被 dexlib2 读到，flags 与实现都对`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/DccApplication;",
                    superClass = "Landroid/app/Application;",
                    accessFlags = 0x1,
                    methods = listOf(
                        DexClassBuilder.Method(name = "<init>", accessFlags = 0x10001, insns = shortArrayOf(0x0e)),
                        DexClassBuilder.Method(name = "init", accessFlags = 0x10009, insns = null),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        if (r !is DexClassBuilder.Result.Ok) return
        val ok = r

        val c = SynthDex.parse(ok.dex).classes.first { it.type == "Lamimo/dcc/DccApplication;" }
        val names = c.methods.map { it.name }.toList()
        assertTrue("应有 <init>", names.contains("<init>"))
        assertTrue("应有 init", names.contains("init"))

        val init = c.methods.first { it.name == "init" }
        assertEquals("init 应是 public static native", 0x10009, init.accessFlags)
        assertEquals("native 无方法体", null, init.implementation)

        val ctor = c.methods.first { it.name == "<init>" }
        assertNotNull("<init> 应有方法体", ctor.implementation)
    }

    @Test
    fun `新类带字段：静态字段进 static_fields、实例字段进 instance_fields`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lt/Stub;",
                    superClass = "Ljava/lang/Object;",
                    fields = listOf(
                        DexClassBuilder.Field("SEED", "J", 0x1a, isStatic = true),   // private static final
                        DexClassBuilder.Field("cache", "I", 0x2, isStatic = false), // private
                    ),
                    methods = listOf(
                        DexClassBuilder.Method(name = "<init>", accessFlags = 0x10001, insns = shortArrayOf(0x0e)),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        if (r !is DexClassBuilder.Result.Ok) return
        val ok = r

        val c = SynthDex.parse(ok.dex).classes.first { it.type == "Lt/Stub;" }
        val fnames = c.fields.map { it.name }.toList()
        assertTrue("应有 SEED 字段", fnames.contains("SEED"))
        assertTrue("应有 cache 字段", fnames.contains("cache"))
        val seed = c.fields.first { it.name == "SEED" }
        assertEquals("J 类型", "J", seed.type)
        assertTrue("SEED 应 static", seed.accessFlags and 0x8 != 0)
    }

    @Test
    fun `产物结构自洽：map 在文件末尾、checksum 正确、dexlib2 可解析`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lt/New1;",
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(name = "f", returnType = "V", accessFlags = 0x9, insns = shortArrayOf(0x0e)),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        if (r !is DexClassBuilder.Result.Ok) return
        val ok = r
        val out = ok.dex

        assertNotNull("dexlib2 必须能解析", SynthDex.parse(out))
        assertEquals(out.size, DexBuffer(out).u32AsInt(0x20, "file_size"))

        val mapOff = DexBuffer(out).u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        val cnt = DexBuffer(out).u32AsInt(mapOff, "cnt")
        assertEquals("map 必须在文件末尾", out.size, mapOff + 4 + cnt * DexFormat.MAP_ITEM_WIDTH)

        val adler = java.util.zip.Adler32()
        adler.update(out, 0x0C, out.size - 0x0C)
        assertEquals("Adler32 未重算", adler.value, DexBuffer(out).u32(0x08))
    }

    @Test
    fun `同名类已存在时跳过（幂等）`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = HOST,       // 已存在
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(name = "x", insns = shortArrayOf(0x0e)),
                    ),
                ),
            ),
        )
        // 现有类不会被重复添加：要么成功（但类数不变）要么失败
        if (r is DexClassBuilder.Result.Ok) {
            assertEquals("类数不该变", 1, classesOf(r.dex).size)
        }
    }

    @Test
    fun `空类列表返回 Failed`() {
        val r = DexClassBuilder.addClasses(SynthDex.host(), emptyList())
        assertTrue(r is DexClassBuilder.Result.Failed)
    }

    @Test
    fun `类名不是 Lxxx 形式时 Failed`() {
        val r = DexClassBuilder.addClasses(
            SynthDex.host(),
            listOf(DexClassBuilder.ClassDef("BadName", "Ljava/lang/Object;")),
        )
        assertTrue(r is DexClassBuilder.Result.Failed)
    }
}
