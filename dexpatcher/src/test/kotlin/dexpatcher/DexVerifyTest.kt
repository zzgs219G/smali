package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.zip.ZipFile

/**
 * [DexWalk] / [DexVerify] 的测试。
 *
 * 两条底线：
 * 1. **不许误报** —— 原版 dex（含真实样本 7MB / 6933 类的那个）必须 `clean = true`；
 *    台账里的每一条判据都是按 ART 源码（`dex_file_verifier.cc`）核过的。
 * 2. **该报的必须报** —— 逐条把结构改坏，`DexVerify` 要能指出来（反向验证，AGENTS §1.3）。
 */
class DexVerifyTest {

    private fun loadSampleDex(): ByteArray {
        val apk = TestIo.requireSample("i.apk")
        return ZipFile(apk).use { z -> z.getInputStream(z.getEntry("classes.dex")).use { it.readBytes() } }
    }

    // ────────────────────── 不误报 ──────────────────────

    @Test
    fun `合成 dex 通过自检`() {
        val dex = SynthDex.host()
        val r = DexVerify.check(dex)
        assertTrue("合成 dex 应 clean，实际 $r", r.clean)
    }

    @Test
    fun `真实 dex 原版通过自检`() {
        val dex = loadSampleDex()
        val r = DexVerify.check(dex)
        assertEquals("真实 dex 原版不该报问题：$r", emptyList<String>(), r.problems)
    }

    @Test
    fun `PoolInjector 注入后的产物通过自检`() {
        val dex = SynthDex.host()
        val spec = FastInjector.Spec(
            ownerType = "Lt/Host;", methodName = "run", methodSignature = "()V",
            calls = SmaliCallParser.parseAll("invoke-static {p0}, Lt/Ext;->inject()V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("注入应成功：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val v = DexVerify.check(out)
        assertTrue("注入产物应 clean，实际 $v", v.clean)
    }

    @Test
    fun `真实 dex 上注入一次后仍通过自检`() {
        val dex = loadSampleDex()
        val spec = FastInjector.Spec(
            ownerType = "Lcom/xixin/box/xiApplication;",
            methodName = "onCreate",
            methodSignature = "()V",
            calls = SmaliCallParser.parseAll("invoke-static {p0}, Lt/Ext;->inject(Landroid/content/Context;)V").first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("真实 dex 上注入应成功：$r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val v = DexVerify.check(out)
        assertEquals("注入产物不该有问题：$v", emptyList<String>(), v.problems)
    }

    // ────────────────────── 走一遍（DexWalk）──────────────────────

    @Test
    fun `真实 dex 的每段都能顺序走完并正好落到下一段起点`() {
        val dex = loadSampleDex()
        val items = DexWalk.mapItems(dex).sortedBy { it.offset }
        val mapOff = DexBuffer(dex).u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        var walked = 0
        items.forEachIndexed { i, item ->
            if (item.type == DexFormat.TYPE_MAP_LIST || item.count <= 0) return@forEachIndexed
            val w = DexWalk.walk(dex, item)
            assertEquals("段 type=0x${item.type.toString(16)} 的 item 数", item.count, w.starts.size)
            val next = items.getOrNull(i + 1)?.offset ?: mapOff
            val aligned = DexWalk.alignUp(w.end, DexSectionLayout.alignmentOf(items.getOrNull(i + 1)?.type ?: DexFormat.TYPE_MAP_LIST))
            assertEquals(
                "段 type=0x${item.type.toString(16)} 走完后应与下一段起点一致",
                next, aligned,
            )
            walked++
        }
        assertTrue("应走过 16 个以上段，实际 $walked", walked >= 16)
    }

    @Test
    fun `code_item 的起点全部是 4 字节对齐且互不重叠`() {
        val dex = loadSampleDex()
        val item = DexWalk.mapItems(dex).first { it.type == DexFormat.TYPE_CODE_ITEM }
        val w = DexWalk.walk(dex, item)
        for (i in w.starts.indices) {
            assertEquals("code_item[$i] 起点未 4 对齐", 0, w.starts[i] % 4)
            if (i > 0) assertTrue("code_item[$i] 与前一个重叠", w.starts[i] > w.starts[i - 1])
        }
        assertEquals("code_item 数", item.count, w.starts.size)
    }

    // ────────────────────── 反向验证：逐条改坏 ──────────────────────

    @Test
    fun `校验和改坏要报出检查 1`() {
        val dex = SynthDex.host()
        dex[0x08] = (dex[0x08].toInt() xor 0xFF).toByte()
        val r = DexVerify.check(dex)
        assertTrue("应报 checksum：$r", r.problems.any { it.startsWith("检查#1") })
    }

    @Test
    fun `file_size 不符要报出检查 2`() {
        val dex = SynthDex.host()
        val b = DexBuffer(dex).u32(DexFormat.H_FILE_SIZE)
        // 改小 file_size，重算校验和（否则先报 checksum）
        val bad = dex.copyOf()
        bad[0x20] = (b - 4).toByte()
        refixChecksums(bad)
        val r = DexVerify.check(bad)
        assertTrue("应报 file_size：$r", r.problems.any { it.startsWith("检查#2") })
    }

    @Test
    fun `map_list 的 offset 不递增要报出检查 5`() {
        val dex = SynthDex.host()
        val mapOff = DexBuffer(dex).u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        val cnt = DexBuffer(dex).u32AsInt(mapOff, "cnt")
        // 交换 map 第 1 项（string_ids）与第 2 项（type_ids）的 offset 字段
        val bad = dex.copyOf()
        val a = mapOff + 4 + 1 * 12 + 8
        val c = mapOff + 4 + 2 * 12 + 8
        val tmp = bad.copyOfRange(a, a + 4)
        System.arraycopy(bad, c, bad, a, 4)
        System.arraycopy(tmp, 0, bad, c, 4)
        refixChecksums(bad)
        val r = DexVerify.check(bad)
        assertTrue("应报 map 顺序：$r", r.problems.any { it.startsWith("检查#5") })
        assertTrue(cnt >= 3)
    }

    @Test
    fun `段间非零填充要报出检查 7`() {
        // ⚠️ 用真实 dex：合成 dex 的段间几乎处处紧贴（没有填充字节可改）。
        //    真实样本有（debug_info 段走到 0x5d5c3e、下一段从 0x5d5c40 开始 = 2 字节填充）。
        val dex = loadSampleDex()
        val items = DexWalk.mapItems(dex).sortedBy { it.offset }
        var target: Pair<Int, Int>? = null
        for (i in items.indices) {
            val item = items[i]
            if (item.count <= 0 || item.type == DexFormat.TYPE_MAP_LIST) continue
            if (i + 1 >= items.size) continue
            val w = runCatching { DexWalk.walk(dex, item) }.getOrNull() ?: continue
            if (items[i + 1].offset > w.end) {
                target = w.end to items[i + 1].offset
                break
            }
        }
        org.junit.Assume.assumeTrue("真实样本里找不到有填充的段", target != null)
        val (padStart, _) = target!!
        val bad = dex.copyOf()
        bad[padStart] = 0xFF.toByte()
        refixChecksums(bad)
        val r = DexVerify.check(bad)
        assertTrue("应报非零填充：${r.problems.take(3)}", r.problems.any { it.startsWith("检查#7") })
    }

    @Test
    fun `map_list 不是最后一项要报出检查 10`() {
        val dex = SynthDex.host()
        // 在文件末尾追加 8 字节零（map_list 后面就不再是文件末尾）
        val bad = dex + ByteArray(8)
        val b = DexBuffer(bad).u32(DexFormat.H_FILE_SIZE)
        // 更新 file_size
        val fsz = b + 8
        bad[0x20] = (fsz and 0xFF).toByte()
        bad[0x21] = ((fsz ushr 8) and 0xFF).toByte()
        bad[0x22] = ((fsz ushr 16) and 0xFF).toByte()
        bad[0x23] = ((fsz ushr 24) and 0xFF).toByte()
        refixChecksums(bad)
        val r = DexVerify.check(bad)
        assertTrue("应报 map_list 不在末尾：$r", r.problems.any { it.startsWith("检查#10") })
    }

    @Test
    fun `type_ids 未递增要报出检查 4`() {
        val dex = SynthDex.host()
        val typeOff = DexBuffer(dex).u32AsInt(DexFormat.H_TYPE_IDS_OFF, "to")
        val typeSize = DexBuffer(dex).u32AsInt(DexFormat.H_TYPE_IDS_SIZE, "ts")
        org.junit.Assume.assumeTrue("合成 dex 至少 2 个 type", typeSize >= 2)
        val bad = dex.copyOf()
        val a = typeOff
        val c = typeOff + 4
        val tmp = bad.copyOfRange(a, a + 4)
        System.arraycopy(bad, c, bad, a, 4)
        System.arraycopy(tmp, 0, bad, c, 4)
        refixChecksums(bad)
        val r = DexVerify.check(bad)
        assertTrue("应报 type_ids 顺序：$r", r.problems.any { it.startsWith("检查#4") })
    }

    @Test
    fun `class_defs 的父类排在后面要报出检查 11`() {
        // 用「子类 + 父类」两个类，把子类排到前面。
        // ⚠️ 必须用 api=25（dex 037）—— ART 的「父类必须先出现」只在
        //    dex ≥ 037 时检查（`kClassDefinitionOrderEnforcedVersion`）。
        val dex = SynthDex.build(
            "Lt/Sub;", "Lt/Base;",
            listOf(SynthDex.method("Lt/Sub;", "sub")),
            superMethods = listOf(SynthDex.method("Lt/Base;", "base")),
            dexApi = 25,
        )
        val before = DexVerify.check(dex)
        assertTrue("原版（父类在前）应 clean：$before", before.clean)

        // 交换 class_def_item[0] 与 [1]（各 32 字节）→ 子类在前了
        val cdOff = DexBuffer(dex).u32AsInt(DexFormat.H_CLASS_DEFS_OFF, "co")
        val size = DexBuffer(dex).u32AsInt(DexFormat.H_CLASS_DEFS_SIZE, "cs")
        org.junit.Assume.assumeTrue("需要 2 个 class_def", size == 2)
        val bad = dex.copyOf()
        val a = bad.copyOfRange(cdOff, cdOff + 32)
        val c = bad.copyOfRange(cdOff + 32, cdOff + 64)
        System.arraycopy(c, 0, bad, cdOff, 32)
        System.arraycopy(a, 0, bad, cdOff + 32, 32)
        refixChecksums(bad)
        val r = DexVerify.check(bad)
        assertTrue("应报父类顺序：$r", r.problems.any { it.startsWith("检查#11") })
    }

    @Test
    fun `真实 dex 上不动也不该误报 class_defs 的顺序`() {
        // ⚠️ 这条是「防误报」的护栏：真实样本（dex 038 / 6933 类）的
        //    class_idx 有 480 处**不升序**，但 ART 不查这个（按 CheckInterClassDefItem 源码）。
        //    曾经把「class_idx 升序」当成 ART 的要求写进校验器 → 会对合法 dex 误报。
        val dex = loadSampleDex()
        val r = DexVerify.check(dex)
        assertTrue("真实 dex 不该有 #11 报错：${r.problems.filter { it.startsWith("检查#11") }}", r.clean)
    }

    @Test
    fun `string_ids 指向半路要报出检查 12（引用完整性）`() {
        val dex = loadSampleDex()
        // 把 string_ids[0] 的偏移 +1（指向 string_data 的**半路**）
        val b = DexBuffer(dex)
        val off = b.u32AsInt(DexFormat.H_STRING_IDS_OFF, "so")
        val bad = dex.copyOf()
        val v = b.u32(off)
        val nv = v + 1
        bad[off] = (nv and 0xFF).toByte()
        bad[off + 1] = ((nv ushr 8) and 0xFF).toByte()
        bad[off + 2] = ((nv ushr 16) and 0xFF).toByte()
        bad[off + 3] = ((nv ushr 24) and 0xFF).toByte()
        refixChecksums(bad)
        val r = DexVerify.check(bad)
        assertTrue("应报引用完整性：${r.problems.take(3)}", r.problems.any { it.startsWith("检查#12") })
    }

    @Test
    fun `code_item 的 debug_info_off 指向半路要报出检查 12`() {
        val dex = SynthDex.host(debug = true)
        val co = SynthDex.codeOff(dex, "Lt/Host;", "run")
        val dbg = DexBuffer(dex).u32AsInt(co + DexFormat.CI_DEBUG_INFO_OFF, "dbg")
        org.junit.Assume.assumeTrue("夹具前提：run 应带 debug_info", dbg != 0)
        val bad = dex.copyOf()
        val nv = dbg + 1
        val at = co + DexFormat.CI_DEBUG_INFO_OFF
        bad[at] = (nv and 0xFF).toByte()
        bad[at + 1] = ((nv ushr 8) and 0xFF).toByte()
        bad[at + 2] = ((nv ushr 16) and 0xFF).toByte()
        bad[at + 3] = ((nv ushr 24) and 0xFF).toByte()
        refixChecksums(bad)
        val r = DexVerify.check(bad)
        assertTrue("应报引用完整性：${r.problems.take(3)}", r.problems.any { it.startsWith("检查#12") })
    }

    @Test
    fun `真实 dex 上不动也不该误报引用完整性`() {
        val dex = loadSampleDex()
        val r = DexVerify.check(dex)
        assertEquals(
            "真实 dex 不该有 #12 报错：${r.problems.filter { it.startsWith("检查#12") }.take(3)}",
            emptyList<String>(), r.problems,
        )
    }

    /** 重算 checksum/signature（改完结构后，只让待测的那条判据报错）。 */
    private fun refixChecksums(dex: ByteArray) {
        val sha1 = java.security.MessageDigest.getInstance("SHA-1")
        sha1.update(dex, 0x20, dex.size - 0x20)
        System.arraycopy(sha1.digest(), 0, dex, 0x0C, 20)
        val adler = java.util.zip.Adler32()
        adler.update(dex, 0x0C, dex.size - 0x0C)
        val s = adler.value.toInt()
        dex[0x08] = (s and 0xFF).toByte()
        dex[0x09] = ((s ushr 8) and 0xFF).toByte()
        dex[0x0A] = ((s ushr 16) and 0xFF).toByte()
        dex[0x0B] = ((s ushr 24) and 0xFF).toByte()
    }
}
