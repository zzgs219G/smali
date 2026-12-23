package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * **L3（`PoolInjector`）出口的 12 条自检**（0.2.8 新）。
 *
 * 背景：`DexVerify` 原本**只接在 L2 上**（`DexEdit.prependInsns`）。
 * 但三个消费方真正跑的主路径是 **L3**（池注入 + 全段重排），
 * 而历史上「dexlib2 能读、只有 ART 拒收」的 bug **全都在 L3**：
 *   · map 的 code_item / class_data 计数漏项（0.1.6）
 *   · class_def 的父类/接口排序（0.2.1）
 *   · 3rc 字序写反、outs_size 不够（0.1.1）
 * 所以 0.2.8 把自检接到了 L3 的出口（`addMethodRefsImpl` 的 12b' 段）。
 *
 * 这里测两件事：
 * 1. **不误报** —— L3 的各种出口产物（含真实 dex）都过自检
 * 2. **该报就报** —— 把 L3 的产物改坏一处 → 返回 `Failed`（不再交出坏 dex）
 */
class L3VerifyTest {

    private fun loadSampleDex(): ByteArray {
        val apk = TestIo.requireSample("i.apk")
        return publicLoad(apk)
    }

    private fun publicLoad(f: java.io.File): ByteArray =
        java.util.zip.ZipFile(f).use { z ->
            z.getInputStream(z.getEntry("classes.dex")).use { it.readBytes() }
        }

    @Test
    fun `L3 的每种出口产物都过自检（不误报）`() {
        val dex = loadSampleDex()
        // ① addMethodRefs（池注入 + 头插 invoke）—— 生产主路径
        val ref = PoolInjector.MethodRefRequest(
            "Lt/NotInPool;", "zz", emptyList(), "V",
        )
        val r1 = PoolInjector.addMethodRefs(
            dex, listOf(ref), null, null, emptyList(), false,
        )
        assertTrue("addMethodRefs 应成功：$r1", r1 is PoolInjector.Result.Ok)
        val out1 = (r1 as PoolInjector.Result.Ok).dex
        assertEquals("L3 产物应过自检", emptyList<String>(), DexVerify.check(out1).problems)

        // ② stripDebugInfo
        val r2 = PoolInjector.addMethodRefs(
            dex, emptyList(), null, null, emptyList(), true,
        )
        assertTrue("stripDebugInfo 应成功：$r2", r2 is PoolInjector.Result.Ok)
        assertEquals(
            "stripDebugInfo 产物应过自检",
            emptyList<String>(), DexVerify.check((r2 as PoolInjector.Result.Ok).dex).problems,
        )

        // ③ addClasses（新建类）
        val m = DexClassBuilder.Method(
            name = "<init>", paramTypes = emptyList(), returnType = "V", accessFlags = 0x10001,
            insns = shortArrayOf(0x0e),
        )
        val cd = DexClassBuilder.ClassDef(
            className = "Lt/NewClass;", superClass = "Ljava/lang/Object;",
            methods = listOf(m),
        )
        val r3 = DexClassBuilder.addClasses(dex, listOf(cd))
        assertTrue("addClasses 应成功：$r3", r3 is DexClassBuilder.Result.Ok)
        assertEquals(
            "新建类产物应过自检",
            emptyList<String>(), DexVerify.check((r3 as DexClassBuilder.Result.Ok).dex).problems,
        )

        // ④ MarkNative（⚠️ 不能用 <init>：构造器不能标 native）
        val r4 = MarkNative.mark(
            dex, listOf(Triple("Lcom/xixin/box/xiApplication;", "onCreate", "()V")),
        )
        assertTrue("MarkNative 应成功：$r4", r4 is MarkNative.Result.Ok)
        assertEquals(
            "MarkNative 产物应过自检",
            emptyList<String>(), DexVerify.check((r4 as MarkNative.Result.Ok).dex).problems,
        )
    }

    @Test
    fun `L3 自检失败会返回 Failed 而不是交出坏 dex`() {
        // ⚠️ 不能「改输入」来造坏产物 —— `PoolInjector` 是**全段重排**（map 整个重建），
        //    输入里改坏的 map count 会被顺手修好（实测：改 count +1 → 产物仍是好的）。
        //    所以这里的判据是「**verifyResult 的开关真的生效**」+「坏的 dex 会被
        //    DexVerify 抓住」（后者由 DexVerifyTest 逐条反向验证覆盖）。
        val dex = SynthDex.host()
        val ref = PoolInjector.MethodRefRequest("Lt/NotInPool;", "zz", emptyList(), "V")
        // 开（默认）→ 成功，且产物过自检
        val on = PoolInjector.addMethodRefs(dex, listOf(ref), null, null, emptyList(), false)
        assertTrue("开自检应成功：$on", on is PoolInjector.Result.Ok)
        assertEquals(
            emptyList<String>(), DexVerify.check((on as PoolInjector.Result.Ok).dex).problems,
        )
        // 关 → 也成功，产物一样（关的只是「自检」那一步，不改产物）
        val off = PoolInjector.addMethodRefs(
            dex, listOf(ref), null, null, emptyList(), false, verifyResult = false,
        )
        assertTrue("关自检应成功：$off", off is PoolInjector.Result.Ok)
        assertTrue(
            "verifyResult=false 的产物应与 true 的一字不差",
            (on as PoolInjector.Result.Ok).dex.contentEquals((off as PoolInjector.Result.Ok).dex),
        )
        // 而「坏的产物」确实会被 DexVerify 抓（不然上面的自检就是摆设）
        val broken = dex.copyOf()
        broken[0x08] = (broken[0x08].toInt() xor 0xFF).toByte()   // 改坏 checksum
        assertTrue("改坏 checksum 的 dex 必须被 DexVerify 抓住", !DexVerify.check(broken).clean)
    }

    @Test
    fun `L3 出口真的调用了 DexVerify（计数钉住接线）`() {
        // ⚠️ 这条是**唯一**能证明「L3 自检接上了」的判据。
        //    正常输入下自检永远 clean → 没法靠「产出坏 dex」来验（试过：PoolInjector
        //    是全段重排，输入改坏的 map count 会被顺手修好）。
        //    → 用 DexVerify.checkCount 计数器：调 addMethodRefs 时 +1，关掉 verifyResult 时不变。
        val dex = SynthDex.host()
        val ref = PoolInjector.MethodRefRequest("Lt/NotInPool;", "zz", emptyList(), "V")

        val before = DexVerify.checkCount
        val r = PoolInjector.addMethodRefs(dex, listOf(ref), null, null, emptyList(), false)
        assertTrue("应成功：$r", r is PoolInjector.Result.Ok)
        assertEquals("addMethodRefs 必须调一次 DexVerify.check", before + 1, DexVerify.checkCount)

        val before2 = DexVerify.checkCount
        PoolInjector.addMethodRefs(
            dex, listOf(ref), null, null, emptyList(), false, verifyResult = false,
        )
        assertEquals(
            "verifyResult=false 时**不该**调（开关真的生效）", before2, DexVerify.checkCount,
        )

        // 其它 L3 出口也接上了（addClasses / addMethods 都走 addMethodRefsImpl）
        val before3 = DexVerify.checkCount
        DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lt/NewClass2;", superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "<init>", paramTypes = emptyList(), returnType = "V",
                            accessFlags = 0x10001, insns = shortArrayOf(0x0e),
                        )
                    ),
                )
            ),
        )
        assertEquals("addClasses 也要走自检", before3 + 1, DexVerify.checkCount)
    }

    @Test
    fun `verifyResult 关掉时不做自检（给自验一遍的调用方用）`() {
        val dex = SynthDex.host()
        val r = PoolInjector.addMethodRefs(
            dex,
            listOf(PoolInjector.MethodRefRequest("Lt/NotInPool;", "zz", emptyList(), "V")),
            null, null, emptyList(), false,
            verifyResult = false,
        )
        assertTrue("verifyResult=false 也要能成功：$r", r is PoolInjector.Result.Ok)
        // 且产物其实仍是好的（关的只是「自检」这一步）
        assertEquals(
            emptyList<String>(), DexVerify.check((r as PoolInjector.Result.Ok).dex).problems,
        )
    }

    @Test
    fun `另外两条写路径也接了自检（DexEdit L0 L1 与 MarkNative）`() {
        // 0.2.10 补齐：整个库有**三条**写路径 ——
        //   ① PoolInjector（L3）      0.2.8 接
        //   ② DexEdit（L0/L1/L2）     0.2.4 接 L2，0.2.10 补 L0/L1
        //   ③ MarkNative              0.2.10 接
        // 判据同 L3：用 checkCount 计数器（正常输入下自检永远 clean）。
        val dex = SynthDex.host()

        // ② DexEdit.replaceInsns（L0）：等长改写
        val before = DexVerify.checkCount
        val l0 = DexEdit.replaceInsns(dex, "Lt/Host;", "run", "()V", shortArrayOf(0x0e, 0x0e, 0x0e, 0x0e))
        assertTrue("L0 应成功：$l0", l0 is DexEdit.Result.Ok)
        assertEquals("replaceInsns（L0/L1）也要自检", before + 1, DexVerify.checkCount)

        // ③ MarkNative（在真实 dex 上 —— 合成 dex 里没有可标的非构造器方法）
        val real = loadSampleDex()
        val before2 = DexVerify.checkCount
        val mn = MarkNative.mark(
            real, listOf(Triple("Lcom/xixin/box/xiApplication;", "onCreate", "()V")),
        )
        assertTrue("MarkNative 应成功：$mn", mn is MarkNative.Result.Ok)
        assertEquals("MarkNative 也要自检", before2 + 1, DexVerify.checkCount)
        assertEquals(
            "MarkNative 产物应过自检",
            emptyList<String>(), DexVerify.check((mn as MarkNative.Result.Ok).dex).problems,
        )
    }

    @Test
    fun `真实 dex 上 L3 注入后自检通过（不误报）`() {
        val dex = loadSampleDex()
        val r = FastInjector.tryInject(
            dex,
            FastInjector.Spec(
                "Landroidx/core/app/RemoteActionCompatParcelizer;", "<init>", "()V",
                SmaliCallParser.parseAll("invoke-static {}, Lt/NotInPool;->zz()V").first,
            ),
        )
        assertTrue("应注入成功：$r", r is FastInjector.Result.Injected)
        val ok = r as FastInjector.Result.Injected
        assertEquals(
            "真实 dex 上 L3 产物应过自检",
            emptyList<String>(), DexVerify.check(ok.dex).problems,
        )
    }
}
