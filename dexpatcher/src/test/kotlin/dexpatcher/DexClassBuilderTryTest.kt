package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `DexClassBuilder` 的 **try/catch** 支持（0.1.9 新增）。
 *
 * 为什么需要：注入类（artifact-pipeline 的 `LoaderInit` 20 个 try、`Guard` 4 个）
 * 以前只能走 dexlib2 的 `SmaliBuilder` 单独汇编成 `classes2.dex` —— 因为
 * `CodeItemBuilder.build` 硬编码 `tries_size = 0`。
 *
 * 现在可以直接合进大 dex 了（⚠️ 默认还是单独 dex，见 protect.sh 的注释：
 * 「写进 dexn+1 是标准写法，合并 dex 只在空间足够时才做」）。
 */
class DexClassBuilderTryTest {

    private val HOST = "Lt/Host;"

    private fun imp(dex: ByteArray, cls: String, name: String) =
        SynthDex.parse(dex).classes.first { it.type == cls }
            .methods.first { it.name == name }.implementation

    /**
     * 最小可用的带 try 方法体：
     * ```
     * 0  nop            (1 字)
     * 1  nop            (1 字)   ← try 覆盖 [0, 2)
     * 2  return-void    (1 字)   ← 正常出口
     * 3  nop            (1 字)   ← catch 处理器入口
     * 4  return-void    (1 字)
     * ```
     */
    private val insns = shortArrayOf(0x00, 0x00, 0x0e, 0x00, 0x0e)

    private fun tryOne(
        startAddr: Int = 0,
        insnCount: Int = 2,
        handlerType: String = "Ljava/lang/Exception;",
        handlerAddr: Int = 3,
    ) = DexClassBuilder.TryBlock(
        startAddr = startAddr,
        insnCount = insnCount,
        handlers = listOf(DexClassBuilder.ExceptionHandler(handlerType, handlerAddr)),
    )

    @Test
    fun `带一个 try 的新类方法 —— tries_size 应为 1 且区间正确`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/TryHolder;",
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "run",
                            accessFlags = 0x1,
                            insns = insns.copyOf(),
                            tries = listOf(tryOne()),
                        ),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val out = (r as DexClassBuilder.Result.Ok).dex

        val impl = imp(out, "Lamimo/dcc/TryHolder;", "run")
        assertNotNull("run 应有方法体", impl)
        val tb = impl!!.tryBlocks.toList()
        assertEquals("应有 1 个 try 块", 1, tb.size)
        assertEquals("startAddr", 0, tb[0].startCodeAddress)
        assertEquals("insnCount", 2, tb[0].codeUnitCount)
        val h = tb[0].exceptionHandlers.toList()
        assertEquals("应有 1 个 catch", 1, h.size)
        assertEquals("catch 类型", "Ljava/lang/Exception;", h[0].exceptionType)
        assertEquals("handler addr", 3, h[0].handlerCodeAddress)
        assertNotNull("产物应能被 dexlib2 解析", SynthDex.parse(out))
    }

    @Test
    fun `catch_all 也算一个 handler（sleb128 ≤0）`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/TryAll;",
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "run",
                            accessFlags = 0x1,
                            insns = insns.copyOf(),
                            tries = listOf(
                                DexClassBuilder.TryBlock(
                                    startAddr = 0, insnCount = 2,
                                    handlers = emptyList(),
                                    catchAllAddr = 3,
                                )
                            ),
                        ),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val out = (r as DexClassBuilder.Result.Ok).dex
        val tb = imp(out, "Lamimo/dcc/TryAll;", "run")!!.tryBlocks.toList()
        assertEquals(1, tb.size)
        val h = tb[0].exceptionHandlers.toList()
        assertEquals("只有 catch_all：handlers 应有 1 项", 1, h.size)
        assertEquals("catch_all 的 type 是 null", null, h[0].exceptionType)
        assertEquals(3, h[0].handlerCodeAddress)
    }

    @Test
    fun `两个 try 块 + 各自 handler —— handler_off 不能串`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/TwoTry;",
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "run",
                            accessFlags = 0x1,
                            insns = insns.copyOf(),
                            tries = listOf(
                                tryOne(startAddr = 0, insnCount = 1,
                                    handlerType = "Ljava/lang/IllegalStateException;", handlerAddr = 3),
                                tryOne(startAddr = 1, insnCount = 1,
                                    handlerType = "Ljava/lang/RuntimeException;", handlerAddr = 4),
                            ),
                        ),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val out = (r as DexClassBuilder.Result.Ok).dex
        val tb = imp(out, "Lamimo/dcc/TwoTry;", "run")!!.tryBlocks.toList()
        assertEquals("应有 2 个 try 块", 2, tb.size)
        assertEquals("第 1 个的类型", "Ljava/lang/IllegalStateException;",
            tb[0].exceptionHandlers.first().exceptionType)
        assertEquals("第 1 个的 addr", 3, tb[0].exceptionHandlers.first().handlerCodeAddress)
        assertEquals("第 2 个的类型", "Ljava/lang/RuntimeException;",
            tb[1].exceptionHandlers.first().exceptionType)
        assertEquals("第 2 个的 addr", 4, tb[1].exceptionHandlers.first().handlerCodeAddress)
    }

    @Test
    fun `try 的异常类型会进 type_ids（否则 dex 非法）`() {
        val dex = SynthDex.host()
        // 用一个原 dex 里肯定没有的类型名
        val exotic = "Lcom/example/ExoticException;"
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/Typed;",
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "run", accessFlags = 0x1,
                            insns = insns.copyOf(),
                            tries = listOf(tryOne(handlerType = exotic)),
                        ),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val out = (r as DexClassBuilder.Result.Ok).dex
        val impl = imp(out, "Lamimo/dcc/Typed;", "run")!!
        assertEquals(exotic, impl.tryBlocks.first().exceptionHandlers.first().exceptionType)
    }

    @Test
    fun `try 区间越界要被拒（不能造出非法 dex）`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/Bad;",
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "run", accessFlags = 0x1,
                            insns = insns.copyOf(),
                            tries = listOf(tryOne(startAddr = 4, insnCount = 99)),
                        ),
                    ),
                ),
            ),
        )
        // 校验失败应当是「非 Ok」（异常或 Failed）
        val ok = r is DexClassBuilder.Result.Ok
        assertTrue("越界的 try 区间不能被接受（实际 $r）", !ok)
    }

    @Test
    fun `奇数条指令时 tries 要 4 字节对齐（补 2 字节）`() {
        val dex = SynthDex.host()
        // 3 个字（奇数）的指令区 → 补 2 字节后才放 try_item
        val odd = shortArrayOf(0x00, 0x0e, 0x0e)
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/Odd;",
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "run", accessFlags = 0x1,
                            insns = odd.copyOf(),
                            tries = listOf(DexClassBuilder.TryBlock(
                                startAddr = 0, insnCount = 1,
                                handlers = listOf(DexClassBuilder.ExceptionHandler(
                                    "Ljava/lang/Exception;", 2)),
                            )),
                        ),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val out = (r as DexClassBuilder.Result.Ok).dex
        val tb = imp(out, "Lamimo/dcc/Odd;", "run")!!.tryBlocks.toList()
        assertEquals("对齐后 try 仍应能被正确解析", 1, tb.size)
        assertEquals(0, tb[0].startCodeAddress)
        assertEquals(1, tb[0].codeUnitCount)
    }

    @Test
    fun `往已有类加带 try 的方法（addMethodsToClasses）`() {
        val dex = SynthDex.host()
        val r = DexClassBuilder.addMethodsToClasses(
            dex,
            listOf(
                DexClassBuilder.TargetMethod(
                    className = HOST,
                    method = DexClassBuilder.Method(
                        name = "withTry",
                        accessFlags = 0x1,
                        insns = insns.copyOf(),
                        tries = listOf(tryOne()),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val out = (r as DexClassBuilder.Result.Ok).dex
        val tb = imp(out, HOST, "withTry")!!.tryBlocks.toList()
        assertEquals(1, tb.size)
        assertEquals(2, tb[0].codeUnitCount)
    }
}
