package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [PoolInjector.InsnPatch] 的 `string_idx` 回填（`newInsnsStringIdxWords` /
 * `newInsnsStringIdxRefs`）。
 *
 * 场景：artifact-pipeline 的**第①层**（`inject-loadlib.py`）要往
 * `onCreate` 头部插这两行：
 * ```
 * const-string v0, "nc"
 * invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
 * ```
 * 那句 `const-string` 的 string_idx 在池重排后会变，必须回填 ——
 * 不回填就是 `loadLibrary(别的字符串)`，dex 合法但 so 不加载。
 *
 * 与 [DexClassBuilderStringTest] 是同一件事的两条路径：
 * 那边是「新建类的方法体」，这边是「已有方法头插」。
 */
class InsnPatchStringTest {

    /** `const-string v<reg>, <待回填>`（31c，2 字）。 */
    private fun constString(reg: Int): ShortArray =
        shortArrayOf((0x1a or (reg shl 8)).toShort(), 0)

    /** `invoke-static {v<reg>}, <待回填>`（35c，3 字，A=1 个寄存器）。 */
    private fun invokeStatic(reg: Int): ShortArray =
        shortArrayOf((0x71 or (1 shl 12)).toShort(), 0, (reg and 0xF).toShort())

    /**
     * 头插序列：`const-string v0, "nc"` (字 0,1) + `invoke-static {v0}, loadLibrary` (字 2,3,4)。
     * - string_idx 在字 **1**
     * - method_idx 在字 **3**
     */
    private fun loadLibraryPrefix(): ShortArray = constString(0) + invokeStatic(0)

    private val loadLibraryRef = PoolInjector.MethodRefRequest(
        "Ljava/lang/System;", "loadLibrary", listOf("Ljava/lang/String;"), "V",
    )

    @Test
    fun `const-string 的 string_idx 被回填成 nc`() {
        val dex = SynthDex.host(debug = false)
        val r = PoolInjector.addMethodRefs(
            dex,
            refs = listOf(loadLibraryRef),
            insnPatch = PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = loadLibraryPrefix(),
                methodIdxWords = listOf(3),
                newInsnsStringIdxWords = listOf(1),
                newInsnsStringIdxRefs = listOf(0),
            ),
            strings = listOf("nc"),
        )
        assertTrue("应成功，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex

        val insns = SynthDex.insns(out, "Lt/Host;", "run")
        assertEquals("头插后应有 4 条指令（原 2 条）", 4, insns.size)

        // 第 1 条是 const-string → 必须指向 "nc"
        val cs = insns[0] as com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
        val sref = cs.reference as com.android.tools.smali.dexlib2.iface.reference.StringReference
        assertEquals("const-string 应指向 nc", "nc", sref.string)

        // 第 2 条 invoke-static → 必须指向 System.loadLibrary
        assertEquals(
            "Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V",
            SynthDex.refName(insns[1]),
        )
    }

    @Test
    fun `多轮池重排后 string_idx 仍指向 nc（不是写死的旧下标）`() {
        // 连续做两次注入：第一次插 "nc"，第二次插 "stub"。
        // 两次的 string_idx 都不一样 —— 回填必须每次按新池下标算。
        val dex0 = SynthDex.host(debug = false)
        val r1 = PoolInjector.addMethodRefs(
            dex0, listOf(loadLibraryRef),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = loadLibraryPrefix(), methodIdxWords = listOf(3),
                newInsnsStringIdxWords = listOf(1), newInsnsStringIdxRefs = listOf(0),
            ),
            strings = listOf("nc"),
        ) as PoolInjector.Result.Ok

        val r2 = PoolInjector.addMethodRefs(
            r1.dex, listOf(loadLibraryRef),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = loadLibraryPrefix(), methodIdxWords = listOf(3),
                newInsnsStringIdxWords = listOf(1), newInsnsStringIdxRefs = listOf(0),
            ),
            strings = listOf("stub"),
        ) as PoolInjector.Result.Ok

        val insns = SynthDex.insns(r2.dex, "Lt/Host;", "run")
        val strings = insns.filter { it.opcode.name.startsWith("const-string") }.map {
            ((it as com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction)
                .reference as com.android.tools.smali.dexlib2.iface.reference.StringReference).string
        }
        // 后插的在最前面（第二次的 "stub"），先插的在后（"nc"）
        assertEquals("两次注入的两个字符串各自指对", listOf("stub", "nc"), strings)
    }

    @Test
    fun `words 与 refs 不等长 → Failed 且原因明确`() {
        val dex = SynthDex.host(debug = false)
        val r = PoolInjector.addMethodRefs(
            dex, listOf(loadLibraryRef),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = loadLibraryPrefix(), methodIdxWords = listOf(3),
                newInsnsStringIdxWords = listOf(1),
                newInsnsStringIdxRefs = emptyList(),        // 不等长
            ),
            strings = listOf("nc"),
        )
        assertTrue("应 Failed，实际 $r", r is PoolInjector.Result.Failed)
        assertTrue(
            "原因应提到 newInsnsStringIdx",
            (r as PoolInjector.Result.Failed).reason.contains("newInsnsStringIdx"),
        )
    }

    @Test
    fun `string 下标越界 → Failed`() {
        val dex = SynthDex.host(debug = false)
        val r = PoolInjector.addMethodRefs(
            dex, listOf(loadLibraryRef),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = loadLibraryPrefix(), methodIdxWords = listOf(3),
                newInsnsStringIdxWords = listOf(1),
                newInsnsStringIdxRefs = listOf(5),          // strings 只有 1 个
            ),
            strings = listOf("nc"),
        )
        assertTrue("应 Failed，实际 $r", r is PoolInjector.Result.Failed)
        assertTrue(
            "原因应提到 strings",
            (r as PoolInjector.Result.Failed).reason.contains("strings"),
        )
    }

    @Test
    fun `不传 strings 时回填会失败（不是悄悄写 0）`() {
        val dex = SynthDex.host(debug = false)
        val r = PoolInjector.addMethodRefs(
            dex, listOf(loadLibraryRef),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = loadLibraryPrefix(), methodIdxWords = listOf(3),
                newInsnsStringIdxWords = listOf(1),
                newInsnsStringIdxRefs = listOf(0),
            ),
            // strings 缺省 = 空 → 下标 0 越界
        )
        assertTrue("应 Failed，实际 $r", r is PoolInjector.Result.Failed)
    }

    @Test
    fun `insertBeforeReturn 不支持 string_idx 回填（明确拒绝）`() {
        val dex = SynthDex.hostTwoReturns()
        val r = PoolInjector.addMethodRefs(
            dex, listOf(loadLibraryRef),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(),
                methodIdxWords = emptyList(),
                insertBeforeReturn = invokeStatic(0),
                beforeReturnMethodIdxWord = 1,
                beforeReturnMethodRef = 0,
                newInsnsStringIdxWords = listOf(1),
                newInsnsStringIdxRefs = listOf(0),
            ),
            strings = listOf("nc"),
        )
        assertTrue("应 Failed，实际 $r", r is PoolInjector.Result.Failed)
        assertTrue(
            "原因应提到 insertBeforeReturn",
            (r as PoolInjector.Result.Failed).reason.contains("insertBeforeReturn"),
        )
    }

    @Test
    fun `产物能被 dexlib2 完整解析（结构自洽）`() {
        val dex = SynthDex.host(debug = false)
        val r = PoolInjector.addMethodRefs(
            dex, listOf(loadLibraryRef),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = loadLibraryPrefix(), methodIdxWords = listOf(3),
                newInsnsStringIdxWords = listOf(1), newInsnsStringIdxRefs = listOf(0),
            ),
            strings = listOf("nc"),
        ) as PoolInjector.Result.Ok
        SynthDex.parse(r.dex)   // 解析失败会抛异常
    }
}
