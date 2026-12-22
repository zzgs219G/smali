package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [DexClassBuilder] 的 `const-string` 回填（`stringIdxWords` / `stringIdxRefs`）。
 *
 * 场景：Dex2C 注入的 `DccApplication` 加载器，其 `<clinit>` 里要
 * `const-string v0, "stub"` + `invoke-static {v0}, System;->loadLibrary(String;)V`。
 * 那句 `const-string` 的 string_idx 必须指向**新 dex 里**的字符串
 * （池重排后下标就变了，不能写死）。
 */
class DexClassBuilderStringTest {

    /** 造一条 `const-string v<n>, <待回填>` 的 31c 指令（2 字）。 */
    private fun constString(reg: Int, placeholder: Int = 0): ShortArray =
        shortArrayOf(((0x1a) or (reg shl 8)).toShort(), placeholder.toShort())

    /**
     * `invoke-static {v<n>}, <待回填>`（35c，3 字）。
     *
     * 35c 的 unit0 = op | G<<12 | A<<8 ：**A = 寄存器个数**（4 bit）、G = 第 5 个寄存器。
     * 只有一个寄存器时 A=1、G=0；unit2 的 C 字段（bit0..3）放第 1 个寄存器。
     */
    private fun invokeStatic(reg: Int, placeholder: Int = 0): ShortArray =
        shortArrayOf(
            // ⚠️ 35c 的 unit0 = op | A<<12 | G<<8 —— A 是**寄存器个数**（bit12..15），
            //    G 是第 5 个寄存器（bit8..11）。这里只有 1 个寄存器 → A=1、G=0。
            (0x71 or (1 shl 12)).toShort(),
            placeholder.toShort(),
            (reg and 0xF).toShort(),
        )

    /** `return-void` */
    private val RETURN_VOID: Short = 0x0e

    @Test
    fun `const-string 的 string_idx 被回填成新池下标`() {
        val dex = SynthDex.host()
        // <clinit>: const-string v0, "LOADLIB_NAME" ; invoke-static {v0}, System.loadLibrary ; return-void
        val insns = constString(0) + invokeStatic(0) + shortArrayOf(RETURN_VOID)

        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lamimo/dcc/DccApplication;",
                    superClass = "Landroid/app/Application;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "<clinit>",
                            accessFlags = 0x10008,          // static constructor
                            insns = insns,
                            // ⚠️ 字位置要数准：const-string 占 2 字(0,1)，
                            //    invoke-static 的 unit0 在第 2 字、**method_idx 在第 3 字**
                            methodIdxWords = listOf(3),
                            methodIdxRefs = listOf(0),
                            stringIdxWords = listOf(1),      // const-string 的 string_idx 在第 1 字
                            stringIdxRefs = listOf(0),
                        ),
                    ),
                ),
            ),
            extraRefs = listOf(
                DexClassBuilder.Ref("Ljava/lang/System;", "loadLibrary",
                    listOf("Ljava/lang/String;"), "V"),
            ),
            strings = listOf("stub"),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        if (r !is DexClassBuilder.Result.Ok) return

        // prod 的 <clinit> 里那条 const-string 的 string_idx 应该指向池里的 "stub"
        val c = SynthDex.parse(ok(r)).classes.first { it.type == "Lamimo/dcc/DccApplication;" }
        val clinit = c.methods.first { it.name == "<clinit>" }
        assertNotNull("<clinit> 应有方法体", clinit.implementation)

        val insnsList = clinit.implementation!!.instructions.toList()
        assertEquals("应有 3 条指令", 3, insnsList.size)

        // 第 1 条 const-string：它的 reference 应该是 "stub"
        val cs = insnsList[0] as com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
        val ref = cs.reference as com.android.tools.smali.dexlib2.iface.reference.StringReference
        assertEquals("const-string 应指向 stub", "stub", ref.string)
    }

    private fun ok(r: DexClassBuilder.Result.Ok) = r.dex
}
