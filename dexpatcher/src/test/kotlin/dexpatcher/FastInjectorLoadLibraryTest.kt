package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [FastInjector.tryInjectLoadLibrary]：artifact-pipeline **第①层**
 * （`inject-loadlib.py`）的字节层等价物 —— 往方法头插
 * `const-string v0, "nc"` + `invoke-static {v0}, System.loadLibrary`。
 *
 * 关键判据：
 * 1. 两条指令都在（顺序对）
 * 2. `const-string` 指向的字符串是 `"nc"`（池重排后回填正确）
 * 3. `invoke-static` 指向 `System.loadLibrary(String)V`
 * 4. 零局部寄存器的方法被拒绝（插 v0 会覆盖参数）
 * 5. 带 try/catch 的方法被拒绝
 */
class FastInjectorLoadLibraryTest {

    private val sysLoadLibrary = "Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V"

    @Test
    fun `插进去的两条指令顺序与引用都对`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.tryInjectLoadLibrary(
            dex, "Lt/Host;", "run", "()V", "nc",
        )
        assertTrue("应 Injected，实际 $r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val insns = SynthDex.insns(out, "Lt/Host;", "run")
        assertEquals("头插 2 条 + 原 2 条 = 4 条", 4, insns.size)
        assertEquals("第 1 条应是 const-string", "const-string", insns[0].opcode.name)
        assertEquals("第 2 条应是 invoke-static", "invoke-static", insns[1].opcode.name)

        val sref = (insns[0] as com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction)
            .reference as com.android.tools.smali.dexlib2.iface.reference.StringReference
        assertEquals("const-string 应指向 nc", "nc", sref.string)
        assertEquals("invoke 应指向 System.loadLibrary", sysLoadLibrary, SynthDex.refName(insns[1]))
    }

    @Test
    fun `const-string 用的是 v0（局部寄存器）`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.tryInjectLoadLibrary(dex, "Lt/Host;", "run", "()V", "nc")
            as FastInjector.Result.Injected

        val insns = SynthDex.insns(r.dex, "Lt/Host;", "run")
        val cs = insns[0] as com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
        assertEquals("寄存器应是 v0", 0, cs.registerA)
    }

    @Test
    fun `零局部寄存器的方法被拒绝（插 v0 会覆盖参数）`() {
        // registers=1, ins_size=1 → 没有局部寄存器
        val dex = SynthDex.hostNoLocalRegisters()
        val r = FastInjector.tryInjectLoadLibrary(dex, "Lt/Host;", "run", "()V", "nc")
        assertTrue("应 NotApplicable，实际 $r", r is FastInjector.Result.NotApplicable)
        assertTrue(
            "原因应提到局部寄存器",
            (r as FastInjector.Result.NotApplicable).reason.contains("局部寄存器"),
        )
    }

    @Test
    fun `方法不存在 → NotApplicable`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.tryInjectLoadLibrary(dex, "Lt/Host;", "nope", "()V", "nc")
        assertTrue(r is FastInjector.Result.NotApplicable)
    }

    @Test
    fun `产物能被 dexlib2 完整解析`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.tryInjectLoadLibrary(dex, "Lt/Host;", "run", "()V", "nc")
            as FastInjector.Result.Injected
        assertNotNull(SynthDex.parse(r.dex))
    }

    @Test
    fun `连续两次调用（幂等幂等性由调用方判，这里只断言不崩且都有两条）`() {
        val dex = SynthDex.host(debug = false)
        val r1 = FastInjector.tryInjectLoadLibrary(dex, "Lt/Host;", "run", "()V", "nc")
            as FastInjector.Result.Injected
        val r2 = FastInjector.tryInjectLoadLibrary(r1.dex, "Lt/Host;", "run", "()V", "nc")
            as FastInjector.Result.Injected
        val insns = SynthDex.insns(r2.dex, "Lt/Host;", "run")
        assertEquals("两次注入后应有 2 条 const-string", 2,
            insns.count { it.opcode.name == "const-string" })
    }
}
