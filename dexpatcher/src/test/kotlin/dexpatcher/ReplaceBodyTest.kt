package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [PoolInjector.InsnPatch.replaceBody] / `FastInjector.tryInject(replaceBody=true)`
 * —— 2026-12-23 补的 §1.3 ①。
 *
 * 在此之前 replaceBody 只能走 `DexCallInjector` 的「dexlib2 全量重写」
 * （`DexPool.writeTo`，慢），`FastInjector.tryInject` 直接返回 NotApplicable。
 *
 * 判据（每一步都要能红，才叫测过）：
 * 1. 原指令**不见了**（只剩注入的 calls + 兜底 return）
 * 2. 末尾有兜底 return（没有 → `missing return instruction`）
 * 3. **tries 被丢**（`tries_size` = 0）—— 原 try 指着已不存在的指令
 * 4. `debug_info_off` 也写 0（addr 是按原指令序号的）
 * 5. `registers_size` 重算：不能小于 `ins_size`，也不能小于新指令用到的最大寄存器+1
 * 6. 非 void 方法：返回 0/null + 有 warning
 * 7. 产物的 dex 结构是合法的（dexlib2 能打开、校验和/对齐对）
 */
class ReplaceBodyTest {

    @Test
    fun `replaceBody 只留注入指令和兜底 return（原指令不见了）`() {
        // SynthDex.host 的 run()V 原本 = invoke-static helper + return-void
        val dex = SynthDex.host(debug = false)
        val before = SynthDex.insns(dex, "Lt/Host;", "run")
        assertEquals("前提：原方法有 2 条指令", 2, before.size)

        val calls = listOf(
            SmaliCallParser.Call(
                kind = SmaliCallParser.Kind.STATIC,
                rangeForm = false,
                registers = listOf("p0"),
                owner = "Lt/Ext;", name = "hook",
                paramTypes = listOf("Lt/Host;"), returnType = "V",
                raw = "invoke-static {p0}, Lt/Ext;->hook(Lt/Host;)V",
            )
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "run", methodSignature = "()V",
                calls = calls, replaceBody = true,
            ),
        )
        assertTrue("应 Injected，实际 $r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val after = SynthDex.insns(out, "Lt/Host;", "run")
        assertEquals("替换后 = 1 条 invoke + 1 条 return", 2, after.size)
        assertEquals("第 1 条应是注入的 invoke-static", "invoke-static", after[0].opcode.name)
        assertEquals("第 2 条应是 return-void", "return-void", after[1].opcode.name)
        // 原来的 helper 调用必须消失 —— 否则 replaceBody 根本没生效
        assertTrue(
            "原指令 invoke helper 必须不在了（否则 replaceBody 没生效）",
            SynthDex.refName(after[0])?.contains("Lt/Host;->helper") != true,
        )
    }

    @Test
    fun `replaceBody 时 tries 被丢掉（tries_size = 0）`() {
        // hostTryWithReturn：run()V 带 1 个 try（覆盖 4 条指令）
        val dex = SynthDex.hostTryWithReturn()
        val coBefore = SynthDex.codeOff(dex, "Lt/Host;", "run")
        val triesBefore = DexBuffer(dex).u16(coBefore + DexFormat.CI_TRIES_SIZE)
        assertTrue("前提：原方法带 try（实际 tries_size=$triesBefore）", triesBefore > 0)

        val calls = listOf(
            SmaliCallParser.Call(
                kind = SmaliCallParser.Kind.STATIC,
                rangeForm = false,
                registers = listOf("p0"),
                owner = "Lt/Ext;", name = "hook",
                paramTypes = listOf("Lt/Host;"), returnType = "V",
                raw = "invoke-static {p0}, Lt/Ext;->hook(Lt/Host;)V",
            )
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "run", methodSignature = "()V",
                calls = calls, replaceBody = true,
            ),
        ) as FastInjector.Result.Injected
        val coAfter = SynthDex.codeOff(r.dex, "Lt/Host;", "run")
        assertEquals(
            "replaceBody 后 tries_size 必须是 0（原 try 指着已丢弃的指令）",
            0, DexBuffer(r.dex).u16(coAfter + DexFormat.CI_TRIES_SIZE),
        )
    }

    @Test
    fun `replaceBody 时 debug_info_off 写 0（addr 是按原指令序号的）`() {
        // SynthDex.host(debug=true)：run() 带两行行号信息
        val dex = SynthDex.host(debug = true)
        assertNotEquals(
            "前提：原方法应有 debug_info",
            0, SynthDex.debugInfoOff(dex, "Lt/Host;", "run"),
        )
        val calls = listOf(
            SmaliCallParser.Call(
                kind = SmaliCallParser.Kind.STATIC,
                rangeForm = false,
                registers = listOf("p0"),
                owner = "Lt/Ext;", name = "hook",
                paramTypes = listOf("Lt/Host;"), returnType = "V",
                raw = "invoke-static {p0}, Lt/Ext;->hook(Lt/Host;)V",
            )
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "run", methodSignature = "()V",
                calls = calls, replaceBody = true,
            ),
        ) as FastInjector.Result.Injected
        assertEquals(
            "replaceBody 后 debug_info_off 必须是 0",
            0, SynthDex.debugInfoOff(r.dex, "Lt/Host;", "run"),
        )
    }

    @Test
    fun `replaceBody 时 registers_size 不能小于 ins_size`() {
        // hostNoLocalRegisters：registers=1, ins_size=1（p0 就是 v0）
        val dex = SynthDex.hostNoLocalRegisters()
        val coB = SynthDex.codeOff(dex, "Lt/Host;", "run")
        val insB = DexBuffer(dex).u16(coB + DexFormat.CI_INS_SIZE)
        assertEquals("前提：ins_size = 1", 1, insB)

        val calls = listOf(
            SmaliCallParser.Call(
                kind = SmaliCallParser.Kind.STATIC,
                rangeForm = false,
                registers = listOf("p0"),
                owner = "Lt/Ext;", name = "hook",
                paramTypes = listOf("Lt/Host;"), returnType = "V",
                raw = "invoke-static {p0}, Lt/Ext;->hook(Lt/Host;)V",
            )
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "run", methodSignature = "()V",
                calls = calls, replaceBody = true,
            ),
        ) as FastInjector.Result.Injected
        val coA = SynthDex.codeOff(r.dex, "Lt/Host;", "run")
        val regsA = DexBuffer(r.dex).u16(coA + DexFormat.CI_REGISTERS_SIZE)
        assertTrue("registers_size($regsA) 不能小于 ins_size($insB)", regsA >= insB)
    }

    @Test
    fun `replaceBody 非 void 方法要补对应 return 并给 warning`() {
        // 造一个返回 I 的方法
        val dex = SynthDex.build(
            listOf(
                SynthDex.method(
                    "Lt/Host;", "num", ret = "I", registers = 1,
                    insns = listOf(
                        // const/4 v0, 0（11n，不是 11x）+ return v0（11x）
                        com.android.tools.smali.dexlib2.immutable.instruction
                            .ImmutableInstruction11n(
                                com.android.tools.smali.dexlib2.Opcode.CONST_4, 0, 0
                            ),
                        com.android.tools.smali.dexlib2.immutable.instruction
                            .ImmutableInstruction11x(
                                com.android.tools.smali.dexlib2.Opcode.RETURN, 0
                            ),
                    ),
                )
            )
        )
        val calls = listOf(
            SmaliCallParser.Call(
                kind = SmaliCallParser.Kind.STATIC,
                rangeForm = false,
                registers = emptyList(),
                owner = "Lt/Ext;", name = "hook",
                paramTypes = emptyList(), returnType = "V",
                raw = "invoke-static {}, Lt/Ext;->hook()V",
            )
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "num", methodSignature = "()I",
                calls = calls, replaceBody = true,
            ),
        ) as FastInjector.Result.Injected
        val after = SynthDex.insns(r.dex, "Lt/Host;", "num")
        assertEquals("应是 1 条 invoke + 1 条 return", 2, after.size)
        assertEquals("末条应是 return（不是 return-void）", "return", after[1].opcode.name)
        assertTrue(
            "非 void 的 replaceBody 必须有「返回值已丢失」的 warning",
            r.warnings.any { it.contains("原返回值已丢失") },
        )
    }

    @Test
    fun `replaceBody 产物结构合法（dexlib2 能解析、校验和对）`() {
        val dex = SynthDex.host(debug = false)
        val calls = listOf(
            SmaliCallParser.Call(
                kind = SmaliCallParser.Kind.STATIC,
                rangeForm = false,
                registers = listOf("p0"),
                owner = "Lt/Ext;", name = "hook",
                paramTypes = listOf("Lt/Host;"), returnType = "V",
                raw = "invoke-static {p0}, Lt/Ext;->hook(Lt/Host;)V",
            )
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "run", methodSignature = "()V",
                calls = calls, replaceBody = true,
            ),
        ) as FastInjector.Result.Injected

        // dexlib2 能打开（结构合法）
        val df = SynthDex.parse(r.dex)
        assertTrue("应能解析出类", df.classes.isNotEmpty())
        // 校验和正确
        val sha = java.security.MessageDigest.getInstance("SHA-1")
            .apply { update(r.dex, 32, r.dex.size - 32) }.digest()
        assertTrue(
            "SHA-1 signature 不对（改写后没重算？）",
            sha.contentEquals(r.dex.copyOfRange(12, 32)),
        )
        val adler = java.util.zip.Adler32().apply { update(r.dex, 12, r.dex.size - 12) }.value
        val stored = DexBuffer(r.dex).u32(8)
        assertEquals("Adler32 checksum 不对", adler.toLong(), stored)
    }
}
