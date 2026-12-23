package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [BranchOffsetRemapper] 的 **payload 伪指令**支持（0.2.6）。
 *
 * 之前遇到 `packed-switch-payload` / `sparse-switch-payload` / `array-payload`
 * 就「解码中断 → Failed」（不敢猜长度）。真实 dex 31058 个方法里
 * **2158 个（6.9%）含 31t** → 那些方法一律走不了 `insertBeforeReturn`（只能 L3）。
 *
 * 判据（插了指令之后）：
 * 1. `31t` 的 offset 仍指向**同一个 payload**（payload 被推后了）
 * 2. payload 里的每个 target 仍指向**同一条指令**（它们相对 **31t**，不是相对 payload）
 * 3. dexlib2 能读出 switch 的 element（结构合法）
 */
class BranchPayloadTest {

    /** 读 `run()` 的 31t：返回 (31t 在第几个字, 它指向的 payload 在第几个字)。 */
    private fun switchInfo(dex: ByteArray): Pair<Int, Int> {
        val base = SynthDex.codeOff(dex, "Lt/Host;", "run") + DexFormat.CODE_ITEM_HEADER
        val impl = SynthDex.parse(dex).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
        for (insn in impl.instructions) {
            if (insn.opcode == com.android.tools.smali.dexlib2.Opcode.PACKED_SWITCH) {
                val w = ((insn as com.android.tools.smali.dexlib2.dexbacked.instruction.DexBackedInstruction)
                    .instructionStart - base) / 2
                val off = (insn as com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction).codeOffset
                return w to (w + off)
            }
        }
        error("找不到 packed-switch")
    }

    /** 读 payload 里的 target 列表（相对 31t 的 int32 偏移）。 */
    private fun payloadTargets(dex: ByteArray, payloadAt: Int): List<Int> {
        val b = DexBuffer(dex)
        val base = SynthDex.codeOff(dex, "Lt/Host;", "run") + DexFormat.CODE_ITEM_HEADER
        val u0 = b.u16(base + payloadAt * 2)
        assertEquals("应识别为 packed-switch-payload（ident 0x0100）", 0x0100, u0)
        // ⚠️ size 在**字 1**（不是字 0 的高 16 位）；targets 从字 4 起
        val size = b.u16(base + (payloadAt + 1) * 2)
        return (0 until size).map { i ->
            val at = base + (payloadAt + 4 + i * 2) * 2
            b.u32AsInt(at, "target")
        }
    }

    @Test
    fun `插入指令后 31t 与 payload 的 target 都要重算（头插）`() {
        val dex = SynthDex.hostPackedSwitch()
        // 夹具前提：switch @0，payload @5；target 3/4（相对 @0）
        val (swBefore, payBefore) = switchInfo(dex)
        assertEquals("夹具：31t 应在字 0", 0, swBefore)
        assertEquals("夹具：payload 应在字 5", 5, payBefore)
        assertEquals("夹具：target 应是 3 和 4", listOf(3, 4), payloadTargets(dex, payBefore))

        // 头插一条 3 字的 invoke-static {}（调池里已有的 helper）
        val mi = DexPoolLookup.methodIdx(dex, "Lt/Host;", "helper", emptyList(), "V")!!
        val pre = shortArrayOf(0x71, mi.toShort(), 0)
        val r = DexEdit.prependInsns(dex, "Lt/Host;", "run", "()V", pre)
        assertTrue("L2 应成功（payload 已支持）：$r", r is DexEdit.Result.Ok)
        val out = (r as DexEdit.Result.Ok).dex

        // ① 31t 被推后 3 字 → @3
        val (swAfter, payAfter) = switchInfo(out)
        assertEquals("31t 应移到字 3", 3, swAfter)
        // ② payload 也推后 3 字（@5 → @8）
        assertEquals("payload 应移到字 8", 8, payAfter)
        // ③ target 仍指向原来那两条指令（旧 @3/@4 → 新 @6/@7）
        //    新值 = 新目标 − 新 31t = 6−3=3, 7−3=4 → **数值没变**（都平移 3）
        //    ⚠️ 这正是「单一 delta 头插」的特点：差不变。
        //    所以真正的判据是「目标那条指令还是原来那条」—— 用 dexlib2 读回来比。
        assertEquals("target 值应仍为 3 和 4（两端都平移 3）", listOf(3, 4), payloadTargets(out, payAfter))

        // ④ 结构自检（12 条）
        assertEquals("L2 产物结构自检不该报问题", emptyList<String>(), DexVerify.check(out).problems)

        // ⑤ dexlib2 能读出 switch 且 case 的 key 没变
        // ⚠️ `impl.instructions` 里的 PACKED_SWITCH 是 **31t 指令**（不是 payload）；
        //    payload 要通过「31t 的 offset」算地址、再用 dexlib2 的 dexbacked 类读。
        val impl = SynthDex.parse(out).classes.first { it.type == "Lt/Host;" }
            .methods.first { it.name == "run" }.implementation!!
        val swInsn = impl.instructions.first {
            it.opcode == com.android.tools.smali.dexlib2.Opcode.PACKED_SWITCH
        }
        val base = SynthDex.codeOff(out, "Lt/Host;", "run") + DexFormat.CODE_ITEM_HEADER
        val at = (swInsn as com.android.tools.smali.dexlib2.dexbacked.instruction.DexBackedInstruction)
            .instructionStart
        val swOff = (swInsn as com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction).codeOffset
        val payloadStart = at + swOff * 2
        assertEquals("31t 指向的应真的是 packed-switch-payload", 0x0100,
            DexBuffer(out).u16(payloadStart))
        assertEquals("payload 起点的字序号应与 switchInfo 一致", payAfter, (payloadStart - base) / 2)
        // dexlib2 读 payload 的 switchElements（key 与 target 都是语义值）
        val df = com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
            .fromInputStream(DexOpcodes.forBytes(out), out.inputStream())
        val payload = com.android.tools.smali.dexlib2.dexbacked.instruction
            .DexBackedPackedSwitchPayload(df, payloadStart)
        val elems = payload.switchElements
        assertEquals("switch 应有 2 个 case", 2, elems.size)
        assertEquals("case 的 key 不变", listOf(0, 1), elems.map { it.key })
        // target 值仍是 3 和 4（都平移 3，差值不变）
        assertEquals("case 的 offset 不变（两端都平移）", listOf(3, 4), elems.map { it.offset })
    }

    @Test
    fun `insertBeforeReturn 在带 switch 的方法上也能工作（0_2_6 之前 Failed）`() {
        // 这条是「payload 支持」的真实收益：insertBeforeReturn（第③层）
        // 遇到 packed-switch 之前会解码中断 → Failed → 只能走 L3。
        val dex = SynthDex.hostPackedSwitch()
        val mi = DexPoolLookup.methodIdx(dex, "Lt/Host;", "helper", emptyList(), "V")!!
        val patched = PoolInjector.addMethodRefs(
            dex,
            listOf(PoolInjector.MethodRefRequest("Lt/Host;", "helper", emptyList(), "V")),
            PoolInjector.InsnPatch(
                classType = "Lt/Host;", methodName = "run", methodSig = "()V",
                newInsns = shortArrayOf(),
                methodIdxWords = emptyList(),
                insertBeforeReturn = shortArrayOf(0x71, mi.toShort(), 0),
                beforeReturnMethodIdxWord = 1,     // ⚠️ 不传的话默认 -1 会报越界
            ),
        )
        assertTrue(
            "带 switch 的方法应能走 insertBeforeReturn（不再 Failed）：$patched",
            patched is PoolInjector.Result.Ok,
        )
        val out = (patched as PoolInjector.Result.Ok).dex
        // 结构合法
        assertEquals(emptyList<String>(), DexVerify.check(out).problems)
        // switch 的 key 还在（dexlib2 读得回来）
        /* 用 dexlib2 的 dexbacked 类读 payload（payload 不在 instructions 列表里） */
        val df = com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
            .fromInputStream(DexOpcodes.forBytes(out), out.inputStream())
        val cls = df.classes.first { it.type == "Lt/Host;" }
        val m = cls.methods.first { it.name == "run" }
        val sw = m.implementation!!.instructions.firstOrNull {
            it.opcode == com.android.tools.smali.dexlib2.Opcode.PACKED_SWITCH
        }
        assertTrue("switch 应仍在", sw != null)
        val swAt = (sw as com.android.tools.smali.dexlib2.dexbacked.instruction.DexBackedInstruction)
            .instructionStart
        val swOff = (sw as com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction).codeOffset
        val payload = com.android.tools.smali.dexlib2.dexbacked.instruction
            .DexBackedPackedSwitchPayload(df, swAt + swOff * 2)
        val elems = payload.switchElements
        assertEquals("case key 不变", listOf(0, 1), elems.map { it.key })
        // ⚠️ case 的目标现在应落在**插入的 invoke-static** 上（不是 return-void）——
        //    这是 `insertBeforeReturn` 的**刻意语义**：指向 `return-void` 的分支要
        //    落到插入块的开头（否则走那条分支就绕过了注入，第③层就漏了）。
        //    判据（0x71 = invoke-static）与「紧跟其后的是 return-void」。
        for (e in elems) {
            val targetAt = swAt + e.offset * 2
            val u = (out[targetAt].toInt() and 0xFF) or ((out[targetAt + 1].toInt() and 0xFF) shl 8)
            assertEquals("case 的目标应是插入的 invoke-static（0x71）", 0x71, u and 0xFF)
            // 紧跟其后（+3 字，35c 宽 3）应是 return-void
            val after = targetAt + 3 * 2
            val u2 = (out[after].toInt() and 0xFF) or ((out[after + 1].toInt() and 0xFF) shl 8)
            assertEquals("invoke 之后应是 return-void", 0x000e, u2)
        }
    }

    @Test
    fun `payloadLength 按格式算出正确的长度`() {
        // ⚠️ 布局：字 0 = ident（整个字）、**字 1 = size**（不是字 0 的高 16 位）
        // packed-switch-payload: 字 0=0x0100、字 1=size、字 2-3=first_key、字 4..=targets
        val arr = shortArrayOf(0x0100.toShort(), 2, 0, 0, 3, 0, 4, 0)
        val f = com.android.tools.smali.dexlib2.Format.PackedSwitchPayload
        assertEquals("packed size=2 → 4 + 2*2 = 8 字", 8,
            BranchOffsetRemapper.payloadLength(arr, 0, f))
        // sparse-switch-payload: 字 0=0x0200、字 1=size → 2 + size*4
        val sarr = shortArrayOf(0x0200.toShort(), 2, 0, 0, 0, 0, 0, 0, 0, 0)
        assertEquals("sparse size=2 → 2 + 2*4 = 10 字", 10,
            BranchOffsetRemapper.payloadLength(sarr, 0,
                com.android.tools.smali.dexlib2.Format.SparseSwitchPayload))
        // array-payload: 字 0=0x0300、字 1=width、字 2-3=size → 4 + ceil(size*width/2)
        val aarr = shortArrayOf(0x0300.toShort(), 4, 2, 0, 0, 0, 0, 0)
        assertEquals("array width=4 size=2 → 4 + ceil(8/2) = 8 字", 8,
            BranchOffsetRemapper.payloadLength(aarr, 0,
                com.android.tools.smali.dexlib2.Format.ArrayPayload))
        assertTrue("未知 format → null",
            BranchOffsetRemapper.payloadLength(arr, 0,
                com.android.tools.smali.dexlib2.Format.Format10x) == null)
    }
}
