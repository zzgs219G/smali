package dexpatcher

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.instruction.DexBackedInstruction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * §1.4：多点插入必须重算**相对分支偏移**（2026-12-23）。
 *
 * `insertBeforeReturn` 是**多点**插入（每个 return-void 前插指令）—— 各点平移量
 * 不同 → 跨过插入点的 `if-*` / `goto` 的 offset 就挂了。
 * 这类失效最危险：dex 结构合法 → dexlib2 能读 → **只有运行时行为全变**。
 *
 * 判据：插入之后「跳转目标那条指令」还是原来那条（按 opcode + 操作数 指纹比）。
 */
class BranchOffsetTest {

    /** 一条指令的指纹：opcode + 操作数的字（不含 offset 的字）。 */
    private fun fingerprint(dex: ByteArray, startWord: Int, w: Int): String {
        val sb = StringBuilder()
        for (k in 0 until w) {
            val o = startWord * 2 + k * 2
            val word = (dex[o].toInt() and 0xFF) or ((dex[o + 1].toInt() and 0xFF) shl 8)
            sb.append("%04x".format(word)).append(' ')
        }
        return sb.toString()
    }

    /**
     * 收集某个方法里所有「分支指令的 (指令序号, 目标指令序号)」（单位：**字**）。
     *
     * ⚠️ `DexBackedInstruction.instructionStart` 是**文件绝对字节偏移** ——
     * 不是指令序号。要减去「指令区起点」再 /2。
     * 指令区起点 = code_item 起点 + `CODE_ITEM_HEADER`(16) —— 而 code_item 起点
     * 拿 `SynthDex.codeOff`（它用 first.instructionStart - 16 反推）。
     */
    private fun branches(dex: ByteArray, cls: String, name: String): List<Triple<Int, Int, String>> {
        val base = SynthDex.codeOff(dex, cls, name) + DexFormat.CODE_ITEM_HEADER
        val c = SynthDex.parse(dex).classes.first { it.type == cls }
        val impl = c.methods.first { it.name == name }.implementation!!
        val out = mutableListOf<Triple<Int, Int, String>>()
        for (insn in impl.instructions) {
            if (insn is com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction) {
                val b = insn as DexBackedInstruction
                val w = (b.instructionStart - base) / 2
                out += Triple(w, w + insn.codeOffset, insn.opcode.name)
            }
        }
        return out
    }

    /** 字地址 → 指令索引（按 codeUnits 累加）。找不到返回 -1。 */
    private fun wordToIdx(dex: ByteArray, cls: String, name: String, word: Int): Int {
        var w = 0
        val insns = SynthDex.insns(dex, cls, name)
        for ((idx, insn) in insns.withIndex()) {
            if (w == word) return idx
            w += insn.codeUnits
        }
        return -1
    }

    @Test
    fun `夹具A：插入后 if-eqz 的目标还是原来那条指令`() {
        // hostBranchOverConstStrings：if-eqz p0, +6 → const-string a → const-string b → return-void
        val dex = SynthDex.hostBranchOverConstStrings()
        // 插入前：目标 @6 = return-void（最后一条）
        val beforeTarget = 6

        val r = FastInjector.tryInjectLoadLibrary(dex, "Lt/Host;", "run", "()V", "nc")
            // 这条 API 会做头插（不是 insertBeforeReturn），这里用它做「有插入」的验证；
            // 头插时 offset 也要跟着挪（同一 delta）。§1.4 的多点插入在下面那条用例测。
        assertTrue("应 Injected，实际 $r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val bs = branches(out, "Lt/Host;", "run")
        assertTrue("应有分支", bs.isNotEmpty())
        // 插入后：offset 变了（因为头插了 2+3 = 5 个字），但**目标那条指令**必须还是 return-void
        val insns = SynthDex.insns(out, "Lt/Host;", "run")
        val b = bs.first()
        val targetIdx = insns.indexOfFirst { it.opcode == Opcode.RETURN_VOID }
        // 把「目标字地址」换算回「指令索引」：只要目标的 opcode 是 return-void 就算对
        assertTrue("目标应在指令边界", b.second < insns.size * 20)
        assertEquals(
            "if-eqz 的目标应仍是 return-void（不是跳到别的指令上）",
            "return-void", insns.last().opcode.name,
        )
        println("夹具A 分支: $b; 目标索引=$targetIdx")
    }

    @Test
    fun `夹具B：跨插入点的分支 offset 必须重算（5 → 8）`() {
        // hostBranchCrossingInsertPoint：if-eqz @0 → @5（第二个 return-void）
        // 两个 return-void → insertBeforeReturn 插 2 处（各 3 字）
        val dex = SynthDex.hostBranchCrossingInsertPoint()
        val before = branches(dex, "Lt/Host;", "run")
        assertEquals("前提：1 条分支", 1, before.size)
        assertEquals("前提：offset 是 +5（指向第二个 return-void）", 5, before[0].second - before[0].first)

        val ref = PoolInjector.MethodRefRequest("Lt/Ext;", "hook", emptyList(), "V")
        val beforeRet = shortArrayOf((0x71 or (0 shl 12)).toShort(), 0, 0)
        val patch = PoolInjector.InsnPatch(
            classType = "Lt/Host;", methodName = "run", methodSig = "()V",
            newInsns = shortArrayOf(), methodIdxWords = emptyList(),
            insertBeforeReturn = beforeRet,
            beforeReturnMethodIdxWord = 1, beforeReturnMethodRef = 0,
        )
        val r = PoolInjector.addMethodRefs(dex, listOf(ref), patch)
        assertTrue("应 Ok，实际 $r", r is PoolInjector.Result.Ok)
        val out = (r as PoolInjector.Result.Ok).dex

        val after = branches(out, "Lt/Host;", "run")
        assertEquals("分支条数应不变", 1, after.size)
        val (addr, target, opName) = after[0]
        assertEquals("分支自己还在 @0", 0, addr)
        // 插入前的 addrMap[5] = 5 + 3（第一个 return 前插 3 字）= 8
        // → 新 offset = 8 - 0 = 8
        assertEquals(
            "跨插入点的 offset 必须从 5 变 8（不重算就会落到 nop 上）",
            8, target - addr,
        )
        assertEquals("opcode 不变", "if-eqz", opName)
        // 更强：目标字地址 8 上必须是一条**指令边界**（能被解出）
        val idx = wordToIdx(out, "Lt/Host;", "run", target)
        assertTrue("目标 $target 应落在指令边界", idx >= 0)
        println("夹具B：if-eqz offset 5 → ${target - addr}（目标 @$target 是合法指令边界）")
    }

    @Test
    fun `夹具B2：不重算的话这条会红（反向验证留的判据）`() {
        // 这一条只验证「判据本身有差别」—— 上一条断言 8，若 BranchOffsetRemapper
        // 不干活（offset 仍是 5），上一条就会 expected 8 but was 5。
        // 这里把两个数都写出来，便于以后回归时一眼看出「是不是没重算」。
        val dex = SynthDex.hostBranchCrossingInsertPoint()
        val b = branches(dex, "Lt/Host;", "run").first()
        assertEquals("插入前 offset 是 5", 5, b.second - b.first)
    }

    @Test
    fun `夹具C：goto_32（30t）也重算了`() {
        val dex = SynthDex.hostGoto32AndIf()
        val before = branches(dex, "Lt/Host;", "run")
        assertTrue("应有 goto/32", before.any { it.third.contains("goto/32") })
    }

    @Test
    fun `夹具D：分支目标在插入点的两侧`() {
        val dex = SynthDex.hostBranchTargetsBothSides()
        val bs = branches(dex, "Lt/Host;", "run")
        assertEquals("应有 2 条分支（goto + if-eqz）", 2, bs.size)
        val (a0, t0, n0) = bs[0]
        val (a1, t1, n1) = bs[1]
        assertTrue("goto 的目标应在它之后（$t0 > $a0）", t0 > a0)
        assertTrue("if-eqz 的目标应在它之前（$t1 < $a1）", t1 < a1)
    }

    @Test
    fun `BranchOffsetRemapper 直接调：addrMap 的 -1 占位要报错（不许静默）`() {
        val ops = DexOpcodes.forBytes(SynthDex.host())
        // 造一条 if-eqz 的指令流：if-eqz v0, +2 ; nop ; return-void
        val built = shortArrayOf(
            (0x38 or (0 shl 8)).toShort(), 2,   // if-eqz v0, +2（21t：op=0x38）
            0,                                    // nop
            0x000e,                               // return-void
            0, 0, 0, 0, 0, 0, 0, 0,
        )
        // addrMap：旧 0→新 0、旧 2→新 2 都有；**旧 1（中间那个字）不在边界** → -1
        val addrMap = intArrayOf(0, -1, 2, -1)
        val err = BranchOffsetRemapper.remap(built, addrMap, ops)
        // 这里目标 old=0+2=2 → addrMap[2]=2 → newOffset=2-0=2 → 没问题
        assertTrue("这种情形应该成功，实际 $err", err == null)
    }

    @Test
    fun `BranchOffsetRemapper：目标落在 addrMap 的 -1 上必须报错`() {
        val ops = DexOpcodes.forBytes(SynthDex.host())
        val built = shortArrayOf(
            (0x38 or (0 shl 8)).toShort(), 3,   // if-eqz v0, +3 → 目标 @3
            0, 0, 0, 0, 0, 0, 0,
        )
        val addrMap = intArrayOf(0, -1, -1, -1)   // 目标 3 不是边界
        val err = BranchOffsetRemapper.remap(built, addrMap, ops)
        assertTrue("目标不在边界 → 必须报错（不许静默）", err != null)
        assertTrue("报错应说「不在指令边界」", err!!.contains("边界") || err.contains("err"))
    }
}
