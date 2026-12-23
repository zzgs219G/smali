package dexpatcher

import com.android.tools.smali.dexlib2.Format
import com.android.tools.smali.dexlib2.Opcodes

/**
 * 把指令流里的**寄存器号**整体后移一格（`>= threshold` 的全部 +1）。
 *
 * ## 什么时候需要它
 *
 * 「新增 1 个局部寄存器」= `code_item.registers_size + 1`。
 * dex 里**参数寄存器是绝对编号**：
 *
 * ```
 *   registers_size=R, ins_size=I
 *     局部   v0 .. v(R-I-1)
 *     参数   v(R-I) .. v(R-1)          ← p0 = v(R-I)
 *
 *   R+1 之后：
 *     局部   v0 .. v(R-I)              ← 最后一个局部就是新寄存器
 *     参数   v(R-I+1) .. v(R)          ← p0 = v(R-I+1)
 * ```
 *
 * 所以**原指令里所有 >= R-I 的寄存器引用都要 +1**，否则引用到错误的对象
 * （verifier 报 `register v5 has type X but expected Y`）。
 *
 * ⚠️ 与 smali 文本层的差别：`inject-direct-load.py` 在 smali 里写 `p0`
 * 这种**符号名**，重新汇编时 p 自动跟着 registers_size 走，所以它不用改。
 * 字节层没有符号名，只有数字编号 —— 必须自己重编号。
 *
 * ## 为什么要按 [Format] 分发而不是手写 opcode 表
 *
 * 寄存器字段在各 format 里的位置完全不同（nibble / u8 / u16 / 成对的 4 nibble），
 * 而 opcode → format 的映射是 dex 版本相关的。手写 256 项容易写错，
 * 写错一处的表现是「结构合法、dexlib2 能读，**只有真机 verifier 才炸**」。
 * 所以直接用 dexlib2 的 [Opcodes.getOpcodeByValue] 拿 [Format]。
 *
 * ## 不能碰的字段
 *
 * `35c` / `3rc` / `45cc` / `4rcc` 的「个数」字段（A nibble 或 AA 字节）
 * **不是寄存器号**，是实参个数 —— 不能 +1。只有 G / C..F / CCCC 才是寄存器。
 */
internal object RegisterRenumber {

    /**
     * 把 [insns] 的 `[from, to)` 区里所有 `>= threshold` 的寄存器号 +1（原地改写）。
     *
     * @param threshold `registers_size - ins_size`（参数区起点）
     * @param maxReg    改写前的最大合法寄存器号（`registers_size - 1`）。
     *                  +1 之后合法上限是 `maxReg + 1`。
     * @return null = 成功；否则是错误说明（**不静默跳过**：漏改一处就是真机崩溃）
     */
    fun shift(
        insns: ShortArray,
        from: Int,
        to: Int,
        threshold: Int,
        maxReg: Int,
        ops: Opcodes,
    ): String? {
        var i = from
        while (i < to) {
            val u0 = insns[i].toInt() and 0xFFFF
            val op = u0 and 0xFF
            // ⚠️ payload 要按**整字**查（0x0100 的低 8 位是 0x00 = nop）
            val opcode = DexOpcodes.opcodeAt(ops, u0)
                ?: return "无法识别的字 0x${u0.toString(16)} @$i"
            val fmt = opcode.format
            // ⚠️ payload 伪指令（0.2.6）：它是**指令流里的数据块**（由 31t 的 offset
            //    指向），不是指令边界。寄存器重编号按指令顺序走，所以遇到就**原样跳过**
            //    它的整块长度（不 改任何寄存器号 —— 那不是寄存器）。
            //    之前这里返回「非指令格式」→ 带 switch 的方法 insertBeforeReturn 全失败。
            if (fmt.size < 0) {
                val plen = BranchOffsetRemapper.payloadLength(insns, i, fmt)
                    ?: return "指令 @$i 的 ${opcode.name} 长度算不出来（首字 0x${u0.toString(16)}）"
                if (i + plen > to) return "指令 @$i (${opcode.name}) 长度 $plen 越界"
                i += plen
                continue
            }
            val w = fmt.size / 2
            if (w <= 0 || i + w > to) return "指令 @$i (${opcode.name}) 宽度异常：$w"

            /** 单个寄存器号 +1（若 >= threshold）。越界报错。 */
            var err: String? = null
            fun up(r: Int, where: String): Int {
                if (err != null) return r
                val v = if (r >= threshold) r + 1 else r
                if (v > maxReg + 1) err = "$where 寄存器 v$r ($where) 越界：+1 后 v$v > 上限 ${maxReg + 1}"
                return v
            }

            val u1 = if (w > 1) insns[i + 1].toInt() and 0xFFFF else 0
            val u2 = if (w > 2) insns[i + 2].toInt() and 0xFFFF else 0

            when (fmt) {
                // ── 无寄存器 ──
                Format.Format10x, Format.Format10t, Format.Format20t, Format.Format20bc,
                Format.Format30t,
                -> Unit

                // B|A|op：A=u0[8..11], B=u0[12..15]
                Format.Format12x -> {
                    val a = up((u0 ushr 8) and 0xF, "12x.A")
                    val b = up((u0 ushr 12) and 0xF, "12x.B")
                    insns[i] = (op or (a shl 8) or (b shl 12)).toShort()
                }
                Format.Format11n -> {
                    val a = up((u0 ushr 8) and 0xF, "11n.A")
                    insns[i] = (op or (a shl 8) or (u0 and 0xF000)).toShort()
                }

                // AA|op：AA = u0[8..15]
                Format.Format11x, Format.Format21t, Format.Format21s,
                Format.Format21ih, Format.Format21lh, Format.Format21c,
                Format.Format31i, Format.Format31t, Format.Format31c,
                Format.Format51l,
                -> {
                    val a = up((u0 ushr 8) and 0xFF, "${fmt.name}.AA")
                    insns[i] = (op or (a shl 8)).toShort()
                }

                // 22b：AA|op + CC|BB  —— vAA(8bit) / vBB(8bit)，CC 是字面量
                Format.Format22b -> {
                    val a = up((u0 ushr 8) and 0xFF, "22b.AA")
                    val b = up(u1 and 0xFF, "22b.BB")
                    insns[i] = (op or (a shl 8)).toShort()
                    insns[i + 1] = ((b) or (u1 and 0xFF00)).toShort()
                }

                // B|A|op + 16bit：A/B 都是 nibble（22t/22s/22c/22cs）
                Format.Format22t, Format.Format22s, Format.Format22c, Format.Format22cs -> {
                    val a = up((u0 ushr 8) and 0xF, "${fmt.name}.A")
                    val b = up((u0 ushr 12) and 0xF, "${fmt.name}.B")
                    insns[i] = (op or (a shl 8) or (b shl 12)).toShort()
                }

                // AA|op + BB(16)：vAA + vBB（22x）
                Format.Format22x -> {
                    val a = up((u0 ushr 8) and 0xFF, "22x.AA")
                    val b = up(u1 and 0xFFFF, "22x.BB")
                    insns[i] = (op or (a shl 8)).toShort()
                    insns[i + 1] = b.toShort()
                }

                // AA|op + CC|BB：vAA, vBB(8bit), vCC(8bit)（23x）
                Format.Format23x -> {
                    val a = up((u0 ushr 8) and 0xFF, "23x.AA")
                    val b = up(u1 and 0xFF, "23x.BB")
                    val c = up((u1 ushr 8) and 0xFF, "23x.CC")
                    insns[i] = (op or (a shl 8)).toShort()
                    insns[i + 1] = (b or (c shl 8)).toShort()
                }

                // 32x：AAAA(u1) + BBBB(u2)
                Format.Format32x -> {
                    val a = up(u1 and 0xFFFF, "32x.AAAA")
                    val b = up(u2 and 0xFFFF, "32x.BBBB")
                    insns[i + 1] = a.toShort()
                    insns[i + 2] = b.toShort()
                }

                // 35c 家族：unit0 = A|G|op（A=个数，G=第 5 个寄存器），
                //           unit2 = F|E|D|C（4 个 nibble 寄存器）
                // ⚠️ A 是「实参个数」不是寄存器 —— 不动它。
                Format.Format35c, Format.Format35mi, Format.Format35ms -> {
                    val g = up((u0 ushr 8) and 0xF, "${fmt.name}.G")
                    val c = up(u2 and 0xF, "${fmt.name}.C")
                    val d = up((u2 ushr 4) and 0xF, "${fmt.name}.D")
                    val e = up((u2 ushr 8) and 0xF, "${fmt.name}.E")
                    val f = up((u2 ushr 12) and 0xF, "${fmt.name}.F")
                    insns[i] = (u0 and 0xF000 or (g shl 8) or op).toShort()
                    insns[i + 2] = (c or (d shl 4) or (e shl 8) or (f shl 12)).toShort()
                }

                // 3rc 家族：unit0 = AA|op（AA=个数，不动），unit2 = CCCC（起始寄存器）
                Format.Format3rc, Format.Format3rmi, Format.Format3rms -> {
                    val c = up(u2 and 0xFFFF, "${fmt.name}.CCCC")
                    insns[i + 2] = c.toShort()
                }

                // 45cc：同 35c 的寄存器布局 + unit3 是 proto 索引（不动）
                Format.Format45cc -> {
                    val g = up((u0 ushr 8) and 0xF, "45cc.G")
                    val c = up(u2 and 0xF, "45cc.C")
                    val d = up((u2 ushr 4) and 0xF, "45cc.D")
                    val e = up((u2 ushr 8) and 0xF, "45cc.E")
                    val f = up((u2 ushr 12) and 0xF, "45cc.F")
                    insns[i] = (u0 and 0xF000 or (g shl 8) or op).toShort()
                    insns[i + 2] = (c or (d shl 4) or (e shl 8) or (f shl 12)).toShort()
                }

                // 4rcc：同 3rc，unit2 是起始寄存器，unit3 是 proto
                Format.Format4rcc -> {
                    val c = up(u2 and 0xFFFF, "4rcc.CCCC")
                    insns[i + 2] = c.toShort()
                }

                // payload 已在上面「fmt.size < 0」那段按整块跳过（0.2.6）。
                // 这里只剩 `UnresolvedOdexInstruction`（真正的未知格式）。
                Format.ArrayPayload, Format.PackedSwitchPayload,
                Format.SparseSwitchPayload, Format.UnresolvedOdexInstruction,
                -> return "指令流 @$i 上遇到非指令格式 ${fmt.name}"
            }

            err?.let { return it }
            i += w
        }
        return null
    }
}
