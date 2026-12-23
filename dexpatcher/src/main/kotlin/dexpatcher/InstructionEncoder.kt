package dexpatcher


/**
 * 把一条 smali `invoke` 调用编码成 dex 的 16 位指令字序列。
 *
 * 【为什么需要单独一层】`DexCallInjector` 用 dexlib2 的
 * `ImmutableInstruction35c` / `ImmutableInstruction3rc` 对象，
 * 由 `DexPool` 负责序列化——拿不到原始的字。而增量写入器只吃 `ShortArray`。
 * 两边的「指令语义」必须一致，所以编码规则集中写在这里，并逐条单测。
 *
 * ## 两种编码格式
 *
 * ```
 * 35c（普通形式，最多 5 个寄存器，每个 4 bit，寄存器号 <= v15）
 *   unit0 = op | (G << 12) | (A << 8)     A = 寄存器个数, G = 第 5 个寄存器的高 4 位
 *   unit1 = method_idx（u16）
 *   unit2 = C | (D << 4) | (E << 8) | (F << 12)
 *
 * 3rc（/range 形式，寄存器号 16 bit，要求一段连续区间）
 *   unit0 = op | (AA << 8)                AA = 寄存器个数（最多 255）
 *   unit1 = method_idx（u16）             ← 与 35c **相同**位置
 *   unit2 = BBBB（起始寄存器号，u16）
 * ```
 *
 * 【3rc 的字序别再搞反】`[u0, start_reg, method_idx]` 是**错的** —— 那是
 * 按「寄存器在前、索引在后」的直觉写出来的，本文件第一版就是这么写的。
 * 判据是 dexlib2 的读取实现（`DexBackedInstruction3rc`）：
 * ```
 * getReference()     → readUshort(instructionStart + 2)   字 1
 * getStartRegister() → readUshort(instructionStart + 4)   字 2
 * ```
 * 也就是 dex 格式文档里的 `3rc { 0: op AA | 1: BBBB(method_idx) | 2: CCCC(reg) }`。
 * 写反的后果：产物里 method_idx 变成「起始寄存器」、起始寄存器变成池下标，
 * 结构合法、dexlib2 能读，**只有真机跑才炸**。
 * `Format3rcLayoutTest` 用 dexlib2 的 `getStartRegister()` 权威值钉住了这一点。
 *
 * 顺带：正因为两种形态的 method_idx 都在字 1，回填只需要一个下标 ——
 * 早先 `PoolInjector.InsnPatch.methodIdxWord` 默认 1 是对的，
 * 错的是本文件把 3rc 排成了反的。
 *
 * 【为什么寄存器必须连续才能用 3rc】3rc 只记「起点 + 个数」，
 * 它隐含了 `[start, start+count)` 的连续区间。寄存器不连续时无法表达，
 * 必须报错而不是勉强产出非法 dex。
 */
internal object InstructionEncoder {

    /** smali 的 invoke 类型 → 35c 形态的 opcode。 */
    private fun opcode35c(kind: SmaliCallParser.Kind): Int = when (kind) {
        SmaliCallParser.Kind.VIRTUAL -> 0x6E
        SmaliCallParser.Kind.SUPER -> 0x6F
        SmaliCallParser.Kind.DIRECT -> 0x70
        SmaliCallParser.Kind.STATIC -> 0x71
        SmaliCallParser.Kind.INTERFACE -> 0x72
    }

    /** smali 的 invoke 类型 → 3rc（/range）形态的 opcode。 */
    private fun opcode3rc(kind: SmaliCallParser.Kind): Int = when (kind) {
        SmaliCallParser.Kind.VIRTUAL -> 0x74
        SmaliCallParser.Kind.SUPER -> 0x75
        SmaliCallParser.Kind.DIRECT -> 0x76
        SmaliCallParser.Kind.STATIC -> 0x77
        SmaliCallParser.Kind.INTERFACE -> 0x78
    }

    /** 传给 [encode] 的占位值：先编码、method_idx 稍后由 PoolInjector 回填。 */
    const val PLACEHOLDER = -1

    /** 指令序列里 `method_idx` 所在的字下标（35c 与 3rc 相同）。 */
    const val METHOD_IDX_WORD = 1

    sealed interface Result {
        data class Ok(
            val insns: ShortArray,
            /** 是否用了 /range 形态（用于回报 warning） */
            val usedRange: Boolean,
        ) : Result {
            /**
             * `insns` 里哪个字是 `method_idx`。
             *
             * 35c 与 3rc **都是字 1**（见文件头：3rc 的 [u0, method_idx, start_reg]）。
             * 这个属性存在的意义是「让调用方不必知道字序」，而不是说两种形态不同。
             */
            val methodIdxWord: Int get() = METHOD_IDX_WORD
        }

        data class Failed(val reason: String) : Result
    }

    /**
     * 编码一条调用。
     *
     * @param call 解析好的 smali 调用
     * @param methodIdx 被调用方法在**本 dex** `method_ids` 表里的下标。
     *                  增量写入不能新增池条目，所以这个下标必须由调用方
     *                  事先在本 dex 里查到；查不到就该走全量路径
     * @param registerCount 目标方法的 `registers_size`
     * @param insSize 目标方法的 `ins_size`（参数寄存器个数，实例方法含 this）
     */
    fun encode(
        call: SmaliCallParser.Call,
        methodIdx: Int,
        registerCount: Int,
        insSize: Int,
    ): Result {
        // -1 表示「占位」：调用方（PoolInjector 路径）先编码、后回填 method_idx，
        // 因为新方法的池下标要等池重排完成才算得出来。
        if (methodIdx != PLACEHOLDER && methodIdx !in 0..0xFFFF) {
            return Result.Failed("method_idx 超出 u16：$methodIdx")
        }

        // p/v → 物理寄存器号
        val phys = mutableListOf<Int>()
        for (r in call.registers) {
            val n = resolveRegister(r, registerCount, insSize)
                ?: return Result.Failed(
                    "寄存器 $r 超出范围（registers_size=$registerCount, ins_size=$insSize）：${call.raw}"
                )
            phys += n
        }

        val fits35c = phys.size <= 5 && phys.all { it <= 15 }
        val contiguous = phys.isEmpty() || (phys.max() - phys.min() + 1 == phys.size)

        return if (fits35c) {
            // ⚠️ 35c 的第一个 16 位字：`op | A<<12 | G<<8`。
            // 高字节拆成两半 —— **高 4 位是寄存器个数 A，低 4 位是第 5 个寄存器 G**。
            // 曾写成 `phys.size shl 8`，那会把个数塞进 G 的位置、A 恒为 0，
            // 结果是 `invoke-static {}`（空参数列表）调用一个需要 1 个参数的方法，
            // 运行时报 `expected 0 argument registers, method signature has 1 or more`。
            // 这个 bug 在 dex 结构校验（dex2oat --verify）里查不出来，只有真机运行才炸。
            val u0 = opcode35c(call.kind) or (phys.size shl 12) or (phys.getOrElse(4) { 0 } shl 8)
            val u2 = phys.getOrElse(0) { 0 } or
                (phys.getOrElse(1) { 0 } shl 4) or
                (phys.getOrElse(2) { 0 } shl 8) or
                (phys.getOrElse(3) { 0 } shl 12)
            Result.Ok(
                shortArrayOf(
                    u0.toShort(),
                    (if (methodIdx == PLACEHOLDER) 0 else methodIdx).toShort(),
                    u2.toShort(),
                ),
                usedRange = false,
            )
        } else {
            if (!contiguous) {
                return Result.Failed(
                    "寄存器需要 /range 形态但编号不连续（${phys.joinToString()}）：" +
                        "dex 的 range 指令要求寄存器连续，请调整调用：${call.raw}"
                )
            }
            if (phys.size > 0xFF) {
                return Result.Failed("/range 形态最多 255 个寄存器，实际 ${phys.size}")
            }
            val start = phys.min()
            if (start > 0xFFFF) {
                return Result.Failed("起始寄存器超出 u16：$start")
            }
            val u0 = opcode3rc(call.kind) or (phys.size shl 8)
            Result.Ok(
                // ⚠️ 字序：字 1 是 method_idx，字 2 才是起始寄存器（与 dexlib2 的读取一致）
                shortArrayOf(
                    u0.toShort(),
                    (if (methodIdx == PLACEHOLDER) 0 else methodIdx).toShort(),
                    start.toShort(),
                ),
                usedRange = true,
            )
        }
    }

    /**
     * `p0` / `v1` → 物理寄存器号。
     *
     * ```
     * p_i = registers_size - ins_size + i    （i 必须 < ins_size）
     * v_i = i                                （i 必须 < registers_size）
     * ```
     *
     * 注意 `p` 的基准是 `ins_size`（参数个数 + this），不是 `register_count`。
     * 这两个数在方法有其他局部变量时并不相等。
     */
    fun resolveRegister(text: String, registerCount: Int, insSize: Int): Int? {
        val t = text.trim()
        Regex("""^p(\d+)$""").matchEntire(t)?.let {
            val i = it.groupValues[1].toInt()
            return if (i < insSize) registerCount - insSize + i else null
        }
        Regex("""^v(\d+)$""").matchEntire(t)?.let {
            val i = it.groupValues[1].toInt()
            return if (i < registerCount) i else null
        }
        return null
    }

    /**
     * 一组指令需要的 `outs_size`（本方法调别的方法时最多用掉多少个参数寄存器）。
     *
     * 判据是**扫描 `invoke-*` 的寄存器个数**，取最大值。**判据走 dexlib2 的 `Format`**
     * （不是手写 opcode 范围 —— 见 [width] 的注释：手写表漏了 139 个 opcode）：
     * ```
     * Format35c / 35mi / 35ms / 45cc   ← 个数在 A（unit0 bit12..15）
     * Format3rc / 3rmi / 3rms / 4rcc   ← 个数在 AA（unit0 bit8..15）
     * ```
     *
     * 【为什么不能只看新插入的那几条】`outs_size` 是「本方法整体」的上限。
     * 插了 `invoke-static {p0, p0}` 而原方法 `outs_size=0`，ART 校验器直接拒收
     * （`outs_size too small`）——这是结构错误里少数**能**在装机前被发现的一类，
     * 但不能指望它一定被发现，所以写的时候就算对。
     *
     * 【偏大没关系】`outs_size` 偏大只会多占几个寄存器槽；偏小才会被拒。
     * 所以取 `max(原值, 本序列需求)`。
     *
     * @param ops 该 dex 自己的 `Opcodes`（`DexOpcodes.forBytes(dex)`）——
     *            ⚠️ 不能省略：同一个字在不同 dex 版本是不同指令
     */
    fun requiredOuts(insns: ShortArray, ops: com.android.tools.smali.dexlib2.Opcodes): Int {
        var max = 0
        var i = 0
        while (i < insns.size) {
            val unit = insns[i].toInt() and 0xFFFF
            val opcode = DexOpcodes.opcodeAt(ops, unit)
            if (opcode != null) {
                val fmt = opcode.format
                when (fmt) {
                    com.android.tools.smali.dexlib2.Format.Format35c,
                    com.android.tools.smali.dexlib2.Format.Format35mi,
                    com.android.tools.smali.dexlib2.Format.Format35ms,
                    com.android.tools.smali.dexlib2.Format.Format45cc,
                    -> {
                        val count = (unit ushr 12) and 0xF
                        if (count > max) max = count
                    }
                    com.android.tools.smali.dexlib2.Format.Format3rc,
                    com.android.tools.smali.dexlib2.Format.Format3rmi,
                    com.android.tools.smali.dexlib2.Format.Format3rms,
                    com.android.tools.smali.dexlib2.Format.Format4rcc,
                    -> {
                        val count = (unit ushr 8) and 0xFF
                        if (count > max) max = count
                    }
                    else -> Unit
                }
            }
            // 宽度（含 payload 整块跳过 —— 否则会走位错、吃掉后面的 invoke）
            i += widthAt(insns, i, ops)
        }
        return max
    }

    /**
     * 一条指令占几个 16 位字。
     *
     * ⚠️⚠️ 判据是 dexlib2 的 **`Format.size`**（权威）——**别手写 opcode 表**。
     * 手写表曾漏掉 **139 个 opcode**（`if-*` / `instance-of` / `new-instance` /
     * `aget..sput` / `add-int..` / `goto/16` / `invoke-*-quick` 全被当 1 字）→
     * 解码走位错 → 下一条 invoke 被吃掉 → `outs_size` 算小（ART `outs_size too small`）、
     * `endsOnBoundary` 把半条指令判成「在边界上」。
     * 判据同 [RegisterRenumber] / [BranchOffsetRemapper]（它们早就用 Format 了）。
     *
     * @param ops **该 dex 自己的** `Opcodes`（`DexOpcodes.forBytes(dex)`）。
     *            ⚠️ 不能用 `Opcodes.getDefault()`（api 20）：同一个字在不同版本是不同
     *            指令 —— 0xfc 在 035 是 `iput-object-volatile`(22c→2 字)、
     *            在 039 是 `invoke-custom`(35c→3 字)。
     * @return 1..5；认不出的字返回 1（不抛）
     */
    fun width(unit0: Int, ops: com.android.tools.smali.dexlib2.Opcodes): Int {
        val opcode = DexOpcodes.opcodeAt(ops, unit0 and 0xFFFF) ?: return 1
        val sz = opcode.format.size
        return if (sz <= 0) 1 else sz / 2
    }

    /**
     * `insns[at..]` 这条指令占几个字 —— **能处理 payload 伪指令**（它没有固定宽度）。
     *
     * 为什么需要 `insns`/`at`：payload（`packed-switch` / `sparse-switch` / `array-payload`）
     * 的 `Format.size == -1`，长度要从它的**数据**算（见 [BranchOffsetRemapper.payloadLength]）。
     * `requiredOuts` / `highestRegisterUsed` 都要走完整个指令流（含原方法的指令 ——
     * 实测真实 dex 里 6.9% 的方法含 `31t`），遇到 payload 必须整块跳过。
     *
     * 认不出 → 返回 1（不抛；调用方的循环靠 `i` 前进不会死循环）。
     */
    fun widthAt(
        insns: ShortArray,
        at: Int,
        ops: com.android.tools.smali.dexlib2.Opcodes,
    ): Int {
        val u0 = insns[at].toInt() and 0xFFFF
        val opcode = DexOpcodes.opcodeAt(ops, u0) ?: return 1
        val fmt = opcode.format
        if (fmt.size > 0) return fmt.size / 2
        // payload 伪指令：长度从数据算
        return BranchOffsetRemapper.payloadLength(insns, at, fmt) ?: 1
    }
}
