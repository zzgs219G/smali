package dexpatcher

import com.android.tools.smali.dexlib2.Opcodes

/**
 * 按 `addrMap` 重算**相对分支偏移**（§1.4，2026-12-23）。
 *
 * ── 为什么必须有这个（§1.4 的实测数据）──
 * `insertBeforeReturn` 是**多点插入**（每个 return-void 前插若干字）——
 * 各插入点之后的平移量**不同**。跨过插入点的 `if-*` / `goto` 的 offset 就挂了：
 *
 *     旧： if-eqz v0, :skip   (offset=+10 字)
 *     插： ...（插入了 3 个字）
 *     新： if-eqz v0, :skip   (offset 仍是 +10 → 现在跳到别的地方了)
 *
 * 这类失效**最危险**：dex 结构合法 → dexlib2 能读 → 只有 ART 运行时行为全变。
 *
 * 实测（样本 dex，31058 方法）：`const-string` 插入点 24349 个，**被分支跨过的
 * 插入点 145224 个**，会因此失效的方法 **3202（≈10%）**。
 *
 * ── 判据（照 dex 格式规范，不是"凭印象"）──
 * | format | 字 | offset 在哪 |
 * |---|---:|---|
 * | 10t (goto) | 1 | 字 0 的高 8 位（有符号，±127） |
 * | 20t (goto/16) | 2 | 字 1（int16） |
 * | 30t (goto/32) | 3 | 字 1+2（int32） |
 * | 21t (if-*) | 2 | 字 1（int16） |
 * | 22t (if-*) | 2 | 字 1（int16） |
 * | 31t (switch / fill-array-data) | 3 | 字 1+2（int32） |
 * | packed-switch-payload | 2+n*2 | 首字 `0x0100 \| n<<16`；字 2 是 first_key；字 3.. 是 n 个 **int32 target** |
 * | sparse-switch-payload | 2+2n*2 | 首字 `0x0200 \| n<<16`；字 2..n+1 是 key；字 n+2.. 是 n 个 **int32 target** |
 * | array-payload | 4+… | 首字 `0x0300 \| width<<16`；字 2 是 size；之后是数据（**没有偏移**） |
 *
 * ⚠️ **不许自己硬编码 opcode 表** —— 用 dexlib2 的 `Opcodes.getOpcodeByValue(op)`
 * 拿 `Format`（`RegisterRenumber` / `TryBlockRemapper` 都是这种写法；
 * 手写 256 项容易写错，错一处的表现是「只有真机才炸」）。
 *
 * ⚠️ **offset 的单位是「字（code unit）」，不是「指令条数」** —— 一阶常见错。
 *
 * ⚠️ **目标不落在指令边界 → 必须报错（不许静默回退）** —— 那是
 * 「结构错了但 dex 能读」的源头。
 *
 * ── payload 伪指令（0.2.6 新）──
 * payload **不是指令**（它不在指令流里按指令边界走），而是由 `31t` 的 offset
 * 指向的一块数据。所以：
 * 1. **解码时**遇到 payload 不能报错 —— 按 payload 格式算出它的长度**跳过**；
 * 2. **payload 里的 target 也是偏移**（相对 `31t` 那条指令，不是相对 payload！）
 *    → 插入指令之后它们**同样要重算**（不重算 = switch 跳到错的分支）；
 * 3. `31t` 自身的 offset 指向 payload → payload 的位置也要从 addrMap 里查。
 *
 * 实测（真实样本 31058 个方法）：**2158 个（6.9%）含 31t**（2791 条）。
 * 0.2.5 之前这 6.9% 的方法一律 `Failed` → 只能走 L3（全段重排，慢几十倍）。
 */
internal object BranchOffsetRemapper {

    /**
     * 就地改写 [built] 里所有分支指令的 offset。
     *
     * @param built 新指令流（16 位字数组，将被**就地修改**）
     * @param addrMap 旧指令序号 → 新指令序号（只在**指令边界**有值；
     *                数组长度 oldInsns.size + 1，末尾那个是「末尾之后」端点）
     * @param ops 该 dex 的 Opcodes
     * @return null = 全部重算成功；非 null = 出错的描述（调用方应 `Failed`）
     */
    fun remap(built: ShortArray, addrMap: IntArray, ops: Opcodes): String? {
        // 反查表：新位置 → 旧位置。**只有原指令**在 addrMap 里；
        // 头插的 prefix 不在（它们不来自旧指令）→ 查不到就跳过。
        val inv = HashMap<Int, Int>(addrMap.size * 2)
        for (old in addrMap.indices) {
            val n = addrMap[old]
            if (n >= 0) inv[n] = old
        }

        // 第一遍：走指令流，收集 31t（switch / fill-array-data）指向的 payload 位置
        // —— payload 里也有偏移，要在第二遍里一起改
        val switches = ArrayList<SwitchRef>()

        var p = 0
        while (p < built.size) {
            val u0 = built[p].toInt() and 0xFFFF
            // ⚠️ payload 要按**整字**查（0x0100 的低 8 位是 0x00 = nop）→ 用 opcodeAt
            val fmt = DexOpcodes.opcodeAt(ops, u0)?.format
            val w = fmt?.size?.div(2) ?: -1
            if (fmt == null) {
                return "指令流 @$p 的字 0x${u0.toString(16)} 不是可识别的 opcode/payload"
            }
            if (w <= 0) {
                // payload 伪指令（format.size = -1）→ 按格式算出长度**跳过**
                // （不再是「解码中断」——0.2.6 起支持）
                val plen = payloadLength(built, p, fmt)
                    ?: return "指令流 @$p 的 ${fmt.name} 长度算不出来（首字 0x${
                        "%04x".format(u0)
                    }）"
                if (p + plen > built.size) {
                    return "指令流 @$p (${fmt.name}) 长度 $plen 越界（只剩 ${built.size - p} 字）"
                }
                p += plen
                continue
            }
            if (p + w > built.size) return "指令流 @$p (${fmt.name}) 宽度越界：$w"

            val oldPos = inv[p]
            if (oldPos != null) {
                // ⚠️ **不能**只在 `oldPos != p` 时才重算 —— 一条分支自己没挪位
                //    （比如它插在插入点**之前**），但它的**目标**在插入点之后
                //    → 目标挪了 → offset 必须变大。
                //
                // ⚠️ 31t 要**先**把旧 offset 读出来（`fixOne` 会**就地改写**它！
                //    先调 fixOne 再读的话，读到的是**新**值 → oldTarget = oldPos + 新值
                //    → 算出个荒唐的 payload 位置（实测 0+8=11，报「不在指令边界」）。
                val oldPayloadTarget: Int = if (fmt == com.android.tools.smali.dexlib2.Format.Format31t) {
                    oldPos + readInt32(built, p + 1)
                } else -1
                val err = fixOne(built, p, oldPos, fmt, addrMap)
                if (err != null) return err
                // 31t 还需把「它指向的 payload 里的 target」一起重算
                if (oldPayloadTarget >= 0) {
                    val newTarget = if (oldPayloadTarget in addrMap.indices) addrMap[oldPayloadTarget] else -1
                    if (newTarget < 0) {
                        return "31t @$oldPos 指向的 payload（旧字 $oldPayloadTarget）不在指令边界" +
                            "（addrMap[$oldPayloadTarget] = ${if (oldPayloadTarget in addrMap.indices) addrMap[oldPayloadTarget] else "越界"}）"
                    }
                    switches += SwitchRef(p, newTarget, u0, oldPos)
                }
            }
            p += w
        }

        // 第二遍：改 payload 里的 target（**相对 31t 那条指令**，不是相对 payload）
        //
        // ⚠️ payload 里的 target 是「相对 31t 那条指令」的 int32 有符号偏移。
        //    插入之后：旧 31t → 新 31t（已知：sw.insnAt），旧目标 → 新目标（要查 addrMap）。
        //    ⚠️ payload 本身**不在 addrMap 里**（它不是指令边界），
        //       但它的每个 target 指向的是**指令边界** → 用 addrMap 查得到。
        for (sw in switches) {
            val err = fixPayloadTargets(built, sw, ops, addrMap, inv[sw.insnAt] ?: -1)
            if (err != null) return err
        }
        return null
    }

    /**
     * 一条 31t 记录。
     *
     * @param insnAt   31t 那条指令在**新**指令流里的位置
     * @param payloadAt 它指向的 payload 在**新**指令流里的位置
     * @param oldInsn  那条 31t 在**旧**指令流里的位置（算旧 target 用）；-1 = 查不到
     */
    private class SwitchRef(val insnAt: Int, val payloadAt: Int, val opcode: Int, val oldInsn: Int)

    /**
     * 改一个 payload 里的所有 target。
     *
     * ⚠️ **payload 里的 target 是相对 `31t` 那条指令的**（不是相对 payload 自己）——
     * 照 dex 格式规范：`packed-switch-payload` 与 `sparse-switch-payload` 的 target
     * 都是「populated switch → 相对 switch 指令的 32 位有符号偏移」。
     * 写成「相对 payload」的话 switch 会跳到错的分支（**dex 合法、dexlib2 能读**）。
     *
     * 换算：`旧目标 = 旧 31t + 旧值` → `新目标 = addrMap[旧目标]` → `新值 = 新目标 − 新 31t`。
     */
    private fun fixPayloadTargets(
        built: ShortArray,
        sw: SwitchRef,
        ops: Opcodes,
        addrMap: IntArray,
        oldInsnAt: Int,
    ): String? {
        val u0 = built[sw.payloadAt].toInt() and 0xFFFF
        // ⚠️ ident 是**整个字**（0x0100 / 0x0200 / 0x0300 —— `Opcodes.getOpcodeByValue` 就是这么认的），
        //    size 在**下一个字**。第一版按「ident 在低 8 位、size 在高 16 位」写，
        //    size 恒为 0 → target 一个都没改（dex 合法、dexlib2 能读、switch 跳错）。
        val ident = u0
        val size = built[sw.payloadAt + 1].toInt() and 0xFFFF
        // payload 各项数值本身不需要重算（它们不是指针），只有 **targets** 是偏移
        return when (ident) {
            // packed-switch-payload：
            //   字 0 = 0x0100、字 1 = size、字 2-3 = first_key(int32)、字 4.. = size 个 target（2 字/项）
            0x0100 -> fixTargets(built, sw, size, sw.payloadAt + 4, "packed-switch-payload", addrMap, oldInsnAt)
            // sparse-switch-payload：
            //   字 0 = 0x0200、字 1 = size、字 2.. = size 个 key（2 字/项）、
            //   之后 size 个 target（2 字/项）
            0x0200 -> fixTargets(built, sw, size, sw.payloadAt + 2 + size * 2, "sparse-switch-payload", addrMap, oldInsnAt)
            // array-payload：`0x0300`、字 1 = width、字 2-3 = size，之后是纯数据 —— **没有偏移**
            0x0300 -> null
            else -> "payload @${sw.payloadAt} 的标识 0x${ident.toString(16)} 无法识别" +
                "（${ops.getOpcodeByValue(u0)?.name ?: "未知"}）"
        }
    }

    private fun fixTargets(
        built: ShortArray,
        sw: SwitchRef,
        size: Int,
        targetsAt: Int,
        what: String,
        addrMap: IntArray,
        oldInsnAt: Int,
    ): String? {
        // ⚠️ 若 31t 自己**不是从旧指令来的**（头插的 prefix 里的 switch —— 现实中不会有），
        //    就没有旧位置 → 无法换算 → 如实报错（不静默猜）。
        if (oldInsnAt < 0) {
            return "$what @${sw.payloadAt} 的 31t 在新流里的位置 ${sw.insnAt} 查不到旧位置" +
                "（不在 addrMap 里）—— 无法重算 target"
        }
        for (i in 0 until size) {
            val at = targetsAt + i * 2
            if (at + 1 >= built.size) return "$what 的第 $i 项越界（@$at）"
            val oldVal = readInt32(built, at)
            val oldTarget = oldInsnAt + oldVal
            if (oldTarget !in addrMap.indices) {
                return "$what 第 $i 项的 target $oldTarget（旧值 $oldVal）不在 addrMap 范围" +
                    "（0..${addrMap.size - 1}）"
            }
            val newTarget = addrMap[oldTarget]
            if (newTarget < 0) {
                return "$what 第 $i 项的 target $oldTarget 不在指令边界（addrMap[$oldTarget] = -1）"
            }
            writeInt32(built, at, newTarget - sw.insnAt)
        }
        return null
    }

    /**
     * **payload 伪指令的长度**（单位：字）。
     *
     * 照 dex 格式规范（逐条与 dexlib2 的 `DexBacked*Payload.getCodeUnits()` 对过）：
     * ```
     * packed-switch-payload:  字 0 = ident(0x0100)、字 1 = size、字 2-3 = first_key(int32)、
     *                         字 4.. = size 个 target（每项 int32 = 2 字）
     *                         → 长度 = 4 + size*2
     * sparse-switch-payload:  字 0 = ident(0x0200)、字 1 = size、字 2.. = size 个 key（2 字/项）、
     *                         之后 size 个 target（2 字/项）
     *                         → 长度 = 2 + size*4
     * array-payload:          字 0 = ident(0x0300)、字 1 = element_width、字 2-3 = size(int32)、
     *                         之后是数据
     *                         → 长度 = 4 + ceil(size*width / 2)
     * ```
     *
     * ⚠️⚠️ **`ident` 是「整个字」（0x0100 / 0x0200 / 0x0300），size 在**下一个字**（字 1）**——
     * 不是「ident 在低 8 位、size 在高 16 位」。
     * 第一版就是照「`ident | size<<16`」写的（那份注释是错的），结果 `payloadLength`
     * 算出的 size 是 0 → 长度只有 4 → 解码又错位、`target` 一个都读不到。
     * 判据是 dexlib2 的 `getCodeUnits()`：`4 + elementCount*2` / `2 + elementCount*4`。
     */
    fun payloadLength(insns: ShortArray, at: Int, fmt: com.android.tools.smali.dexlib2.Format): Int? {
        if (at + 1 >= insns.size) return null
        // ⚠️ size 在**字 1**（不是字 0 的高 16 位）
        val size = insns[at + 1].toInt() and 0xFFFF
        return when (fmt) {
            com.android.tools.smali.dexlib2.Format.PackedSwitchPayload -> 4 + size * 2
            com.android.tools.smali.dexlib2.Format.SparseSwitchPayload -> 2 + size * 4
            com.android.tools.smali.dexlib2.Format.ArrayPayload -> {
                // ⚠️ array-payload 的**字 1 是 element_width**（不是 size）：
                //    字 0 = ident(0x0300)、字 1 = width、字 2-3 = size（int32）
                if (at + 3 >= insns.size) return null
                val width = size                       // 字 1 = element_width
                val count = (insns[at + 2].toInt() and 0xFFFF) or
                    ((insns[at + 3].toInt() and 0x7FFF) shl 16)   // 字 2-3 = size（int32，非负）
                if (width <= 0) return null
                4 + (width.toLong() * count + 1).toInt() / 2
            }
            else -> null
        }
    }

    private fun readInt32(built: ShortArray, at: Int): Int =
        (built[at].toInt() and 0xFFFF) or ((built[at + 1].toInt() and 0xFFFF) shl 16)

    private fun writeInt32(built: ShortArray, at: Int, v: Int) {
        built[at] = (v and 0xFFFF).toShort()
        built[at + 1] = ((v ushr 16) and 0xFFFF).toShort()
    }

    /** 重算一条分支的 offset。返回 null = 成功（或本来就不是分支）。 */
    private fun fixOne(
        built: ShortArray,
        p: Int,
        oldPos: Int,
        fmt: com.android.tools.smali.dexlib2.Format,
        addrMap: IntArray,
    ): String? {
        // 读旧 offset（还在 built 里，因为原指令是原样拷贝过来的 —— 还没改过）
        val oldOffset: Int = when (fmt) {
            // ⚠️⚠️ **必须给移位加括号**。`(x and 0xFF00) shr 8 .let { … }` 在 Kotlin 里
            // 解析成 `x shr (8.let { … })` —— 中缀 `shr` 与 `.let` 同优先级、左结合，
            // `.let` 作用在**字面量 8** 上（8 < 128 → 返回 8）→ 符号扩展**永不执行**
            // → `0xFE`（真值 −2）被读成 **254**。
            // 实测真实 dex（31058 方法）：9574 条负 10t 里 **1619 条**错读后恰好落在
            // 另一条指令边界 → 静默改指错目标；6348 条越界报错；1607 条落非边界报错。
            // 简化写法 `built[p].toInt() shr 8` 也对（`Short.toInt()` 已带符号，算术右移）。
            com.android.tools.smali.dexlib2.Format.Format10t ->
                ((built[p].toInt() and 0xFF00) shr 8)
                    .let { if (it >= 128) it - 256 else it }
            com.android.tools.smali.dexlib2.Format.Format20t,
            com.android.tools.smali.dexlib2.Format.Format21t,
            com.android.tools.smali.dexlib2.Format.Format22t ->
                built[p + 1].toInt()                     // int16（Kotlin 的 Short 已带符号）
            com.android.tools.smali.dexlib2.Format.Format30t,
            com.android.tools.smali.dexlib2.Format.Format31t ->
                (built[p + 1].toInt() and 0xFFFF) or ((built[p + 2].toInt() and 0xFFFF) shl 16)
            else -> return null                          // 不是分支，跳过
        }

        // 旧目标（**字**为单位，不是指令条数）
        val oldTarget = oldPos + oldOffset
        if (oldTarget !in addrMap.indices) {
            return "分支 @$oldPos（${fmt.name}）的目标 $oldTarget 不在 addrMap 范围" +
                "（0..${addrMap.size - 1}）内"
        }
        val newTarget = addrMap[oldTarget]
        if (newTarget < 0) {
            // ⚠️ 目标**不在指令边界**（addrMap 只有边界位置有值）→ 必须报错，
            //    不许静默回退（那正是「结构错了但 dex 能读」的源头）。
            return "分支 @$oldPos（${fmt.name}）的目标 $oldTarget " +
                "不在指令边界（addrMap[$oldTarget] = -1）—— 不能重算 offset"
        }
        val newOffset = newTarget - p

        // 写回（并检查宽度）
        when (fmt) {
            com.android.tools.smali.dexlib2.Format.Format10t -> {
                if (newOffset !in -128..127) {
                    return "分支 @$p 的新 offset $newOffset 超出 10t 的 8 位范围"
                }
                built[p] = ((built[p].toInt() and 0x00FF) or ((newOffset and 0xFF) shl 8)).toShort()
            }
            com.android.tools.smali.dexlib2.Format.Format20t,
            com.android.tools.smali.dexlib2.Format.Format21t,
            com.android.tools.smali.dexlib2.Format.Format22t -> {
                if (newOffset !in -32768..32767) {
                    return "分支 @$p 的新 offset $newOffset 超出 int16 范围"
                }
                built[p + 1] = newOffset.toShort()
            }
            com.android.tools.smali.dexlib2.Format.Format30t,
            com.android.tools.smali.dexlib2.Format.Format31t -> {
                built[p + 1] = (newOffset and 0xFFFF).toShort()
                built[p + 2] = ((newOffset ushr 16) and 0xFFFF).toShort()
            }
            else -> return null
        }
        return null
    }
}
