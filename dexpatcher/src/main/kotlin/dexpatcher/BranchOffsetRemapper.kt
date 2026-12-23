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
 *
 * ⚠️ **不许自己硬编码 opcode 表** —— 用 dexlib2 的 `Opcodes.getOpcodeByValue(op)`
 * 拿 `Format`（`RegisterRenumber` / `TryBlockRemapper` 都是这种写法；
 * 手写 256 项容易写错，错一处的表现是「只有真机才炸」）。
 *
 * ⚠️ **offset 的单位是「字（code unit）」，不是「指令条数」** —— 一阶常见错。
 *
 * ⚠️ **目标不落在指令边界 → 必须报错（不许静默回退）** —— 那是
 * 「结构错了但 dex 能读」的源头。payload 伪指令不在指令边界上（它们由
 * `fill-array-data` / `switch` 的 offset 指向），本实现遇到就如实 Failed。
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

        var p = 0
        while (p < built.size) {
            val u0 = built[p].toInt() and 0xFFFF
            val op = u0 and 0xFF
            val fmt = ops.getOpcodeByValue(op)?.format
            val w = fmt?.size?.div(2) ?: -1
            if (fmt == null || w <= 0) {
                // payload 伪指令（format.size = -1）等：不是指令边界 → 如实报错。
                // ⚠️ 不去「猜」它多大 —— 猜错的表现就是整条指令流错位。
                return "指令流 @$p 的 opcode 0x${op.toString(16)} 无法按指令边界解码" +
                    "（${fmt?.name ?: "未知"}）—— switch/fill-array-data 的 payload 未支持"
            }
            if (p + w > built.size) return "指令流 @$p (${fmt.name}) 宽度越界：$w"

            val oldPos = inv[p]
            if (oldPos != null) {
                // ⚠️ **不能**只在 `oldPos != p` 时才重算 —— 一条分支自己没挪位
                //    （比如它插在插入点**之前**），但它的**目标**在插入点之后
                //    → 目标挪了 → offset 必须变大。
                val err = fixOne(built, p, oldPos, fmt, addrMap)
                if (err != null) return err
            }
            p += w
        }
        return null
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
            com.android.tools.smali.dexlib2.Format.Format10t ->
                (built[p].toInt() and 0xFF00) shr 8      // 有符号 8 位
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
