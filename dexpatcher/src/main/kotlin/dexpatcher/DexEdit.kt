package dexpatcher

import java.security.MessageDigest
import java.util.zip.Adler32

/**
 * **等长改写**（架构文档 §3.3 的 L0 / L1）：只覆盖 `code_item` 的指令区，
 * 不改任何长度、不移动任何字节、不碰 map、不碰 class_data。
 *
 * ## 为什么这条最安全
 *
 * dex 里所有引用都是**绝对偏移**（`code_off`、`debug_info_off`、`string_data_off`…），
 * 只要某个项的长度变了，它后面所有偏移都要重算 —— 那是 L2（段内 memmove）/
 * L3（全段重排）的活。本类只做「新指令长度 <= 原指令长度」的情形：
 *
 * ```
 * 新指令[n]        → 原样覆盖 insns[0..n)
 * 原指令剩余部分   → 用 nop（0x0000）填平（不足用 nop 补齐）
 * insns_size 不变  → 所有偏移不动
 * tries_size == 0  → 有 try 时 try_item 的 start_addr/insn_count 依赖指令布局；
 *                    L0/L1 用 nop 补平保持条数不变，但 try 覆盖的区间语义会变，
 *                    所以这里直接拒绝（交回调用方走全量）
 * debug_info       → 条数不变时 addr 仍合法；但指令被 nop 替换后行号对应的
 *                    语义已变，且如果新指令**条数**不同（靠 nop 补平）debug_info
 *                    的 addr 会错位 → 本类只在条数不变的 L0 保留 debug_info，
 *                    L1（条数变了）也保留（nop 只是填充，后续 addr 不变）
 * ```
 *
 * ## 代价
 *
 * 一次全文件 SHA-1 + Adler32（O(n) 单遍）。30MB dex 约几十毫秒。
 * 没有额外分配、没有段重排 —— 这就是「快」的来源。
 */
object DexEdit {

    sealed interface Result {
        /**
         * 成功。
         *
         * @param level `"L0"`（条数完全相同，等长）或 `"L1"`（新指令更短，用 nop 补平）
         * @param note  人类可读的说明（改了哪些字节）
         */
        data class Ok(
            val dex: ByteArray,
            val level: String,
            val padded: Int,
            val note: String,
        ) : Result {
            /** `dex` 是几十 MB 的数组，别让默认 toString 打出来。 */
            override fun toString(): String =
                "Ok(level=$level, dex=${dex.size}B, padded=$padded)"
        }

        /** 不适用（原因给调用方决定是否走 L2/L3/L4）。不是失败。 */
        data class NotApplicable(val reason: String) : Result
    }

    /** 一条 nop 指令（`0x0000`）。填充用。 */
    private const val NOP = 0x0000

    /**
     * 用 [newInsns] 覆盖目标方法的指令。
     *
     * 判据（任一不满足 → [Result.NotApplicable]）：
     * - 方法存在、有方法体
     * - 无 try/catch（`tries_size == 0`）
     * - `newInsns.size <= 原 insns_size`
     * - 新指令序列在边界上是合法的（最后一条之后不落在指令中间）
     *
     * 注意：本方法**不校验**新指令的语义（比如 invoke 的寄存器是否合法）——
     * 那是 [InstructionEncoder] 的活。这里只保证结构。
     */
    fun replaceInsns(
        dexBytes: ByteArray,
        classType: String,
        methodName: String,
        methodSignature: String,
        newInsns: ShortArray,
    ): Result {
        val src = DexBuffer(dexBytes)
        val header = runCatching { DexPatcher.codeHeader(dexBytes, classType, methodName, methodSignature) }
            .getOrNull() ?: return Result.NotApplicable("找不到方法 $classType->$methodName$methodSignature")
        val codeOff = header.codeOff
        val triesSize = src.u16(codeOff + DexFormat.CI_TRIES_SIZE)
        if (triesSize != 0) {
            return Result.NotApplicable("目标方法带 $triesSize 个 try/catch：等长改写不处理（走全量路径）")
        }
        val oldCount = src.u32AsInt(codeOff + DexFormat.CI_INSNS_SIZE, "insns_size")
        if (newInsns.size > oldCount) {
            return Result.NotApplicable(
                "新指令(${newInsns.size} 字) 比原指令($oldCount 字) 长：需要 L2/L3（会改偏移），本路径不处理"
            )
        }
        if (newInsns.isEmpty()) {
            return Result.NotApplicable("新指令为空：至少需要一条 return 指令（不自动补）")
        }

        // 新指令的末条必须正好结束（不允许把一条指令截成两半）
        run {
            var i = 0
            while (i < newInsns.size) i += InstructionEncoder.width(newInsns[i].toInt() and 0xFF)
            if (i != newInsns.size) {
                return Result.NotApplicable(
                    "新指令序列长度 ${newInsns.size} 不是合法指令边界（解码到 $i 字）"
                )
            }
        }

        // outs_size：新调用可能要更多
        val oldOuts = src.u16(codeOff + DexFormat.CI_OUTS_SIZE)
        val needOuts = InstructionEncoder.requiredOuts(newInsns)
        val outs = maxOf(oldOuts, needOuts)

        val out = dexBytes.copyOf()
        val start = codeOff + DexFormat.CI_INSNS
        for (i in newInsns.indices) {
            val v = newInsns[i].toInt() and 0xFFFF
            out[start + i * 2] = (v and 0xFF).toByte()
            out[start + i * 2 + 1] = ((v ushr 8) and 0xFF).toByte()
        }
        val pad = oldCount - newInsns.size
        for (i in 0 until pad) {
            val off = start + (newInsns.size + i) * 2
            out[off] = (NOP and 0xFF).toByte()
            out[off + 1] = ((NOP ushr 8) and 0xFF).toByte()
        }
        // outs_size 变大就往回写（位置是 u16）
        if (outs != oldOuts) {
            val o = codeOff + DexFormat.CI_OUTS_SIZE
            out[o] = (outs and 0xFF).toByte()
            out[o + 1] = ((outs ushr 8) and 0xFF).toByte()
        }

        // checksum + signature（必须最后做）
        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(out, 0x20, out.size - 0x20)
        System.arraycopy(sha1.digest(), 0, out, 0x0C, 20)
        val adler = Adler32()
        adler.update(out, 0x0C, out.size - 0x0C)
        val sum = adler.value.toInt()
        out[0x08] = (sum and 0xFF).toByte()
        out[0x09] = ((sum ushr 8) and 0xFF).toByte()
        out[0x0A] = ((sum ushr 16) and 0xFF).toByte()
        out[0x0B] = ((sum ushr 24) and 0xFF).toByte()

        val level = if (pad == 0) "L0" else "L1"
        return Result.Ok(
            dex = out,
            level = level,
            padded = pad,
            note = "等长改写（$level）：覆盖 ${newInsns.size} 字，补 $pad 个 nop，" +
                "outs_size $oldOuts → $outs；未移动任何偏移",
        )
    }
}
