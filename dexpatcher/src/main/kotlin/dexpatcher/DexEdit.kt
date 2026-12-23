package dexpatcher

/**
 * **分级写入的统一入口**（架构文档 §3.3 的 L0 / L1 / L2 落地）。
 *
 * ```
 * DexEdit.apply(dex, edits, policy)
 *   ├─ L0  等长改写      —— 条数完全相同，原地覆盖指令字；不碰任何偏移
 *   ├─ L1  变短改写      —— 更短，末尾 nop 补平；不碰任何偏移
 *   ├─ L2  段内 memmove  —— 变长，`code_item` 段内后移 + 全量绝对偏移补丁
 *   └─ L3  PoolInjector  —— 池注入 + 全段重排（**不在本文件**，由 FastInjector 兜底）
 * ```
 *
 * ## 各级的判据（照 §3.3）
 *
 * | 级 | 什么时候能用 | 动哪些字节 |
 * |---|---|---|
 * | L0 | `newInsns.size == 原 insns_size`，`tries_size == 0` | 只有指令字 + 校验和 |
 * | L1 | `newInsns.size < 原 insns_size`，`tries_size == 0` | 同上（末尾补 nop） |
 * | L2 | 更长 或 带 try；**且**目标方法在 `code_item` 段内、无 `debug_info`（或可平移） | `code_item` 段后移 + 全部绝对偏移 |
 *
 * ⚠️ **失败不静默降级**：返回 [Result.Failed] 时 [Result.Failed.tried] 逐级
 * 说明「为什么这一级不行」，调用方（`FastInjector`）再把失败原因拼进 L3 的 note。
 * 拿不到原因就没法解释「为什么这次慢」。
 *
 * ⚠️ 三级共有的前提：**不动池**。所以指令里用到的 `method_idx` / `string_idx`
 * 必须是「池里已有的下标」（见 [DexPoolLookup]）。查不到 → 不是 L2 的活，
 * 直接 `Failed` 让调用方回落 L3。
 */
object DexEdit {

    /**
     * **一条编辑意图**（和实现级别无关）—— 架构文档 §3.3 设计稿的形态。
     *
     * ⚠️ 三条操作**语义各不相同**，别混：
     * - [PrependInsns]：在方法**开头插**一段指令（原指令保留在后面）
     * - [ReplaceInsns]：把方法指令**整段换成**给的那段（不满用 nop 补 / 可更长）
     * - [ReplaceMethodBody]：清空原指令**只留**给的那段（replaceBody，L3 语义）
     */
    sealed interface Edit {
        /** 目标方法。 */
        data class Target(val classType: String, val methodName: String, val methodSignature: String)

        /** 往方法开头插 [insns]（原指令接在后面）。 */
        data class PrependInsns(val target: Target, val insns: ShortArray) : Edit

        /** 把方法指令整段换成 [insns]（等长/更短走 L0/L1，更长走 L2）。 */
        data class ReplaceInsns(val target: Target, val insns: ShortArray) : Edit

        /** 清空原方法体，只留 [insns]（= `FastInjector.Spec.replaceBody`）。 */
        data class ReplaceMethodBody(val target: Target, val insns: ShortArray) : Edit
    }

    /**
     * **允许降到哪一级**（§3.3 的 `policy`）。
     *
     * ⚠️ **不许静默降级**：`MaxIncremental` 时 L0/L1/L2 做不到就**直接失败**
     * （而不是偷偷走 L3 的全段重排 —— 那样调用方以为很快，实际慢了几十倍）。
     */
    enum class Policy(val deepest: String) {
        /** 只允许 L0/L1（**零偏移变化**）。要插指令就失败。 */
        EqualLengthOnly("L1"),
        /** 只允许 L0–L2（**不动池**）。要引用的方法不在池里就失败。 */
        MaxIncremental("L2"),
    }

    /** [Edit] 里用的「级别」。 */
    enum class Level { L0, L1, L2 }

    /** 一次 [apply] 的结论（§3.3 的 `Result`）。 */
    sealed interface Applied {
        /**
         * 成功。
         *
         * @param level 用了哪一级（`L0` / `L1` / `L2`）
         * @param note  人类可读说明
         */
        class Ok(val dex: ByteArray, val level: Level, val note: String) : Applied {
            override fun toString(): String = "Ok(level=$level, dex=${dex.size}B)"
        }

        /**
         * 做不到。**不许静默降级** —— [tried] 逐条说明「为什么这一级 / 这一条不行」。
         *
         * @param reason 一句话总结
         * @param tried  逐条原因（`级别 → 原因`）。给 UI/日志用
         */
        class Failed(val reason: String, val tried: List<Pair<String, String>>) : Applied {
            override fun toString(): String = "Failed($reason, tried=${tried.map { it.first }})"
        }
    }

    /**
     * **事务式**：一组 [edits] 一次写盘。
     *
     * ## 为什么是「事务」
     *
     * §3.3 的设计是：**要么整批成功，要么一个字节都不动**。
     * 这里逐条按顺序应用（每条都产出新 dex 给下一条用），任何一条失败
     * → 丢掉**中间产物**、返回 [Applied.Failed]（调用方的原始 dex 没被改）。
     *
     * ## 定级
     *
     * 每条 [Edit] 自己看情况走 L0/L1/L2：
     * ```
     * PrependInsns        → 只能 L2（插指令必变长）
     * ReplaceInsns        → 等长 L0 / 更短 L1 / 更长 L2
     * ReplaceMethodBody   → 只能 L2（清空重写 = 变长/变短都可能）
     * ```
     * 整批的 `level` = 各条里**最深**的那一级。
     *
     * @param policy 允许降到哪一级（[Policy.EqualLengthOnly] / [Policy.MaxIncremental]）
     */
    fun apply(
        dexBytes: ByteArray,
        edits: List<Edit>,
        policy: Policy = Policy.MaxIncremental,
    ): Applied {
        if (edits.isEmpty()) return Applied.Failed("edits 为空（没有要做的）", emptyList())
        var current = dexBytes
        var deepest = Level.L0
        val notes = ArrayList<String>(edits.size)
        for ((i, e) in edits.withIndex()) {
            val r = when (e) {
                is Edit.PrependInsns -> prependInsns(
                    current, e.target.classType, e.target.methodName, e.target.methodSignature, e.insns,
                )
                is Edit.ReplaceInsns -> replaceInsns(
                    current, e.target.classType, e.target.methodName, e.target.methodSignature, e.insns,
                )
                is Edit.ReplaceMethodBody -> prependInsns(
                    current, e.target.classType, e.target.methodName, e.target.methodSignature, e.insns,
                    replaceBody = true,
                )
            }
            when (r) {
                is Result.NotApplicable -> {
                    // ⚠️ **事务**：整批失败 → 原 dex 一个字节不动
                    return Applied.Failed(
                        reason = "第 ${i + 1} 条 edit 做不到：${r.reason}",
                        tried = listOf(
                            "edit#${i + 1}(${editKind(e)})" to r.reason,
                            policy.name to "policy 只允许到 ${policy.deepest}（不静默走 L3）",
                        ),
                    )
                }
                is Result.Ok -> {
                    val lv = when (r.level) {
                        "L0" -> Level.L0
                        "L1" -> Level.L1
                        else -> Level.L2
                    }
                    if (policy == Policy.EqualLengthOnly && lv != Level.L0 && lv != Level.L1) {
                        return Applied.Failed(
                            reason = "第 ${i + 1} 条 edit 需要 ${r.level}，但 policy=EqualLengthOnly（只允许 L0/L1）",
                            tried = listOf(
                                "edit#${i + 1}(${editKind(e)})" to r.note,
                                policy.name to "只允许 L0/L1（零偏移变化）；要插指令请用 MaxIncremental",
                            ),
                        )
                    }
                    if (lv.ordinal > deepest.ordinal) deepest = lv
                    current = r.dex
                    notes += "edit#${i + 1} ${r.level}：${r.note}"
                }
            }
        }
        return Applied.Ok(
            dex = current,
            level = deepest,
            note = "${edits.size} 条 edits 全部成功（最深 $deepest）｜ " + notes.joinToString(" ｜ "),
        )
    }

    private fun editKind(e: Edit): String = when (e) {
        is Edit.PrependInsns -> "PrependInsns"
        is Edit.ReplaceInsns -> "ReplaceInsns"
        is Edit.ReplaceMethodBody -> "ReplaceMethodBody"
    }

    /** 一次分级尝试的结果（[replaceInsns] 的老 API 见文件下半部分，保持不变）。 */
    sealed interface Result {
        /**
         * 成功。
         *
         * @param level `"L0"`（条数完全相同，等长）/ `"L1"`（新指令更短，用 nop 补平）
         *              / `"L2"`（段内 memmove）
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

        /** 不适用（原因给调用方决定是否走 L3）。不是坏结果。 */
        data class NotApplicable(val reason: String) : Result
    }

    /** 一条 nop 指令（`0x0000`）。填充用。 */
    private const val NOP = 0x0000

    /**
     * 用 [newInsns] 覆盖目标方法的指令 —— **L0 / L1**（等长或更短，零偏移变化）。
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
        val ops = DexOpcodes.forBytes(dexBytes)
        val header = DexPatcher.codeHeader(dexBytes, classType, methodName, methodSignature)
            ?: return Result.NotApplicable("找不到方法 $classType->$methodName$methodSignature")
        val codeOff = header.codeOff
        val triesSize = src.u16(codeOff + DexFormat.CI_TRIES_SIZE)
        if (triesSize != 0) {
            return Result.NotApplicable("目标方法带 $triesSize 个 try/catch：等长改写不处理（走全量路径）")
        }
        val oldCount = src.u32AsInt(codeOff + DexFormat.CI_INSNS_SIZE, "insns_size")
        if (newInsns.size > oldCount) {
            return Result.NotApplicable(
                "新指令(${newInsns.size} 字) 比原指令($oldCount 字) 长：需要 L2（会改偏移），本路径不处理"
            )
        }
        if (newInsns.isEmpty()) {
            return Result.NotApplicable("新指令为空：至少需要一条 return 指令（不自动补）")
        }
        if (!endsOnBoundary(newInsns, ops)) {
            var i = 0
            while (i < newInsns.size) i += InstructionEncoder.widthAt(newInsns, i, ops)
            return Result.NotApplicable("新指令序列长度 ${newInsns.size} 不是合法指令边界（解码到 $i 字）")
        }

        // outs_size：新调用可能要更多
        val oldOuts = src.u16(codeOff + DexFormat.CI_OUTS_SIZE)
        val needOuts = InstructionEncoder.requiredOuts(newInsns, ops)
        val outs = maxOf(oldOuts, needOuts)

        val out = dexBytes.copyOf()
        writeInsns(out, codeOff + DexFormat.CI_INSNS, newInsns, fill = oldCount, fillValue = NOP)
        if (outs != oldOuts) writeU16(out, codeOff + DexFormat.CI_OUTS_SIZE, outs)
        DexShift.fixChecksums(out)

        // ⚠️ **L0/L1 也要过结构自检**（0.2.10 补）：
        //    这条路径「不移动任何偏移」看起来最安全，但它改的是 `insns` 与 `outs_size`
        //    —— 改坏了同样是「dexlib2 能读、只有 ART 拒收」（例如 `outs_size` 写小了）。
        //    此前只有 L2 那条路（`prependInsns`）调了 `DexVerify`，L0/L1 漏了。
        val v = DexVerify.check(out)
        if (!v.clean) {
            return Result.NotApplicable(
                "L0/L1 产物结构自检失败（已放弃，不交出坏 dex）：${v.problems.take(3)}"
            )
        }

        val pad = oldCount - newInsns.size
        val level = if (pad == 0) "L0" else "L1"
        return Result.Ok(
            dex = out,
            level = level,
            padded = pad,
            note = "等长改写（$level）：覆盖 ${newInsns.size} 字，补 $pad 个 nop，" +
                "outs_size $oldOuts → $outs；未移动任何偏移",
        )
    }

    /**
     * **L2：段内 memmove** —— 新指令**比原来的长**时用。
     *
     * 做法（照架构文档 §3.3 的 L2）：
     * 1. 用原有 `code_item` 的头 + 新指令拼出新的 `code_item`
     * 2. 在 `code_item` 段内把它**替换**进去（[DexShift.replaceItem] 会把后面整体后移，
     *    并改写**所有**绝对偏移：`code_off` / `debug_info_off` / `string_data_off` /
     *    `annotations_*` / `map_list` / header 的段偏移）
     * 3. `map_list` 的 `code_item` 计数不变（不增项）→ 不需要改
     *
     * 前置条件（任一不满足 → [Result.NotApplicable]，由调用方回落 L3）：
     * - `newInsns.size > 原 insns_size`（否则该走 L0/L1）
     * - `tries_size == 0` —— 有 try 时 `try_item` 的 `start_addr` / `insn_count` 与
     *   handler 的 `addr` 是按指令序号记的，插了前缀就得**全部**平移
     *   （`TryBlockRemapper` 能算，但 L2 先不做：**保守比错好**）
     * - **`debug_info_off == 0`，或该 `debug_info_item` 只被这一个方法引用**
     *   —— debug_info 的 addr 是**指令序号**：插了 N 条前缀，它的状态机要整体 +N。
     *   若**共用**（实测真实 dex 里同一份被 7571 个方法引用），改它会让别的方法行号全错 →
     *   只有「独占」时才能改（`DebugInfoRemapper.remap(delta=N)`）
     * - 平移量 Δ 不会让任何 `class_data` 的 `code_off` 的 uleb128 长度变化
     *   （变长就要重编码 class_data → 那是 L3 的活；[DexShift] 会如实报出来）
     */
    fun prependInsns(
        dexBytes: ByteArray,
        classType: String,
        methodName: String,
        methodSignature: String,
        newInsns: ShortArray,
        /**
         * 是否清空原指令只留 [newInsns]（`FastInjector.Spec.replaceBody`）。
         *
         * ⚠️ 走 L2 时**丢 tries 与 debug_info**（同 L3 的语义）：原指令没了，
         * 它们的 addr 指向的指令已不存在。
         */
        replaceBody: Boolean = false,
        /**
         * `newInsns` 里哪些字是 `method_idx`，及其「要填的值」。
         *
         * L2 不动池，所以要写的下标**必须已经在池里**（调用方用
         * [DexPoolLookup.methodIdx] 查好）。这里只负责写进去。
         */
        methodIdxWords: List<Int> = emptyList(),
        methodIdxs: List<Int> = emptyList(),
        /** 同上：`newInsns` 里哪些字是 `string_idx`，及要填的下标。 */
        stringIdxWords: List<Int> = emptyList(),
        stringIdxs: List<Int> = emptyList(),
    ): Result {
        if (newInsns.isEmpty()) return Result.NotApplicable("新指令为空")
        val ops0 = DexOpcodes.forBytes(dexBytes)
        if (!endsOnBoundary(newInsns, ops0)) {
            return Result.NotApplicable("新指令序列长度 ${newInsns.size} 不是合法指令边界")
        }
        val src = DexBuffer(dexBytes)
        val header = DexPatcher.codeHeader(dexBytes, classType, methodName, methodSignature)
            ?: return Result.NotApplicable("找不到方法 $classType->$methodName$methodSignature")
        val co = header.codeOff
        val triesSize = src.u16(co + DexFormat.CI_TRIES_SIZE)
        val oldCount = src.u32AsInt(co + DexFormat.CI_INSNS_SIZE, "insns_size")
        val oldDbgOff = src.u32AsInt(co + DexFormat.CI_DEBUG_INFO_OFF, "debug_info_off")

        if (triesSize != 0 && !replaceBody) {
            // ⚠️ 0.2.5：**带 try 现在支持了**（原先直接 NotApplicable）。
            //    做法见下面「try 的平移」一段：`TryBlockRemapper.remap` 本来就收
            //    一个 `addrMap` 参数，头插是**单一 delta**（所有旧序号 +prefix.size）
            //    → 传 `{ old -> old + prefix.size }` 即可。
            //    这条很关键：真实 dex 的**第①层注入点** `xiApplication.onCreate`
            //    带 8 个 try → 之前那种方法只能走 L3（529ms 而不是 83ms）。

        }
        if (!replaceBody && newInsns.isEmpty()) {
            return Result.NotApplicable("没有要插的指令")
        }
        // ⚠️ 这里**不能**拿 `newInsns.size <= oldCount` 当判据。
        //    `prependInsns` 是「前置」语义（prefix + 原指令），插完之后 code_item
        //    必然更长 → Δ 恒 > 0。往一个 50 字的方法前面插 3 字，前缀当然比 50 短，
        //    但它照样是 L2 的活。
        //    （`newInsns.size <= oldCount` 是 [replaceInsns] 的 L0/L1 判据 ——
        //      那是「整段替换」语义，两者不是一回事。第一版写错了，导致
        //      真实 dex 上「1 字的方法插 3 字前缀」被误判成「该走 L0/L1」。）

        // ── 拼出新的 code_item ──
        val prefix = newInsns.copyOf()
        for (i in methodIdxWords.indices) {
            val w = methodIdxWords[i]
            val v = methodIdxs.getOrNull(i)
                ?: return Result.NotApplicable("methodIdxWords[$i]=$w 没有对应的 methodIdx")
            if (w !in prefix.indices) return Result.NotApplicable("methodIdxWords[$i]=$w 越界")
            prefix[w] = v.toShort()
        }
        for (i in stringIdxWords.indices) {
            val w = stringIdxWords[i]
            val v = stringIdxs.getOrNull(i)
                ?: return Result.NotApplicable("stringIdxWords[$i]=$w 没有对应的 stringIdx")
            if (w !in prefix.indices) return Result.NotApplicable("stringIdxWords[$i]=$w 越界")
            prefix[w] = v.toShort()
        }

        // ── 第一步：debug_info（若有，且**独占**）──
        //
        // debug_info 里的 addr 是**指令序号**：前面插了 prefix.size 个字，
        // 它的状态机就得整体 +prefix.size（`DebugInfoRemapper` 已实现：在最前面
        // 加一条 `DBG_ADVANCE_PC(delta)`）。
        //
        // ⚠️ 只能改**独占**的（refcount == 1）。真实 dex 里 debug_info 高度共用
        // （实测同一份被 7571 个方法引用）—— 改了它，别的方法行号全错。
        // 共用时**保留指针、不平移**（与 `PoolInjector` 同语义：那个方法自己的
        // 行号会偏 prefix.size 行，但别的方法不受影响）。
        var work = dexBytes
        var dbgOffAfter = -1
        var dbgNote: String
        if (oldDbgOff == 0 || replaceBody) {
            dbgNote = if (replaceBody) "replaceBody → 丢 debug_info" else "原方法无 debug_info"
        } else {
            val refs = countDebugInfoRefs(dexBytes, oldDbgOff)
            if (refs == 1) {
                val newDbg = runCatching {
                    DebugInfoRemapper.remap(
                        dexBytes, oldDbgOff, identityMaps(dexBytes),
                        addressDelta = prefix.size,
                    )
                }.getOrNull()
                if (newDbg == null) {
                    return Result.NotApplicable("debug_info@$oldDbgOff 重写失败（走 L3）")
                }
                val dbgLen = DexWalk.itemLength(dexBytes, DexFormat.TYPE_DEBUG_INFO_ITEM, oldDbgOff)
                when (val r = DexShift.replaceItem(work, oldDbgOff, dbgLen, newDbg, align = 1)) {
                    is DexShift.Outcome.Failed ->
                        return Result.NotApplicable("debug_info 平移做不了（${r.reason}），走 L3")
                    is DexShift.Outcome.Ok -> {
                        work = r.dex
                        // ⚠️ debug_info 是 **1 字节对齐**的段：新项多了几个字节之后，
                        //    段内**后面**的 item 和段外后面的 4 字节对齐段（code_item / …）
                        //    全都错位了。而 1 字节对齐的段里**不许塞填充**（ART 按
                        //    「起点 + 项数」紧密遍历）→ 只能在**段尾**补零把总量凑成 4 的倍数。
                        val g = (4 - r.delta % 4) % 4
                        if (g > 0) {
                            val secEnd = debugInfoSectionEnd(work)
                            when (val gap = DexShift.insertGap(work, secEnd, g)) {
                                is DexShift.Outcome.Failed ->
                                    return Result.NotApplicable("debug_info 对齐补偿做不了（${gap.reason}）")
                                is DexShift.Outcome.Ok -> {
                                    work = gap.dex
                                    dbgNote = "debug_info 独占 → 已靠一条 DBG_ADVANCE_PC(${prefix.size}) 整体平移" +
                                        "（+${r.delta} 字节，段尾补 $g 字节对齐）"
                                }
                            }
                        } else {
                            dbgNote = "debug_info 独占 → 已靠一条 DBG_ADVANCE_PC(${prefix.size}) 整体平移（+${r.delta} 字节）"
                        }
                    }
                }
                // replaceItem 是**就地替换**：新项仍从 oldDbgOff 开始
                dbgOffAfter = oldDbgOff
            } else {
                dbgNote = "debug_info 被 $refs 个方法共用 → 不能就地平移（改它会让别人的行号全错），" +
                    "保留原指针（本方法行号会偏 ${prefix.size} 行）"
                dbgOffAfter = oldDbgOff
            }
        }

        // ── 第二步：code_item ──
        // ⚠️ 第一步可能让 code_item 的位置变了 → 重新定位（不能用上面那个 co）
        val h2 = DexPatcher.codeHeader(work, classType, methodName, methodSignature)
            ?: return Result.NotApplicable("第一步之后找不到方法 $classType->$methodName$methodSignature")
        val co2 = h2.codeOff
        val src2 = DexBuffer(work)
        val oldCount2 = src2.u32AsInt(co2 + DexFormat.CI_INSNS_SIZE, "insns_size")
        val oldInsns = readInsns(work, co2, oldCount2)
        val merged: ShortArray = if (replaceBody) prefix else concat(prefix, oldInsns)
        val insSize = src2.u16(co2 + DexFormat.CI_INS_SIZE)
        val oldRegs = src2.u16(co2 + DexFormat.CI_REGISTERS_SIZE)
        val oldOuts = src2.u16(co2 + DexFormat.CI_OUTS_SIZE)

        // registers_size：replaceBody 时原寄存器数为原指令定的 → 按新指令重算
        val ops2 = DexOpcodes.forBytes(work)
        val regs = if (replaceBody) {
            maxOf(insSize, PoolInjector.highestRegisterUsed(prefix, ops2) + 1)
        } else oldRegs
        val outs = maxOf(
            oldOuts,
            InstructionEncoder.requiredOuts(prefix, ops2),
            if (replaceBody) 0 else InstructionEncoder.requiredOuts(oldInsns, ops2),
        )

        val oldLen = DexWalk.itemLength(work, DexFormat.TYPE_CODE_ITEM, co2)

        // ── try/catch 的平移（0.2.5）──
        //
        // 头插 prefix.size 个字 → 原指令的序号全部 +prefix.size →
        //   · `try_item.start_addr` / `insn_count`
        //   · handler 里每个 `type_addr_pair` 的 `addr`、`catch_all_addr`
        // 都要跟着挪。这是**单一 delta**（所有旧序号统一 +prefix.size），
        // 所以判据简单：新 = 旧 + prefix.size。
        //
        // ⚠️ handler 里的 `type_idx` 不用改（L2 不动池 → type 下标没变）。
        // ⚠️ `replaceBody` 时**丢掉** tries（同 `PoolInjector` 的语义：原指令都没了，
        //    try 的 addr 指着不存在的指令）。
        val tries: List<CodeItemBuilder.TrySpec> = if (replaceBody || triesSize == 0) {
            emptyList()
        } else {
            decodeTries(work, co2, triesSize, prefix.size)
                ?: return Result.NotApplicable(
                    "L2 平移 try/catch 失败（code_item@$co2 有 $triesSize 个 try）：走 L3"
                )
        }

        val newCodeTmp = CodeItemBuilder.build(
            registersSize = regs,
            insSize = insSize,
            outsSize = outs,
            insns = merged,
            debugInfoOff = 0L,
            tries = tries,
        )
        // 平移量：本次替换会让 [oldAlignedEnd, …) 整体后移 delta
        val oldAlignedEnd = DexWalk.alignUp(co2 + oldLen, 4)
        val delta = DexWalk.alignUp(co2 + newCodeTmp.size, 4) - oldAlignedEnd
        // debug_info 若排在 code_item **后面**（真实 dex 就是这样：code_item 段在前），
        // 它会被这一步挪走 → 新 code_item 里写的 debug_info_off 要预先把 delta 加上。
        val finalDbg = when {
            dbgOffAfter < 0 -> 0
            dbgOffAfter >= oldAlignedEnd -> dbgOffAfter + delta
            else -> dbgOffAfter
        }
        val newCode = CodeItemBuilder.build(
            registersSize = regs,
            insSize = insSize,
            outsSize = outs,
            insns = merged,
            debugInfoOff = finalDbg.toLong(),
            tries = tries,
        )

        val shifted = DexShift.replaceItem(work, co2, oldLen, newCode, align = 4)
        when (shifted) {
            is DexShift.Outcome.Failed ->
                // ⚠️ 这**不是**失败：是「L2 做不到」。让调用方回落到 L3 池注入
                return Result.NotApplicable("L2 不平移（${shifted.reason}）")
            is DexShift.Outcome.Ok -> {
                // 自检：结构错了不许交出去（ART 拒收的那类错 dexlib2 看不出来）
                val v = DexVerify.check(shifted.dex)
                if (!v.clean) {
                    return Result.NotApplicable(
                        "L2 产物结构自检失败（已放弃，不交出坏 dex）：${v.problems.take(3)}"
                    )
                }
                return Result.Ok(
                    dex = shifted.dex,
                    level = "L2",
                    padded = 0,
                    note = "段内 memmove（L2）：insns ${oldCount2} → ${merged.size} 字，" +
                        "后面整体后移 ${shifted.delta} 字节（全部绝对偏移已改写）；$dbgNote",
                )
            }
        }
    }

    /**
     * 「恒等」的池映射表（`DebugInfoRemapper.remap` 要求一个 `Maps`，
     * 而 L2 **不动池** → 每个下标都映射到自己）。
     */
    private fun identityMaps(dex: ByteArray): EncodedValueRemapper.Maps {
        val b = DexBuffer(dex)
        fun id(n: Int) = IntArray(n) { it }
        return EncodedValueRemapper.Maps(
            stringMap = id(b.u32AsInt(DexFormat.H_STRING_IDS_SIZE, "ss")),
            typeMap = id(b.u32AsInt(DexFormat.H_TYPE_IDS_SIZE, "ts")),
            fieldMap = id(b.u32AsInt(DexFormat.H_FIELD_IDS_SIZE, "fs")),
            methodMap = id(b.u32AsInt(DexFormat.H_METHOD_IDS_SIZE, "ms")),
            protoMap = id(b.u32AsInt(DexFormat.H_PROTO_IDS_SIZE, "ps")),
        )
    }

    // ────────────────────── 小工具 ──────────────────────

    /** 新指令是否正好收在指令边界上（最后一条的宽度不越界）。 */
    private fun endsOnBoundary(
        insns: ShortArray,
        ops: com.android.tools.smali.dexlib2.Opcodes,
    ): Boolean {
        var i = 0
        while (i < insns.size) {
            val w = InstructionEncoder.widthAt(insns, i, ops)
            if (i + w > insns.size) return false
            i += w
        }
        return i == insns.size
    }

    private fun concat(a: ShortArray, b: ShortArray): ShortArray {
        val out = ShortArray(a.size + b.size)
        System.arraycopy(a, 0, out, 0, a.size)
        System.arraycopy(b, 0, out, a.size, b.size)
        return out
    }

    private fun readInsns(dex: ByteArray, codeOff: Int, count: Int): ShortArray {
        val start = codeOff + DexFormat.CI_INSNS
        return ShortArray(count) { i ->
            val o = start + i * 2
            ((dex[o].toInt() and 0xFF) or ((dex[o + 1].toInt() and 0xFF) shl 8)).toShort()
        }
    }

    private fun writeInsns(out: ByteArray, at: Int, insns: ShortArray, fill: Int, fillValue: Int) {
        for (i in 0 until fill) {
            val v = if (i < insns.size) (insns[i].toInt() and 0xFFFF) else fillValue
            out[at + i * 2] = (v and 0xFF).toByte()
            out[at + i * 2 + 1] = ((v ushr 8) and 0xFF).toByte()
        }
    }

    private fun writeU16(out: ByteArray, at: Int, v: Int) {
        out[at] = (v and 0xFF).toByte()
        out[at + 1] = ((v ushr 8) and 0xFF).toByte()
    }

    /** 有多少个 `code_item` 的 `debug_info_off` 指向 [dbgOff]。 */
    private fun countDebugInfoRefs(dex: ByteArray, dbgOff: Int): Int = runCatching {
        val item = DexWalk.mapItems(dex).first { it.type == DexFormat.TYPE_CODE_ITEM }
        val w = DexWalk.walk(dex, item)
        val b = DexBuffer(dex)
        w.starts.count { b.u32AsInt(it + DexFormat.CI_DEBUG_INFO_OFF, "dbg") == dbgOff }
    }.getOrElse { 2 }        // 查不出来就按「共用」处理（保守：丢行号而不是改坏）

    /** `debug_info` 段的**尾**（最后一个 item 结束处）。段不存在 → -1。 */
    private fun debugInfoSectionEnd(dex: ByteArray): Int = runCatching {
        val item = DexWalk.mapItems(dex).firstOrNull { it.type == DexFormat.TYPE_DEBUG_INFO_ITEM } ?: return -1
        DexWalk.walk(dex, item).end
    }.getOrDefault(-1)

    /**
     * 从 [codeOff] 处解出 `tries`，并把其中**所有指令序号**（`start_addr` /
     * `insn_count` 的端点 / handler 的 `addr` / `catch_all_addr`）都 +[delta]。
     *
     * 头插是单一 delta（所有旧序号统一后移），所以直接加就行 —— 不需要 `addrMap`。
     * `type_idx` **不动**（L2 不动池 → type 下标没变）。
     *
     * @return [CodeItemBuilder.TrySpec] 列表；解不出来 → null（调用方回退 L3）
     */
    private fun decodeTries(
        dex: ByteArray,
        codeOff: Int,
        triesSize: Int,
        delta: Int,
    ): List<CodeItemBuilder.TrySpec>? = runCatching {
        val b = DexBuffer(dex)
        val insnsSize = b.u32AsInt(codeOff + DexFormat.CI_INSNS_SIZE, "insns_size")
        var p = codeOff + DexFormat.CODE_ITEM_HEADER + insnsSize * 2
        // tries 必须 4 字节对齐（指令区奇数个字时补 2 字节）
        if ((insnsSize and 1) != 0) p += 2
        val triesStart = p
        val handlersStart = triesStart + triesSize * 8

        // 先解 handler_list：每个 handler 的「相对偏移」→「它的内容」
        val (cnt, n0) = Leb128.readUleb128(dex, handlersStart)
        var hp = handlersStart + n0
        val handlerByOffset = HashMap<Int, CodeItemBuilder.TrySpec>()
        repeat(cnt.toInt()) {
            val rel = hp - handlersStart            // ⚠️ 相对 list 起点（含 uleb 计数）
            val (rawSize, n1) = Leb128.readSleb128(dex, hp)
            hp += n1
            val pairs = ArrayList<Pair<Int, Int>>()
            repeat(kotlin.math.abs(rawSize).toInt()) {
                val (typeIdx, n2) = Leb128.readUleb128(dex, hp); hp += n2
                val (addr, n3) = Leb128.readUleb128(dex, hp); hp += n3
                pairs += typeIdx.toInt() to (addr.toInt() + delta)
            }
            var catchAll: Int? = null
            if (rawSize <= 0) {
                val (addr, n4) = Leb128.readUleb128(dex, hp); hp += n4
                catchAll = addr.toInt() + delta
            }
            handlerByOffset[rel] = CodeItemBuilder.TrySpec(
                startAddr = 0, insnCount = 0,   // 占位：try_item 里填
                handlers = pairs, catchAllAddr = catchAll,
            )
        }

        // 再解 try_item 数组，把 handler 的 handlers/catchAll 挂上去
        val out = ArrayList<CodeItemBuilder.TrySpec>(triesSize)
        repeat(triesSize) { i ->
            val o = triesStart + i * 8
            val startAddr = b.u32AsInt(o, "start_addr") + delta
            val insnCount = b.u16(o + 4)               // 长度不变（单一 delta）
            val handlerOff = b.u16(o + 6)
            val h = handlerByOffset[handlerOff]
                ?: error("try_item[$i] 的 handler_off=$handlerOff 找不到对应的 handler")
            out += CodeItemBuilder.TrySpec(
                startAddr = startAddr,
                insnCount = insnCount,
                handlers = h.handlers,
                catchAllAddr = h.catchAllAddr,
            )
        }
        out
    }.getOrNull()
}
