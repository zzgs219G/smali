package dexpatcher

/**
 * **批量平移**：在文件某个位置插入若干字节，并把**所有**绝对偏移一起改写。
 *
 * ## 这是 L2（`code_item` 变长）的最小完整实现
 *
 * 「往方法开头插一条 invoke」→ 该 `code_item` 变长 → 它后面的一切都要往后挪。
 * 挪完之后 dex 里**每个绝对偏移**都必须跟着加 Δ，漏一个的后果是
 * 「dexlib2 能读、结构自检全绿，只有 ART 拒收 / 运行时跳飞」。
 *
 * 所以这里把「哪些字段是绝对偏移」这件事集中到 [DexWalk.absoluteOffsetFields] /
 * [DexWalk.codeOffFields]，本类只负责**按值判断**：
 *
 * > 值 ≥ `oldAlignedEnd` 的偏移必须 +Δ（它指向的东西已经被挪到后面了）
 *
 * 用「值」而不是「在文件里的位置」判断，是因为 memcpy 之后**字段自己的位置**也变了：
 * 枚举要在搬运**之后**做（那时位置才对），而值还是旧值 —— 判据就退化成一行比较。
 *
 * ## 与 [PoolInjector] 的区别（这才是省时间的地方）
 *
 * `PoolInjector` 因为**池要重排**（新条目插进 `string_ids`/`type_ids`…），
 * 所有下标要重映射，于是六张 id 表 + 五类数据段全部重新产出（实测 30MB 的 dex 上
 * 大头在 annotation 段重排）。本类**不动池**：
 * - 六张 id 表：一个字节都不动
 * - `string_data` / `type_list` / `annotation` / `debug_info` / `encoded_array`：只搬（memmove），不重编码
 * - 指令里的池下标：不改（池没变）
 *
 * 代价 = 一次 `arraycopy`（O(n)，7MB 约几毫秒）+ O(偏移字段数) 的补丁。
 */
internal object DexShift {

    /** 一次替换的结果。 */
    sealed interface Outcome {
        /** 成功。[delta] 是后面所有东西被挪动的字节数（0 = 纯原地覆盖）。 */
        class Ok(val dex: ByteArray, val delta: Int) : Outcome

        /** 做不了（原因写明）。**不许静默产出坏 dex**。 */
        class Failed(val reason: String) : Outcome
    }

    /**
     * 把 `[start, start+oldLen)` 换成 [newBytes]，并把后面的一切（含所有绝对偏移）平移。
     *
     * @param itemStart 被替换的 item 起点（必须已按 [align] 对齐）
     * @param oldLen    该 item 的旧长度（不含尾部的对齐填充）
     * @param newBytes  新 item 的字节（长度可长可短）
     * @param align     该 item 的对齐要求（`code_item` = 4）
     */
    fun replaceItem(
        dex: ByteArray,
        itemStart: Int,
        oldLen: Int,
        newBytes: ByteArray,
        align: Int = 4,
    ): Outcome {
        if (itemStart < 0 || oldLen < 0 || itemStart + oldLen > dex.size) {
            return Outcome.Failed("替换区间非法：start=$itemStart oldLen=$oldLen 文件=${dex.size}")
        }
        // ⚠️⚠️ **「对齐到 [align]」只适用于「后面还有同段的下一项」**（ART 的
        //      `CheckIntraSectionIterate`：每项起点按**本段**对齐）。
        //      若被替换的项是**本段最后一项**，它后面紧跟的是**下一段** ——
        //      填充量由**下一段**的对齐决定，不再是 [align]。
        //
        //      实测踩到（0.2.6）：合成 dex 里 `code_item` 段是最后一个 data 段，
        //      下一段 `class_data` 是 **1 字节对齐** → 真·结尾就是 item 结束处
        //      （314，不是 alignUp(314,4)=316）。第一版一律按 [align] 算
        //      → delta 多 2 → 下游偏移全错位 → 自检报
        //        「段 type=0x2001 走完到 320，**超过**下一段起点 314（多 6 字节）」。
        val followAlign = followAlignment(dex, itemStart, oldLen, align)
        val oldAlignedEnd = DexWalk.alignUp(itemStart + oldLen, followAlign)
        var newAlignedEnd = DexWalk.alignUp(itemStart + newBytes.size, followAlign)
        var delta = newAlignedEnd - oldAlignedEnd
        // ⚠️⚠️ **delta 必须是 4 的倍数** —— 否则后面那些**按 4 对齐**的段
        //      （`map_list` / 下一段）会整体错位 2 字节。
        //
        //      实测踩到（0.2.6）：`code_item` 段是最后一个 4 对齐段，后面是
        //      `class_data`（**1 字节**对齐）→ followAlign=1 → delta=6（不是 4 的倍数）
        //      → `map_list` 从 328 挪到 334（**未对齐**）→ 自检报
        //        「检查#8：段 type=0x1000 的起点 334 未按 4 字节对齐」。
        //      修法：把 delta 向上凑到 4 的倍数（多出来的字节是**段间零填充**，
        //      ART 的 `CheckPadding` 只要求「全是 0」，**不要求填充量最小**）。
        if (delta % 4 != 0) {
            // ⚠️ 注意**负数**要对「0」方向取整（不是 alignUp 那种「向上」）：
            //      delta = -6 → -4（少缩 2 字节，多出来的 2 字节是段间零填充）
            //      alignUp(-6, 4) 会算出 +2（反向放大）→ 后面全错
            delta = if (delta > 0) {
                DexWalk.alignUp(delta, 4)
            } else {
                -((-delta) / 4 * 4)
            }
            newAlignedEnd = oldAlignedEnd + delta
        }
        // ⚠️ 0.2.7：**变短（delta < 0）也支持了**（原先直接 Failed）。
        //    之前靠 L1 的「nop 补平」绕过去（insns 里多几个 nop）—— 但那条路要求
        //    新的指令**不超过**旧的 insns_size，且只对 replaceInsns 成立。
        //    `replaceBody`（把方法体整段换成短的）必然变短 → 只能 L3。
        //    现在一样走 L2：Δ 为负就是把后面往前挪（同一套偏移补丁，只是 +Δ 是减）。
        val out = if (delta == 0) dex.copyOf() else ByteArray(dex.size + delta)

        // ⚠️ 偏移字段要在**搬运之前**按旧坐标枚举出来。
        // 搬运之后 header.map_off 还指着旧位置（它自己在第 0x34 字节，没挪），
        // 照它去 mapItems 会读到被挪乱的字节 —— 所以必须先用旧坐标枚举，
        // 再按「位置 < itemStart → 不动；≥ oldAlignedEnd → +delta；其余（在被替换的
        // item 内部）→ 由调用方负责」把每个字段的新位置算出来。
        val absFields = DexWalk.absoluteOffsetFields(dex)
        val codeOffs = DexWalk.codeOffFields(dex)

        // ① 前缀（含被替换区间之前的内容）
        System.arraycopy(dex, 0, out, 0, itemStart)
        // ② 新 item
        System.arraycopy(newBytes, 0, out, itemStart, newBytes.size)
        // ③ 对齐填充：新 item 尾部到 newAlignedEnd 之间必须**全零**（ART 的 CheckPadding）
        //    新分配的数组本来就是 0，但 delta==0 走的是 copyOf → 也可能有旧字节残留
        if (delta == 0) {
            for (p in itemStart + newBytes.size until newAlignedEnd) out[p] = 0
        }
        // ④ 后缀（原 [oldAlignedEnd, end) → 新 [newAlignedEnd, ...)）
        System.arraycopy(dex, oldAlignedEnd, out, newAlignedEnd, dex.size - oldAlignedEnd)

        if (delta == 0) {
            fixChecksums(out)
            return Outcome.Ok(out, 0)
        }

        // ⑤ 补丁：**所有**绝对偏移字段，值 ≥ oldAlignedEnd 的都 +delta。
        //    判据用「值」（指向的东西挪到后面了），位置按上面的规则换算。
        fun newPos(pos: Int): Int = when {
            pos < itemStart -> pos
            pos >= oldAlignedEnd -> pos + delta
            else -> -1          // 在被替换的 item 内部 → 由调用方（新的 item 字节）负责
        }
        for (f in absFields) {
            val np = newPos(f.pos)
            if (np < 0) continue
            if (f.value >= oldAlignedEnd) writeU32(out, np, f.value + delta)
        }
        // ⑥ `class_data_item` 里的 `code_off` 是 **uleb128 变长**的 ——
        //    值 +delta 之后若字节数变了，整个 class_data_item 会变长 →
        //    又得再挪一次（连锁）。所以这里只有「长度没变」才敢照写，否则失败。
        for (f in codeOffs) {
            val np = newPos(f.pos)
            if (np < 0) {
                if (f.value >= oldAlignedEnd) {
                    return Outcome.Failed(
                        "被替换的 item 内部有一个 code_off（${f.what}）指向 ${f.value}：" +
                            "它在平移之后会失效，本路径不处理"
                    )
                }
                continue
            }
            if (f.value < oldAlignedEnd) continue
            val nv = f.value + delta
            val n = Leb128.uleb128Size(nv)
            if (n != f.len) {
                return Outcome.Failed(
                    "class_data 的 code_off(${f.value} → $nv) 编码长度会从 ${f.len} 字节变成 $n 字节" +
                        "（${f.what}）→ class_data_item 会变长，L2 不做（走 L3 池注入）"
                )
            }
            writeUlebAt(out, np, nv, f.len)
        }
        // ⑦ header：file_size / data_size 是**长度**不是偏移，必须单独加 delta
        val oldFileSize = DexBuffer(dex).u32(DexFormat.H_FILE_SIZE)
        writeU32(out, DexFormat.H_FILE_SIZE, oldFileSize + delta)
        val dataSize = DexBuffer(dex).u32(DexFormat.H_DATA_SIZE)
        writeU32(out, DexFormat.H_DATA_SIZE, dataSize + delta)

        fixChecksums(out)
        return Outcome.Ok(out, delta)
    }

    /**
     * 在 [pos] 处插入 [count] 个零字节，后面的一切（含所有绝对偏移）平移。
     *
     * 用途：**对齐补偿**。往一个 1 字节对齐的段里插入字节后，若增量不是 4 的倍数，
     * 后面所有 4 字节对齐的段（`code_item` / `type_list` / …）起点就错位了
     * → ART 的 `CheckIntraSection` 会拒收。补上 `(4 - delta%4) % 4` 个零字节
     * （插在 1 字节对齐段的**段尾**，那里本来就是段间零填充）即可。
     */
    fun insertGap(dex: ByteArray, pos: Int, count: Int): Outcome {
        if (count <= 0) return Outcome.Ok(dex.copyOf(), 0)
        if (pos < 0 || pos > dex.size) return Outcome.Failed("插入点非法：$pos（文件 ${dex.size}）")
        val absFields = DexWalk.absoluteOffsetFields(dex)
        val codeOffs = DexWalk.codeOffFields(dex)
        val out = ByteArray(dex.size + count)
        System.arraycopy(dex, 0, out, 0, pos)
        // out[pos, pos+count) 本来就是 0
        System.arraycopy(dex, pos, out, pos + count, dex.size - pos)

        fun newPos(p: Int) = if (p < pos) p else p + count
        for (f in absFields) {
            if (f.value >= pos) writeU32(out, newPos(f.pos), f.value + count)
        }
        for (f in codeOffs) {
            if (f.value < pos) continue
            val nv = f.value + count
            val n = Leb128.uleb128Size(nv)
            if (n != f.len) {
                return Outcome.Failed(
                    "对齐补偿会让 class_data 的 code_off 长度变化（${f.len} → $n 字节，${f.what}）"
                )
            }
            writeUlebAt(out, newPos(f.pos), nv, f.len)
        }
        writeU32(out, DexFormat.H_FILE_SIZE, DexBuffer(dex).u32(DexFormat.H_FILE_SIZE) + count)
        writeU32(out, DexFormat.H_DATA_SIZE, DexBuffer(dex).u32(DexFormat.H_DATA_SIZE) + count)
        fixChecksums(out)
        return Outcome.Ok(out, count)
    }

    /**
     * 「[itemStart] 处这个长度 [oldLen] 的 item 之后，该按多少字节对齐」。
     *
     * 判据（照 ART `CheckIntraSectionIterate` / `CheckMap`）：
     * - 后面**还有同段的下一个 item** → 按**本段**的对齐（[align]，如 `code_item` = 4）
     * - 它是**本段最后一个** → 后面是**下一段**，按**下一段**的对齐
     * - 后面什么都没了（本段是最后一段）→ 按 4（文件尾）
     *
     * ⚠️ 走 `map_list` + `DexWalk.walk` 判断「是不是最后一项」，别靠「猜」。
     */
    private fun followAlignment(dex: ByteArray, itemStart: Int, oldLen: Int, align: Int): Int {
        return runCatching {
            val items = DexWalk.mapItems(dex).sortedBy { it.offset }
            // ⚠️ 要拿**最后**一个 offset ≤ itemStart 的段（含 itemStart 的那个），
            //    不是第一个 —— `indexOfFirst` 会命中 header（offset 0），
            //    于是 idxInSec 找不到、退回 align=4，等于白改。
            val secIdx = items.indexOfLast { it.type != DexFormat.TYPE_MAP_LIST && it.count > 0 && it.offset <= itemStart }
            if (secIdx < 0) return@runCatching align
            val sec = items[secIdx]
            // 本段内第几个 item？（走一遍拿起点）
            val w = DexWalk.walk(dex, sec)
            val idxInSec = w.starts.indexOfFirst { it == itemStart }
            if (idxInSec < 0) return@runCatching align
            if (idxInSec < sec.count - 1) return@runCatching align        // 后面还有同段的
            // 最后一项 → 看下一段的对齐
            val next = items.getOrNull(secIdx + 1) ?: return@runCatching 4
            DexSectionLayout.alignmentOf(next.type)
        }.getOrDefault(align)
    }

    private fun writeU32(buf: ByteArray, at: Int, v: Long) {        buf[at] = (v and 0xFF).toByte()
        buf[at + 1] = ((v ushr 8) and 0xFF).toByte()
        buf[at + 2] = ((v ushr 16) and 0xFF).toByte()
        buf[at + 3] = ((v ushr 24) and 0xFF).toByte()
    }

    /** 在 [at] 处原位写一个恰好占 [len] 字节的 uleb128（[len] 必须等于 [v] 的编码长度）。 */
    private fun writeUlebAt(buf: ByteArray, at: Int, v: Long, len: Int) {
        var x = v
        for (i in 0 until len) {
            var b = (x and 0x7F).toInt()
            x = x ushr 7
            if (i != len - 1) b = b or 0x80
            buf[at + i] = b.toByte()
        }
    }

    /** 重算 `signature`(SHA-1) 与 `checksum`(Adler32)。**必须在所有字节改动之后**调。 */
    fun fixChecksums(dex: ByteArray) {
        val sha1 = java.security.MessageDigest.getInstance("SHA-1")
        sha1.update(dex, 0x20, dex.size - 0x20)
        System.arraycopy(sha1.digest(), 0, dex, 0x0C, 20)
        val adler = java.util.zip.Adler32()
        adler.update(dex, 0x0C, dex.size - 0x0C)
        val s = adler.value.toInt()
        dex[0x08] = (s and 0xFF).toByte()
        dex[0x09] = ((s ushr 8) and 0xFF).toByte()
        dex[0x0A] = ((s ushr 16) and 0xFF).toByte()
        dex[0x0B] = ((s ushr 24) and 0xFF).toByte()
    }
}
