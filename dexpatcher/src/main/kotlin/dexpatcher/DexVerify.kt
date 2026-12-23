package dexpatcher

import java.security.MessageDigest
import java.util.zip.Adler32

/**
 * 产物的**结构自检** —— 把 ART 校验器（`dex_file_verifier.cc`）会查的项
 * 在这里逐条执行，**在交出去之前**自己先发现结构错误。
 *
 * ## 为什么这层必须有（2026-12-24 加）
 *
 * 本工程踩过的每一次「自检全绿但真机炸」都是同一类原因：
 * dex 结构合法、dexlib2 能读，**只有 ART 拒收**。已知实例：
 * - `map_list` 的 `code_item` 计数比实际少 1（`MapCountConsistencyTest` 补的）
 * - `map_list` 项 `offset` 没有严格递增（ART `CheckMap`）
 * - 段间非零填充（ART `CheckPadding`）
 * - `debug_info` 段里出现孤儿项 → ART 顺序遍历时整体错位
 *
 * 逐条判据都按 ART 的实现（不是凭印象），并注明「dexlib2 查不出来」的那几条。
 *
 * ## 它查什么（12 条）
 *
 * | # | 检查 | dexlib2 能查？ |
 * |---|---|---|
 * | 1 | `signature`(SHA-1) 与 `checksum`(Adler32) 与内容一致 | ❌ |
 * | 2 | `file_size` == 实际字节数 | ❌ |
 * | 3 | `header_size`/`endian_tag` 合法 | 部分 |
 * | 4 | 六张 id 表按规范排序（string/type/proto/field/method） | 部分 |
 * | 5 | `map_list` 项的 `offset` **严格递增** + 段起点与 header 一致 | ❌ |
 * | 6 | 段内能**顺序走完** count 个 item，且走完后**不超过**下一段起点（`CheckIntraSection`） | ❌ |
 * | 7 | 段间填充**全零**（ART `CheckPadding`；**不要求**填充量最小） | ❌ |
 * | 8 | 各段起点满足对齐要求（1 字节 / 4 字节） | 部分 |
 * | 9 | `data_off`/`data_size` 覆盖所有 data 段 | ❌ |
 * | 10 | `map_list` 是文件最后一项 | ❌ |
 * | 11 | `class_def`：同 type 不重复 / `superclass != self` / 接口不含自己 / **父类与接口先于实现**（只在 dex ≥ 037 时查） | ❌ |
 * | 12 | **引用完整性**：每个绝对偏移字段都指向某个 item 的**起点** | ❌ |
 *
 * ⚠️ **不是全量校验器**：它**不**验证字节码语义（寄存器类型、`outs_size` 是否够、
 * 分支目标是否落在指令边界）。那些是 ART verifier 的活，只能在真机上确认
 * —— 见 `AGENTS.md` §2（**静态全绿 ≠ ART 接受**）。
 *
 * ⚠️ **两条按 ART 源码核对后推翻的直觉**（2026-12-24，详见 `报错历史.md` §F）：
 * - #6 **不要求**「走完后正好落在下一段起点」—— `CheckPadding` 只查「全是 0」
 * - #11 **不查** `class_idx` 升序 —— 真实样本（dex 038 / 6933 类）里有 480 处不升序却合法
 */
object DexVerify {

    /** 自检结论。[clean] = true 时 [problems] 为空。 */
    data class Result(val clean: Boolean, val problems: List<String>) {
        override fun toString(): String =
            if (clean) "DexVerify.Ok" else "DexVerify.Failed(${problems.size} 条)：${problems.take(5)}"
    }

    /** 一条问题。[check] 是判据编号（1..12），便于日志定位。 */
    private class Problem(val check: Int, val message: String)

    /**
     * [check] 被调了几次 —— **给测试用**（0.2.8 新）。
     *
     * 为什么要有它：L3（`PoolInjector`）里那句 `if (verifyResult) DexVerify.check(...)`
     * 是「自检真的接上了」的唯一证据 —— 但**正常输入下它永远返回 clean**，
     * 所以测试没法靠「产出坏 dex」来验证这条线（试过：`PoolInjector` 全段重排，
     * 输入里的 map count 改坏了会被顺手修好 → 产物照样是好的）。
     *
     * 有了计数器，测试只要断言「调 `addMethodRefs` 之后计数 +1」就能钉住接线；
     * 关掉 `verifyResult` 时计数不变。**产品代码不要读它**。
     */
    @Volatile
    internal var checkCount: Int = 0
        private set

    /** 对 [dex] 做全部 12 条结构检查。**不抛异常**（失败即 `clean = false`）。 */
    fun check(dex: ByteArray): Result {
        checkCount++
        val problems = ArrayList<Problem>()
        fun bad(check: Int, msg: String) {
            if (problems.size < 200) problems += Problem(check, msg)
        }
        try {
            checkHeaderAndHashes(dex, ::bad)
            val rawItems = runCatching { DexWalk.mapItems(dex) }
                .getOrElse {
                    bad(5, "map_list 读不出来：${it.message}")
                    return finish(problems)
                }
            // ⚠️⚠️ **`checkMapOrder` 必须拿「文件顺序」的列表**（`rawItems`）——
            //    ART 的 `CheckMap` 查的是 map_list 条目在**文件里**的 offset 严格递增。
            //    原先这里把列表 `sortedBy { it.offset }` 之后传给所有检查项 →
            //    「递增」判据**永真**（实测：把 map 第 1/2 项在文件里互换、
            //    ART 会拒 → `DexVerify` 仍 clean）。排序只给**别的**检查项用
            //    （它们要 `items[i+1]` 是「物理上下一段」）。
            val items = rawItems.sortedBy { it.offset }
            // ⚠️ **每段只 walk 一遍**（0.2.5 优化）：原先是 3 遍
            //    （checkSectionWalking / checkAlignmentsAndPadding / checkReferenceIntegrity
            //      各走一次）—— 实测 7259004 字节的 dex 上 walk 3 遍共 ~25ms。
            //    现在一次走完记进 [walked]，三段判据共用同一份结果：
            //      · 也让「走不完」的段只报一次（原先会在两个检查项里各报一次）
            val walked = HashMap<Int, DexWalk.Walked>(items.size * 2)
            items.forEach { item ->
                if (item.type == DexFormat.TYPE_MAP_LIST || item.count <= 0) return@forEach
                runCatching { DexWalk.walk(dex, item) }
                    .onSuccess { walked[item.type] = it }
                    .onFailure {
                        bad(6, "段 type=0x${item.type.toString(16)}（${item.count} 项 @${item.offset}）走不完：" +
                            "${it.message}")
                    }
            }
            checkMapOrder(dex, rawItems, ::bad)
            checkSectionWalking(dex, items, walked, ::bad)
            checkAlignmentsAndPadding(dex, items, walked, ::bad)
            checkDataRange(dex, items, ::bad)
            checkIdTableOrder(dex, ::bad)
            checkClassDefOrdering(dex, ::bad)
            checkReferenceIntegrity(dex, items, walked, ::bad)
        } catch (e: Exception) {
            bad(0, "自检过程中抛出异常：${e.javaClass.simpleName}: ${e.message}")
        }
        return finish(problems)
    }

    /** 自检不通过就抛 `IllegalStateException`（写路径收尾时用，避免带着坏产物返回）。 */
    fun require(dex: ByteArray, what: String = "产物") {
        val r = check(dex)
        check(r.clean) { "$what 结构自检失败：\n" + r.problems.joinToString("\n") { "  · $it" } }
    }

    private fun finish(problems: List<Problem>): Result =
        Result(problems.isEmpty(), problems.map { "检查#${it.check}：${it.message}" })

    // ────────────────────── 1–3：header 与校验和 ──────────────────────

    private fun checkHeaderAndHashes(dex: ByteArray, bad: (Int, String) -> Unit) {
        if (dex.size < DexFormat.HEADER_SIZE) {
            bad(2, "文件只有 ${dex.size} 字节，不足 dex header(0x70)")
            return
        }
        val b = DexBuffer(dex)
        if (!dex.copyOfRange(0, 4).contentEquals(DexFormat.MAGIC_PREFIX)) {
            bad(3, "魔数不是 dex\\n")
        }
        if (b.u32(DexFormat.H_HEADER_SIZE) != DexFormat.HEADER_SIZE.toLong()) {
            bad(3, "header_size=${b.u32(DexFormat.H_HEADER_SIZE)}，应为 0x70")
        }
        if (b.u32(DexFormat.H_ENDIAN_TAG) != 0x12345678L) {
            bad(3, "endian_tag=0x${b.u32(DexFormat.H_ENDIAN_TAG).toString(16)}，应为 0x12345678")
        }
        val fileSize = b.u32(DexFormat.H_FILE_SIZE)
        if (fileSize != dex.size.toLong()) {
            bad(2, "header.file_size=$fileSize 与实际 ${dex.size} 不符")
        }
        // signature：SHA-1 覆盖 0x20..end，存于 0x0C..0x20
        val sha1 = MessageDigest.getInstance("SHA-1").apply { update(dex, 0x20, dex.size - 0x20) }.digest()
        if (!sha1.contentEquals(dex.copyOfRange(0x0C, 0x20))) {
            bad(1, "SHA-1 signature 与内容不符（0x0C..0x20）")
        }
        // checksum：Adler32 覆盖 0x0C..end，存于 0x08..0x0C
        val adler = Adler32().apply { update(dex, 0x0C, dex.size - 0x0C) }.value
        if (adler != b.u32(0x08)) {
            bad(1, "Adler32 checksum=${b.u32(0x08)} 与内容算出的一致值 $adler 不符")
        }
    }

    // ────────────────────── 5：map 顺序与 header 一致 ──────────────────────

    private fun checkMapOrder(dex: ByteArray, items: List<DexWalk.MapItem>, bad: (Int, String) -> Unit) {
        val b = DexBuffer(dex)
        var prev = -1L
        items.forEach { it ->
            if (it.offset.toLong() <= prev) {
                bad(5, "map 项 type=0x${it.type.toString(16)} 的 offset=${it.offset} 未严格递增" +
                    "（前一项 $prev）→ ART CheckMap 会拒收")
            }
            prev = it.offset.toLong()
        }
        // header 里的 6 张 id 表 + map_list 必须与 map 里对应的项一致
        val want = mapOf(
            DexFormat.TYPE_STRING_ID_ITEM to DexFormat.H_STRING_IDS_OFF,
            DexFormat.TYPE_TYPE_ID_ITEM to DexFormat.H_TYPE_IDS_OFF,
            DexFormat.TYPE_PROTO_ID_ITEM to DexFormat.H_PROTO_IDS_OFF,
            DexFormat.TYPE_FIELD_ID_ITEM to DexFormat.H_FIELD_IDS_OFF,
            DexFormat.TYPE_METHOD_ID_ITEM to DexFormat.H_METHOD_IDS_OFF,
            DexFormat.TYPE_CLASS_DEF_ITEM to DexFormat.H_CLASS_DEFS_OFF,
        )
        want.forEach { (type, field) ->
            val m = items.firstOrNull { it.type == type } ?: return@forEach
            val h = b.u32AsInt(field, "header 段偏移")
            if (m.offset != h) bad(5, "header 的 0x${field.toString(16)}=$h 与 map 里 type=0x${type.toString(16)} 的 offset=${m.offset} 不一致")
        }
        val mapOff = b.u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        val self = items.firstOrNull { it.type == DexFormat.TYPE_MAP_LIST }
            ?: run { bad(5, "map_list 里没有 type=0x1000 自己那一项"); return }
        if (self.offset != mapOff) bad(5, "header.map_off=$mapOff 与 map 项的 offset=${self.offset} 不一致")
    }

    // ────────────────────── 6：段内能顺序走完（且不与下一段重叠）──────────────────────

    /**
     * 照 ART `CheckIntraSection`：从段的 `offset` 顺序解析 `count` 个 item，
     * 走完之后的游标 `ptr_` 必须 **≤ 下一段的 offset**；否则 ART 报
     * `Section overlap or out-of-order map`。
     *
     * ⚠️⚠️ **不要求「走完后按下一段对齐正好落在下一段起点」** ——
     * ART 的 `CheckPadding` 只检查「游标到下一段起点之间的字节全是 0」，
     * 不要求填充量最小。实测：dexlib2 写出的合成 dex 里 `string_data` 段走到 287、
     * 下一段从 288 开始（多 1 字节零填充），真实样本里 `debug_info` 段走到
     * 0x5d5c3e、下一段从 0x5d5c40 开始（多 2 字节）—— 两者都合法。
     * 第一版按「必须正好对齐」写 → 对所有真实 dex 误报。
     */
    private fun checkSectionWalking(
        dex: ByteArray,
        items: List<DexWalk.MapItem>,
        walked: Map<Int, DexWalk.Walked>,
        bad: (Int, String) -> Unit,
    ) {
        val mapOff = DexBuffer(dex).u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        items.forEachIndexed { i, item ->
            if (item.type == DexFormat.TYPE_MAP_LIST || item.type == DexFormat.TYPE_HEADER_ITEM) return@forEachIndexed
            if (item.count <= 0) return@forEachIndexed
            val w = walked[item.type] ?: return@forEachIndexed   // 走不完的已在 check() 里报过
            val nextStart = items.getOrNull(i + 1)?.offset ?: mapOff
            if (w.end > nextStart) {
                bad(6, "段 type=0x${item.type.toString(16)} 走完到 ${w.end}，**超过**下一段起点" +
                    " $nextStart（多 ${w.end - nextStart} 字节）—— " +
                    "ART 报 Section overlap or out-of-order map")
            }
        }
    }

    // ────────────────────── 7–8：对齐与零填充 ──────────────────────

    private fun checkAlignmentsAndPadding(
        dex: ByteArray,
        items: List<DexWalk.MapItem>,
        walked: Map<Int, DexWalk.Walked>,
        bad: (Int, String) -> Unit,
    ) {
        val mapOff = DexBuffer(dex).u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        items.forEachIndexed { i, item ->
            val al = DexSectionLayout.alignmentOf(item.type)
            if (item.offset % al != 0) {
                bad(8, "段 type=0x${item.type.toString(16)} 的起点 ${item.offset} 未按 $al 字节对齐")
            }
            if (item.type == DexFormat.TYPE_MAP_LIST) return@forEachIndexed
            val w = walked[item.type] ?: return@forEachIndexed
            val nextStart = items.getOrNull(i + 1)?.offset ?: mapOff
            // 段尾到下一段起点之间的字节只能全是 0
            for (p in w.end until minOf(nextStart, dex.size)) {
                if (dex[p].toInt() != 0) {
                    bad(7, "段 type=0x${item.type.toString(16)} 尾部到下一段之间有非零填充" +
                        "（@$p = 0x${(dex[p].toInt() and 0xFF).toString(16)}，共 ${nextStart - w.end} 字节）" +
                        "→ ART 的 CheckPadding 会报 Non-zero padding")
                    break
                }
            }
        }
    }

    // ────────────────────── 9–10：data 区与 map_list 位置 ──────────────────────

    private fun checkDataRange(dex: ByteArray, items: List<DexWalk.MapItem>, bad: (Int, String) -> Unit) {
        val b = DexBuffer(dex)
        val dataOff = b.u32AsInt(DexFormat.H_DATA_OFF, "data_off")
        val dataSize = b.u32AsInt(DexFormat.H_DATA_SIZE, "data_size")
        val dataEnd = dataOff.toLong() + dataSize
        items.forEach { it ->
            if (!DexSectionLayout.isDataSection(it.type)) return@forEach
            if (it.offset < dataOff || it.offset.toLong() >= dataEnd) {
                bad(9, "data 段 type=0x${it.type.toString(16)} 的起点 ${it.offset} 不在" +
                    " [data_off=$dataOff, data_off+data_size=$dataEnd) 内 → ART CheckIntraDataSection 拒收")
            }
        }
        // map_list 必须是文件最后一项（ART 用它算有效长度）
        val mapOff = b.u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        val cnt = b.u32AsInt(mapOff, "map_count")
        val mapEnd = mapOff + 4 + cnt * DexFormat.MAP_ITEM_WIDTH
        if (mapEnd != dex.size) {
            bad(10, "map_list 结束于 $mapEnd，但文件有 ${dex.size} 字节" +
                "（差 ${dex.size - mapEnd}）—— map_list 必须是文件最后一项")
        }
    }

    // ────────────────────── 4：六张 id 表的排序 ──────────────────────

    private fun checkIdTableOrder(dex: ByteArray, bad: (Int, String) -> Unit) {
        val b = DexBuffer(dex)
        val stringSize = b.u32AsInt(DexFormat.H_STRING_IDS_SIZE, "ss")
        val stringOff = b.u32AsInt(DexFormat.H_STRING_IDS_OFF, "so")

        fun stringAt(idx: Int): String? = runCatching {
            val sd = b.u32AsInt(stringOff + idx * 4, "sd")
            Mutf8Codec.readOne(dex, sd).first
        }.getOrNull()

        // ① string_ids 按 UTF-16 码元递增（Kotlin String 的 compareTo 正好按码元比）
        var prev: String? = null
        for (i in 0 until stringSize) {
            val s = stringAt(i)
            if (s == null) {
                bad(4, "string_ids[$i] 读不出来（string_data 偏移非法或 MUTF-8 解码失败）")
                continue
            }
            val p = prev
            if (p != null && p >= s) {
                bad(4, "string_ids 未按 UTF-16 码元递增：第 ${i - 1} 项 \"${p.take(40)}\" >= " +
                    "第 $i 项 \"${s.take(40)}\"")
                break
            }
            prev = s
        }

        val typeSize = b.u32AsInt(DexFormat.H_TYPE_IDS_SIZE, "ts")
        val typeOff = b.u32AsInt(DexFormat.H_TYPE_IDS_OFF, "to")
        var prevT = -1
        for (i in 0 until typeSize) {
            val d = b.u32AsInt(typeOff + i * 4, "desc")
            if (d <= prevT) {
                bad(4, "type_ids 的 descriptor_idx 未递增：第 $i 项 $d <= 前一项 $prevT")
                break
            }
            prevT = d
        }

        // ①b proto_ids 按 (return_type_idx, 参数 type 序列) 递增。
        // ⚠️ 0.2.11 补：原先这里**只查 string/type/field/method 四张**，但注释与文档
        //    都写「六张 id 表」（连 class_defs 都算进去了 —— 它不是 id 表，检查#11 单独管）。
        //    实测：把 proto_ids 两项对调 → `DexVerify` 仍 clean，但 ART 会拒。
        //    比较规则照 dex 规范（与 PoolInjector 的 ProtoEntry.compareTo 同源）：
        //    return_type_idx 比完再逐个比 parameters 的 type_idx（短的在前）。
        val protoSize = b.u32AsInt(DexFormat.H_PROTO_IDS_SIZE, "ps")
        val protoOff = b.u32AsInt(DexFormat.H_PROTO_IDS_OFF, "po")
        var prevP: Pair<Int, List<Int>>? = null
        for (i in 0 until protoSize) {
            val o = protoOff + i * 12
            val retIdx = b.u32AsInt(o + 4, "return_type_idx")
            val paramsOff = b.u32AsInt(o + 8, "parameters_off")
            val params: List<Int> = if (paramsOff == 0) emptyList() else {
                val n = b.u32AsInt(paramsOff, "type_list size")
                List(n) { k -> b.u16(paramsOff + 4 + k * 2) }
            }
            val cur = retIdx to params
            val pp = prevP
            if (pp != null) {
                // 字典序比较：先 return_type_idx，再参数列表（逐元素，短的在前）
                val cmp = compareProto(pp, cur)
                if (cmp >= 0) {
                    bad(4, "proto_ids 未按 (return_type_idx, 参数) 递增：第 $i 项 $cur <= 前一项 $pp")
                    break
                }
            }
            prevP = cur
        }

        val fieldSize = b.u32AsInt(DexFormat.H_FIELD_IDS_SIZE, "fs")
        val fieldOff = b.u32AsInt(DexFormat.H_FIELD_IDS_OFF, "fo")
        var prevF: Triple<Int, Int, Int>? = null
        for (i in 0 until fieldSize) {
            val o = fieldOff + i * 8
            val k = Triple(b.u16(o), b.u32AsInt(o + 4, "name"), b.u16(o + 2))
            if (prevF != null && compareValues(prevF, k) >= 0) {
                bad(4, "field_ids 未按 (class_idx, name_idx, type_idx) 递增：第 $i 项 $k <= 前一项 $prevF")
                break
            }
            prevF = k
        }

        val methodSize = b.u32AsInt(DexFormat.H_METHOD_IDS_SIZE, "ms")
        val methodOff = b.u32AsInt(DexFormat.H_METHOD_IDS_OFF, "mo")
        var prevM: Triple<Int, Int, Int>? = null
        for (i in 0 until methodSize) {
            val o = methodOff + i * 8
            val k = Triple(b.u16(o), b.u32AsInt(o + 4, "name"), b.u16(o + 2))
            if (prevM != null && compareValues(prevM, k) >= 0) {
                bad(4, "method_ids 未按 (class_idx, name_idx, proto_idx) 递增：第 $i 项 $k <= 前一项 $prevM")
                break
            }
            prevM = k
        }
    }

    /** `Triple` 的字典序比较（`compareValues` 对 Triple 不保证语义，自己写）。 */
    private fun compareValues(a: Triple<Int, Int, Int>, b: Triple<Int, Int, Int>): Int {
        if (a.first != b.first) return a.first - b.first
        if (a.second != b.second) return a.second - b.second
        return a.third - b.third
    }

    /**
     * `proto_ids` 的排序判据：先比 `return_type_idx`，再逐个比参数的 `type_idx`
     * （短的在前）。与 `PoolInjector` 的 `ProtoEntry.compareTo` 同源。
     */
    private fun compareProto(a: Pair<Int, List<Int>>, b: Pair<Int, List<Int>>): Int {
        if (a.first != b.first) return a.first - b.first
        val n = minOf(a.second.size, b.second.size)
        for (i in 0 until n) {
            if (a.second[i] != b.second[i]) return a.second[i] - b.second[i]
        }
        return a.second.size - b.second.size
    }

    // ────────────────────── 11：class_def 的先后（ART `CheckInterClassDefItem`）──────────────────────

    /**
     * 照抄 ART 的 `CheckInterClassDefItem`（`libdexfile/dex/dex_file_verifier.cc`）：
     *
     * ① **同 type 的 class_def 不能重复**（`Redefinition of class with type idx`）
     * ② `superclass_idx != class_idx`（`Class with same type idx as its superclass`）
     * ③ 接口里不能有自己的 type（`... as implemented interface`）
     * ④ **父类与接口的 `class_def` 必须排在实现类之前**（`Invalid class definition ordering`）
     *    —— ⚠️ 只在 dex 版本 **≥ 037** 时检查
     *    （`DexFile::kClassDefinitionOrderEnforcedVersion = 37`）
     *
     * ⚠️⚠️ **ART 不要求 `class_defs` 的 `class_idx` 升序** —— 实测样本（dex 038，
     * 6933 个类）里 `class_idx` 有 **480 处不升序**，仍然是合法 dex
     * （`androidx` / `android.support` 那几对混排）。
     * `PoolInjector` 的注释里写「class_idx 升序（ART 的 CheckIntraClassDefItem 逐项校验）」
     * 是**错的**（2026-12-24 按 ART 源码核对过）。这里**不**查升序，
     * 只查上面 4 条 —— 否则会对合法 dex 误报。
     */
    private fun checkClassDefOrdering(dex: ByteArray, bad: (Int, String) -> Unit) {
        val b = DexBuffer(dex)
        val typeOff = b.u32AsInt(DexFormat.H_TYPE_IDS_OFF, "to")
        val stringOff = b.u32AsInt(DexFormat.H_STRING_IDS_OFF, "so")
        val size = b.u32AsInt(DexFormat.H_CLASS_DEFS_SIZE, "cs")
        val off = b.u32AsInt(DexFormat.H_CLASS_DEFS_OFF, "co")
        // 版本门槛：ART 只在 ≥ 037 时查「父类/接口必须先出现」
        val version = dexVersion(dex)
        val enforceOrder = version >= 37

        fun typeName(typeIdx: Int): String? = runCatching {
            val descIdx = b.u32AsInt(typeOff + typeIdx * 4, "desc")
            val sd = b.u32AsInt(stringOff + descIdx * 4, "sd")
            Mutf8Codec.readOne(dex, sd).first
        }.getOrNull()

        val position = HashMap<Int, Int>(size * 2)
        for (i in 0 until size) {
            val ci = b.u32AsInt(off + i * 32, "ci")
            if (position.containsKey(ci)) {
                bad(11, "class_def[$i] 的 class_idx=$ci 与第 ${position[ci]} 项重复" +
                    " → ART 报 Redefinition of class with type idx")
                continue
            }
            position[ci] = i
        }
        for (i in 0 until size) {
            val item = off + i * 32
            val ci = b.u32AsInt(item, "ci")
            val supRaw = b.u32(item + DexFormat.CD_SUPERCLASS_IDX)
            if (supRaw != DexFormat.NO_INDEX) {
                val sup = supRaw.toInt()
                if (sup == ci) {
                    bad(11, "class_def[$i](${typeName(ci)}) 的 superclass_idx 等于自己的 class_idx")
                } else if (enforceOrder) {
                    val at = position[sup]
                    if (at != null && at > i) {
                        bad(11, "class_def[$i](${typeName(ci)}) 的父类(${typeName(sup)}) 排在它**后面**" +
                            "（第 $at 项）→ ART 报 Invalid class definition ordering")
                    }
                }
            }
            val ifOff = b.u32AsInt(item + DexFormat.CD_INTERFACES_OFF, "ifaces")
            if (ifOff != 0) {
                val n = b.u32AsInt(ifOff, "ifaces_n")
                for (k in 0 until n) {
                    val t = b.u16(ifOff + 4 + k * 2)
                    if (t == ci) {
                        bad(11, "class_def[$i](${typeName(ci)}) 的接口列表里有自己的 type_idx")
                        break
                    }
                    if (enforceOrder) {
                        val at = position[t]
                        if (at != null && at > i) {
                            bad(11, "class_def[$i](${typeName(ci)}) 的接口(${typeName(t)}) 排在它**后面**" +
                                "（第 $at 项）→ ART 报 Invalid class definition ordering")
                            break
                        }
                    }
                }
            }
        }
    }

    /** dex 格式版本（魔数 `dex\n035\0` → 35）。读不出来返回 0。 */
    private fun dexVersion(dex: ByteArray): Int = runCatching {
        String(dex, 4, 3, Charsets.US_ASCII).trim().toInt()
    }.getOrDefault(0)

    // ────────────────────── 12：引用完整性 ──────────────────────

    /**
     * **每个绝对偏移都必须指向某个 item 的起点**。
     *
     * 这是 L2（`DexShift.replaceItem` 的偏移补丁）**最重要的护栏**：
     * 补丁漏改一个字段的表现是「dexlib2 能读、其它 11 条检查全绿，
     * 只有那个引用指到了半路」→ 真机上表现为「找不到类」或运行时跳飞。
     *
     * 判据：把 `map_list` 列的每一段都走一遍（[DexWalk.walk]），得到**每个 item 的起点集合**，
     * 然后校验 [DexWalk.absoluteOffsetFields] 枚举出的每个字段都在对应段的起点集合里。
     *
     * ⚠️ 各字段「应该指向哪一段」照 dex 格式规范写死（不是猜）：
     * - `string_ids[i]` → `string_data`
     * - `proto_ids[i].parameters_off` → `type_list`
     * - `class_defs[i].interfaces_off` → `type_list`
     * - `class_defs[i].annotations_off` → `annotations_directory`
     * - `class_defs[i].class_data_off` → `class_data`
     * - `class_defs[i].static_values_off` → `encoded_array`
     * - `code_item.debug_info_off` → `debug_info`
     * - `annotation_set[i]` → `annotation`
     * - `annotation_set_ref_list[i]` → `annotation_set`
     * - `annotations_directory` 的 4 个偏移 → `annotation_set` / `annotation_set_ref_list`
     * - `map_list[i].offset` → 该项 `type` 对应的段起点
     *
     * ⚠️ 允许「指向段内某个 item 的起点」但**不要求**该 item 被引用到
     * （实测真实 dex 里有没被引用的 `string_data` 之类 —— 那是原包就有的）。
     */
    private fun checkReferenceIntegrity(
        dex: ByteArray,
        items: List<DexWalk.MapItem>,
        walked: Map<Int, DexWalk.Walked>,
        bad: (Int, String) -> Unit,
    ) {
        // ⚠️ 共用 check() 里已经 walk 好的结果（0.2.5）：原先这里又走了一遍
        //
        // ⚠️⚠️ **不要用 `HashSet<Int>`**（0.2.8 改）：`DexWalk.walk` 给出的 `starts` 本身就是
        //      **升序**的 IntArray，而「起点集合」在一次 check 里要被查 ~20 万次
        //      （string_ids 29816 + proto 10206 + class_defs 6933×4 + code_item 31058 + …）。
        //      装进 `HashSet<Int>` 会**每个元素装箱**（偏移都 > 127 → 不是 Integer 缓存）
        //      → 20 万次分配 + GC，实测这一项占整个 check 的 1/3（17–20ms / 46ms）。
        //      改成「直接在升序 IntArray 上 binarySearch」→ 零分配。
        val starts = HashMap<Int, IntArray>(items.size * 2)
        walked.forEach { (type, w) -> starts[type] = w.starts }

        fun requireIn(type: Int, value: Long, what: String) {
            val arr = starts[type] ?: return        // 该段不存在 → 由别的检查项负责
            // ⚠️ `value` 是 u32 读出来的 Long（可能 > Int.MAX_VALUE）→ 先判范围再转 Int
            val ok = value in 0..Int.MAX_VALUE.toLong() &&
                arr.binarySearch(value.toInt()) >= 0
            if (!ok) {
                bad(12, "$what 指向 $value，但它不是段 type=0x${type.toString(16)} 的 item 起点" +
                    "（该段 ${arr.size} 个起点）—— 偏移补丁漏改 / 指向了半路")
            }
        }

        val b = DexBuffer(dex)
        val stringIdsOff = b.u32AsInt(DexFormat.H_STRING_IDS_OFF, "so")
        repeat(b.u32AsInt(DexFormat.H_STRING_IDS_SIZE, "ss")) { i ->
            requireIn(DexFormat.TYPE_STRING_DATA_ITEM, b.u32(stringIdsOff + i * 4), "string_ids[$i]")
        }
        val protoOff = b.u32AsInt(DexFormat.H_PROTO_IDS_OFF, "po")
        repeat(b.u32AsInt(DexFormat.H_PROTO_IDS_SIZE, "ps")) { i ->
            val v = b.u32(protoOff + i * 12 + 8)
            if (v != 0L) requireIn(DexFormat.TYPE_TYPE_LIST, v, "proto_ids[$i].parameters_off")
        }
        val classDefsOff = b.u32AsInt(DexFormat.H_CLASS_DEFS_OFF, "co")
        repeat(b.u32AsInt(DexFormat.H_CLASS_DEFS_SIZE, "cs")) { i ->
            val s = classDefsOff + i * 32
            b.u32(s + DexFormat.CD_INTERFACES_OFF).let {
                if (it != 0L) requireIn(DexFormat.TYPE_TYPE_LIST, it, "class_defs[$i].interfaces_off")
            }
            b.u32(s + DexFormat.CD_ANNOTATIONS_OFF).let {
                if (it != 0L) requireIn(DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM, it, "class_defs[$i].annotations_off")
            }
            b.u32(s + DexFormat.CD_CLASS_DATA_OFF).let {
                if (it != 0L) requireIn(DexFormat.TYPE_CLASS_DATA_ITEM, it, "class_defs[$i].class_data_off")
            }
            b.u32(s + DexFormat.CD_STATIC_VALUES_OFF).let {
                if (it != 0L) requireIn(DexFormat.TYPE_ENCODED_ARRAY_ITEM, it, "class_defs[$i].static_values_off")
            }
        }
        items.forEach { item ->
            when (item.type) {
                DexFormat.TYPE_CODE_ITEM -> {
                    val w = walked[item.type] ?: return@forEach
                    w.starts.forEach { s ->
                        val v = b.u32(s + DexFormat.CI_DEBUG_INFO_OFF)
                        if (v != 0L) requireIn(DexFormat.TYPE_DEBUG_INFO_ITEM, v, "code_item@$s.debug_info_off")
                    }
                }
                DexFormat.TYPE_ANNOTATION_SET_ITEM -> {
                    val w = walked[item.type] ?: return@forEach
                    w.starts.forEach { s ->
                        val n = b.u32AsInt(s, "annotation_set size")
                        repeat(n) { k ->
                            requireIn(DexFormat.TYPE_ANNOTATION_ITEM, b.u32(s + 4 + k * 4), "annotation_set@$s[$k]")
                        }
                    }
                }
                DexFormat.TYPE_ANNOTATION_SET_REF_LIST -> {
                    val w = walked[item.type] ?: return@forEach
                    w.starts.forEach { s ->
                        val n = b.u32AsInt(s, "annotation_set_ref_list size")
                        repeat(n) { k ->
                            requireIn(
                                DexFormat.TYPE_ANNOTATION_SET_ITEM,
                                b.u32(s + 4 + k * 4), "annotation_set_ref_list@$s[$k]",
                            )
                        }
                    }
                }
                DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM -> {
                    val w = walked[item.type] ?: return@forEach
                    w.starts.forEach { s ->
                        val ca = b.u32(s)
                        if (ca != 0L) requireIn(DexFormat.TYPE_ANNOTATION_SET_ITEM, ca, "annotations_directory@$s.class_annotations_off")
                        val fs = b.u32AsInt(s + 4, "fs")
                        val ms = b.u32AsInt(s + 8, "ms")
                        val ps = b.u32AsInt(s + 12, "ps")
                        repeat(fs + ms) { k ->
                            val v = b.u32(s + 16 + k * 8 + 4)
                            if (v != 0L) requireIn(DexFormat.TYPE_ANNOTATION_SET_ITEM, v, "annotations_directory@$s.set[$k]")
                        }
                        repeat(ps) { k ->
                            val v = b.u32(s + 16 + (fs + ms + k) * 8 + 4)
                            if (v != 0L) requireIn(
                                DexFormat.TYPE_ANNOTATION_SET_REF_LIST, v,
                                "annotations_directory@$s.refList[$k]",
                            )
                        }
                    }
                }
                DexFormat.TYPE_MAP_LIST -> {
                    // map 里每项的 offset 必须是**它自己那个 type 的段起点**
                    val inner = b.u32AsInt(item.offset, "map_list size")
                    repeat(inner) { k ->
                        val o = item.offset + 4 + k * DexFormat.MAP_ITEM_WIDTH
                        val t = b.u16(o)
                        val off = b.u32(o + 8)
                        val arr = starts[t]
                        if (arr != null && arr.binarySearch(off.toInt()) < 0) {
                            bad(12, "map_list[$k]（type=0x${t.toString(16)}）的 offset=$off " +
                                "不是该段的 item 起点（${arr.size} 个起点）")
                        }
                    }
                }
                else -> Unit
            }
        }
    }
}
