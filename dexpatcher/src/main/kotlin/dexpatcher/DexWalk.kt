package dexpatcher

/**
 * 「把 map_list 列的每一段走一遍」的原语：**段内每个 item 的起点与长度**。
 *
 * ## 为什么要有它（2026-12-24 加，为 L2 与 DexVerify）
 *
 * ART 校验器按 `map_list` 逐段做两件事（`dex_file_verifier.cc`）：
 * 1. `CheckIntraSection`：从段的 `offset` 起**顺序**解析 `size` 个 item，
 *    每个 item 只按它自己类型决定的长度前进（不读任何「下一个从哪开始」的信息）；
 * 2. `CheckPadding`：段与段之间只能有**全零**填充，且填充量小于下一段的对齐。
 *
 * 所以「段走完正好停在下一段起点」这件事是本工程的产物**必须**成立的不变量。
 * 而 `PoolInjector` / L2 都会改动段内内容（item 变长、增删），
 * 一旦算错，**dexlib2 照样能读、结构自检也可能全绿，只有 ART 拒收**。
 * 把「走一遍」抽成共用原语，是为了让
 * 「写之前算长度」与「写完自检」用**同一份**规则 —— 两处各写一份必然漂移。
 *
 * ⚠️ 各类型的**对齐**（1 字节 vs 4 字节）照 ART 的 `CheckIntraSectionIterate`：
 * 见 [DexSectionLayout.alignmentOf]（同一个判据，两处共用一个实现）。
 */
internal object DexWalk {

    /** `map_list` 的一项。 */
    class MapItem(val type: Int, val count: Int, val offset: Int)

    /**
     * 走完一段的结果：每个 item 的起点 + 段尾位置（未做向下一段的对齐）。
     *
     * ⚠️ **`starts` 是严格升序的**（每个 item 长度都 > 0，对齐只会再推后）——
     * `DexVerify` 的引用完整性检查靠这一点用 `binarySearch`（见那里的注释）。
     * 改 `walk` 时别破坏这个不变量。
     */
    class Walked(val starts: IntArray, val end: Int)

    /** 读 `map_list`，按 `offset` 升序返回（含 `map_list` 自己那一项）。 */
    fun mapItems(dex: ByteArray): List<MapItem> {
        val b = DexBuffer(dex)
        val mapOff = b.u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        val n = b.u32AsInt(mapOff, "map_count")
        val out = ArrayList<MapItem>(n)
        for (i in 0 until n) {
            val o = mapOff + 4 + i * DexFormat.MAP_ITEM_WIDTH
            out += MapItem(b.u16(o), b.u32AsInt(o + 4, "map size"), b.u32AsInt(o + 8, "map offset"))
        }
        return out
    }

    /** 对齐到 [alignment] 的整数倍（[alignment] ≤ 1 时原样返回）。 */
    fun alignUp(pos: Int, alignment: Int): Int {
        if (alignment <= 1) return pos
        val m = pos % alignment
        return if (m == 0) pos else pos + (alignment - m)
    }

    /** 一个「绝对偏移字段」：它在文件里的位置与它当前的值。 */
    class OffsetField(val pos: Int, val value: Long, val what: String)

    /**
     * 枚举 dex 里**所有**「指向文件内某处」的绝对偏移字段（不含 `class_data_item` 里的
     * `code_off` —— 那个是 uleb128，在 [codeOffFields] 里单独给）。
     *
     * 为什么要枚举：L2（段内 memmove）会让某个位置之后的所有字节平移，**每个**绝对
     * 偏移都要跟着改。漏一个的表现是「dexlib2 能读、结构自检全绿，只有 ART 拒收
     * / 运行时跳飞」。所以这里把「哪些字段是绝对偏移」这件事集中一处，
     * 由 [DexVerify] 的「引用完整性」检查（检查#12）交叉验证 —— 漏了会被抓到。
     *
     * 覆盖（照 dex 格式规范逐条）：
     * - `string_ids[i]` → `string_data_item`
     * - `proto_ids[i].parameters_off` → `type_list`
     * - `class_def_item` 的 `interfaces_off` / `annotations_off` / `class_data_off` / `static_values_off`
     * - `code_item.debug_info_off`
     * - `annotation_set_item` 的 entries → `annotation_item`
     * - `annotation_set_ref_list` 的 entries → `annotation_set_item`
     * - `annotations_directory_item` 的 `class_annotations_off` 与三张表的第二列
     * - `map_list` 每项的 `offset`
     * - header 的 8 个段偏移（`map_off` / 六张表 + `data_off`）
     */
    fun absoluteOffsetFields(dex: ByteArray): List<OffsetField> {
        val b = DexBuffer(dex)
        val out = ArrayList<OffsetField>(4096)

        fun add(pos: Int, what: String) {
            val v = b.u32(pos)
            if (v != 0L) out += OffsetField(pos, v, what)
        }

        // header：8 个段偏移
        add(DexFormat.H_MAP_OFF, "header.map_off")
        add(DexFormat.H_STRING_IDS_OFF, "header.string_ids_off")
        add(DexFormat.H_TYPE_IDS_OFF, "header.type_ids_off")
        add(DexFormat.H_PROTO_IDS_OFF, "header.proto_ids_off")
        add(DexFormat.H_FIELD_IDS_OFF, "header.field_ids_off")
        add(DexFormat.H_METHOD_IDS_OFF, "header.method_ids_off")
        add(DexFormat.H_CLASS_DEFS_OFF, "header.class_defs_off")
        add(DexFormat.H_DATA_OFF, "header.data_off")

        // string_ids
        val stringIdsOff = b.u32AsInt(DexFormat.H_STRING_IDS_OFF, "so")
        repeat(b.u32AsInt(DexFormat.H_STRING_IDS_SIZE, "ss")) { i ->
            add(stringIdsOff + i * 4, "string_ids[$i]")
        }
        // proto_ids.parameters_off（每项 12 字节，parameters_off 在 +8）
        val protoOff = b.u32AsInt(DexFormat.H_PROTO_IDS_OFF, "po")
        repeat(b.u32AsInt(DexFormat.H_PROTO_IDS_SIZE, "ps")) { i ->
            add(protoOff + i * 12 + 8, "proto_ids[$i].parameters_off")
        }
        // class_def_item 的 4 个偏移
        val classDefsOff = b.u32AsInt(DexFormat.H_CLASS_DEFS_OFF, "co")
        repeat(b.u32AsInt(DexFormat.H_CLASS_DEFS_SIZE, "cs")) { i ->
            val s = classDefsOff + i * 32
            add(s + DexFormat.CD_INTERFACES_OFF, "class_defs[$i].interfaces_off")
            add(s + DexFormat.CD_ANNOTATIONS_OFF, "class_defs[$i].annotations_off")
            add(s + DexFormat.CD_CLASS_DATA_OFF, "class_defs[$i].class_data_off")
            add(s + DexFormat.CD_STATIC_VALUES_OFF, "class_defs[$i].static_values_off")
        }

        // 各数据段内部
        val items = mapItems(dex)
        items.forEach { item ->
            when (item.type) {
                DexFormat.TYPE_CODE_ITEM -> {
                    val w = runCatching { walk(dex, item) }.getOrNull() ?: return@forEach
                    w.starts.forEach { s -> add(s + DexFormat.CI_DEBUG_INFO_OFF, "code_item@$s.debug_info_off") }
                }
                DexFormat.TYPE_ANNOTATION_SET_ITEM -> {
                    val w = runCatching { walk(dex, item) }.getOrNull() ?: return@forEach
                    w.starts.forEach { s ->
                        val n = b.u32AsInt(s, "annotation_set size")
                        repeat(n) { k -> add(s + 4 + k * 4, "annotation_set@$s[$k]") }
                    }
                }
                DexFormat.TYPE_ANNOTATION_SET_REF_LIST -> {
                    val w = runCatching { walk(dex, item) }.getOrNull() ?: return@forEach
                    w.starts.forEach { s ->
                        val n = b.u32AsInt(s, "annotation_set_ref_list size")
                        repeat(n) { k -> add(s + 4 + k * 4, "annotation_set_ref_list@$s[$k]") }
                    }
                }
                DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM -> {
                    val w = runCatching { walk(dex, item) }.getOrNull() ?: return@forEach
                    w.starts.forEach { s ->
                        add(s, "annotations_directory@$s.class_annotations_off")
                        val fs = b.u32AsInt(s + 4, "fs")
                        val ms = b.u32AsInt(s + 8, "ms")
                        val ps = b.u32AsInt(s + 12, "ps")
                        repeat(fs + ms + ps) { k -> add(s + 16 + k * 8 + 4, "annotations_directory@$s.set[$k]") }
                    }
                }
                DexFormat.TYPE_MAP_LIST -> {
                    // ⚠️ `item.count` 是「map_list 这个类型有几个 item」（恒为 1），
                    //    不是「map_list 里有几项」—— 后者要去 map_list 的头部读。
                    val inner = b.u32AsInt(item.offset, "map_list size")
                    repeat(inner) { k ->
                        add(item.offset + 4 + k * DexFormat.MAP_ITEM_WIDTH + 8, "map_list[$k].offset")
                    }
                }
                else -> Unit
            }
        }
        return out
    }

    /**
     * `class_data_item` 里每个方法的 `code_off` 字段（**uleb128**，变长）的位置与值。
     *
     * 与 [absoluteOffsetFields] 分开的原因：别的偏移字段都是定宽 u32，可以原位改；
     * `code_off` 是 uleb128，值变了**字节数可能也变**（127→128 就从 1 字节变 2 字节），
     * 那会让整个 `class_data_item` 变长 → 段内布局连锁变化。
     * 所以 L2 把它当**前置条件**：算出来发现长度会变就 `Failed`（交回 L3）。
     */
    class CodeOffField(val pos: Int, val value: Long, val len: Int, val what: String)

    fun codeOffFields(dex: ByteArray): List<CodeOffField> {
        val out = ArrayList<CodeOffField>(4096)
        val item = mapItems(dex).firstOrNull { it.type == DexFormat.TYPE_CLASS_DATA_ITEM } ?: return out
        val w = walk(dex, item)
        w.starts.forEach { s ->
            var p = s
            fun rd(): Long {
                val (v, n) = Leb128.readUleb128(dex, p)
                p += n
                return v
            }
            val sf = rd().toInt(); val inf = rd().toInt(); val dm = rd().toInt(); val vm = rd().toInt()
            repeat(sf + inf) { rd(); rd() }
            repeat(dm + vm) { i ->
                rd(); rd()
                val start = p
                val (v, n) = Leb128.readUleb128(dex, p)
                p += n
                if (v != 0L) out += CodeOffField(start, v, n, "class_data@$s.code_off[$i]")
            }
        }
        return out
    }

    /**
     * 走一段：返回 `count` 个 item 的起点与段尾。
     *
     * @throws IllegalArgumentException 结构读不下去（越界 / 未知类型）
     */
    fun walk(dex: ByteArray, item: MapItem): Walked {
        val al = DexSectionLayout.alignmentOf(item.type)
        val starts = IntArray(item.count)
        var pos = item.offset
        for (i in 0 until item.count) {
            pos = alignUp(pos, al)
            if (pos < 0 || pos >= dex.size) {
                throw IllegalArgumentException(
                    "段 type=0x${item.type.toString(16)} 第 $i 个 item 的起点 $pos 越界（文件 ${dex.size}）"
                )
            }
            starts[i] = pos
            pos += itemLength(dex, item.type, pos)
            if (pos > dex.size) {
                throw IllegalArgumentException(
                    "段 type=0x${item.type.toString(16)} 第 $i 个 item（@$pos）超出文件末尾 ${dex.size}"
                )
            }
        }
        return Walked(starts, pos)
    }

    /** 一个 item 的字节长度（不含「下一个 item 起点」的对齐填充）。 */
    fun itemLength(dex: ByteArray, type: Int, pos: Int): Int = when (type) {
        DexFormat.TYPE_HEADER_ITEM -> DexFormat.HEADER_SIZE
        DexFormat.TYPE_STRING_ID_ITEM -> 4
        DexFormat.TYPE_TYPE_ID_ITEM -> 4
        DexFormat.TYPE_PROTO_ID_ITEM -> 12
        DexFormat.TYPE_FIELD_ID_ITEM -> 8
        DexFormat.TYPE_METHOD_ID_ITEM -> 8
        DexFormat.TYPE_CLASS_DEF_ITEM -> DexFormat.CLASS_DEF_WIDTH
        DexFormat.TYPE_MAP_LIST ->
            4 + 12 * DexBuffer(dex).u32AsInt(pos, "map_list count")
        DexFormat.TYPE_STRING_DATA_ITEM -> stringDataLength(dex, pos)
        DexFormat.TYPE_TYPE_LIST -> 4 + 2 * DexBuffer(dex).u32AsInt(pos, "type_list size")
        DexFormat.TYPE_ANNOTATION_SET_ITEM ->
            4 + 4 * DexBuffer(dex).u32AsInt(pos, "annotation_set size")
        DexFormat.TYPE_ANNOTATION_SET_REF_LIST ->
            4 + 4 * DexBuffer(dex).u32AsInt(pos, "annotation_set_ref_list size")
        DexFormat.TYPE_ANNOTATION_ITEM -> annotationItemLength(dex, pos)
        DexFormat.TYPE_ENCODED_ARRAY_ITEM -> encodedArrayLength(dex, pos)
        DexFormat.TYPE_CLASS_DATA_ITEM -> ClassDataItem.parse(dex, pos).byteLength
        DexFormat.TYPE_CODE_ITEM -> codeItemLength(dex, pos)
        DexFormat.TYPE_DEBUG_INFO_ITEM -> debugInfoLength(dex, pos)
        DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM -> annotationsDirectoryLength(dex, pos)
        else -> throw IllegalArgumentException("未知的段类型 0x${type.toString(16)}")
    }

    // ────────────────────── 各类型的长度 ──────────────────────

    /** `string_data_item`：`uleb128 utf16_size` + MUTF-8 字节 + 结尾 `00`。 */
    private fun stringDataLength(dex: ByteArray, pos: Int): Int {
        val (_, n) = Leb128.readUleb128(dex, pos)
        var p = pos + n
        // MUTF-8 里 U+0000 编成两字节 C0 80，所以内容中不会出现 0 字节 → 扫 0 即结尾
        while (p < dex.size && dex[p].toInt() != 0) p++
        require(p < dex.size) { "string_data @$pos 没有结尾的 00 字节" }
        return p + 1 - pos
    }

    /** `annotation_item`：1 字节 visibility + `encoded_annotation`。 */
    private fun annotationItemLength(dex: ByteArray, pos: Int): Int {
        var p = pos + 1
        val (_, n1) = Leb128.readUleb128(dex, p)          // type_idx
        p += n1
        val (size, n2) = Leb128.readUleb128(dex, p)       // 元素个数
        p += n2
        repeat(size.toInt()) {
            val (_, n3) = Leb128.readUleb128(dex, p)      // name_idx
            p += n3
            p = skipEncodedValue(dex, p)
        }
        return p - pos
    }

    /** `encoded_array_item`：`uleb128 size` + size 个 `encoded_value`。 */
    private fun encodedArrayLength(dex: ByteArray, pos: Int): Int {
        var p = pos
        val (size, n) = Leb128.readUleb128(dex, p)
        p += n
        repeat(size.toInt()) { p = skipEncodedValue(dex, p) }
        return p - pos
    }

    /**
     * 跳过一个 `encoded_value`，返回它之后的位置。
     *
     * ⚠️ 索引类负载**不是** uleb128：长度是 `value_arg + 1` 字节（1~4）。
     * 判据与 [EncodedValueRemapper.readAndWrite] 同源（那里是写，这里是跳）。
     */
    fun skipEncodedValue(dex: ByteArray, pos: Int): Int {
        val b = dex[pos].toInt() and 0xFF
        val valueType = b and 0x1F
        val valueArg = (b ushr 5) and 0x07
        var p = pos + 1
        when (valueType) {
            // 索引类：value_arg + 1 字节
            0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B -> p += valueArg + 1
            // 数值类：value_arg + 1 字节
            0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11 -> p += valueArg + 1
            // 无负载
            0x1E, 0x1F -> Unit
            // 内联 annotation
            0x1D -> {
                val (_, n1) = Leb128.readUleb128(dex, p); p += n1     // type_idx
                val (size, n2) = Leb128.readUleb128(dex, p); p += n2
                repeat(size.toInt()) {
                    val (_, n3) = Leb128.readUleb128(dex, p); p += n3
                    p = skipEncodedValue(dex, p)
                }
            }
            // 数组
            0x1C -> {
                val (count, n1) = Leb128.readUleb128(dex, p); p += n1
                repeat(count.toInt()) { p = skipEncodedValue(dex, p) }
            }
            else -> throw IllegalArgumentException(
                "未知的 encoded_value 类型 0x${valueType.toString(16)} @$pos"
            )
        }
        if (p > dex.size) throw IllegalArgumentException("encoded_value @$pos 越界（读到 $p，文件 ${dex.size}）")
        return p
    }

    /** `annotations_directory_item`：16 字节头 + 每项 8 字节。 */
    private fun annotationsDirectoryLength(dex: ByteArray, pos: Int): Int {
        val b = DexBuffer(dex)
        val fs = b.u32AsInt(pos + 4, "fields_size")
        val ms = b.u32AsInt(pos + 8, "annotated_methods_size")
        val ps = b.u32AsInt(pos + 12, "annotated_parameters_size")
        return 16 + 8 * (fs + ms + ps)
    }

    /**
     * `code_item` 的字节长度（含 tries 的 4 字节对齐填充与 handler_list）。
     *
     * 结构见 [CodeItemBuilder] 的注释；`tries_size > 0` 时指令区是奇数个字要补 2 字节。
     */
    private fun codeItemLength(dex: ByteArray, pos: Int): Int {
        val b = DexBuffer(dex)
        val insnsSize = b.u32AsInt(pos + DexFormat.CI_INSNS_SIZE, "insns_size")
        val triesSize = b.u16(pos + DexFormat.CI_TRIES_SIZE)
        var p = pos + DexFormat.CODE_ITEM_HEADER + insnsSize * 2
        if (p > dex.size) throw IllegalArgumentException("code_item @$pos 的指令区越界")
        if (triesSize == 0) return p - pos
        if ((insnsSize and 1) != 0) p += 2            // tries 必须 4 字节对齐
        p += triesSize * 8
        if (p > dex.size) throw IllegalArgumentException("code_item @$pos 的 try 区越界")
        // encoded_catch_handler_list
        val (count, n0) = Leb128.readUleb128(dex, p)
        p += n0
        repeat(count.toInt()) {
            val (rawSize, n1) = Leb128.readSleb128(dex, p)
            p += n1
            repeat(kotlin.math.abs(rawSize).toInt()) {
                val (_, n2) = Leb128.readUleb128(dex, p); p += n2   // type_idx
                val (_, n3) = Leb128.readUleb128(dex, p); p += n3   // addr
            }
            if (rawSize <= 0) {
                val (_, n4) = Leb128.readUleb128(dex, p); p += n4   // catch_all_addr
            }
        }
        if (p > dex.size) throw IllegalArgumentException("code_item @$pos 的 handler_list 越界")
        return p - pos
    }

    /** `debug_info_item`：uleb 头 + 状态机，直到 `DBG_END_SEQUENCE(0x00)`（含）。 */
    private fun debugInfoLength(dex: ByteArray, pos: Int): Int {
        var p = pos
        val (_, n1) = Leb128.readUleb128(dex, p); p += n1            // line_start
        val (paramsSize, n2) = Leb128.readUleb128(dex, p); p += n2   // parameters_size
        repeat(paramsSize.toInt()) {
            val (_, n3) = Leb128.readUleb128(dex, p); p += n3        // parameter_name (uleb128p1)
        }
        var guard = 0
        while (p < dex.size) {
            require(guard++ < 10_000_000) { "debug_info @$pos 状态机疑似死循环" }
            val op = dex[p].toInt() and 0xFF
            p++
            when (op) {
                0x00 -> return p - pos                                   // END_SEQUENCE
                0x01, 0x02 -> {                                          // ADVANCE_PC / ADVANCE_LINE
                    val (_, n) = if (op == 0x01) Leb128.readUleb128(dex, p) else Leb128.readSleb128(dex, p)
                    p += n
                }
                0x03, 0x04 -> {                                          // START_LOCAL / _EXTENDED
                    val (_, a) = Leb128.readUleb128(dex, p); p += a        // 寄存器
                    val (_, b) = Leb128.readUleb128(dex, p); p += b        // name_idx
                    val (_, c) = Leb128.readUleb128(dex, p); p += c        // type_idx
                    if (op == 0x04) { val (_, d) = Leb128.readUleb128(dex, p); p += d }
                }
                0x05, 0x06 -> { val (_, a) = Leb128.readUleb128(dex, p); p += a }   // END/RESTART_LOCAL
                0x07, 0x08 -> Unit                                       // PROLOGUE_END / EPILOGUE_BEGIN
                0x09 -> { val (_, a) = Leb128.readUleb128(dex, p); p += a }          // SET_FILE
                else -> Unit                                             // 0x0a..0xff 特殊（带行号）
            }
        }
        throw IllegalArgumentException("debug_info @$pos 没有 END_SEQUENCE，读到文件末尾")
    }
}
