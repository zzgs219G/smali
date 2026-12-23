package dexpatcher

import java.security.MessageDigest
import java.util.zip.Adler32

/**
 * **把指定方法标成 `native`**（`access_flags |= ACC_NATIVE`、`code_off = 0`）。
 *
 * 这是 Dex2C / artifact-pipeline 的 **mark-native** 那一步在 dex 字节层的实现：
 * 「方法体抽走 → 方法变 native，由 so 里的同名符号接管」。
 * 两个消费方现在都在 smali 文本层做（apktool 解包 → 改 smali → 回编），
 * 本类提供不反汇编、不回编整包的做法。
 *
 * ## 难点：`class_data` 的长度会变
 *
 * `encoded_method` 的 `access_flags` 是 **uleb128**：
 *
 * ```
 *   0x1（public）          → 1 字节
 *   0x101（public|native） → 2 字节      ← 变长了
 *   code_off（原为 0x12345）→ 0（native）  ← 变短了
 * ```
 *
 * 实测样本 dex：单个方法的净变化是 `-3..+1` 字节（两处叠加），
 * **整个 class_data 段的长度会变**。而 class_data 段之后还有 5 个小段
 * （encoded_array / annotation_set_item / annotation_set_ref_list /
 * annotations_directory / map_list），它们全是**绝对偏移**互相引用：
 * `class_def.annotations_off`（503 个）、`static_values_off`（50 个）、
 * 注解目录 → annotation_set → annotation_item 的链。
 * 一旦这 5 段后移，这些引用全部要跟着修 —— 要解析三套变长注解结构。
 *
 * ## 做法：**不移动那 5 段**，改为把 class_data 段搬到文件末尾
 *
 * ```
 * 原： [0, cdStart) [class_data 段] [5 个小段] [map_list]
 * 新： [0, cdStart) [全零填充]      [5 个小段] [新 class_data] [新 map_list]
 * ```
 *
 * - 旧 class_data 区域**清零**：段间只允许全零填充（ART `CheckPadding`），
 *   而清空后的区域正好满足 —— 那 5 个小段的位置**一个字节都不动**，
 *   所以它们的注解链、`annotations_off` / `static_values_off` 全部保持有效。
 * - 只需要修：**所有 class_def 的 `class_data_off`**（6680 个）、
 *   `map_list` 里 `class_data` 与 `map_list` 两个 offset、header 三处。
 *
 * 代价：文件 +旧 class_data 的长度（样本 +321 KB）。但那些是**全零字节**，
 * deflate 后实测只 +334 字节（APK 里的 dex 本来就是压缩的）。
 *
 * ## 边界
 *
 * - 只改 `access_flags` / `code_off`，**不删也不移动** `code_item`
 *   （旧的留在原地成为孤儿 —— 不移动任何既有数据的前提，ART 允许孤儿）。
 * - `<init>` / `<clinit>` 拒绝标 native（dex 校验会拒：构造器不能是 native）。
 * - 已是 native 的跳过（幂等）。
 */
object MarkNative {

    /** `ACC_NATIVE`。 */
    private const val ACC_NATIVE = 0x100L

    sealed interface Result {
        data class Ok(
            val dex: ByteArray,
            /** 实际标成 native 的方法数 */
            val markedCount: Int,
            /** 跳过的（已是 native / 构造器 / 没找到） */
            val skipped: List<String>,
            val note: String,
        ) : Result {
            override fun toString(): String =
                "Ok(marked=$markedCount, skipped=${skipped.size}, dex=${dex.size}B)"
        }

        data class Failed(val reason: String) : Result
    }

    /**
     * 把 [targets] 里的方法标成 native。
     *
     * @param targets (类描述符, 方法名, 签名)——形如
     *                `("Lcom/foo/Bar;", "onCreate", "(Landroid/os/Bundle;)V")`
     *                （与 Dex2C 的 compiled_methods.txt 同形，没有 `->`）
     */
    fun mark(
        dexBytes: ByteArray,
        targets: List<Triple<String, String, String>>,
    ): Result {
        if (targets.isEmpty()) return Result.Failed("没有目标方法")
        val src = DexBuffer(dexBytes)
        runCatching { validateHeader(src) }.getOrElse {
            return Result.Failed(it.message ?: "dex 头部校验失败")
        }

        val classDefsOff = src.u32AsInt(DexFormat.H_CLASS_DEFS_OFF, "class_defs_off")
        val classDefsSize = src.u32AsInt(DexFormat.H_CLASS_DEFS_SIZE, "class_defs_size")

        // ── 1. 读 class_defs → (defOff, 类名, class_data_off) ──
        data class Cls(val defOff: Int, val name: String, val cdataOff: Int)
        val classes = ArrayList<Cls>(classDefsSize)
        for (i in 0 until classDefsSize) {
            val off = classDefsOff + i * DexFormat.CLASS_DEF_WIDTH
            val typeIdx = src.u32AsInt(off + DexFormat.CD_CLASS_IDX, "class_idx")
            val cdataOff = src.u32AsInt(off + DexFormat.CD_CLASS_DATA_OFF, "class_data_off")
            classes += Cls(off, typeName(src, typeIdx) ?: "", cdataOff)
        }

        // class_data 段的边界：段起点 = map 里的 class_data 项；
        // 段尾 = 第一个 offset 大于它的 map 项（必有 map_list 兜底）。
        val mapOff = src.u32AsInt(DexFormat.H_MAP_OFF, "map_off")
        val mapCount = src.u32AsInt(mapOff, "map count")
        val mapItems = ArrayList<MapItem>(mapCount)
        repeat(mapCount) { i ->
            val o = mapOff + 4 + i * DexFormat.MAP_ITEM_WIDTH
            mapItems += MapItem(src.u16(o), src.u32AsInt(o + 4, "size"), src.u32AsInt(o + 8, "off"))
        }
        val cdItem = mapItems.firstOrNull { it.type == DexFormat.TYPE_CLASS_DATA_ITEM }
            ?: return Result.Failed("map 里没有 class_data_item 项")
        val cdStart = cdItem.off
        val cdEnd = mapItems.filter { it.off > cdStart }.minOfOrNull { it.off }
            ?: return Result.Failed("找不到 class_data 段之后的结构")

        // ── 2. 按 class_data_off 排序（段内顺序），逐类改受影响的条目 ──
        val ordered = classes.filter { it.cdataOff != 0 }.sortedBy { it.cdataOff }
        val wanted: Set<TargetKey> = targets.map { TargetKey(it.first, it.second, it.third) }.toSet()
        val skipped = ArrayList<String>()
        var marked = 0

        val newCdOffsets = HashMap<Int, Int>()   // defOff → 新 class_data_off
        val cdBuf = GrowableBuffer(cdEnd - cdStart + 64)

        for (c in ordered) {
            val parsed = runCatching { ClassDataItem.parse(dexBytes, c.cdataOff) }.getOrNull()
                ?: return Result.Failed("解析 ${c.name} 的 class_data_item 失败（@0x${c.cdataOff.toString(16)}）")

            val direct = parsed.directMethods.toMutableList()
            val virtual = parsed.virtualMethods.toMutableList()
            var touched = false

            // direct 段
            parsed.directMethodIndices.forEachIndexed { i, midx ->
                val t = methodTriple(src, midx) ?: Unit.let { return@forEachIndexed }
                if (TargetKey(t.cls, t.name, t.sig) !in wanted) return@forEachIndexed
                val m = direct[i]
                when {
                    t.name == "<init>" || t.name == "<clinit>" -> {
                        skipped += "${t.cls}->${t.name}${t.sig}（构造器不能 native）"
                    }
                    m.accessFlags and ACC_NATIVE != 0L -> {
                        skipped += "${t.cls}->${t.name}${t.sig}（已是 native）"
                    }
                    else -> {
                        direct[i] = m.copy(accessFlags = m.accessFlags or ACC_NATIVE, codeOff = 0L)
                        marked++
                        touched = true
                    }
                }
            }
            // virtual 段
            parsed.virtualMethodIndices.forEachIndexed { i, midx ->
                val t = methodTriple(src, midx) ?: Unit.let { return@forEachIndexed }
                if (TargetKey(t.cls, t.name, t.sig) !in wanted) return@forEachIndexed
                val m = virtual[i]
                when {
                    t.name == "<init>" || t.name == "<clinit>" -> {
                        skipped += "${t.cls}->${t.name}${t.sig}（构造器不能 native）"
                    }
                    m.accessFlags and ACC_NATIVE != 0L -> {
                        skipped += "${t.cls}->${t.name}${t.sig}（已是 native）"
                    }
                    else -> {
                        virtual[i] = m.copy(accessFlags = m.accessFlags or ACC_NATIVE, codeOff = 0L)
                        marked++
                        touched = true
                    }
                }
            }

            val bytes = if (touched) {
                val p2 = parsed.copy(
                    directMethods = direct,
                    virtualMethods = virtual,
                    directCodeOffsets = direct.map { it.codeOff },
                    virtualCodeOffsets = virtual.map { it.codeOff },
                )
                ClassDataItem.rebuild(p2, isDirect = true, newCodeOffsets = p2.directCodeOffsets)
            } else {
                dexBytes.copyOfRange(c.cdataOff, c.cdataOff + parsed.byteLength)
            }
            newCdOffsets[c.defOff] = cdBuf.position   // 相对新 class_data 段起点
            cdBuf.bytes(bytes)
        }

        // 没找到的目标
        val hitKeys = HashSet<TargetKey>()
        for (c in ordered) {
            val parsed = runCatching { ClassDataItem.parse(dexBytes, c.cdataOff) }.getOrNull() ?: continue
            (parsed.directMethodIndices + parsed.virtualMethodIndices).forEach { midx ->
                val t = methodTriple(src, midx)
                if (t != null) hitKeys.add(TargetKey(t.cls, t.name, t.sig))
            }
        }
        wanted.filter { it !in hitKeys }.forEach { skipped.add("${it.cls}->${it.name}${it.sig}（dex 里没有）") }

        if (marked == 0) {
            return Result.Failed(
                "没有任何目标被标成 native：" + skipped.take(3).joinToString("; ")
            )
        }

        val newCdBytes = cdBuf.toByteArray()

        // ── 3. 拼新文件：旧 class_data 区清零（保持那 5 段不动），新段放末尾 ──
        val oldDataOff = src.u32AsInt(DexFormat.H_DATA_OFF, "data_off")
        val out = GrowableBuffer(dexBytes.size + newCdBytes.size + 64)
        out.bytes(dexBytes, 0, cdStart)
        // 旧 class_data 区域清零：ART 要求段间只能全零填充
        repeat(cdEnd - cdStart) { out.u8(0) }
        // 5 个小段原样拷贝（位置不变 → 它们的注解链/偏移引用全部仍有效）
        out.bytes(dexBytes, cdEnd, mapOff - cdEnd)

        // 新 class_data 段（1 字节对齐即可，这里取 4 对齐更省心）
        out.align(4)
        val newCdStart = out.position
        out.bytes(newCdBytes)

        // 新 map_list（必须文件最后）
        out.align(4)
        val newMapOff = out.position
        val rebuiltMap = mapItems.map {
            when (it.type) {
                DexFormat.TYPE_CLASS_DATA_ITEM -> MapItem(it.type, it.size, newCdStart)
                DexFormat.TYPE_MAP_LIST -> MapItem(it.type, it.size, newMapOff)
                else -> it
            }
        }.sortedBy { it.off }
        out.u32(rebuiltMap.size.toLong())
        for (it in rebuiltMap) {
            out.u16(it.type)
            out.u16(0)
            out.u32(it.size.toLong())
            out.u32(it.off.toLong())
        }

        // ── 4. 回填：每个 class_def 的 class_data_off（新位置）+ header ──
        for (c in ordered) {
            val rel = newCdOffsets[c.defOff]
                ?: return Result.Failed("内部错误：${c.name} 没有新 class_data_off")
            out.patchU32(c.defOff + DexFormat.CD_CLASS_DATA_OFF, (newCdStart + rel).toLong())
        }
        val newSize = out.position
        out.patchU32(DexFormat.H_MAP_OFF, newMapOff.toLong())
        out.patchU32(DexFormat.H_FILE_SIZE, newSize.toLong())
        out.patchU32(DexFormat.H_DATA_SIZE, (newSize - oldDataOff).toLong())

        // ── 5. checksum + signature（必须最后）──
        val result = out.toByteArray()
        val sha1 = MessageDigest.getInstance("SHA-1")
        sha1.update(result, 0x20, result.size - 0x20)
        System.arraycopy(sha1.digest(), 0, result, 0x0C, 20)
        val adler = Adler32()
        adler.update(result, 0x0C, result.size - 0x0C)
        val sum = adler.value.toInt()
        result[0x08] = (sum and 0xFF).toByte()
        result[0x09] = ((sum ushr 8) and 0xFF).toByte()
        result[0x0A] = ((sum ushr 16) and 0xFF).toByte()
        result[0x0B] = ((sum ushr 24) and 0xFF).toByte()

        // ⚠️ 结构自检（0.2.10 补）：`MarkNative` 是**第三条写路径**（另两条：
        //    `PoolInjector` 0.2.8 接、`DexEdit` 0.2.4 接）。它改的是
        //    `access_flags |= 0x100` + `code_off = 0`，并重排 class_data 段 ——
        //    改坏了同样是「dexlib2 能读、只有 ART 拒收」。
        val v = DexVerify.check(result)
        if (!v.clean) {
            return Result.Failed(
                "标 native 后结构自检失败（已放弃，不交出坏 dex）：${v.problems.take(5)}"
            )
        }

        return Result.Ok(
            dex = result,
            markedCount = marked,
            skipped = skipped,
            note = "标 native $marked 个；旧 class_data 区(${cdEnd - cdStart}B)清零，" +
                "新段(${newCdBytes.size}B)放到文件尾；文件 ${dexBytes.size} → ${result.size} " +
                "(+${result.size - dexBytes.size}，全零区压缩后几乎不占体积)",
        )
    }

    // ────────────────────── 内部 ──────────────────────

    private data class MapItem(val type: Int, val size: Int, val off: Int)

    private data class TargetKey(val cls: String, val name: String, val sig: String)

    private data class MethodTriple(val cls: String, val name: String, val sig: String)

    private fun validateHeader(src: DexBuffer) {
        require(src.size >= DexFormat.HEADER_SIZE) { "dex 太小：${src.size} 字节" }
        require(src.matches(DexFormat.H_MAGIC, DexFormat.MAGIC_PREFIX)) { "不是 dex（魔数不对）" }
    }

    private fun stringAt(src: DexBuffer, stringIdx: Int): String? = try {
        val idsOff = src.u32AsInt(DexFormat.H_STRING_IDS_OFF, "string_ids_off")
        val sdo = src.u32AsInt(idsOff + stringIdx * 4, "string_data_off")
        Mutf8Codec.readOne(src.raw(), sdo).first
    } catch (_: Exception) {
        null
    }

    private fun typeName(src: DexBuffer, typeIdx: Int): String? = try {
        val idsOff = src.u32AsInt(DexFormat.H_TYPE_IDS_OFF, "type_ids_off")
        stringAt(src, src.u32AsInt(idsOff + typeIdx * 4, "descriptor_idx"))
    } catch (_: Exception) {
        null
    }

    /** `method_ids[midx]` → (类, 名, 签名)。签名形如 `(ILjava/lang/String;)V`。 */
    private fun methodTriple(src: DexBuffer, midx: Long): MethodTriple? = try {
        val idsOff = src.u32AsInt(DexFormat.H_METHOD_IDS_OFF, "method_ids_off")
        val o = idsOff + midx.toInt() * 8
        val clsIdx = src.u16(o)
        val protoIdx = src.u16(o + 2)
        val nameIdx = src.u32AsInt(o + 4, "name_idx")
        val cls = typeName(src, clsIdx) ?: return null
        val name = stringAt(src, nameIdx) ?: return null
        val sig = protoSignature(src, protoIdx) ?: return null
        MethodTriple(cls, name, sig)
    } catch (_: Exception) {
        null
    }

    private fun protoSignature(src: DexBuffer, protoIdx: Int): String? = try {
        val idsOff = src.u32AsInt(DexFormat.H_PROTO_IDS_OFF, "proto_ids_off")
        val o = idsOff + protoIdx * 12
        val retIdx = src.u32AsInt(o + 4, "return_type_idx")
        val paramsOff = src.u32AsInt(o + 8, "parameters_off")
        val sb = StringBuilder("(")
        if (paramsOff != 0) {
            val n = src.u32AsInt(paramsOff, "type_list size")
            for (i in 0 until n) {
                val tIdx = src.u16(paramsOff + 4 + i * 2)
                sb.append(typeName(src, tIdx) ?: return null)
            }
        }
        sb.append(')').append(typeName(src, retIdx) ?: return null).toString()
    } catch (_: Exception) {
        null
    }
}
