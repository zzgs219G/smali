package dexpatcher

/**
 * 只读查询面 —— 消费方（jian_box / Dex2C / artifact-pipeline）**不该 import dexlib2**。
 *
 * ── 为什么要有它（§1.5 A，2026-12-23）──
 * 现在 jian_box 那 4 个文件各自
 * `import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile` 写一遍
 * （`ClassInspector.kt`(65 行) / `InjectIdempotency.kt`(130) /
 *   `PackIntegrity.kt`(198) / `PayloadBaker.kt`(190)）
 * ⇒ **dexlib2 的读 API 直接泄漏到消费方**。
 * 这正是「DexPatcher 该包起来」的信号：消费方不该知道我们内部用 dexlib2 读
 * （也就永远换不掉 / 升不了级）。
 *
 * ⚠️ 三条纪律（做这一块时定的）：
 * 1. **别把 dexlib2 的类型泄漏进 API 签名** —— 返回自己的 data class
 * 2. **读 dex 一律用 [DexOpcodes.forBytes]**（`getDefault()` 会把版本头降级成 035）
 * 3. **判「可解析」用 runCatching{}.getOrNull()**，不要把异常抛给调用方
 *    （APK 里可能有非 dex 残留 / 加密 dex）
 */
object DexQuery {

    /** 一个类的基本事实。 */
    data class ClassInfo(
        /** `Lcom/foo/Bar;` */
        val type: String,
        /** 父类；`Ljava/lang/Object;` 自己的父类是 null */
        val superclass: String?,
        val interfaces: List<String>,
        val methodCount: Int,
        val methods: List<MethodInfo>,
    )

    /** 一条方法（jian_box 的 `ExistingMethod` 就是这个的 methods 项）。 */
    data class MethodInfo(
        val name: String,
        /** `(Landroid/os/Bundle;)V` —— 与 `FastInjector.Spec.methodSignature` 同形 */
        val signature: String,
        val accessFlags: Int,
    ) {
        val isNative: Boolean get() = accessFlags and 0x100 != 0
        val hasBody: Boolean get() = !isNative
    }

    /** dex header 的计数（只读 header，不解析内容）。 */
    data class HeaderCounts(
        val stringIds: Int,
        val typeIds: Int,
        val protoIds: Int,
        val fieldIds: Int,
        val methodIds: Int,
        val classDefs: Int,
    )

    /**
     * 「这个 dex 是不是被加固过」的判定（4 条**确定性**判据）。
     *
     * @param clean true = 没发现问题
     * @param reasons 命中的判据（每条一句话；空 = clean）
     */
    data class Integrity(val clean: Boolean, val reasons: List<String>)

    private const val DEX_MAGIC = "dex\n"
    private const val HEADER_SIZE = 0x70
    private const val ENDIAN_TAG = 0x12345678

    /** 找某个类的基本事实。类不在（或 dex 读不开）→ null。 */
    fun classInfo(dexBytes: ByteArray, classType: String): ClassInfo? = runCatching {
        val df = DexBackedDexFile.open(dexBytes) ?: return null
        val cls = df.classes.firstOrNull { it.type == classType } ?: return null
        val methods = cls.methods.toList().map { m ->
            MethodInfo(
                name = m.name,
                signature = "(" + m.parameterTypes.joinToString("") + ")" + m.returnType,
                accessFlags = m.accessFlags,
            )
        }.distinctBy { it.name + it.signature }
        ClassInfo(
            type = cls.type,
            superclass = cls.superclass,
            interfaces = cls.interfaces.map { it.toString() },
            methodCount = methods.size,
            methods = methods,
        )
    }.getOrNull()

    /**
     * 这个类在不在 dex 里（**只看类定义**，不看字符串池）。
     *
     * 原 `DexCallInjector.containsClass`（2026-12-23 删 `DexCallInjector` 时搬来）——
     * 3 个消费方都在用（Dex2C 的 `d2cbridge.Main` 用它做 loader 冲突检测、
     * jian_box 的 `ApkInjectPipeline`、artifact-pipeline）。
     */
    fun containsClass(dexBytes: ByteArray, classType: String): Boolean = runCatching {
        val df = DexBackedDexFile.open(dexBytes) ?: return false
        df.classes.any { it.type == classType }
    }.getOrDefault(false)

    /**
     * 遍历 dex 里所有**类**名。
     *
     * ⚠️ 只读 `class_defs` —— **不是**字符串池（引用也会进池：实测踩过，
     * artifact-pipeline 的 `protect.sh:4239` 记了这件事）。
     */
    fun classNames(dexBytes: ByteArray): List<String> = runCatching {
        val df = DexBackedDexFile.open(dexBytes) ?: return emptyList()
        df.classes.map { it.type }.toList()
    }.getOrDefault(emptyList())

    /**
     * dex header 的计数（只读 header，不解析内容）。读不开 → null。
     *
     * ⚠️ 魔数不对也要返回 null —— 否则「一串垃圾字节恰好 ≥ 0x70 长」会读出一堆
     *    随机数（实测：`ByteArray(200){0x41}` → stringIds=1094795585）。
     */
    fun headerCounts(dexBytes: ByteArray): HeaderCounts? = runCatching {
        if (dexBytes.size < HEADER_SIZE) return null
        // 魔数必须是 dex\n（否则不是 dex，别把随机字节当 header 读）
        if (String(dexBytes, 0, 4, Charsets.US_ASCII) != DEX_MAGIC) return null
        val b = DexBuffer(dexBytes)
        HeaderCounts(
            stringIds = b.u32AsInt(DexFormat.H_STRING_IDS_SIZE, "string_ids_size"),
            typeIds = b.u32AsInt(DexFormat.H_TYPE_IDS_SIZE, "type_ids_size"),
            protoIds = b.u32AsInt(DexFormat.H_PROTO_IDS_SIZE, "proto_ids_size"),
            fieldIds = b.u32AsInt(DexFormat.H_FIELD_IDS_SIZE, "field_ids_size"),
            methodIds = b.u32AsInt(DexFormat.H_METHOD_IDS_SIZE, "method_ids_size"),
            classDefs = b.u32AsInt(DexFormat.H_CLASS_DEFS_SIZE, "class_defs_size"),
        )
    }.getOrNull()

    /**
     * 「这个 dex 是不是被加固过」—— 4 条**确定性**判据（jian_box `PackIntegrity.kt`
     * 论证过：阈值会误报）。
     *
     * 1. 魔数不是 `dex\n` → dex 被整体加密
     * 2. header 的 `file_size` ≠ 实际字节数 → 数据被拼接或截断
     * 3. `header_size` / `endian_tag` 非法 → 头部字段被破坏
     * 4. `class_defs_size > 0` 但 `string_ids_size == 0` → 自相矛盾
     *
     * ⚠️ **宁可漏报、不许误报**：把正常包判成加固包，用户会以为工具坏了。
     * （jian_box 实测过：数阈值那两条判据都会误报 —— 「类数太少」会撞上
     *   多 dex 切分的 0~13 类 dex；「assets 里有 .dex」会撞上广告 SDK 的 jar）
     */
    fun integrity(dexBytes: ByteArray): Integrity {
        if (dexBytes.size < HEADER_SIZE) {
            return Integrity(false, listOf("只有 ${dexBytes.size} 字节，连 dex 头都不完整"))
        }
        val reasons = mutableListOf<String>()
        val magic = String(dexBytes, 0, 4, Charsets.US_ASCII)
        if (magic != DEX_MAGIC) {
            reasons += "魔数不是 dex\\n（前 4 字节为 ${hex(dexBytes, 0, 4)}），dex 已被整体加密"
        }
        val declaredSize = DexBuffer(dexBytes).u32(0x20)
        if (declaredSize != dexBytes.size.toLong()) {
            reasons += "头部声明 $declaredSize 字节，实际 ${dexBytes.size} 字节，数据被拼接或截断"
        }
        val headerSize = DexBuffer(dexBytes).u32(0x24)
        if (headerSize != HEADER_SIZE.toLong()) {
            reasons += "header_size=$headerSize，合法值应为 $HEADER_SIZE"
        }
        val endian = DexBuffer(dexBytes).u32(0x28).toInt()
        if (endian != ENDIAN_TAG) {
            reasons += "endian_tag 非法（${hex(dexBytes, 0x28, 4)}），合法值应为 78 56 34 12"
        }
        val stringIds = DexBuffer(dexBytes).u32(0x38)
        val classDefs = DexBuffer(dexBytes).u32(0x60)
        if (classDefs > 0L && stringIds == 0L) {
            reasons += "声明了 $classDefs 个类却没有任何字符串，结构自相矛盾"
        }
        return Integrity(reasons.isEmpty(), reasons)
    }

    /**
     * 跨多个 dex 找类：返回 isMember = true 的那个 dex 的 key。
     *
     * ⚠️ 必须判**类定义在哪个 dex**（不是「字符串池里有没有」——那会返回错的 dex：
     * jian_box 踩过这个 bug）。
     *
     * @param dexes key 是调用方自己的标识（如 `classes2.dex`），value 是字节
     */
    fun findClassDex(dexes: Map<String, ByteArray>, classType: String): String? {
        for ((key, bytes) in dexes) {
            val df = DexBackedDexFile.open(bytes) ?: continue
            if (df.classes.any { it.type == classType }) return key
        }
        return null
    }

    // ── 内部：dexlib2 的封装（**不外泄**）──

    private object DexBackedDexFile {
        fun open(bytes: ByteArray): com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile? =
            runCatching {
                com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
                    .fromInputStream(DexOpcodes.forBytes(bytes), bytes.inputStream())
            }.getOrNull()
    }

    private fun hex(b: ByteArray, from: Int, len: Int): String =
        (from until minOf(from + len, b.size)).joinToString(" ") {
            "%02x".format(b[it].toInt() and 0xFF)
        }
}
