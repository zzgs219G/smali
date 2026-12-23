package dexpatcher

/**
 * 池下标查询：**「这个引用在 dex 的池里有没有？下标是多少？」**
 *
 * ## 为什么 L2 需要它
 *
 * L0/L1/L2 的共有前提是「**不动池**」：
 * - 指令里的 `method_idx` / `string_idx` 就那么写进去，**不重映射**
 * - 六张 id 表一个字节都不动
 *
 * 所以要求「要引用的东西**已经在池里**」。查不到就必须回落到 L3
 * （`PoolInjector` 池注入 + 全段重排）。这个类就是那个「查得到吗」的判据。
 *
 * ⚠️ 判据必须是**索引级**（精确到 proto / 返回类型 / 参数列表），
 * 不能只看名字：`foo()V` 与 `foo(I)V` 是两个不同的 method_id。
 * 拿错下标的后果是「dex 合法、dexlib2 能读，调用真的调到了另一个方法」。
 *
 * ⚠️ 索引值受 `u16` 限制（`method_idx` 在指令里是 16 位）。池里的下标超过 0xFFFF
 * 就**表达不了** —— 那时返回 null（调用方按「查不到」处理，回落 L3）。
 */
internal object DexPoolLookup {

    /**
     * `ownerType->name(params)returnType` 在 `method_ids` 里的下标；不在池里 → null。
     *
     * 三个字段都要匹配：`class_idx` → 类描述符、`name_idx` → 方法名、
     * `proto_idx` → 签名（`proto_signature` 由 return_type + parameters 拼出来）。
     */
    fun methodIdx(
        dex: ByteArray,
        ownerType: String,
        name: String,
        params: List<String>,
        returnType: String,
    ): Int? = runCatching {
        val b = DexBuffer(dex)
        val size = b.u32AsInt(DexFormat.H_METHOD_IDS_SIZE, "method_ids_size")
        val off = b.u32AsInt(DexFormat.H_METHOD_IDS_OFF, "method_ids_off")
        if (size > 0xFFFF) return null            // method_idx 是 u16，池再大也表达不了
        val wantSig = sig(params, returnType)
        for (i in 0 until size) {
            val item = off + i * 8
            if (typeName(b, b.u16(item)) != ownerType) continue
            if (stringAtIndex(b, b.u32AsInt(item + 4, "name_idx")) != name) continue
            if (protoSignature(b, b.u16(item + 2)) == wantSig) return i
        }
        null
    }.getOrNull()

    /** `string_ids` 里有没有这个字符串；有 → 下标；没有 → null。 */
    fun stringIdx(dex: ByteArray, s: String): Int? = runCatching {
        val b = DexBuffer(dex)
        val size = b.u32AsInt(DexFormat.H_STRING_IDS_SIZE, "string_ids_size")
        val off = b.u32AsInt(DexFormat.H_STRING_IDS_OFF, "string_ids_off")
        for (i in 0 until size) {
            val dataOff = b.u32AsInt(off + i * 4, "string_data_off")
            if (stringAt(b, dataOff) == s) return i
        }
        null
    }.getOrNull()

    /** 拼签名，与 `FastInjector.Spec.methodSignature` 同形（`(I)V`）。 */
    fun sig(params: List<String>, returnType: String): String =
        params.joinToString("", prefix = "(", postfix = ")") + returnType

    // ────────────────────── 内部读 ──────────────────────

    private fun typeName(b: DexBuffer, typeIdx: Int): String? = runCatching {
        val typeOff = b.u32AsInt(DexFormat.H_TYPE_IDS_OFF, "type_ids_off")
        stringAtIndex(b, b.u32AsInt(typeOff + typeIdx * 4, "descriptor_idx"))
    }.getOrNull()

    private fun stringAtIndex(b: DexBuffer, stringIdx: Int): String? = runCatching {
        val stringOff = b.u32AsInt(DexFormat.H_STRING_IDS_OFF, "string_ids_off")
        stringAt(b, b.u32AsInt(stringOff + stringIdx * 4, "string_data_off"))
    }.getOrNull()

    /** 从 `string_data_item` 的偏移读字符串（MUTF-8，见 [Mutf8Codec]）。 */
    private fun stringAt(b: DexBuffer, dataOff: Int): String? = runCatching {
        Mutf8Codec.readOne(b.raw(), dataOff).first
    }.getOrNull()

    /** `proto_id_item` → `(参数…)返回类型`。 */
    private fun protoSignature(b: DexBuffer, protoIdx: Int): String? = runCatching {
        val protoOff = b.u32AsInt(DexFormat.H_PROTO_IDS_OFF, "proto_ids_off")
        val item = protoOff + protoIdx * 12
        val ret = typeName(b, b.u32AsInt(item + 4, "return_type_idx")) ?: return null
        val paramsOff = b.u32AsInt(item + 8, "parameters_off")
        val sb = StringBuilder("(")
        if (paramsOff != 0) {
            val n = b.u32AsInt(paramsOff, "type_list size")
            for (i in 0 until n) {
                sb.append(typeName(b, b.u16(paramsOff + 4 + i * 2)) ?: return null)
            }
        }
        sb.append(")").append(ret)
        sb.toString()
    }.getOrNull()
}
