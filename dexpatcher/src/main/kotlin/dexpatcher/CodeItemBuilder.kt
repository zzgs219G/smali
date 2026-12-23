package dexpatcher

/**
 * 生成新的 `code_item`。
 *
 * ```
 * code_item {
 *   u16 registers_size
 *   u16 ins_size          // 入参（含 this）占的寄存器数
 *   u16 outs_size         // 本方法调用别的方法时需要的最大参数寄存器数
 *   u16 tries_size        // try/catch 块个数
 *   u32 debug_info_off    // 0 表示无调试信息
 *   u32 insns_size        // 指令个数（单位：16 位字，不是字节！）
 *   u16 insns[insns_size]
 *   // tries 与 handlers 仅当 tries_size > 0 时跟在后面，且 tries 需要 4 字节对齐
 * }
 * ```
 *
 * 【为什么不复用原 code_item 的 debug_info】注入点在最前面，插入指令会让
 * **所有**调试信息里的指令偏移失效（它们都是相对指令序号记录的）。
 * 逐条重算 debug info 需要实现完整的 debug_info_item 状态机，
 * 而收益只是「崩溃时行号准确」。这里选择写 `debug_info_off = 0`：
 *
 * - 对**注入这个方法**来说，代价是它自己的行号信息丢失（栈里显示 Unknown Source）
 * - 换来的是**结构绝对正确**，不会因为 debug 项偏移错位而让 ART 拒收
 *
 * 这是可逆的取舍：想加回来时，只需把原 debug_info 也重写一份追加到末尾，
 * 那时要处理的是「每条指令偏移 +N」的平移，不需要重写整个状态机。
 */
internal object CodeItemBuilder {

    /**
     * 一个 try/catch 块（**已解析成池下标**的形态）。
     *
     * 为什么不在这个类里直接用 `DexClassBuilder.TryBlock`（字符串类型）：
     * 这里的偏移必须是「`insns` 的下标」、类型必须是「**重排后**的 type_idx」——
     * 由 [PoolInjector] 在 `typeIndexMap` 算完之后转换。传字符串进来，
     * 这个类就得自己查池（它没有池）。
     *
     * @param startAddr 起始指令序号（16 位字下标）
     * @param insnCount 覆盖的字数（`end - start`，按字不按条）
     * @param handlers (type_idx, handler 指令序号) 列表
     * @param catchAllAddr catch_all 的指令序号；null = 没有
     */
    data class TrySpec(
        val startAddr: Int,
        val insnCount: Int,
        val handlers: List<Pair<Int, Int>> = emptyList(),
        val catchAllAddr: Int? = null,
    )

    /**
     * 构建一个不含 try/catch、不含 debug info 的 code_item 字节。
     *
     * @param registersSize 寄存器总数
     * @param insSize 入参寄存器数（实例方法 = 参数个数 + 1）
     * @param outsSize 出参寄存器数上限（本方法要调别的带参方法时需足够大）
     * @param insns 已经编码好的 16 位指令字序列。这里刻意收 `ShortArray` 而非
     *              指令对象：编码逻辑属于 InstructionEncoder 那一层，
     *              本包只负责「把给定的指令字写进合法的 code_item」
     */
    /**
     * 组装一个 code_item。
     *
     * @param debugInfoOff 原方法的 `debug_info_off`。**必须原样保留**：
     *        写成 0 会丢掉行号与局部变量表，崩溃栈里的行号全变成 `??`，
     *        而且 debug_info 段里会多出一个没人引用的孤儿项。
     * @param tries try/catch 块（0.1.9 新增；空 = `tries_size = 0`）。
     *        ⚠️ 这里的 `startAddr` / `insnCount` / handler 的 `addr` 都是
     *        **`insns` 的下标**（单位：16 位字）—— 调用方必须保证它们落在
     *        `insns` 范围内，本方法会校验。
     */
    fun build(
        registersSize: Int,
        insSize: Int,
        outsSize: Int,
        insns: ShortArray,
        debugInfoOff: Long = 0L,
        tries: List<TrySpec> = emptyList(),
    ): ByteArray {
        require(registersSize in 0..0xFFFF) { "registers_size 越界：$registersSize" }
        require(insSize in 0..registersSize) { "ins_size($insSize) 不能大于 registers_size($registersSize)" }
        require(outsSize in 0..0xFFFF) { "outs_size 越界：$outsSize" }
        require(insns.size <= 0x7FFFFFFF) { "insns 过长：${insns.size}" }
        require(tries.size <= 0xFFFF) { "tries_size 越界：${tries.size}" }
        tries.forEach { t ->
            require(t.startAddr >= 0 && t.insnCount > 0 &&
                t.startAddr + t.insnCount <= insns.size) {
                "try 区间越界：${t.startAddr}..${t.startAddr + t.insnCount}（insns=${insns.size}）"
            }
            require(t.handlers.isNotEmpty() || t.catchAllAddr != null) {
                "try 块必须至少有一个 catch 或 catch_all"
            }
            // ⚠️ try_item 的 handler_off 是 **u16**（dex 规范），超了只能拒绝
            t.handlers.forEach { h ->
                require(h.second >= 0 && h.second < insns.size) {
                    "catch handler addr ${h.second} 越界（insns=${insns.size}）"
                }
                require(h.first >= 0) { "catch 类型的 type_idx 为负：${h.first}" }
            }
            t.catchAllAddr?.let { a ->
                require(a >= 0 && a < insns.size) {
                    "catch_all addr $a 越界（insns=${insns.size}）"
                }
            }
        }

        val out = GrowableBuffer(DexFormat.CODE_ITEM_HEADER + insns.size * 2 + 8 + tries.size * 8)
        out.u16(registersSize)
        out.u16(insSize)
        out.u16(outsSize)
        out.u16(tries.size)
        out.u32(debugInfoOff)      // debug_info_off：保留原值
        out.u32(insns.size.toLong())  // insns_size 单位是 16 位字
        insns.forEach { out.u16(it.toInt() and 0xFFFF) }
        if (tries.isNotEmpty()) {
            // ⚠️ `tries` 必须 **4 字节对齐**：指令区长度是奇数个字时补 2 字节。
            //    不补的表现：ART 读到的 start_addr 整体错位，
            //    报 `Bad try_item` 或干脆把 try 指到别的指令上。
            if ((insns.size and 1) != 0) out.u16(0)
            val (handlerBytes, handlerOffs) = encodeHandlers(tries)
            tries.forEachIndexed { i, t ->
                out.u32(t.startAddr.toLong())
                out.u16(t.insnCount)
                require(handlerOffs[i] <= 0xFFFF) { "handler_off 超出 u16：${handlerOffs[i]}" }
                out.u16(handlerOffs[i])
            }
            out.bytes(handlerBytes)
        }
        return out.toByteArray()
    }

    /**
     * 编 `encoded_catch_handler_list`（含开头的 uleb128 个数）。
     *
     * @return (字节, 每个 try 块的 `handler_off`)
     *
     * ⚠️ `handler_off` 是相对 **list 起点**（含那个 uleb128 计数字段）的字节偏移
     * —— 不是相对第一个 handler。写成「相对 handler 数据起点」会让
     * jadx 报 `Catch handler not found by byte offset: 6`（`TryBlockRemapper` 里
     * 记过同一个坑）。
     */
    private fun encodeHandlers(
        tries: List<TrySpec>,
    ): Pair<ByteArray, IntArray> {
        val sink = ByteSink(tries.size * 8 + 8)
        sink.uleb128(tries.size.toLong())
        val offs = IntArray(tries.size)
        tries.forEachIndexed { i, t ->
            offs[i] = sink.size
            // sleb128 的符号位表示「有没有 catch_all」：
            //   正数 = 只有 |size| 个 typed handler
            //   ≤0   = |size| 个 typed handler + 一个 catch_all_addr
            val pairs = t.handlers.size
            val signed = if (t.catchAllAddr != null) -pairs else pairs
            sink.sleb128(signed.toLong())
            t.handlers.forEach { h ->
                sink.uleb128(h.first.toLong())
                sink.uleb128(h.second.toLong())
            }
            t.catchAllAddr?.let { sink.uleb128(it.toLong()) }
        }
        return sink.toByteArray() to offs
    }

    /**
     * 一个 code_item 在文件里占的字节数（含 4 字节对齐填充）。
     *
     * code_item 必须是 4 字节对齐的，所以调用方在追加前要用这个值确认
     * 自己的位置计算没漏掉填充。tries_size = 0 时，指令区之后不需要额外对齐。
     */
    fun byteLength(insnsCount: Int): Int = DexFormat.CODE_ITEM_HEADER + insnsCount * 2

    /** 从原始字节里读出某个已有 code_item 的指令个数（用于「原样搬运」时算长度）。 */
    fun insnsSizeOf(data: ByteArray, codeOff: Int): Int {
        val buf = DexBuffer(data)
        return buf.u32AsInt(codeOff + DexFormat.CI_INSNS_SIZE, "insns_size")
    }

    /** 读出某个已有 code_item 的完整字节（含指令，不含 tries——本包不处理带 try 的方法）。 */
    fun rawCodeOf(data: ByteArray, codeOff: Int): ByteArray {
        val buf = DexBuffer(data)
        val insnsSize = buf.u32AsInt(codeOff + DexFormat.CI_INSNS_SIZE, "insns_size")
        val triesSize = buf.u16(codeOff + DexFormat.CI_TRIES_SIZE)
        require(triesSize == 0) {
            "目标方法带 $triesSize 个 try/catch 块，当前增量写入路径暂不支持。" +
                "请改用不走 rawCodeOf 的路径（该入口只用于 @Deprecated 的 replaceCode）"
        }
        val len = byteLength(insnsSize)
        return buf.bytes(codeOff, len)
    }
}
