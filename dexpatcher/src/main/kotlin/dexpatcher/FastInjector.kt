package dexpatcher


/**
 * 增量注入的门面：**先试增量，不行就如实说为什么**。
 *
 * ## 它在整体架构里的位置
 *
 * ```
 * ApkInjectPipeline
 *     └─ FastInjector.tryInject()      ← 本文件
 *           ├─ 池注入 + 指令注入 → PoolInjector.addMethodRefs()
 *           └─ 不适用 → 返回 NotApplicable(原因)
 *                          └─ 不适用 → 调用方按自己的策略放弃或报错（原 DexCallInjector 已删）
 * ```
 *
 * ⚠️ 这里**不走** [DexPatcher.replaceCode]：它「原文件末尾追加新 code_item」
 * 的做法违反 ART 的四条布局约束（map offset 递增 / 物理顺序 / 段间零填充 /
 * 同 type 连续），产物会被拒收。已标 `@Deprecated`。
 *
 * ## 为什么是「试了再说」而不是「先判可行再选」
 *
 * 可行性有五个条件：方法存在、有方法体、无 try/catch、调用引用能进池、
 * 寄存器能编码。逐个预判要在 [PoolInjector] 之外再复制一遍判定逻辑，
 * 两处判定迟早漂移（这正是 `踩坑记录` 坑 26 的教训）。
 *
 * 所以这里只做**最外层**的粗筛（新建方法 / 替换方法体这两种模式注定不行），
 * 其余交给 [PoolInjector] 自己跑：它内部遇到不支持的情况会返回 `Failed`，
 * 那时带着原因退回全量——比在门面里猜准确。
 */
object FastInjector {

    /**
     * 一次注入的规格（原 `FastInjector.Spec` —— 2026-12-23 删 `DexCallInjector` 时搬来）。
     *
     * @param ownerType 目标类描述符（`Lcom/foo/Bar;`）
     * @param methodName 目标方法名
     * @param methodSignature 目标方法签名（`(Landroid/os/Bundle;)V`）
     * @param calls 要插的 invoke（`SmaliCallParser.parseAll` 的产物）
     * @param replaceBody 清空原方法体只留注入（`InjectionMode.REPLACE_BODY`）
     */
    // ⚠️ 这里**不能**加 `@JvmOverloads`（试过，没用也不该加）：
    //    `@JvmOverloads` 只对**末尾连续**的默认参数生成重载，而 `calls`（第 4 位）
    //    没有默认值 → 它夹在 `methodSignature`（有默认值）后面 → **一个重载都生成不了**。
    //    三个消费方都是写全 5 个位置参数（`Spec(...)` 的 `replaceBody=false` 显式给）。
    //    别为了「顺手」删掉默认值 —— Kotlin 侧（jian_box 等）在用。
    data class Spec(
        val ownerType: String,
        val methodName: String,
        val methodSignature: String = "(Landroid/os/Bundle;)V",
        val calls: List<SmaliCallParser.Call>,
        /**
         * 清空原方法体，只留注入调用（0.2.1 起支持 —— `InsnPatch.replaceBody`）。
         *
         * ⚠️ 与 `DexCallInjector` 时代一样的语义：**不**补 invoke-super
         * （它只在「方法不存在 → 新建」时才补）。
         */
        val replaceBody: Boolean = false,
    )

    /** 增量路径的结论。 */
    sealed interface Result {
        /** 成功，[dex] 是新字节 */
        data class Injected(
            val dex: ByteArray,
            val injectedCount: Int,
            val warnings: List<String>,
            /** 增量耗时的事实，供日志说明「快在哪」 */
            val note: String,
            /**
             * 这次注入是不是**新建了方法**（目标方法原本不存在）。
             *
             * 原 `DexCallInjector.Outcome.Injected.createdMethod`（2026-12-23
             * 删 DexCallInjector 时搬来）—— 消费方用它区分「插进已有方法」与
             * 「新建了一个方法」（日志/UI 文案不同）。
             */
            val createdMethod: Boolean = false,
        ) : Result {
            /** 同 [DexPatcher.Outcome.Ok]：`dex` 是几十 MB 的数组，不能让默认 toString 打出来。 */
            override fun toString(): String =
                "Injected(dex=${dex.size}B, injectedCount=$injectedCount, warnings=${warnings.size})"
        }

        /**
         * 增量不适用。**这不是失败**——调用方应当退回全量路径，
         * 并把 [reason] 作为「为什么这次慢」的解释。
         */
        data class NotApplicable(val reason: String) : Result
    }

    /**
     * 尝试用增量方式完成一次注入。
     *
     * 走的路径是**池注入 + 指令注入**（[PoolInjector.addMethodRefs]）：
     * 把每条 call 的目标方法登记进池（已在池里的复用下标），
     * 同一次池重排里把 invoke 指令插到目标方法最前面。
     * 这是本工具的核心场景——载荷类是外部类，永远不在宿主池里。
     *
     * 不适用时返回 [Result.NotApplicable]，让调用方退回全量。
     *
     * @param dexBytes 目标 dex 的原始字节
     * @param spec 与 [Spec]（原 DexCallInjector.Spec）
     */
    // ⚠️ `@JvmOverloads`（0.2.9 加）：`onStage` 有默认值 → Java 侧可以只写
    //    `tryInject(dex, spec)`（不必传 `null`）。同样是纯增益。
    @JvmOverloads
    fun tryInject(
        dexBytes: ByteArray,
        spec: Spec,
        /** 池注入各阶段完成时回调，用于 UI 显示「现在在做什么」 */
        onStage: ((String) -> Unit)? = null,
    ): Result {
        // ── 粗筛一：替换方法体 ──
        //
        // ⚠️ 2026-12-23 起**支持**了（`InsnPatch.replaceBody`）：增量路径不拷原指令，
        // 只保留 newInsns（注入的 calls + 兜底 return）。
        // 以前这里直接 NotApplicable → jian_box 的 REPLACE_BODY 只能走
        // 旧 DexCallInjector 的「dexlib2 全量重写」（慢，已删）。
        //
        // 语义对齐 DexCallInjector.replaceBody（那段是参考实现）：
        //   · 原指令整段丢弃（含它自带的 return）
        //   · 末尾必须补一个兜底 return（不补 → `missing return instruction`）
        //   · 非 void 方法只能返回 0/null（原返回值丢了）→ 要 warning
        //   · tries / debug_info 一起丢
        // ⚠️ **不**调 invoke-super —— DexCallInjector 的 replaceBody 也不调
        //   （它只在 `created`（方法不存在）时才补 super；replaceBody 的
        //   `keepOriginalMetadata` 是 `!created && !spec.replaceBody`）。
        //   直接在这条路径上补 super 会与全量路径行为不一致。

        // ── 粗筛二：方法不存在 → 新建（§1.3 ②，2026-12-23 支持了）──
        //
        // ⚠️ 在此之前这里直接 NotApplicable「需要全量写入来新建」→ 只能走
        //    `DexCallInjector` 的 dexlib2 全量重写。
        //    现在走 `PoolInjector.addMethods`（自研，改 class_data_item 追加项）。
        //
        // 语义对齐 `DexCallInjector`（它在 `created` 分支做的）：
        //   · 方法体 = invoke-super（覆盖父类同名方法）+ 注入的 calls + 兜底 return
        //   · ⚠️ invoke-super **不能省**：Activity/Application 的生命周期方法
        //     不调父类 → 宿主状态机断裂（`DexCallInjector.buildSuperCall` 的注释）
        //   · 没有父类（或父类是 Object）→ 不补 super，但**要给 warning**
        //   · accessFlags = public（与 DexCallInjector 的 `ACCESS_PUBLIC` 一致）
        val header = DexPatcher.codeHeader(
            dexBytes, spec.ownerType, spec.methodName, spec.methodSignature
        )
        if (header == null) {
            return createMethod(dexBytes, spec, onStage)
        }

        // ── 粗筛三：带 try/catch 的方法 ──
        //
        // ⚠️ 2026-12-20 起**支持**了：头插 prefix 是「单一 delta」，
        // `PoolInjector` 重建 tries 时会按 `old + prefix.size` 平移
        // （try 的 start_addr/insn_count、handler 的 addr 都跟着挪）。
        // 之前这里直接 NotApplicable —— 真实 dex 上那条路走不通：
        // `xiApplication.onCreate`（第①层注入点）实测带 8 个 try。
        // 保留这条注释是因为「带 try 不行」曾是本库的已知识别边界。

        // ── 第一步 + 第二步：编码指令，然后一次性完成「登记方法 + 插入调用」──
        //
        // ⚠️ 这里**不能**先单独跑一遍池注入去拿 method_idx：
        // 每次调用 [-PoolInjector.addMethodRef] 都会产出一份完整的新 dex，
        // 30MB 级别的 dex 上「第一遍产物 + 第二遍产物 + 原文件」同时驻留
        // 会直接 OOM（实测 `Failed to allocate a 29989720 byte allocation`，
        // 崩在注入过程中）。
        //
        // 做法：指令里每条 invoke 的 method_idx 先写占位，由 PoolInjector 在算好
        // 各条的 `methodIdx` 后按 [PoolInjector.InsnPatch.methodIdxWords] 逐条填入。
        // 于是全程只有**一次**池重排、一份产物。
        val warnings = mutableListOf<String>()
        if (spec.calls.isEmpty()) {
            return Result.NotApplicable("没有要插入的调用")
        }

        var usedRange = false
        for (call in spec.calls) {
            if (call.registers.any { it.startsWith("v") }) {
                warnings += "引用了 v 寄存器（${call.registers.joinToString()}）：" +
                    "方法开头它可能尚未赋值，运行时可能异常；建议改用 p0/p1 等参数寄存器"
            }
        }

        // 编码：method_idx 位置写占位（由 PoolInjector 回填），并记下每条 invoke
        // 的 method_idx 在指令流里的**绝对字下标**。
        //
        // ⚠️ 每条 invoke 各需要一个下标，且 35c 在字 1、3rc 在字 2 —— 必须由
        // InstructionEncoder 报（`Result.Ok.methodIdxWord`），不能在这里写死。
        val encoded = mutableListOf<Short>()
        val methodIdxWords = ArrayList<Int>(spec.calls.size)
        for (call in spec.calls) {
            when (val r = InstructionEncoder.encode(
                call, InstructionEncoder.PLACEHOLDER, header.registersSize, header.insSize,
            )) {
                is InstructionEncoder.Result.Ok -> {
                    methodIdxWords += encoded.size + r.methodIdxWord
                    encoded += r.insns.toList()
                    usedRange = usedRange || r.usedRange
                }
                is InstructionEncoder.Result.Failed ->
                    return Result.NotApplicable("指令编码失败：${r.reason}")
            }
        }
        if (usedRange && spec.calls.none { it.rangeForm }) {
            warnings += "寄存器超出 v15 或超过 5 个，已自动改用 /range 形态"
        }

        // ── replaceBody：末尾补一个兜底 return ──
        //
        // 原指令（含它自带的 return）被整段丢弃 → 方法末尾必须自己补一条，
        // 否则校验器判 dex 非法（`missing return instruction`）。
        // 与 DexCallInjector.replaceBody 同语义：
        //   V → return-void（0x0e，10x）
        //   Z/B/S/C/I → return v0（0x0f，11x：op | AA<<8，AA=0）
        //   J/D → return-wide v0（0x10）
        //   其它（对象）→ return-object v0（0x11）
        // ⚠️ 非 void 时原返回值丢了，只能返回 0/null → 必须 warning（不许悄悄发生）。
        if (spec.replaceBody) {
            val ret = spec.methodSignature.substringAfterLast(')')
            val insn: ShortArray = when (ret) {
                "V" -> shortArrayOf(0x000e)                       // return-void（10x）
                "Z", "B", "S", "C", "I" -> shortArrayOf(0x000f)   // return v0（11x, AA=0）
                "J", "D" -> shortArrayOf(0x0010)                  // return-wide v0
                else -> shortArrayOf(0x0011)                      // return-object v0
            }
            if (ret != "V") {
                warnings += "替换方法体：${spec.methodName} 返回 $ret，" +
                    "原返回值已丢失，现返回 0/null"
            }
            encoded += insn.toList()
        }

        // ── 第二步半（0.2.4 新）：先试 **L2**（段内 memmove，不动池）──
        //
        // 判据（全部满足才走 L2）：
        //   ① 每条 call 的目标方法**已经在池里**（[DexPoolLookup.methodIdx] 查得到）
        //      —— L2 不动池，指令里的 method_idx 必须现成可用
        //   ② 平移量不会让 class_data 的 code_off 变长
        //   ③ （0.2.5 起）带 try 也支持；（0.2.7 起）**replaceBody 也支持**
        //      （DexShift 现在能处理 Δ<0 —— 变短）
        //
        // ⚠️ **失败不静默降级**：L2 没采用时，原因记进 [l2Reason] 并拼进 L3 的 note
        //    —— 用户看到「为什么这次慢」时能知道。
        var l2Reason: String? = null
        run {
            val resolved = ArrayList<Int>(spec.calls.size)
            var poolMiss: String? = null
            for (c in spec.calls) {
                val mi = DexPoolLookup.methodIdx(
                    dexBytes, c.owner, c.name, c.paramTypes, c.returnType,
                )
                if (mi == null) {
                    poolMiss = "${c.owner}->${c.name} 不在池里（L2 不动池 → 得走 L3 池注入）"
                    break
                }
                resolved += mi
            }
            if (poolMiss != null) {
                l2Reason = poolMiss
            } else {
                // 用**真实** method_idx 重编码（L2 不需要占位符）
                val realEncoded = ArrayList<Short>()
                var encFail: String? = null
                for ((i, call) in spec.calls.withIndex()) {
                    when (val er = InstructionEncoder.encode(
                        call, resolved[i], header.registersSize, header.insSize,
                    )) {
                        is InstructionEncoder.Result.Ok -> realEncoded += er.insns.toList()
                        is InstructionEncoder.Result.Failed -> {
                            encFail = "指令编码失败：${er.reason}"; break
                        }
                    }
                }
                if (encFail != null) {
                    l2Reason = encFail
                } else {
                    // ⚠️ replaceBody：L2 的 `prependInsns(replaceBody=true)` 自己会
                    //    按新的方法体重建 code_item（丢原指令、丢 tries/debug_info、
                    //    重算 registers_size）。这里要**把兜底 return 也放进 insns** ——
                    //    L2 侧不自动补（与 L3 路径的 `encoded` 语义一致）。
                    val l2Insns: ShortArray = if (spec.replaceBody) {
                        val ret = spec.methodSignature.substringAfterLast(')')
                        val retInsn: Short = when (ret) {
                            "V" -> 0x000e
                            "Z", "B", "S", "C", "I" -> 0x000f
                            "J", "D" -> 0x0010
                            else -> 0x0011
                        }
                        (realEncoded + retInsn).toShortArray()
                    } else {
                        realEncoded.toShortArray()
                    }
                    when (val l2 = DexEdit.prependInsns(
                        dexBytes = dexBytes,
                        classType = spec.ownerType,
                        methodName = spec.methodName,
                        methodSignature = spec.methodSignature,
                        newInsns = l2Insns,
                        replaceBody = spec.replaceBody,
                    )) {
                        is DexEdit.Result.Ok -> return Result.Injected(
                            dex = l2.dex,
                            injectedCount = spec.calls.size,
                            warnings = warnings,
                            note = "L2 段内 memmove（不动池）：${dexBytes.size} → ${l2.dex.size} 字节 ｜ ${l2.note}",
                        )
                        is DexEdit.Result.NotApplicable -> l2Reason = l2.reason
                    }
                }
            }
        }

        // ── 第三步：把 invoke 插进目标方法（L3：池注入 + 全段重排）──
        //
        // 【为什么复用 PoolInjector 而不是 DexPatcher】
        // DexPatcher 的做法是「原文件 + 末尾追加新 code_item」，这会同时违反
        // ART 的四条布局约束（map 递增 / 物理顺序 / 段间零填充 / 同 type 连续），
        // 而且让 code_item 之后所有段的绝对偏移失效 —— 那些偏移散落在
        // string_ids、proto_ids、class_defs、annotation 等六七个结构里，
        // 逐个补丁漏一处就是「找不到类」或闪退。
        //
        // PoolInjector 本来就要把**每个** code_item 重写一遍（debug_info_off 变了），
        // 顺手换掉目标方法的指令，不增加任何额外的段移动。
        //
        // 一次调用做完两件事：登记全部 refs（已在池里的复用下标、不重复追加）
        // + 把 invoke 插进目标方法。新增条目的 method_idx 在池重排后由
        // PoolInjector 按 `methodIdxWords` 逐条回填 —— 所以**不需要**先跑一遍
        // 拿下标再跑一遍落盘（两遍产物 + 原文件会 OOM，实测过）。
        val patched = PoolInjector.addMethodRefs(
            dexBytes,
            spec.calls.map {
                PoolInjector.MethodRefRequest(
                    owner = it.owner,
                    name = it.name,
                    paramTypes = it.paramTypes,
                    returnType = it.returnType,
                )
            },
            PoolInjector.InsnPatch(
                classType = spec.ownerType,
                methodName = spec.methodName,
                methodSig = spec.methodSignature,
                newInsns = encoded.toShortArray(),
                methodIdxWords = methodIdxWords,
                // replaceBody：不拷原指令、tries/debug_info 一起丢
                replaceBody = spec.replaceBody,
            ),
            onStage = onStage,
        )
        return when (patched) {
            is PoolInjector.Result.Ok -> Result.Injected(
                dex = patched.dex,
                injectedCount = spec.calls.size,
                warnings = warnings,
                note = buildString {
                    append("池注入 + 指令注入：${dexBytes.size} → ${patched.dex.size} 字节")
                    // ⚠️ 必须把 PoolInjector 的 note 接进来。
                    // 它带着**分段耗时**（`1-read-sections=52ms 10b-annot=2642ms …`），
                    // 自己另拼一句会把它丢掉 —— 那样用户看到「注入 13 秒」时
                    // 完全不知道慢在哪一段，只能回来问我，我也只能靠猜。
                    append(" ｜ ")
                    append(patched.note)
                    // ⚠️ **失败不静默降级**：L2 没采用必须说清原因
                    //    （架构文档 §3.3 的纪律：`Failed(reason, tried=[…])`）
                    if (l2Reason != null) {
                        append(" ｜ L2 未采用：")
                        append(l2Reason)
                    }
                },
            )
            is PoolInjector.Result.Failed ->
                Result.NotApplicable("增量写入失败：${patched.reason}")
        }
    }

    /**
     * §1.3 ②：目标方法**不存在** → 新建（走 `PoolInjector.addMethods`，自研）。
     *
     * 方法体（与 `DexCallInjector` 的 `created` 分支同语义）：
     * ```
     *   invoke-super {p0, ...}, <父类>-><同名同签名>   ← 生命周期方法必须调，否则宿主状态机断裂
     *   <注入的 calls>
     *   <兜底 return>
     * ```
     *
     * ⚠️ 三条纪律：
     * 1. **invoke-super 不能省** —— 判据：父类存在且不是 `Ljava/lang/Object;`。
     *    拿不到父类（`superclassOf` 返回 null）→ 不补，但**必须 warning**
     *    （悄悄产出「不调 super 的 onCreate」= 装上去就崩）。
     * 2. **必须补兜底 return** —— 新建方法没有原指令，不补 → `missing return instruction`。
     * 3. **accessFlags = public**（与 `DexCallInjector` 的 `ACCESS_PUBLIC` 一致）。
     *
     * 寄存器布局：`registers_size = ins_size = 参数寄存器数`（参数 = this + 形参），
     * 没有局部寄存器 —— 注入的 calls 若引用了 `v` 族寄存器会在这里被拒绝
     * （`InstructionEncoder` 按 `registersSize - insSize` 换算 p 族，算出负数就报错）。
     */
    private fun createMethod(
        dexBytes: ByteArray,
        spec: Spec,
        onStage: ((String) -> Unit)?,
    ): Result {
        if (spec.calls.isEmpty()) return Result.NotApplicable("没有要插入的调用")

        val sig = spec.methodSignature
        val ret = sig.substringAfterLast(')')
        // 参数列表：`(Landroid/os/Bundle;)V` → [Landroid/os/Bundle;]
        val params = SmaliCallParser.parseAll("invoke-static {}, Lx;->y$sig")
            .first.firstOrNull()?.paramTypes
            ?: return Result.NotApplicable("方法签名解析失败：$sig")

        // registers_size = ins_size = 1（this）+ 形参个数。没有局部寄存器。
        val regCount = 1 + params.size
        val insSize = regCount

        val warnings = mutableListOf<String>()
        val encoded = mutableListOf<Short>()
        val methodIdxWords = ArrayList<Int>()

        // ── invoke-super（父类存在且不是 Object）──
        val superType = DexPatcher.superclassOf(dexBytes, spec.ownerType)
        if (superType == null) {
            warnings += "未能确定父类（${spec.ownerType}），新建的方法不会调用 super，" +
                "若父类有必须逻辑需自行处理"
        } else if (superType != "Ljava/lang/Object;") {
            // invoke-super/range：p 区从 0 起（没有局部寄存器 → p0 就是 v0）
            val kind = SmaliCallParser.Kind.SUPER
            val call = SmaliCallParser.Call(
                kind = kind,
                rangeForm = false,   // 由 InstructionEncoder 自己判 35c/3rc
                registers = (0 until regCount).map { "p$it" },
                owner = superType, name = spec.methodName,
                paramTypes = params, returnType = ret,
                raw = "invoke-super {p0..}, $superType->${spec.methodName}$sig",
            )
            when (val r = InstructionEncoder.encode(call, InstructionEncoder.PLACEHOLDER, regCount, insSize)) {
                is InstructionEncoder.Result.Ok -> {
                    methodIdxWords += encoded.size + r.methodIdxWord
                    encoded += r.insns.toList()
                }
                is InstructionEncoder.Result.Failed ->
                    return Result.NotApplicable("super 调用编码失败：${r.reason}")
            }
        } // superType == Object → 不补 super（Object 没有同名方法可调）

        // ── 注入的 calls ──
        val refs = ArrayList<PoolInjector.MethodRefRequest>()
        // super 调用若占了 refs[0]，注入的 calls 从 1 开始（下面按顺序 append）
        if (methodIdxWords.isNotEmpty()) {
            refs += PoolInjector.MethodRefRequest(superType!!, spec.methodName, params, ret)
        }
        for (call in spec.calls) {
            if (call.registers.any { it.startsWith("v") }) {
                warnings += "引用了 v 寄存器（${call.registers.joinToString()}）：" +
                    "新建方法没有局部寄存器（registers_size=$regCount），" +
                    "v 族会越界或覆盖参数"
            }
            when (val r = InstructionEncoder.encode(call, InstructionEncoder.PLACEHOLDER, regCount, insSize)) {
                is InstructionEncoder.Result.Ok -> {
                    methodIdxWords += encoded.size + r.methodIdxWord
                    encoded += r.insns.toList()
                }
                is InstructionEncoder.Result.Failed ->
                    return Result.NotApplicable("指令编码失败：${r.reason}")
            }
            refs += PoolInjector.MethodRefRequest(call.owner, call.name, call.paramTypes, call.returnType)
        }

        // ── 兜底 return ──
        encoded += when (ret) {
            "V" -> listOf(0x000e.toShort())
            "Z", "B", "S", "C", "I" -> listOf(0x000f.toShort())
            "J", "D" -> listOf(0x0010.toShort())
            else -> listOf(0x0011.toShort())
        }
        if (ret != "V") {
            warnings += "新建方法返回 $ret：没有返回值来源，现返回 0/null"
        }

        val added = PoolInjector.addMethods(
            dexBytes,
            listOf(
                PoolInjector.AddMethodRequest(
                    className = spec.ownerType,
                    method = PoolInjector.NewMethod(
                        name = spec.methodName,
                        paramTypes = params,
                        returnType = ret,
                        accessFlags = 0x1,                       // public（同 DexCallInjector）
                        insns = encoded.toShortArray(),
                        methodIdxWords = methodIdxWords,
                        methodIdxRefs = methodIdxWords.indices.toList(),
                        stringIdxWords = null,
                        stringIdxRefs = null,
                        tries = null,
                    ),
                )
            ),
            onStage = onStage,
            strings = emptyList(),
            extraRefs = refs,
        )
        return when (added) {
            is PoolInjector.Result.Ok -> Result.Injected(
                dex = added.dex,
                injectedCount = spec.calls.size,
                warnings = warnings,
                note = "新建方法 + 注入：${dexBytes.size} → ${added.dex.size} 字节 ｜ ${added.note}",
                createdMethod = true,
            )
            is PoolInjector.Result.Failed ->
                Result.NotApplicable("新建方法失败：${added.reason}")
        }
    }

    /**
     * 往方法**开头**插这两行（artifact-pipeline 第①层 `inject-loadlib.py` 的等价物）：
     * ```
     * const-string v0, "<soName>"
     * invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
     * ```
     *
     * 与 [tryInject] 的区别：多了一条 `const-string`，它的 **string_idx**
     * 在池重排后会变，必须回填（见 [PoolInjector.InsnPatch.newInsnsStringIdxWords]）。
     *
     * ## 寄存器
     *
     * 用 `v0`（**必须是局部寄存器**）。判据同 `inject-loadlib.py`：
     * `registers_size > ins_size`（参数寄存器在末尾，`v0` 才是局部）。
     * 零局部寄存器的方法返回 [Result.NotApplicable] —— 那时给 registers_size
     * +1 会让参数寄存器编号整体平移（同 [PoolInjector.InsnPatch.insertBeforeReturn]
     * 的说明），本入口不做。
     */
    fun tryInjectLoadLibrary(
        dexBytes: ByteArray,
        ownerType: String,
        methodName: String,
        methodSignature: String,
        soName: String,
        onStage: ((String) -> Unit)? = null,
    ): Result {
        val header = DexPatcher.codeHeader(dexBytes, ownerType, methodName, methodSignature)
            ?: return Result.NotApplicable(
                "${methodName}${methodSignature} 不存在或无方法体，需要全量写入来新建"
            )
        // 注：带 try/catch 的方法**能**走这条路（头插 prefix 是单一 delta，
        // PoolInjector 会跟着平移 try 区间）。原先这里有个空的 `if (hasTryBlocks…) {}`
        // 只是注释容器（0.2.5 起支持），0.2.11 删掉。
        if (header.registersSize <= header.insSize) {
            return Result.NotApplicable(
                "${methodName} 没有局部寄存器（registers_size=${header.registersSize}, " +
                    "ins_size=${header.insSize}），插 const-string v0 会覆盖参数"
            )
        }
        if (soName.isEmpty()) return Result.NotApplicable("soName 不能为空")

        val call = SmaliCallParser.parseLine(
            "invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V"
        )
        val enc = when (val r = InstructionEncoder.encode(
            call, InstructionEncoder.PLACEHOLDER, header.registersSize, header.insSize,
        )) {
            is InstructionEncoder.Result.Ok -> r
            is InstructionEncoder.Result.Failed ->
                return Result.NotApplicable("指令编码失败：${r.reason}")
        }

        // 指令序列：
        //   字 0   const-string 的 unit0 = op(0x1a) | 寄存器号<<8（31c：AA = 寄存器）
        //   字 1   const-string 的 string_idx  ← 占位，等池重排后回填
        //   字 2.. invoke 的 3 个字（method_idx 在字 3）
        val insns = ShortArray(2 + enc.insns.size)
        insns[0] = (0x1a or (0 shl 8)).toShort()      // v0
        insns[1] = 0                                  // string_idx 占位
        for (i in enc.insns.indices) insns[2 + i] = enc.insns[i]
        val methodIdxWords = listOf(2 + enc.methodIdxWord)

        val patched = PoolInjector.addMethodRefs(
            dexBytes,
            listOf(
                PoolInjector.MethodRefRequest(
                    "Ljava/lang/System;", "loadLibrary",
                    listOf("Ljava/lang/String;"), "V",
                )
            ),
            PoolInjector.InsnPatch(
                classType = ownerType,
                methodName = methodName,
                methodSig = methodSignature,
                newInsns = insns,
                methodIdxWords = methodIdxWords,
                newInsnsStringIdxWords = listOf(1),
                newInsnsStringIdxRefs = listOf(0),
            ),
            onStage = onStage,
            strings = listOf(soName),
        )
        return when (patched) {
            is PoolInjector.Result.Ok -> Result.Injected(
                dex = patched.dex,
                injectedCount = 1,
                warnings = emptyList(),
                note = buildString {
                    append("池注入 + loadLibrary 头插：${dexBytes.size} → ${patched.dex.size} 字节")
                    append(" ｜ ")
                    append(patched.note)
                },
            )
            is PoolInjector.Result.Failed ->
                Result.NotApplicable("增量写入失败：${patched.reason}")
        }
    }

    /**
     * §1.5 C：把目的方法体换成「`const-string v0, <value>` + `return-object v0`」。
     *
     * 用途：jian_box 的 `PayloadBaker.bake()` —— 载荷 dex 里有个「烘焙配置」的方法
     * （读 `assets/payload.json` 那种），要把它的方法体改写成一条 const-string + return。
     * 现在那条路走 `DexPool.writeTo(MemoryDataStore)`（**全量重写**，慢）→
     * 换成这里（`PoolInjector` 增量）。
     *
     * ⚠️ 三条要点（jian_box 踩过，**照抄**）：
     * 1. 指令是 `CONST_STRING`（21c）+ `RETURN_OBJECT`（**11x，带一个寄存器**）——
     *    把 RETURN_OBJECT 写成 10x 会被 dexlib2 的 Preconditions 拒
     * 2. `registers_size = 1`（v0）
     * 3. 写完**自检**：把 value 的字节在产物里找一遍（在**字节层**比，
     *    不要 `String(dex, ISO_8859_1).contains` —— MUTF-8 中文永远匹配不上）
     *
     * @return [Result.Injected] 成功；`NotApplicable` 时 `reason` 说清原因
     */
    fun setBodyToString(
        dexBytes: ByteArray,
        classType: String,
        methodName: String,
        methodSignature: String,
        value: String,
    ): Result {
        if (DexPatcher.codeHeader(dexBytes, classType, methodName, methodSignature) == null) {
            return Result.NotApplicable(
                "$methodName$methodSignature 不存在或无方法体（要改方法体得先有它）"
            )
        }
        // const-string v0, <value>：unit0 = op(0x1a) | (AA=0 << 8)，unit1 = string_idx（占位 0）
        // return-object v0：unit0 = op(0x11) | (AA=0 << 8)  （11x，一个字）
        val insns = shortArrayOf(
            (0x1a or (0 shl 8)).toShort(), 0,
            (0x11 or (0 shl 8)).toShort(),
        )
        val patched = PoolInjector.addMethodRefs(
            dexBytes,
            emptyList(),                 // 不需要登记方法引用（这条指令不 invoke）
            PoolInjector.InsnPatch(
                classType = classType,
                methodName = methodName,
                methodSig = methodSignature,
                newInsns = insns,
                methodIdxWords = emptyList(),
                newInsnsStringIdxWords = listOf(1),
                newInsnsStringIdxRefs = listOf(0),
                replaceBody = true,       // 不拷原指令
            ),
            strings = listOf(value),
        )
        return when (patched) {
            is PoolInjector.Result.Ok -> {
                // 自检：把 value 的字节在产物里找一遍（字节层比，不要 ISO_8859_1 字符串比）
                val needle = value.toByteArray(Charsets.UTF_8)
                if (needle.isNotEmpty() && !containsBytes(patched.dex, needle)) {
                    Result.NotApplicable(
                        "setBodyToString 自检失败：value 的 UTF-8 字节在产物里找不到" +
                            "（可能是 MUTF-8 编码差异：const-string 写的是 MUTF-8）"
                    )
                } else {
                    Result.Injected(
                        dex = patched.dex,
                        injectedCount = 1,
                        warnings = emptyList(),
                        note = "替换方法体为 const-string + return-object：${dexBytes.size} → ${patched.dex.size} 字节 ｜ ${patched.note}",
                    )
                }
            }
            is PoolInjector.Result.Failed ->
                Result.NotApplicable("增量写入失败：${patched.reason}")
        }
    }

    /** 在字节数组里找子数组（字节层比较，不经过字符串解码）。 */
    private fun containsBytes(hay: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        if (needle.size > hay.size) return false
        outer@ for (i in 0..hay.size - needle.size) {
            for (j in needle.indices) {
                if (hay[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }
}
