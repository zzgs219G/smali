package dexpatcher


/**
 * **池注入器**：往 dex 里新增池条目（字符串/类型/原型/方法），并**重排全部数据段**。
 *
 * ## 实际做了什么（名字有误导，别照字面理解）
 *
 * ⚠️ 早期版本是「只重建索引段、数据段一个字节都不动、索引追加到文件末尾」。
 * 那个做法**已被推翻**：ART 的四条布局约束（map offset 严格递增 / 物理顺序 /
 * 段间零填充 / 同 type 连续）无法满足，产物会被拒收。
 * 现在（`sectionOrder` + `10a~11c`）是**全段重排**：
 *
 * ```
 * string_data / type_list / encoded_array / annotation×4 / debug_info
 *   / code_item / class_data / 六张 id 表   → 全部重建（各自成段、按规范段序拼装）
 * ```
 *
 * 所以它**不是**「只改必须改的字节」，而是「自研版 DexPool」。
 * 快的原因只剩「不做 dexlib2 的对象图 / 少几次中间拷贝」
 * —— 对 30MB dex 的实测是 1.8 s 量级 vs `DexPool` 8.9 s。
 *
 * ## 这些结构重排必须满足的约束（ART 强制校验）
 *
 * | 段 | 排序键 |
 * |---|---|
 * | `string_ids` | 字符串内容（UTF-16 码元序） |
 * | `type_ids` | `descriptor_idx` |
 * | `proto_ids` | `return_type_idx`, 参数列表 |
 * | `field_ids` | `class_idx`, `name_idx`, `type_idx` |
 * | `method_ids` | `class_idx`, `name_idx`, `proto_idx` |
 * | `class_defs` | `class_idx` |
 *
 * 乱序会被 ART 拒收：`Failed to verify dex file: Out-of-order string_ids`。
 * 所以插入新条目后必须重新排序，并同步重映射所有引用它们的地方。
 */
internal object PoolInjector {

    /** 一次需要新增的方法引用。 */
    data class MethodRefRequest(
        val owner: String,          // Lcom/foo/Bar;
        val name: String,           // inject
        val paramTypes: List<String>, // [Landroid/app/Activity;]
        val returnType: String,     // V
    )

    /**
     * 一个**要新建的类**（连同它的字段与方法）。
     *
     * 这就是 smali 里「写一个新的 .smali 文件」在字节层的等价物 ——
     * 消费方（Dex2C 的 `DccApplication` 加载器、artifact-pipeline 的解密桩类）
     * 都需要它，否则只能走 apktool 解包 → 写 smali → 回编。
     *
     * ## 它与 [MethodRefRequest] 的关系
     *
     * `method_ids` 里「方法引用」与「方法定义」是**同一个三元组** `(class, proto, name)`。
     * 区别只在 `class_data` 里有没有对应条目。所以：
     * - 登记新类的方法 → 复用 `refs` 那套（新增 method_ids 条目 + 排序 + 回填）
     * - 「定义」→ 额外在新类的 `class_data` 里写一条 `encoded_method`
     *
     * ## 边界
     *
     * - 新类的 `superclass` 必须已在 dex 里（否则 `type_ids` 里要加，本类会加；
     *   但 ART 的 `CheckClassDefOrdering` 要求父类先于子类 —— 已在本类处理）
     * - 新方法若带 `code()`（有方法体），本类会用 [CodeItemBuilder] 造一个 code_item；
     *   不带（`native`/`abstract`）则 `code_off = 0`
     */
    data class NewClassRequest(
        /** 类描述符，如 `Lamimo/dcc/DccApplication;` */
        val className: String,
        /** 父类描述符，如 `Landroid/app/Application;` */
        val superClass: String,
        /** 类 access_flags（public = 0x1，`public final` 之类按需） */
        val accessFlags: Int = 0x1,
        /** 源文件名（可选，dex 里就是 `DccApplication.java` 这种） */
        val sourceFile: String? = null,
        /** 实现的接口（可选） */
        val interfaces: List<String> = emptyList(),
        val methods: List<NewMethod> = emptyList(),
        val fields: List<NewField> = emptyList(),
    )

    /**
     * 新类里的一个方法。
     *
     * @param name      方法名（`<init>` / `<clinit>` 也支持）
     * @param paramTypes 参数类型描述符列表
     * @param returnType 返回类型描述符（`V` / `I` / `Ljava/lang/String;` …）
     * @param accessFlags access_flags（`public static final` = 0x19，`public` = 0x1）
     * @param insns      方法体的指令字（16 位为单位）。
     *                   传 `null` = 无方法体（`native` 或 `abstract`）→ `code_off = 0`。
     *                   ⚠️ 带 `invoke-*` 的指令其 `method_idx` 若是「待登记的方法引用」，
     *                   编码规则同 [InsnPatch]：调用方把下标位置填 [InstructionEncoder.PLACEHOLDER]。
     */
    data class NewMethod(
        val name: String,
        val paramTypes: List<String> = emptyList(),
        val returnType: String = "V",
        val accessFlags: Int = 0x1,
        /** 方法体指令字；null 表示无方法体（native/abstract） */
        val insns: ShortArray? = null,
        /**
         * `insns` 里哪些字是 `method_idx`（需回填）。
         * 用 [InstructionEncoder] 编码时它会报出来；手写指令时填 null 表示「不需要回填」。
         */
        val methodIdxWords: List<Int>? = null,
        /**
         * `insns` 里每个 `method_idx` 字**对应哪个方法引用**（[refs] 的下标）。
         * 与 [methodIdxWords] 等长。null 表示「按顺序对应 refs」。
         */
        val methodIdxRefs: List<Int>? = null,
        /**
         * `insns` 里哪些字是 `string_idx`（`const-string` / `const-string/jumbo` 的
         * 池下标位置），与 [stringIdxRefs] 一一对应。
         *
         * 用途：`<clinit>` 里的 `const-string v0, "stub"`（给 loadLibrary 用）——
         * 那句的 string_idx 必须指向**新 dex 里**的字符串（池重排后就变了）。
         */
        val stringIdxWords: List<Int>? = null,
        /** 与 [stringIdxWords] 一一对应：每个 string_idx 字引用 [strings] 的下标 */
        val stringIdxRefs: List<Int>? = null,
        /**
         * try/catch 块（0.1.9 新增）。偏移是**指令序号**（`insns` 的下标，按 16 位字）。
         * 异常类型是**描述符**（如 `Ljava/lang/Exception;`），会被登记进 `type_ids`。
         */
        val tries: List<DexClassBuilder.TryBlock>? = null,
    )

    /** 新类里的一个字段。 */
    data class NewField(
        val name: String,
        val type: String,
        val accessFlags: Int = 0x1,
        /** 是否静态（true → 进 `static_fields` 段） */
        val isStatic: Boolean = false,
    )

    /**
     * 往**已存在的类**里加方法。
     *
     * 用途：artifact-pipeline 的 `--dex2c` 路径 —— `mark-native` 把转译过的方法
     * 标成 native 后，还要给这些类插 `System.loadLibrary("nc")`（在 `<clinit>` 里）。
     * 真实 dex 里多数类**没有 `<clinit>`**（实测样本 3 个转译类里 2 个没有），
     * 那时必须新建一个 —— 而 [NewClassRequest] 只能新建**整个类**。
     *
     * ⚠️ 与新建类的区别：目标类已经存在 → 它的 `class_defs` / `annotations` /
     * `static_values` / 字段全都**不能动**，只改 `class_data_item`（追加一条方法）。
     *
     * ⚠️ `className` 必须指向 dex 里**已有**的类；找不到就 `Failed`（不静默忽略）。
     */
    data class AddMethodRequest(
        val className: String,
        val method: NewMethod,
    )

    sealed interface Result {
        data class Ok(
            val dex: ByteArray,
            /** 第 1 条 [MethodRefRequest] 的 method_idx（单条场景的便捷值，等于 `methodIdxs[0]`） */
            val methodIdx: Int,
            /** 与入参 `refs` 一一对应的 method_idx */
            val methodIdxs: List<Int> = listOf(methodIdx),
            val newStringCount: Int,
            val newTypeCount: Int,
            val note: String,
        ) : Result {
            override fun toString(): String =
                "Ok(dex=${dex.size}B, methodIdxs=$methodIdxs, " +
                    "+$newStringCount strings, +$newTypeCount types)"
        }

        data class Failed(val reason: String) : Result
    }

    /**
     * 往 [dexBytes] 里加入 [ref] 所需的全部池条目，返回新 dex 与该方法的下标。
     */
    /**
     * 要在重建 `code_item` 时**顺便**替换掉指令的方法。
     *
     * @param classType     目标类描述符，如 `Lcom/foo/Bar;`
     * @param methodName    方法名
     * @param methodSig     方法签名
     * @param newInsns      新的指令序列（16 位字）。传 null 表示不改指令。
     */
    // ⚠️ `@JvmOverloads` 不能删（2026-12-23 加）：
    //    0.2.1 给这个 data class 加了第 11 个参数 `replaceBody` —— Java 侧
    //    原来写全 10 个位置参数的调用（artifact-pipeline 的 ProtectBridge.java、
    //    Dex2C 的 d2cbridge/Main.java）就编不过了（实测报
    //      `constructor InsnPatch in class InsnPatch cannot be applied to given types`
    //      `required: String,...,List,List,boolean  found: ...,null,null`）。
    //    加 @JvmOverloads 会为「后缀带默认值的参数」逐个生成重载 → 10 参那个回来了。
    data class InsnPatch @JvmOverloads constructor(
        val classType: String,
        val methodName: String,
        val methodSig: String,
        /**
         * 要插到目标方法最前面的指令（16 位字）。
         *
         * 其中 **方法引用那一个字留空**（[methodIdxWords] 指出是哪些字），
         * 由 PoolInjector 在算出「每条 invoke 各自的 method_idx」后填入 ——
         * 这样「登记方法」和「插入调用」一次就能做完。
         *
         * 【为什么必须这样】如果拆成两次调用（先登记拿 method_idx、再插入），
         * 每次都会产出一份**完整的新 dex**。对 30MB 的 dex，
         * 两遍产物 + 原文件同时在内存里会直接 OOM
         * （实测 `Failed to allocate a 29989720 byte allocation`）。
         */
        val newInsns: ShortArray,
        /**
         * `newInsns` 里哪些字是 `method_idx`，**与 [refs] 一一对应**。
         *
         * 【为什么是列表而不是单个下标】多条 calls 时插入 N 条 invoke 就有 N 个
         * `method_idx` 要填；写死一个下标的话其余指令会留着占位的 0
         * （指向池里第 0 个方法 —— 随机别的函数，dex 合法但真机必炸）。
         *
         * 由 [InstructionEncoder] 报出来（`Result.Ok.methodIdxWord`），而不是调用方假设：
         * 35c 与 3rc 目前都是字 1，但那件事应该由编码器负责，调用方不该知道字序
         * （历史上 3rc 的字序就写反过，见 `InstructionEncoder` 文件头）。
         */
        val methodIdxWords: List<Int>,

        /**
         * 在每个 `return-void` **之前**插入的指令字（16 位为单位）。
         *
         * 用途：artifact-pipeline 的**第③层兜底**（`inject-direct-load.py`）——
         * 「在 onCreate 的每条 return 前调 LoaderInit.load(Context)」。
         * 它必须插在**每个** return 前而不是只插最后一个：Compose 的 onCreate
         * 有多条返回路径，只插最后一处 → 走另一条路径时那层等于不存在。
         *
         * ⚠️ 非 null 时 **`registers_size` 会自动 +1**（新增一个局部寄存器存 this），
         * 并把**原指令**里所有 `>= registers_size - ins_size` 的寄存器号 +1
         * （见 [RegisterRenumber]：dex 里参数寄存器是绝对编号，+1 后整体平移）。
         * 所以**调用方写的 [newInsns] 与 [insertBeforeReturn] 必须按「+1 之后」的
         * 寄存器编号**写；原指令的编号由本类自己平移。
         *
         * ⚠️ 带 `debug_info` 的方法会拒绝（`Failed`）—— debug_info 的 addr 是
         * 指令序号，多点插入要**分段**平移，本实现不做。artifact-pipeline 的
         * dex 是 `--no-debug-info` 解的（实测无 0x2003 段），不受影响。
         */
        val insertBeforeReturn: ShortArray? = null,
        /** [insertBeforeReturn] 里哪个字是 method_idx（要回填）；-1 表示没有 */
        val beforeReturnMethodIdxWord: Int = -1,
        /** 该 method_idx 对应 [refs] 里的第几个 */
        val beforeReturnMethodRef: Int = 0,

        /**
         * `newInsns` 里哪些字是 `string_idx`（`const-string` / `const-string/jumbo`
         * 的池下标位置），与 [stringIdxRefs] 一一对应。
         *
         * 用途：artifact-pipeline 的**第①层**（`inject-loadlib.py`）要往
         * `<clinit>` / `onCreate` 头部插这两行：
         * ```
         * const-string v0, "nc"
         * invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
         * ```
         * 那句 `const-string` 的 string_idx 在池重排后会变，必须回填
         * （否则它指向另一个字符串 → `loadLibrary(别的东西)`，dex 合法但 so 不加载）。
         *
         * ⚠️ 只用于 `newInsns`（方法头插）——`insertBeforeReturn` 路径不支持
         * （那里还要做寄存器重编号，插进去的寄存器编号规则不同，见该字段 KDoc）。
         */
        val newInsnsStringIdxWords: List<Int>? = null,
        /** 与 [newInsnsStringIdxWords] 一一对应：每个 string_idx 字引用 `strings` 的下标 */
        val newInsnsStringIdxRefs: List<Int>? = null,

        /**
         * **替换方法体**：不拷原指令，重建出来的 code_item 里只有 [newInsns]。
         *
         * 用途：`FastInjector.Spec.replaceBody`（jian_box 的 `REPLACE_BODY`
         * 打桩 / 劫持模式）。在此之前那条路只能走「dexlib2 全量重写」
         * （`DexPool.writeTo`）。
         *
         * ⚠️ 三条连带纪律（实现见 PoolInjector 的 `replaceBody` 分支）：
         * 1. **tries 一起丢**（`tries_size` 写 0）—— 原 try 的 addr 指向的指令
         *    已经不存在了；留着就是「结构合法、运行时跳飞」。
         * 2. **`debug_info_off` 写 0**（丢行号）—— 它的 addr 也是按原指令序号。
         * 3. **`registers_size` / `outs_size` 重算**：
         *    `registers_size = max(参数寄存器数, newInsns 用到的最大寄存器 + 1)`；
         *    `outs_size = max(原 outs, newInsns 的需求)`（插 invoke 时同样）。
         *    ⚠️ 参数寄存器号是**绝对编号**（最后的 `ins_size` 个）——
         *    所以 `registers_size` 至少等于 `ins_size`，否则 ART 拒收。
         */
        val replaceBody: Boolean = false,
    )

    /**
     * 一次注入里需要登记的**全部**方法引用（`methodIdxWords[i]` 对应 `refs[i]`）。
     *
     * ⚠️⚠️ **`@JvmOverloads` 不能删**（0.2.8 加）：
     * 0.2.8 给这个函数加了第 7 个参数 `verifyResult` —— Java 侧（artifact-pipeline 的
     * `ProtectBridge.java`）原来写全 6 个位置参数的调用就**编不过**了：
     * ```
     *   ProtectBridge.java:163: error: method addMethodRefs ... cannot be applied to given types
     *     required: byte[],List,InsnPatch,Function1,List,boolean,boolean
     *     found:    byte[],List,<null>,<null>,List,boolean
     * ```
     * 这正是 0.2.1→0.2.3 在 `InsnPatch` 上踩过的同一个坑（那时是加 `replaceBody`）。
     * 加 `@JvmOverloads` 之后 Java 侧 6 参版本回来了。
     */
    @JvmOverloads
    fun addMethodRefs(
        dexBytes: ByteArray,
        refs: List<MethodRefRequest>,
        insnPatch: InsnPatch? = null,
        /** 每个阶段完成时回调一次阶段名（如 `5-types`），用于让 UI 的实时状态行动起来 */
        onStage: ((String) -> Unit)? = null,
        /**
         * [InsnPatch.newInsnsStringIdxRefs] 引用的字符串（下标指的是这个列表）。
         * 它们会被加进 `string_ids`，池重排后按新下标回填。
         */
        strings: List<String> = emptyList(),
        /**
         * 剥掉**全部** debug_info（每个 code_item 的 `debug_info_off` 写 0，
         * debug_info 段整段不产出）。
         *
         * 用途：`apktool d -r -s`（不反汇编）时 `--no-debug-info` **不生效**
         * （实测样本 dex 仍有 887 个 debug_info，`xiApplication.onCreate` 带 502 个）。
         * 想跟 `-r --no-debug-info` 的产物体积对齐（差 ~65KB）就在字节层剥掉。
         *
         * ⚠️ 只影响崩溃栈的行号/变量名（变成 `??`），不影响功能与防护。
         */
        stripDebugInfo: Boolean = false,
        /** 产物是否过一遍 [DexVerify] 结构自检（默认 true；0.2.8 新，见 [addMethodRefsImpl]） */
        verifyResult: Boolean = true,
    ): Result {
        // ⚠️ 2026-12-23 放宽：**有 insnPatch 或 strings 时也允许 refs 为空** ——
        //    `FastInjector.setBodyToString` 就是这种情况（把方法体换成
        //    `const-string v0, <val>` + `return-object v0`：它不 invoke 任何方法，
        //    只登记一个字符串）。原先这里一律 `Failed("没有要登记的方法引用")`。
        if (refs.isEmpty() && !stripDebugInfo && insnPatch == null && strings.isEmpty()) {
            return Result.Failed("没有要登记的方法引用")
        }
        if (insnPatch != null) {
            // insertBeforeReturn 模式下：
            //   · `newInsns` **可以为空**（只插 return 前）
            //   · 也可以**同时给**（头插 `move-object vN, p0` 给新寄存器赋值 ——
            //     不赋值的话 verifier 报「register vN has type Undefined」）
            //   · 那时 `methodIdxWords` 只描述 newInsns 里的 invoke（可为空），
            //     而 beforeReturn 的那一条走 beforeReturn* 三个字段。
            val useBeforeReturn = insnPatch.insertBeforeReturn != null
            if (useBeforeReturn) {
                if (insnPatch.beforeReturnMethodIdxWord < 0 ||
                    insnPatch.beforeReturnMethodIdxWord >= insnPatch.insertBeforeReturn!!.size
                ) {
                    return Result.Failed(
                        "beforeReturnMethodIdxWord=${insnPatch.beforeReturnMethodIdxWord} 越界" +
                            "（insertBeforeReturn 长度 ${insnPatch.insertBeforeReturn.size}）"
                    )
                }
                if (insnPatch.beforeReturnMethodRef !in refs.indices) {
                    return Result.Failed(
                        "beforeReturnMethodRef=${insnPatch.beforeReturnMethodRef} 越界（refs=${refs.size}）"
                    )
                }
                // newInsns 的 methodIdxWords 若给了，必须与 refs 对得上
                // （只有 newInsns 里确实有 invoke 才需要）
                if (insnPatch.methodIdxWords.isNotEmpty() &&
                    insnPatch.methodIdxWords.size != refs.size
                ) {
                    return Result.Failed(
                        "methodIdxWords(${insnPatch.methodIdxWords.size} 个) 与 refs(${refs.size} 个) " +
                            "不一一对应，回填会把下标写错位置"
                    )
                }
            } else if (insnPatch.methodIdxWords.size != refs.size) {
                return Result.Failed(
                    "methodIdxWords(${insnPatch.methodIdxWords.size} 个) 与 refs(${refs.size} 个) 不一一对应，" +
                        "回填会把下标写错位置"
                )
            }
            // string_idx 回填：字数与引用数必须等长，下标不能越界
            val sWords = insnPatch.newInsnsStringIdxWords
            if (sWords != null) {
                if (useBeforeReturn) {
                    return Result.Failed(
                        "newInsnsStringIdxWords 只支持 newInsns 头插；" +
                            "insertBeforeReturn 路径不支持 string_idx 回填"
                    )
                }
                val sRefs = insnPatch.newInsnsStringIdxRefs
                if (sRefs == null || sRefs.size != sWords.size) {
                    return Result.Failed(
                        "newInsnsStringIdxWords(${sWords.size} 个) 与 " +
                            "newInsnsStringIdxRefs(${sRefs?.size} 个) 不一一对应"
                    )
                }
                sWords.forEachIndexed { i, w ->
                    if (w !in insnPatch.newInsns.indices) {
                        return Result.Failed("newInsnsStringIdxWords[$i]=$w 越界（newInsns=${insnPatch.newInsns.size}）")
                    }
                    if (sRefs[i] !in strings.indices) {
                        return Result.Failed(
                            "newInsnsStringIdxRefs[$i]=${sRefs[i]} 越界（strings=${strings.size}）"
                        )
                    }
                }
            }
        }
        return addMethodRefsImpl(
            dexBytes, refs, insnPatch, onStage,
            strings = strings, stripDebugInfo = stripDebugInfo,
            verifyResult = verifyResult,
        )
    }

    /** 单条引用 + 可选指令注入的便捷入口（等价于 `addMethodRefs(dex, listOf(ref), patch)`）。 */
    fun addMethodRef(
        dexBytes: ByteArray,
        ref: MethodRefRequest,
        insnPatch: InsnPatch? = null,
        onStage: ((String) -> Unit)? = null,
    ): Result = addMethodRefs(dexBytes, listOf(ref), insnPatch, onStage)

    /**
     * **新建类**（连同它的字段 / 方法 / 方法体）。
     *
     * 这是 smali 里「写一个新 .smali 文件」在字节层的等价物 ——
     * Dex2C 的 `DccApplication` 加载器、artifact-pipeline 的解密桩类都要它。
     *
     * ## 怎么做的
     *
     * 走的是 [addMethodRefsImpl] 同一条流水（它已经会「重建 6 张 id 表 + 全段重写」），
     * 额外三件事：
     * 1. 新类的每个方法 → 当作一条 `MethodRefRequest` 登记（`method_ids` 里
     *    **引用与定义是同一个三元组**，所以这一步一箭双雕）
     * 2. 新类的每个字段 → 进 `field_ids`（这一步是新增的：原先字段**只重映射不新增**）
     * 3. 新类本身 → 进 `class_defs`（原先 `classDefs` 也只重映射），并造它的
     *    `class_data_item` + `code_item`
     *
     * ## 返回
     *
     * [Result.methodIdxs] 与 `classes[*].methods[*]` 的**扁平顺序**一一对应
     * （先 A 类的所有方法，再 B 类……）。
     */
    // ⚠️ `@JvmOverloads`：0.2.8 加了 `verifyResult` 参数（有默认值）——
    //    Java 侧原来按 3 个位置参数写的调用会编不过（同 addMethodRefs 那条注释）。
    @JvmOverloads
    fun addClasses(
        dexBytes: ByteArray,
        classes: List<NewClassRequest>,
        onStage: ((String) -> Unit)? = null,
        /** 产物是否过一遍 [DexVerify] 结构自检（默认 true；0.2.8 新） */
        verifyResult: Boolean = true,
    ): Result {
        if (classes.isEmpty()) return Result.Failed("没有要新建的类")
        // 类名必须形如 L...;（与 dex 的 type descriptor 一致）
        for (c in classes) {
            if (!c.className.startsWith("L") || !c.className.endsWith(";")) {
                return Result.Failed("类名必须是 Lxxx; 形式：${c.className}")
            }
            if (!c.superClass.startsWith("L") || !c.superClass.endsWith(";")) {
                return Result.Failed("父类名必须是 Lxxx; 形式：${c.superClass}")
            }
            if (c.methods.any { it.name.isEmpty() }) {
                return Result.Failed("${c.className} 里有方法名为空")
            }
        }
        return addMethodRefsImpl(
            dexBytes,
            refs = emptyList(),
            insnPatch = null,
            onStage = onStage,
            newClasses = classes,
            verifyResult = verifyResult,
        )
    }

    /**
     * `refs` + `newClasses` 一起做（[DexClassBuilder] 用）：
     * 新类的**方法体里可能要引用外部方法**（比如 `<clinit>` 里 `invoke-static
     * Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V`），那些引用要跟
     * 新类的方法**一起**登记进 `method_ids`（否则 `method_idx` 回填不到）。
     *
     * `refs` 在前、`newClasses` 的方法在后 —— `methodIdxs` 按这个顺序返回。
     */
    // ⚠️ `@JvmOverloads`：同上（0.2.8 加的 verifyResult）
    @JvmOverloads
    fun addClassesWithRefs(
        dexBytes: ByteArray,
        refs: List<MethodRefRequest>,
        classes: List<NewClassRequest>,
        onStage: ((String) -> Unit)? = null,
        /**
         * 新方法体里 `const-string` 引用的额外字符串（[NewMethod.stringIdxRefs] 的下标
         * 指的是这个列表）。它们会被加进 string_ids，回填时按新池下标写回。
         */
        strings: List<String> = emptyList(),
        /** 产物是否过一遍 [DexVerify] 结构自检（默认 true；0.2.8 新） */
        verifyResult: Boolean = true,
    ): Result {
        if (classes.isEmpty() && refs.isEmpty()) return Result.Failed("没有要新建的类")
        for (c in classes) {
            if (!c.className.startsWith("L") || !c.className.endsWith(";")) {
                return Result.Failed("类名必须是 Lxxx; 形式：${c.className}")
            }
            if (!c.superClass.startsWith("L") || !c.superClass.endsWith(";")) {
                return Result.Failed("父类名必须是 Lxxx; 形式：${c.superClass}")
            }
            if (c.methods.any { it.name.isEmpty() }) {
                return Result.Failed("${c.className} 里有方法名为空")
            }
        }
        return addMethodRefsImpl(
            dexBytes,
            refs = refs,
            insnPatch = null,
            onStage = onStage,
            newClasses = classes,
            strings = strings,
            verifyResult = verifyResult,
        )
    }

    /**
     * 往**已存在的类**里加方法（[AddMethodRequest]）。
     *
     * 与 [addClasses] 的区别：目标类已经存在 —— 类定义 / 字段 / 注解 / static_values
     * 全都不动，只改 `class_data_item`（追加方法项）。
     *
     * `Result.methodIdxs` 与 `addMethods` 一一对应（按入参顺序）。
     */
    // ⚠️ `@JvmOverloads`：同上（0.2.8 加的 verifyResult）
    @JvmOverloads
    fun addMethods(
        dexBytes: ByteArray,
        addMethods: List<AddMethodRequest>,
        onStage: ((String) -> Unit)? = null,
        /** 新方法体里 `const-string` 引用的字符串（[NewMethod.stringIdxRefs] 的下标） */
        strings: List<String> = emptyList(),
        /**
         * 新方法体里引用的**外部方法**（比如 `<clinit>` 里的 `System.loadLibrary`）。
         *
         * 这些引用会登记进 `method_ids`；`NewMethod.methodIdxRefs` 的下标指的
         * 就是这个列表。**不传的话 `methodIdxRefs` 缺省会指向「新增方法自身」**
         * （那是绝大多数情况下的错值）。
         */
        extraRefs: List<MethodRefRequest> = emptyList(),
        /** 产物是否过一遍 [DexVerify] 结构自检（默认 true；0.2.8 新） */
        verifyResult: Boolean = true,
    ): Result {
        if (addMethods.isEmpty()) return Result.Failed("没有要添加的方法")
        for (a in addMethods) {
            if (!a.className.startsWith("L") || !a.className.endsWith(";")) {
                return Result.Failed("类名必须是 Lxxx; 形式：${a.className}")
            }
            if (a.method.name.isEmpty()) {
                return Result.Failed("${a.className} 里要添加的方法名为空")
            }
        }
        return addMethodRefsImpl(
            dexBytes,
            refs = extraRefs,
            insnPatch = null,
            onStage = onStage,
            addMethods = addMethods,
            strings = strings,
            verifyResult = verifyResult,
        )
    }

    private fun addMethodRefsImpl(
        dexBytes: ByteArray,
        refs: List<MethodRefRequest>,
        insnPatch: InsnPatch?,
        onStage: ((String) -> Unit)?,
        newClasses: List<NewClassRequest> = emptyList(),
        strings: List<String> = emptyList(),
        addMethods: List<AddMethodRequest> = emptyList(),
        stripDebugInfo: Boolean = false,
        /**
         * 产物是否过一遍 [DexVerify] 结构自检（默认 **true**，0.2.8 新）。
         *
         * 判据与「为什么要有」见 `DexVerify` 的文件头 / 上面 12b' 那段注释。
         * 关掉它的唯一理由是「调用方自己会再验一遍」——**默认别关**。
         */
        verifyResult: Boolean = true,
    ): Result {
        val src = DexBuffer(dexBytes)
        // 该 dex 自己的 Opcodes（按版本头取）—— 宽度 / 寄存器 / outs 的判据全走它。
        // ⚠️ 不能用 `Opcodes.getDefault()`：同一个字在不同 dex 版本是不同指令
        //    （0xfc 在 035 是 iput-object-volatile(2 字)、在 039 是 invoke-custom(3 字)）。
        val ops = DexOpcodes.forBytes(dexBytes)
        runCatching { validate(src) }.getOrElse {
            return Result.Failed(it.message ?: "dex 头部校验失败")
        }

        // 分段计时：注入慢必须能定位到具体步骤，否则只能靠猜。
        // core/ 层不允许用 android.util.Log，用 stderr（Android 会把它转进 logcat）。
        // 分段耗时。**不能用 System.err / println**：Android App 里它们默认被
        // 重定向到 /dev/null，不进 logcat，加了也看不到。
        // 所以攒起来拼进返回值的 note，由 UI 显示给用户。
        val t0 = System.nanoTime()
        val laps = ArrayList<Pair<String, Long>>(16)
        fun lap(name: String) {
            laps += name to (System.nanoTime() - t0) / 1_000_000
            // 实时上报当前阶段，让 UI 的进度条上方那行文字动起来。
            // 只靠返回时的 note，用户在那 1 秒里什么也看不到 ——
            // 注入 1.1 秒时，进度条会从 0.81s 冻到 2.12s。
            // ⚠️ `onStage` 是**外部回调**（调用方的 UI）：它抛异常不该把整次注入
            //    变成 `Failed("池注入失败")` —— 那会让人以为是我们代码的问题。
            //    所以这里吞掉（进度回调失败不影响注入结果）。
            runCatching { onStage?.invoke(name) }
        }

        return try {
            lap("1-read-sections")
            // ── 1. 读出现有各段 ──
            val sec = Sections.read(src)

            lap("2-read-strings")
            // ── 2. 现有字符串（解码后，用于排序与查重） ──
            val oldStrings = sec.stringOffsets.map { off ->
                Mutf8Codec.readOne(dexBytes, off).first
            }

            // ── 3. 需要新增的字符串（按 effectiveRefs 汇总：N 条 call 就要 N 套） ──
            // 新建类时：把每个新方法当成一条 MethodRefRequest 一起登记 ——
            // `method_ids` 里「引用」与「定义」是同一个三元组，所以这一步一箭双雕。
            val classMethodRefs: List<MethodRefRequest> = newClasses.flatMap { c ->
                c.methods.map { m ->
                    MethodRefRequest(c.className, m.name, m.paramTypes, m.returnType)
                }
            }
            // 往已有类里加的方法：它们也要登记进 method_ids（引用=定义同一三元组）
            val addedMethodRefs: List<MethodRefRequest> = addMethods.map { a ->
                MethodRefRequest(
                    a.className, a.method.name, a.method.paramTypes, a.method.returnType,
                )
            }
            val effectiveRefs: List<MethodRefRequest> =
                refs + classMethodRefs + addedMethodRefs

            val wanted = LinkedHashSet<String>()
            effectiveRefs.forEach { r ->
                wanted += r.owner
                wanted += r.name
                wanted += buildShorty(r.returnType, r.paramTypes)
                wanted += r.returnType
                wanted += r.paramTypes
            }
            // 新方法体里 const-string 引用的字符串
            strings.forEach { wanted += it }

            // 新类自身的字符串：类名/父类/接口、字段名与类型、源文件名
            newClasses.forEach { c ->
                wanted += c.className
                wanted += c.superClass
                c.interfaces.forEach { wanted += it }
                c.sourceFile?.let { wanted += it }
                c.fields.forEach { f ->
                    wanted += f.name
                    wanted += f.type
                }
            }
            // 新方法里 try/catch 的异常类型描述符（0.1.9）：它既是 type_ids 的
            // 候选（见下面的 typeWanted），也得先作为字符串进池 —— 漏了就是
            // 「字符串 Ljava/lang/Exception; 不在合并后的池里」。
            (newClasses.flatMap { it.methods } + addMethods.map { it.method }).forEach { m ->
                m.tries.orEmpty().forEach { t -> t.handlers.forEach { h -> wanted += h.type } }
            }
            val newStrings = wanted.filter { it !in oldStrings }.distinct()
            // 过滤掉空串（正常不会出现，防御性）
            val newStringsToAdd = newStrings.filter { it.isNotEmpty() }

            // ── 4. 合并并排序字符串，建立「旧下标 → 新下标」映射 ──
            val stringIndexMap = IntArray(oldStrings.size)
            val mergedStrings = ArrayList<String>(oldStrings.size + newStringsToAdd.size)
            run {
                // 用「旧序列 + 新项」做归并，避免整体重排（旧序列已排序）
                val adds = newStringsToAdd.sorted()
                var i = 0
                var j = 0
                var newIdx = 0
                while (i < oldStrings.size || j < adds.size) {
                    val takeNew = when {
                        i >= oldStrings.size -> true
                        j >= adds.size -> false
                        else -> adds[j] < oldStrings[i]
                    }
                    if (takeNew) {
                        mergedStrings += adds[j++]
                    } else {
                        stringIndexMap[i] = newIdx
                        mergedStrings += oldStrings[i]
                        i++
                    }
                    newIdx++
                }
            }
            // 建立「字符串 → 新下标」查找表（一次遍历，O(n)）
            val lookup = HashMap<String, Int>(mergedStrings.size * 2)
            mergedStrings.forEachIndexed { idx, s ->
                if (!lookup.containsKey(s)) lookup[s] = idx
            }

            fun strIdx(s: String): Int = lookup[s]
                ?: error("字符串 $s 不在合并后的池里")

            lap("5-types")
            // ── 5. 类型：需要新增 owner 与可能的参数/返回类型 ──
            val oldTypeStrings = sec.typeDescriptorIndices.map { it }   // 旧 type[i] → 旧 string_idx
            val typeWanted = (effectiveRefs.flatMap { listOf(it.owner) + it.paramTypes + it.returnType } +
                // 新类自身的类型：类名 / 父类 / 接口 / 字段类型 —— 它们也要进 type_ids
                newClasses.flatMap { c ->
                    listOf(c.className, c.superClass) + c.interfaces +
                        c.fields.map { it.type }
                } +
                // 新方法里 try/catch 的异常类型（0.1.9）：也要进 type_ids
                (newClasses.flatMap { it.methods } + addMethods.map { it.method })
                    .flatMap { m -> m.tries.orEmpty().flatMap { t -> t.handlers.map { it.type } } }
                ).distinct()
            val oldTypeLookup = HashMap<String, Int>()   // 字符串 → 旧 type 下标
            oldTypeStrings.forEachIndexed { i, sIdx ->
                oldTypeLookup.putIfAbsent(oldStrings[sIdx], i)
            }
            val newTypes = typeWanted.filter { it !in oldTypeLookup && it != "V" }
            // "V" 通常已存在；不存在也允许新增
            val newTypesFinal = if ("V" !in oldTypeLookup && "V" in typeWanted) newTypes + "V" else newTypes

            // 合并类型：**整体重排**（不能用归并——旧 type 的 descriptor_idx
            // 经 stringIndexMap 重映射后可能不再有序，因为新字符串插在了中间）
            val oldTypeNewStringIdx = oldTypeStrings.map { stringIndexMap[it] }
            val newTypeNewStringIdx = newTypesFinal.map { strIdx(it) }
            val typeIndexMap = IntArray(oldTypeStrings.size)
            val mergedTypeStringIdx = ArrayList<Int>(oldTypeStrings.size + newTypeNewStringIdx.size)
            run {
                // 先排旧条目
                val oldOrder = oldTypeNewStringIdx.withIndex()
                    .sortedWith { a, b -> a.value - b.value }
                oldOrder.forEachIndexed { newPos, old -> typeIndexMap[old.index] = newPos }
                oldOrder.forEach { mergedTypeStringIdx += it.value }
                // 再插入新条目到正确位置（同 string_idx 视为已存在）
                newTypeNewStringIdx.distinct().sorted().forEach { nsi ->
                    if (nsi in mergedTypeStringIdx) return@forEach
                    val pos = mergedTypeStringIdx.indexOfFirst { it > nsi }
                    val insertAt = if (pos < 0) mergedTypeStringIdx.size else pos
                    mergedTypeStringIdx.add(insertAt, nsi)
                    for (i in typeIndexMap.indices) {
                        if (typeIndexMap[i] >= insertAt) typeIndexMap[i]++
                    }
                }
            }
            val typeLookup = HashMap<String, Int>()
            mergedTypeStringIdx.forEachIndexed { idx, sIdx ->
                typeLookup.putIfAbsent(mergedStrings[sIdx], idx)
            }
            fun typeIdx(t: String): Int = typeLookup[t]
                ?: error("类型 $t 不在合并后的类型池里")

            // ── 6. 原型（proto）：需要新增 (shorty, return, params) ──
            // 【为什么整体重排而不是归并】旧 proto 的 returnTypeIdx / paramTypeIdx
            // 经过 typeIndexMap 重映射后**可能不再有序**（新类型插在中间会改变下标），
            // 所以不能假设「旧序列仍然有序然后往里插」。直接全部重排最稳。
            //
            // 【多条 ref】每条 call 有自己的签名，可能各需一个 proto。
            // 做法：先算出全部待插入 proto 的条目，去重（同签名只插一次），
            // 再逐个插到排序位置并同步右移 protoIndexMap —— 与单条时同一套逻辑。
            val remappedProtos = sec.protos.map { it.remap(typeIndexMap, stringIndexMap) }
            val protoIndexMap = IntArray(sec.protos.size)
            // 用「排序后的位置」反查
            val protoOrder = remappedProtos.withIndex()
                .sortedWith { a, b -> a.value.compareTo(b.value) }
            protoOrder.forEachIndexed { newPos, old -> protoIndexMap[old.index] = newPos }
            val mergedProtos = ArrayList<ProtoEntry>(sec.protos.size + effectiveRefs.size)
            protoOrder.forEach { mergedProtos += it.value }

            // 已存在的 proto 直接复用，不存在的新建（并记下「是本轮新增的」用于 type_list 回填）
            data class NewProto(val entry: ProtoEntry, val idx: Int)
            val newProtos = ArrayList<NewProto>(effectiveRefs.size)
            val newProtoIdxBySig = HashMap<String, Int>()
            fun ensureProto(r: MethodRefRequest): Int {
                val sig = "(" + r.paramTypes.joinToString("") + ")" + r.returnType
                newProtoIdxBySig[sig]?.let { return it }
                val retIdx = typeIdx(r.returnType)
                val paramIdx = r.paramTypes.map { typeIdx(it) }
                val existsAt = mergedProtos.indexOfFirst {
                    it.returnTypeIdx == retIdx && it.paramTypeIdx == paramIdx
                }
                if (existsAt >= 0) {
                    newProtoIdxBySig[sig] = existsAt
                    return existsAt
                }
                val entry = ProtoEntry(
                    shortyString = strIdx(buildShorty(r.returnType, r.paramTypes)),
                    returnTypeIdx = retIdx,
                    paramTypeIdx = paramIdx,
                )
                val pos = mergedProtos.indexOfFirst { it.compareTo(entry) > 0 }
                val at = if (pos < 0) mergedProtos.size else pos
                mergedProtos.add(at, entry)
                // 新 proto 插在中间时，后面所有 proto 下标 +1
                for (i in protoIndexMap.indices) {
                    if (protoIndexMap[i] >= at) protoIndexMap[i]++
                }
                // 已经算好的新 proto 下标也要跟着右移（否则后面的 ref 会拿到旧下标）
                for (k in newProtos.indices) {
                    if (newProtos[k].idx >= at) {
                        newProtos[k] = NewProto(newProtos[k].entry, newProtos[k].idx + 1)
                    }
                }
                for ((k, v) in newProtoIdxBySig.entries.toList()) {
                    if (v >= at) newProtoIdxBySig[k] = v + 1
                }
                newProtos += NewProto(entry, at)
                newProtoIdxBySig[sig] = at
                return at
            }
            // ⚠️⚠️ **不能写成 `effectiveRefs.map { ensureProto(it) }`**：`map` 会把
            // 「算那一刻」的下标存下来，而后面 ref 再插新 proto 时**前面的下标已经变了**
            // （插入点之前的项会 +1，见 790-801 的右移）。
            // 实测：`addMethodRefs([Lz/A;->zzz(String)String, Lz/B;->aaa()I])`
            // → 产物 `method_ids[1]` 读出来是 `Lz/A;->zzz()I`（拿到 ref2 的 proto）——
            // dex 合法、dexlib2 能读，**只有运行时调到错签名**。
            // 做法：先把所有 ref 的 proto 登记完（`ensureProto` 返回的值丢掉），
            // 再按 `sig → 最终下标` 的**最终表**取一次。
            effectiveRefs.forEach { ensureProto(it) }
            val protoIdxByRef = effectiveRefs.map { r ->
                val sig = "(" + r.paramTypes.joinToString("") + ")" + r.returnType
                newProtoIdxBySig[sig]
                    ?: error("proto 索引表里没有 $sig（内部错误）")
            }

            lap("7-fields")
            // ── 7. 字段：重映射 + 新建类带来的新字段 ──
            // 注意：class_idx 经 typeIndexMap 重映射后**可能不再有序**
            // （新类型插入到中间会改变后续 type 下标），所以必须重排并记录映射。
            val remappedFields = sec.fields.map { it.remap(typeIndexMap, stringIndexMap) }

            // 新建类的字段：它们同样要进 `field_ids`（按 (class_idx, name_idx, type_idx) 排序）。
            // 「已有同三元组」要复用（否则 field_ids 出现重复项 → ART 的
            // `Out-of-order field_ids` / 严格递增校验失败）。
            val newFields = ArrayList<FieldEntry>()          // 新增的 FieldEntry（按发现顺序）
            newClasses.forEach { c ->
                val classIdx = typeIdx(c.className)
                c.fields.forEach { f ->
                    val cand = FieldEntry(classIdx, typeIdx(f.type), strIdx(f.name))
                    if (remappedFields.none { it == cand } && newFields.none { it == cand }) {
                        newFields += cand
                    }
                }
            }
            // pseudo 下标：旧条目 0..sec.fields.size-1；新条目从 sec.fields.size 起
            val allFields = ArrayList<IndexedValue<FieldEntry>>(sec.fields.size + newFields.size)
            remappedFields.forEachIndexed { i, e -> allFields += IndexedValue(i, e) }
            newFields.forEachIndexed { i, e -> allFields += IndexedValue(sec.fields.size + i, e) }

            val fieldOrder = allFields.sortedWith { a, b -> a.value.compareTo(b.value) }
            val fieldIndexMap = IntArray(sec.fields.size)
            val newFieldNewIdx = IntArray(newFields.size) { -1 }   // 新增字段的 pseudo → 新下标
            fieldOrder.forEachIndexed { newPos, old ->
                if (old.index < sec.fields.size) fieldIndexMap[old.index] = newPos
                else newFieldNewIdx[old.index - sec.fields.size] = newPos
            }
            // 「新类字段 (类名,字段名) → 最终 field_idx」——写 class_data 时要用
            fun newFieldIdxOf(className: String, fieldName: String, fieldType: String): Int {
                val cand = FieldEntry(typeIdx(className), typeIdx(fieldType), strIdx(fieldName))
                val at = newFields.indexOfFirst { it == cand }
                if (at >= 0) return newFieldNewIdx[at]
                // 复用旧条目：先取旧池里的下标，再经 fieldIndexMap 换算
                val oldAt = remappedFields.indexOfFirst { it == cand }
                if (oldAt >= 0) return fieldIndexMap[oldAt]
                error("字段 $className.$fieldName 不在池里")
            }

            // ── 8. 方法：新增（0..N 条）+ 重映射 ──
            //
            // ⚠️ 每条 call 各自是一个 `(class, name, proto)` 三元组，都要进 method_ids。
            // 之前只登记 `effectiveRefs.first()`：多条 calls 时其余 invoke 的 method_idx
            // 留着占位 0 → 指向池里第 0 个方法（随机别的函数），
            // dex 结构合法、dexlib2 能读，只有真机跑才炸。
            //
            // ⚠️ 已在池里的**不再追加**：追加会让 method_ids 出现两条相同的
            // 三元组，破坏严格递增，ART 报 `Out-of-order method_ids`。
            val remappedMethods = sec.methods.map {
                it.remap(typeIndexMap, protoIndexMap, stringIndexMap)
            }
            // idx < sec.methods.size 的条目来自旧池；>= 的是本轮新增。
            val allMethodEntries = ArrayList<IndexedValue<MethodEntry>>(
                remappedMethods.size + effectiveRefs.size
            )
            remappedMethods.forEachIndexed { i, m -> allMethodEntries += IndexedValue(i, m) }

            val newMethodIdxByRef = IntArray(effectiveRefs.size) { -1 }
            // 同一个三元组在本次 effectiveRefs 里出现多次时只追加一条（共用同一个 method_idx）
            val addedEntries = ArrayList<Pair<MethodEntry, MutableList<Int>>>()
            effectiveRefs.forEachIndexed { ri, r ->
                val candidate = MethodEntry(
                    classIdx = typeIdx(r.owner),
                    protoIdx = protoIdxByRef[ri],
                    nameString = strIdx(r.name),
                )
                // 旧池里已有？(remapped 之后比较，因为三张表都重排过)
                val existingAt = remappedMethods.indexOfFirst { it == candidate }
                if (existingAt >= 0) {
                    // 复用旧条目：它在新池里的位置稍后由 methodIndexMap 给出
                    newMethodIdxByRef[ri] = -(existingAt + 1)   // 负值编码「复用旧下标 existingAt」
                    return@forEachIndexed
                }
                val alreadyAdded = addedEntries.indexOfFirst { it.first == candidate }
                if (alreadyAdded >= 0) {
                    addedEntries[alreadyAdded].second += ri
                } else {
                    addedEntries += candidate to mutableListOf(ri)
                }
            }
            // 把新增条目挂到列表尾部，下标从 sec.methods.size 起（排序后再定位）
            addedEntries.forEachIndexed { ai, (entry, _) ->
                allMethodEntries += IndexedValue(sec.methods.size + ai, entry)
            }
            val methodOrder = allMethodEntries.sortedWith { a, b -> a.value.compareTo(b.value) }
            val methodIndexMap = IntArray(sec.methods.size)
            // 新增条目的新下标：key 是 allMethodEntries 里的「伪下标」(sec.methods.size + ai)
            val newEntryNewIdx = IntArray(addedEntries.size) { -1 }
            methodOrder.forEachIndexed { newPos, old ->
                val pseudo = old.index
                if (pseudo < sec.methods.size) {
                    methodIndexMap[pseudo] = newPos
                } else {
                    newEntryNewIdx[pseudo - sec.methods.size] = newPos
                }
            }
            // 逐条 ref 算出最终 method_idx
            for (ri in effectiveRefs.indices) {
                val v = newMethodIdxByRef[ri]
                if (v < 0) {
                    // 复用旧条目：取它经重映射后的位置
                    val oldIdx = -v - 1
                    // ⚠️ 2026-12-23 修：`oldIdx` 越界时**不许** ArrayIndexOutOfBounds
                    //    （原先直接炸，报 `Index 0 out of bounds for length 0`）。
                    //    那个 `-1` 是 newMethodIdxByRef 的**初值**（`IntArray(n){-1}`）——
                    //    若某条 ref 既没命中 existingAt、也没被 addedEntries 的 ris 覆盖，
                    //    它的值会一直是 -1 → oldIdx = 0 → 越界。
                    //    现在如实报出来（而不是崩）。
                    if (oldIdx !in methodIndexMap.indices) {
                        return Result.Failed(
                            "第 $ri 条 method ref 的 method_idx 算不出来" +
                                "（v=$v → oldIdx=$oldIdx，而旧 method 池只有 ${methodIndexMap.size} 条）。" +
                                "这通常意味着 dex 里方法池为空 / 该 ref 没被登记进 addedEntries"
                        )
                    }
                    newMethodIdxByRef[ri] = methodIndexMap[oldIdx]
                }
            }
            addedEntries.forEachIndexed { ai, (_, ris) ->
                val at = newEntryNewIdx[ai]
                if (at < 0) return Result.Failed("无法定位新 method_idx（第 $ai 个新增引用）")
                ris.forEach { newMethodIdxByRef[it] = at }
            }

            lap("9-classdefs")
            // ── 9. 类定义：重映射所有索引 + 新建类 ──
            // class_data_item 会在下面统一重写（见 10b），所以这里只需改索引。
            val mergedClasses = sec.classDefs.map { cd ->
                cd.remap(typeIndexMap, stringIndexMap)
            }.toMutableList()

            // 新建类的 ClassDefEntry。它们的 class_data 在 11c 里生成（与旧类同一段）。
            // ⚠️ 新类的 classDataOff 先记 0，真正写 class_data 时再填（那一步在 11c）。
            // 用 `NewClassEntry` 挂住原始请求，以便 11c 能拿到它的方法/字段定义。
            val newClassEntries = ArrayList<Pair<NewClassRequest, ClassDefEntry>>()
            newClasses.forEach { c ->
                val classIdx = typeIdx(c.className)
                if (mergedClasses.any { it.classIdx == classIdx }) {
                    return@forEach     // 已存在同名类：跳过（幂等）
                }
                val srcFileIdx = c.sourceFile?.let { strIdx(it) } ?: -1
                val e = ClassDefEntry(
                    classIdx = classIdx,
                    accessFlags = c.accessFlags,
                    superIdx = typeIdx(c.superClass),
                    interfacesOff = 0L,
                    sourceFileIdx = srcFileIdx,
                    annotationsOff = 0L,
                    classDataOff = 0L,
                    staticValuesOff = 0L,
                )
                newClassEntries += c to e
                mergedClasses += e
            }
            // ⚠️ class_defs 的排序有**两条**约束，必须同时满足：
            //   1. class_idx 升序（ART 的 CheckIntraClassDefItem 逐项校验）
            //   2. 父类与接口必须先于实现类出现（CheckClassDefOrdering）
            //
            // 只按 class_idx 排会漏掉第 2 条：池重排后 class_idx 的**数值**变了，
            // 原本「父类在前」的巧合不再成立。实测 16722 个类里有 465 处违规，
            // ART 报 `Invalid class definition ordering: class with type idx: '85'
            // defined before implemented interface with type idx: '89'`。
            //
            // 做法：在 class_idx 升序的基础上做稳定拓扑排序 —— 按 class_idx 从小到大
            // 尝试放置，若其父类/接口尚未放置则先放它们。
            val classOrder = run {
                val byIdx = LinkedHashMap<Int, IndexedValue<ClassDefEntry>>()
                mergedClasses.withIndex().forEach { byIdx[it.value.classIdx] = it }
                val placed = LinkedHashSet<Int>()
                val ordered = ArrayList<IndexedValue<ClassDefEntry>>(mergedClasses.size)

                fun place(idx: Int, visiting: MutableSet<Int>) {
                    if (idx in placed || idx !in byIdx) return
                    if (!visiting.add(idx)) return          // 环（畸形 dex）：直接放
                    val e = byIdx.getValue(idx)
                    val c = e.value
                    if (c.superIdx >= 0) place(c.superIdx, visiting)
                    // 接口列表在 interfacesOff 指向的 type_list 里。
                    // ⚠️ 里面存的是**旧** type_idx，而 byIdx 的键是**新** class_idx ——
                    // 必须先经 typeIndexMap 换算，否则永远匹配不上，
                    // 拓扑排序等于没做（实测 465 处依赖序违规一个没修掉）。
                    if (c.interfacesOff > 0) {
                        runCatching {
                            val n = src.u32AsInt(c.interfacesOff.toInt(), "ifaces_n")
                            repeat(n) {
                                val oldType = src.u16(c.interfacesOff.toInt() + 4 + it * 2)
                                if (oldType < typeIndexMap.size) {
                                    place(typeIndexMap[oldType], visiting)
                                }
                            }
                        }
                    }
                    visiting.remove(idx)
                    if (placed.add(idx)) ordered += e
                }
                byIdx.keys.sorted().forEach { place(it, HashSet()) }
                // 兜底：万一有元素没被放到（理论上不会），按原顺序补上
                mergedClasses.withIndex().forEach { if (it.value.classIdx !in placed) ordered += it }
                ordered
            }

            // ── 10. 拼装新文件 ──
            //
            // ⚠️ 这里不再是「原文件副本 + 不断追加」，而是**每个段各自缓冲**，
            // 最后由 DexSectionLayout 按规范段序拼接。
            //
            // 旧写法在原文件副本后面追加：新字符串、新 code_item、新 class_data、
            // 新 id 表全塞到末尾。这对 ART 有两条硬伤：
            //
            //   1. 搬走的内容原位置留下旧字节 → `Non-zero padding 5e at offset 0x70`
            //   2. 同一 type 被拆成「原位置一段 + 末尾一段」→ `List too large for insns size`
            //
            // map 只记录「起点 + 个数」，无法表达「同 type 分散在多处」，
            // 所以同 type 的 item 必须连续，段与段之间只能有全零填充。
            //
            // 每个段缓冲里记录的偏移是**段内相对偏移**，排版时统一回填成绝对偏移。

            // 新的 string_data（原样 + 新增）
            val stringDataBuf = GrowableBuffer(dexBytes.size / 2)
            // 新的 type_list（重写后的）
            val typeListBuf = GrowableBuffer(4096)
            // 注解相关的四个独立段
            val annotationItemBuf = GrowableBuffer(8192)
            val annotationSetBuf = GrowableBuffer(4096)
            val annotationSetRefBuf = GrowableBuffer(1024)
            val annotationDirBuf = GrowableBuffer(4096)
            // 重写后的 debug_info / code_item / class_data
            val debugInfoBuf = GrowableBuffer(16384)
            val codeItemBuf = GrowableBuffer(dexBytes.size / 2)
            val classDataBuf = GrowableBuffer(dexBytes.size / 8)
            // 静态初值 encoded_array
            val encodedArrayBuf = GrowableBuffer(2048)

            // ── 10a. string_data：原样复制所有旧项（偏移会变，稍后回填）──
            // 旧 string_data 项是变长 MUTF-8（uleb128 长度 + 字节 + 结尾 0），
            // 按 1 字节对齐，所以段内位置必须逐项累加。
            // 这里不做解码→再编码的往返，直接搬原始字节区间，避免任何编码差异。
            val oldStringDataOffsets = HashMap<Int, Int>()   // 旧偏移 → 段内偏移
            sec.stringOffsets.forEach { oldOff ->
                if (oldStringDataOffsets.containsKey(oldOff)) return@forEach
                val (_, consumed) = Mutf8Codec.readOne(dexBytes, oldOff)
                oldStringDataOffsets[oldOff] = stringDataBuf.position
                stringDataBuf.bytes(dexBytes.copyOfRange(oldOff, oldOff + consumed))
            }

            // 追加新字符串数据
            val newStringDataOffsets = HashMap<String, Int>()
            newStringsToAdd.forEach { s ->
                newStringDataOffsets[s] = stringDataBuf.position
                stringDataBuf.bytes(Mutf8Codec.encodeItem(s))
            }

            // 旧 code_off → 新 code_off（段内偏移）
            val movedCodeItems = HashMap<Int, Int>()

            // ⚠️ `insertBeforeReturn`（多点插入）的「旧指令序号 → 新指令序号」表。
            // 每次插入的平移量**不同**（各点插的块数不一样），所以没法用单一 delta 修正 ——
            // 12b 回填指令里的池下标时必须查这张表，否则 patch 落到前一条指令上。
            // 见 12b 那段注释（实测 `const-string bb` 被写成 `aa`）。
            val insertBeforeReturnAddr = HashMap<Int, IntArray>()

            // ── 10b-3. 重写 debug_info（必须先于 code_item，因为要回填 debug_info_off）──
            // debug_info 里有局部变量名（string_idx）与类型（type_idx），池重排后错位。
            // 它只影响崩溃栈的行号与变量名，但会让严格解析器（jadx）整段失败，
            // 也会让真机上的堆栈信息变成乱码。
            val evMaps = EncodedValueRemapper.Maps(
                stringMap = stringIndexMap,
                typeMap = typeIndexMap,
                fieldMap = fieldIndexMap,
                methodMap = methodIndexMap,
                protoMap = protoIndexMap,
            )
            val debugInfoCache = HashMap<Int, Int>()   // 旧偏移 → 段内偏移
            // 收集所有 code_item 的旧偏移（debug_info 与 code_item 都要重建）
            val codeItemsToBuild = LinkedHashSet<Int>()
            sec.classDefs.forEach { cd ->
                if (cd.classDataOff == 0L) return@forEach
                val parsed = runCatching {
                    ClassDataItem.parse(dexBytes, cd.classDataOff.toInt())
                }.getOrNull() ?: return@forEach
                parsed.directCodeOffsets.forEach { if (it > 0) codeItemsToBuild += it.toInt() }
                parsed.virtualCodeOffsets.forEach { if (it > 0) codeItemsToBuild += it.toInt() }
            }

            // 注入点在目标方法最前面：原指令整体后移 prefixWords 个字，
            // 而 debug_info 里的 addr 是**指令序号** —— 不平移的话行号会整体前移，
            // 崩溃栈指到别的行上（说谎比没有更糟）。
            // 先算出「要插几个字」，再决定哪些 debug_info 需要平移。
            val patchCodeOffForDbg: Int = if (insnPatch != null) {
                DexPatcher.codeHeader(
                    dexBytes, insnPatch.classType, insnPatch.methodName, insnPatch.methodSig,
                )?.codeOff ?: -1
            } else -1
            val prefixWordsForDbg = if (insnPatch != null) insnPatch.newInsns.size else 0
            // 同一个 debug_info 被多个 code_item 共用时不能平移（会让别的那个错位），
            // 这里统计出现次数。
            val dbgRefCount = HashMap<Int, Int>()
            codeItemsToBuild.forEach { co ->
                if (co + DexFormat.CI_INSNS > dexBytes.size) return@forEach
                val d = src.u32AsInt(co + DexFormat.CI_DEBUG_INFO_OFF, "dbg")
                if (d != 0) dbgRefCount[d] = (dbgRefCount[d] ?: 0) + 1
            }

            // ── insertBeforeReturn 模式下要**丢弃**目标方法的 debug_info ──
            //
            // 【为什么不能保留】debug_info 里的 addr 是**指令序号**。往每个
            // return-void 前插指令是「多点插入」—— 每处的平移量不同，
            // 而且插入点要靠解码指令流才知道，不是单一 delta
            // （`DebugInfoRemapper` 只支持整段 +N 一种，那是方法头插的场景）。
            //
            // 只保留行号会让崩溃栈指到别的行上 —— **说谎比没有更糟**，
            // 所以把**这个方法的** `debug_info_off` 写成 0。
            //
            // ⚠️ 2026-12-20 实测：`apktool d -r -s`（不反汇编）时
            // `--no-debug-info` **不生效** —— 样本 dex 仍有 887 个 debug_info，
            // `xiApplication.onCreate` 带 502 个 debug item。
            // 原先「artifact-pipeline 解包没有 debug_info」的假设只在 `-r` 成立。
            //
            // ⚠️⚠️ debug_info 在真实 dex 里**高度共用**（实测同一份被 17/33/22 个
            // 方法引用）—— 所以**不能**把它从段里删掉（那会让别的方法指向不存在的项），
            // 只能「这个 code_item 不再指向它」。别的引用者照常重写、照常有行号。
            val dropDbgTarget = insnPatch?.insertBeforeReturn != null && patchCodeOffForDbg >= 0
            // 全量剥 debug_info（`stripDebugInfo`）：所有 code_item 的
            // debug_info_off 都写 0 → debug_info 段整段不产出（也就不用重写它）。
            // ⚠️ 必须在下面的 evMaps 循环**之前**判：剥掉的时候根本别去重写 debug_info。
            if (!stripDebugInfo) {
            codeItemsToBuild.forEach { co ->
                if (co + DexFormat.CI_INSNS > dexBytes.size) return@forEach
                val dbgOff = src.u32AsInt(co + DexFormat.CI_DEBUG_INFO_OFF, "dbg")
                if (dbgOff == 0) return@forEach
                if (debugInfoCache.containsKey(dbgOff)) return@forEach
                val delta = if (co == patchCodeOffForDbg &&
                    (dbgRefCount[dbgOff] ?: 0) == 1
                ) prefixWordsForDbg else 0
                val bytes = DebugInfoRemapper.remap(dexBytes, dbgOff, evMaps, delta)
                if (bytes.isEmpty()) {
                    return Result.Failed("debug_info@$dbgOff 重写后为空，无法写入")
                }
                // ⚠️ debug_info_item 是 **1 字节对齐**（见 ART 的
                // CheckIntraSectionIterate / CheckMap 里 alignment 判定）。
                // 这里千万不能 align(4)：那会在项之间插入填充字节，
                // 而 ART 是按「起点 + 项数」**紧密**遍历整段的，
                // 填充会让后续每一项的起点都偏移，报
                // `Bad index for debug_info_item parameter_name: 3486 >= 735`
                // —— 那两个数字跟真实数据毫无关系，极难反推。
                debugInfoCache[dbgOff] = debugInfoBuf.position
                debugInfoBuf.bytes(bytes)
            }

            // 自检：每个写入的 debug_info 都必须真的被某个 code_item 引用到。
            // 写入时是按 codeItemsToBuild 收集的，理论上必然被引用；
            // 但若有 code_item 因越界被跳过，就会留下孤儿项 ——
            // ART 顺序遍历整段时会整体错位，
            // 报 `Bad index for debug_info_item parameter_name: 3486 >= 735`。
            run {
                val actuallyRef = HashSet<Int>(debugInfoCache.size * 2)
                val validCo = codeItemsToBuild.filter {
                    it + DexFormat.CI_INSNS <= dexBytes.size
                }
                validCo.forEach { co ->
                    val d = src.u32AsInt(co + DexFormat.CI_DEBUG_INFO_OFF, "dbg")
                    if (d != 0) actuallyRef += d
                }
                val orphanKeys = debugInfoCache.keys.filter { it !in actuallyRef }
                if (orphanKeys.isNotEmpty()) {
                    return Result.Failed(
                        "debug_info 里有 ${orphanKeys.size} 项对应的 code_item 已被跳过" +
                            "（如 ${orphanKeys.take(3)}），会成为孤儿项"
                    )
                }
            }
            }   // ← if (!stripDebugInfo) 的闭合

            lap("10b-3a-locate")
            // ── 10b-3a. 定位「要替换指令」的那个 code_item ──
            // 注入要做两件事：把调用方法登记进池（上面已完成），
            // 以及把 invoke 指令插进目标方法的**第一条指令之前**。
            // 后者必须在重建 code_item 时顺路做：反正每个 code_item 都要重写一遍
            // （debug_info_off 变了），单独再走一遍只会多一次段移动、多一处出错机会。
            val patchCodeOff: Int = if (insnPatch != null) {
                // 复用 DexPatcher 已有的「按类名 + 方法名 + 签名定位 code_off」逻辑，
                // 不在这里再实现一遍（重复实现必然两处不一致）。
                val header = DexPatcher.codeHeader(
                    dexBytes, insnPatch.classType, insnPatch.methodName, insnPatch.methodSig,
                ) ?: return Result.Failed(
                    "${insnPatch.classType} 里没有带方法体的 " +
                        "${insnPatch.methodName}${insnPatch.methodSig}"
                )
                // 带 try 的方法三条路径现在都支持（0.2.5 起）：
                // · `insertBeforeReturn`：beforeRet 分支里构造 addrMap（多点，逐段）
                // · `newInsns` 头插：下面重建 tries 时按单一 delta `prefix.size` 平移
                // · `replaceBody`：tries **直接丢掉**（写 0）—— 原指令都没了
                //
                // ⚠️ 0.2.11 删掉了这里原先的那个 `Failed` 分支：它的条件是
                //    `insertBeforeReturn == null && newInsns.isEmpty() && !replaceBody`
                //    —— 那是「什么都没注入」（`addMethodRefs` 入口校验已拒），**死逻辑**，
                //    而注释写「当前注入路径不支持」与事实相反，误导读者。
                header.codeOff
            } else -1

            lap("10b-3b-prepare")
            // ── 10b-3b. 重建**所有** code_item ──
            //
            // ⚠️ 这里从「只重建带 try 的」改成「全部重建」。原因：
            // 段重排后 code_item 的物理位置整体变了，所有 code_off 都必须重新计算；
            // 而且 code_item 内部有 debug_info_off 要改，原地补丁也不再可行。
            //
            // 段序照抄 dexlib2 的 DexWriter.writeTo()——它写出的文件必然通过 ART 校验。
            // 这个顺序既决定物理布局，也决定 map 的排列，两处必须完全一致。
            val sectionOrder = listOf(
                DexFormat.TYPE_STRING_ID_ITEM,
                DexFormat.TYPE_TYPE_ID_ITEM,
                DexFormat.TYPE_PROTO_ID_ITEM,
                DexFormat.TYPE_FIELD_ID_ITEM,
                DexFormat.TYPE_METHOD_ID_ITEM,
                DexFormat.TYPE_CLASS_DEF_ITEM,
                DexFormat.TYPE_STRING_DATA_ITEM,
                DexFormat.TYPE_TYPE_LIST,
                DexFormat.TYPE_ENCODED_ARRAY_ITEM,
                DexFormat.TYPE_ANNOTATION_ITEM,
                DexFormat.TYPE_ANNOTATION_SET_ITEM,
                DexFormat.TYPE_ANNOTATION_SET_REF_LIST,
                DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM,
                DexFormat.TYPE_DEBUG_INFO_ITEM,
                DexFormat.TYPE_CODE_ITEM,
                DexFormat.TYPE_CLASS_DATA_ITEM,
            )
            //
            // 重建时做三件事：
            //   1. debug_info_off → 新位置
            //   2. 指令里的池索引 → 新下标（后面统一回填）
            //   3. 带 try 的：try_item 的 exception_handler.type_idx 也是池下标，
            //      而 type_idx 是 uleb128，改后长度可能变、handler_off 会失效，
            //      所以整个 tries+handlers 必须重编码
            //
            // 除这三处外，指令字节与其它头部字段原样搬运，不做任何重新编码。
            // try 的重写结果先算好（它决定 code_item 的尾部字节）
            val tryRewrites = HashMap<Int, TryBlockRemapper.Result>()
            codeItemsToBuild.forEach { co ->
                if (co + DexFormat.CI_INSNS > dexBytes.size) return@forEach
                TryBlockRemapper.remap(dexBytes, co, typeIndexMap)?.let { tryRewrites[co] = it }
            }

            codeItemsToBuild.forEach { co ->
                if (co + DexFormat.CI_INSNS > dexBytes.size) return@forEach
                val insnsSize = src.u32AsInt(co + DexFormat.CI_INSNS_SIZE, "insns")
                if (co + DexFormat.CI_INSNS + insnsSize * 2 > dexBytes.size) return@forEach

                val triesSize = src.u16(co + DexFormat.CI_TRIES_SIZE)
                val r = tryRewrites[co]

                codeItemBuf.align(4)
                val newCo = codeItemBuf.position
                movedCodeItems[co] = newCo

                // 头部 16 字节：只有 debug_info_off 需要换
                val oldDbg = src.u32AsInt(co + DexFormat.CI_DEBUG_INFO_OFF, "dbg")
                // ⚠️ 写「段内偏移 + 1」，0 表示「没有 debug_info」。
                // 段的第一项段内偏移就是 0，直接用 0 会和「无」冲突：
                // 回填时看到 0 就跳过，那第一项永远填不进去，成为孤儿项——
                // ART 顺序遍历 debug_info 段时整体错位，报
                // `Bad index for debug_info_item parameter_name: 3486 >= 735`。
                val newDbg = if (stripDebugInfo) {
                    // 全量剥 debug_info：所有 code_item 的 debug_info_off 写 0。
                    // 段里也不产出任何 debug_info 项 → map 里没有 0x2003。
                    0
                } else if (oldDbg != 0 && co == patchCodeOff && insnPatch!!.replaceBody) {
                    // replaceBody：原指令被丢弃 → debug_info 的 addr（指令序号）
                    // 全部作废。写 0（丢行号），段里那份照常重写（别的共用者还要用）。
                    0
                } else if (oldDbg != 0 && co == patchCodeOffForDbg && dropDbgTarget) {
                    // insertBeforeReturn 的多点插入：这个方法的 debug_info 被丢弃
                    // （见上面 dropDbgTarget 的说明）。0 = 无 debug_info。
                    // ⚠️ 只丢**这个 code_item** 的指针，段里那份照常重写
                    // （别的共用者还要用它）。
                    0
                } else if (oldDbg != 0) {
                    val rel = debugInfoCache[oldDbg]
                        ?: return Result.Failed(
                            "code_item@$co 的 debug_info@$oldDbg 没有重写结果"
                        )
                    rel + 1
                } else 0
                // ── replaceBody 时 registers_size 要重算 ──
                // 原方法的寄存器数是为「原指令」定的。原指令被丢弃后：
                //   · 下界仍是 insSize（参数寄存器是绝对编号，占最后 insSize 个）
                //   · 上界看 newInsns 用到的最大寄存器 + 1
                // ⚠️ 取 maxOf 二者，不能用「newInsns 算出来的」直接覆盖 ——
                //    那样会把 p0/p1 这些参数寄存器挤到不存在的编号上。
                val replaceBody0 = co == patchCodeOff && insnPatch!!.replaceBody
                val oldRegs = src.u16(co + DexFormat.CI_REGISTERS_SIZE)
                val regsSize = if (replaceBody0) {
                    val ins = src.u16(co + DexFormat.CI_INS_SIZE)
                    maxOf(ins, highestRegisterUsed(insnPatch!!.newInsns, ops) + 1)
                } else oldRegs
                codeItemBuf.u16(regsSize)
                codeItemBuf.u16(src.u16(co + DexFormat.CI_INS_SIZE))
                // ⚠️ outs_size 必须重算：它是「本方法调用别的方法时最多用掉几个
                // 参数寄存器」的上限。原方法若 outs_size=0（没调用过带参方法），
                // 我们插进来的 invoke-static {p0, p0} 就超了，ART 校验器拒收
                // （`outs_size too small`）。取 max(原值, 新 prefix 的需求)：
                // 偏大只多占几个寄存器槽，偏小才会被拒。
                val oldOuts = src.u16(co + DexFormat.CI_OUTS_SIZE)
                val outsSize = if (co == patchCodeOff) {
                    maxOf(oldOuts, InstructionEncoder.requiredOuts(insnPatch!!.newInsns, ops))
                } else {
                    oldOuts
                }
                codeItemBuf.u16(outsSize)
                // ── replaceBody：把 tries 也一起丢掉 ──
                // 原 try 的 start_addr 指着已被丢弃的指令 → 留着就是「结构合法、
                // 运行时跳飞」。故 replaceBody 时 tries_size 写 0（handler 也不写）。
                val replaceBody = co == patchCodeOff && insnPatch!!.replaceBody
                codeItemBuf.u16(if (replaceBody) 0 else triesSize)
                codeItemBuf.u32(newDbg.toLong())
                // 指令区：目标方法在最前面插入新指令，原指令接在后面
                val isPatchTarget = (co == patchCodeOff)
                val prefix = if (isPatchTarget) insnPatch!!.newInsns else null

                // ── 「在每个 return-void 前插入」模式（第③层兜底用）──
                //
                // 可以与 `newInsns`（方法头插）**同时**给：头插负责
                // `move-object vN, p0`（把 this 存进新寄存器），per-return 负责
                // `invoke-static {vN}, LoaderInit->load(Context)V`。
                //
                // ⚠️⚠️ 两者必须配对：`insertBeforeReturn` 里引用的新寄存器
                // **没有任何指令赋值**它的话就是「未初始化」→ ART verifier 报
                // `register vN has type Undefined but expected Reference: ...`
                // （dex 合法、dexlib2 能读）。
                // smali 版（inject-direct-load.py）就是「方法开头 move-object
                // new_reg, p0」+「每个 return 前 invoke」。字节层照抄这个组合。
                val beforeRet = if (isPatchTarget) insnPatch!!.insertBeforeReturn else null
                if (beforeRet != null) {
                    // ⚠️ debug_info：多点插入没法用单一 delta 平移（见 dropDbgTarget）。
                    // 这个 code_item 的 debug_info_off 已在上面写成 0（丢掉行号）。
                    // 段里那份照常重写 —— 别的共用者还要用它。
                    val oldRegs = src.u16(co + DexFormat.CI_REGISTERS_SIZE)
                    val insSize = src.u16(co + DexFormat.CI_INS_SIZE)
                    val threshold = oldRegs - insSize   // 参数区起点
                    val newRegs = oldRegs + 1
                    // 原指令复制一份，做寄存器重编号
                    val oldInsns = ShortArray(insnsSize) { i ->
                        val o = co + DexFormat.CI_INSNS + i * 2
                        ((dexBytes[o].toInt() and 0xFF) or
                            ((dexBytes[o + 1].toInt() and 0xFF) shl 8)).toShort()
                    }
                    val renumberErr = RegisterRenumber.shift(
                        oldInsns, 0, oldInsns.size, threshold, oldRegs - 1,
                        DexOpcodes.forBytes(dexBytes),
                    )
                    if (renumberErr != null) return Result.Failed("寄存器重编号失败：$renumberErr")

                    // 在每条 return-void 前插入 beforeRet（回填 its method_idx）
                    //
                    // ⚠️ 必须**按指令边界**走，不能按 word 扫低字节 0x0e。
                    // 首版就是按 word 扫的（`if ((ins and 0xFF) == 0x0e)`）——
                    // 任何一条指令的**操作数**低字节恰好是 0x0e 就会在那里误插
                    // （比如 method_idx/string_idx 尾数是 0x0e）。
                    // 那种产物 dex 合法、dexlib2 能读，**只有运行时才炸**
                    // （指令流中间多塞 3 个字 = 整条指令被切成两半）。
                    // 本样本两个方法实测 0 处误判（运气），不代表别的 App 也 0 处。
                    val ret = 0x0e   // return-void
                    val ops = DexOpcodes.forBytes(dexBytes)
                    // 头插的 prefix（`move-object vN, p0`）也要进 built，
                    // 且所有指令序号都要 +prefix.size。
                    // ⚠️ prefix 里的寄存器号按「+1 之后」写（调用方负责，见 KDoc）。
                    val preLen = prefix?.size ?: 0
                    val built = ArrayList<Short>(oldInsns.size + beforeRet.size * 4 + preLen)
                    if (prefix != null) {
                        // prefix 里若有 invoke，它的 method_idx 也要回填
                        // （同普通路径：`methodIdxWords[i] → newMethodIdxByRef[i]`）
                        val backfill = HashMap<Int, Int>(insnPatch!!.methodIdxWords.size * 2)
                        insnPatch.methodIdxWords.forEachIndexed { i, w ->
                            if (w in 0 until preLen) {
                                val mi = newMethodIdxByRef.getOrNull(i)
                                    ?: return Result.Failed("methodIdxWords[$i] 越界的 ref")
                                backfill[w] = mi
                            }
                        }
                        prefix.forEachIndexed { i, w ->
                            built += (backfill[i] ?: (w.toInt() and 0xFFFF)).toShort()
                        }
                    }
                    // 旧指令序号 → 新指令序号（按**字**计，不是按条数）。
                    // try_item 的 start_addr / insn_count、handler 的 addr 都是
                    // 指令序号 —— 插入后必须跟着挪，否则 catch 覆盖的区间会漂到
                    // 别的指令上（那是「dex 合法、**运行时行为全变**」的错）。
                    // ⚠️ 初值必须是 **-1**（不是 0）—— `0` 是合法的「新位置 0」：
                    //    分不清「非指令边界」与「挪到最前面」。BranchOffsetRemapper 靠
                    //    `addrMap[oldTarget] < 0` 判「目标不在指令边界」→ 必须报错。
                    val addrMap = IntArray(oldInsns.size + 1) { -1 }
                    var ii = 0
                    var insertedBeforeRet = 0   // 实际插了几个 beforeRet 块（判「无可插点」用）
                    while (ii < oldInsns.size) {
                        val u0 = oldInsns[ii].toInt() and 0xFFFF
                        val op = u0 and 0xFF
                        // ⚠️ payload 要按**整字**查（0x0100 的低 8 位是 0x00 = nop）
                        val fmt = DexOpcodes.opcodeAt(ops, u0)?.format
                            ?: return Result.Failed(
                                "指令流 @$ii 的字 0x${u0.toString(16)} 不是可识别的 opcode/payload"
                            )
                        val w = fmt.size / 2
                        if (w <= 0) {
                            // ⚠️ **payload 伪指令**（switch / fill-array-data 的数据块）：
                            //    它**不是指令边界**，按格式算出长度原样拷过去。
                            //    ⚠️ `addrMap[ii]` **不填**（保持 -1）—— payload 不是
                            //    指令边界，分支不该指向它（`31t` 指向它是对的，但那条
                            //    31t 的 offset 由 BranchOffsetRemapper 单独重算）。
                            //    0.2.6 之前这里直接 Failed → 含 31t 的方法（真实 dex
                            //    里 2158/31058 = 6.9%）一律走不了 insertBeforeReturn。
                            val plen = BranchOffsetRemapper.payloadLength(oldInsns, ii, fmt)
                                ?: return Result.Failed(
                                    "指令流 @$ii 的 ${fmt.name} 长度算不出来（首字 0x${
                                        "%04x".format(u0)
                                    }）"
                                )
                            if (ii + plen > oldInsns.size) {
                                return Result.Failed(
                                    "指令流 @$ii (${fmt.name}) 长度 $plen 越界（只剩 ${oldInsns.size - ii} 字）"
                                )
                            }
                            // ⚠️ `addrMap[ii]` 也要记（= payload 的新位置）。
                            //    它**不是指令边界**（分支不该指向它），但 **`31t` 的
                            //    offset 就是指向 payload 的** → `BranchOffsetRemapper`
                            //    要拿 addrMap 把「旧 payload 位置 → 新 payload 位置」查出来。
                            //    不记的话 31t 的 newTarget = -1 → 报「不在指令边界」。
                            addrMap[ii] = built.size
                            for (k in 0 until plen) built += oldInsns[ii + k]
                            ii += plen
                            continue
                        }
                        if (ii + w > oldInsns.size) {
                            return Result.Failed("指令流 @$ii (${fmt.name}) 宽度异常：$w")
                        }
                        // ⚠️ 语义：`addrMap[ii]` 记的是「这条**旧指令**的新位置」。
                        //    对 `return-void` 这类**会被前置插入**的指令，记的是
                        //    **插入块的开头**（即新插的 invoke-static），不是原指令本身。
                        //    这是**刻意的**：
                        //      · 分支 `if-eqz v0, :ret` 指向旧 return-void → 新位置
                        //        落在插入的 invoke 上 → 走这条分支也会经过注入
                        //        （否则那个 return 路径就绕过了注入 ← 第③层就漏了）
                        //      · try 的 handler 地址同理（catch 里 return 也要注入）
                        //    （2026-12-23 试过改成「插完再记」，被
                        //      InsertBeforeReturnTest「catch 处理器地址应 5 → 8」抓出来 ——
                        //      改完变成 11，即跳过了注入。）
                        addrMap[ii] = built.size
                        if (op == ret) {
                            insertedBeforeRet++
                            for (k in beforeRet.indices) {
                                var v = beforeRet[k].toInt() and 0xFFFF
                                if (k == insnPatch!!.beforeReturnMethodIdxWord) {
                                    val mi = newMethodIdxByRef.getOrNull(insnPatch.beforeReturnMethodRef)
                                        ?: return Result.Failed(
                                            "beforeReturnMethodRef=${insnPatch.beforeReturnMethodRef} 越界"
                                        )
                                    v = mi
                                }
                                built += v.toShort()
                            }
                        }
                        for (k in 0 until w) built += oldInsns[ii + k]
                        ii += w
                    }
                    addrMap[oldInsns.size] = built.size   // 「末尾之后」这个端点
                    // ⚠️ 记下来给 12b 用（多点插入的平移量各不相同，12b 靠它定位）。
                    insertBeforeReturnAddr[co] = addrMap
                    // ⚠️ 判据是「**实际插了几个** beforeRet」，不是 `built.size != oldInsns.size`
                    //    —— 后者在 `prefix` 非空时**恒真**（prefix 已把 built 撑大），
                    //    于是「方法里没有 return-void → 一条 invoke 都没插」会静默返回 Ok。
                    //    实测：`noret`（只有 1 条 nop）+ prefix + insertBeforeReturn
                    //    → 返回 Ok，但产物里一条 invoke 都没有（2026-12-30 审查查出）。
                    if (insertedBeforeRet == 0) {
                        val p0 = insnPatch!!
                        return Result.Failed(
                            "${p0.classType}.${p0.methodName}" +
                                " 里没有 return-void（无可插点）"
                        )
                    }
                    // ── §1.4：按 addrMap 重算**相对分支偏移**（2026-12-23）──
                    // 多点插入时各点的平移量**不同** → 跨过插入点的 `if-*` / `goto`
                    // 的 offset 就挂了（dex 结构合法、dexlib2 能读，**只有运行时行为全变**）。
                    // 实测样本 dex：被分支跨过的 `const-string` 插入点 145224 个，
                    // 会因此失效的方法 3202（≈10%）。
                    // ⚠️ 必须在「built 还在（写完之前）」调；addrMap 的 -1 是哨兵
                    //    （「这个位置不是指令边界」）。
                    // ⚠️ built 是 ArrayList<Short>，remap 要的是可变的 ShortArray
                    //    → 拷一份出来，改完再拷回去（一次 O(n)，可接受）。
                    val builtArr = built.toShortArray()
                    BranchOffsetRemapper.remap(builtArr, addrMap, ops)?.let {
                        return Result.Failed("分支偏移重算失败：$it")
                    }
                    for (i in builtArr.indices) built[i] = builtArr[i]
                    // ⚠️ header 16 字节**已经在上面写过了**（在 beforeRet 分支之前）。
                    // 这里只 patch 两个字段 + 写 insns_size + 指令，绝不能重写整段
                    // header（那会让 insns_size/指令整体错位 16 字节 —— 实测报
                    // ArrayIndexOutOfBoundsException: Index 2374 out of bounds for length 456）。
                    // ⚠️ header 的 insns_size(4B) 本该在「16 字节头」的最后 4 字节 ——
                    // 但上面的通用路径把它写在指令区前（那里有 prefix 逻辑）。
                    // 本分支要**自己写**那 4 字节（用 u32 追加而不是 patchU32：
                    // 此刻 len 只有 newCo+12，patchU32 会报「原位修改越界」）。
                    codeItemBuf.patchU16(newCo + DexFormat.CI_REGISTERS_SIZE, newRegs)
                    codeItemBuf.patchU16(
                        newCo + DexFormat.CI_OUTS_SIZE,
                        // ⚠️ prefix 里也可能有 invoke（如头插 loadLibrary），它同样要 outs
                        maxOf(
                            oldOuts,
                            InstructionEncoder.requiredOuts(beforeRet, ops),
                            InstructionEncoder.requiredOuts(prefix ?: shortArrayOf(), ops),
                        ),
                    )
                    codeItemBuf.u32(built.size.toLong())
                    built.forEach { codeItemBuf.u16(it.toInt() and 0xFFFF) }
                    if (triesSize > 0) {
                        if ((built.size and 1) != 0) codeItemBuf.u16(0)
                        // ⚠️ try 的重映射必须**带 addrMap 重算**（不能用循环外那个
                        // 没带 addrMap 的 r）：插入后所有指令序号都变了，
                        // try 的 start_addr / insn_count 与 handler 的 addr 都要跟着挪。
                        // 不挪的表现：catch 覆盖的区间漂到别的指令上 ——
                        // dex 合法、dexlib2 能读，**运行时行为全变**。
                        val r2 = TryBlockRemapper.remap(dexBytes, co, typeIndexMap) { old ->
                            // ⚠️ addrMap 的初值是 -1（2026-12-23 改：0 与「新位置 0」冲突）
                            //    -1 = 「这个旧序号不是指令边界」→ 退回旧值（try 的
                            //    start_addr/insn_count 正常都在边界上，正常不会走到）
                            val m = if (old in addrMap.indices) addrMap[old] else old
                            if (m < 0) old else m
                        }
                        if (r2 != null) {
                            codeItemBuf.bytes(r2.tries)
                            codeItemBuf.bytes(r2.handlers)
                        } else {
                            return Result.Failed("code_item@$co 有 tries 但重映射失败")
                        }
                    }
                    codeItemBuf.align(4)
                    return@forEach
                }
                // ⚠️ insns_size 必须是**总条数**（新指令 + 原指令）。
                // 只写新指令数会让 ART 认为这个方法只剩那几条指令，
                // 于是它按错误长度推进，撞到下一项的起始字节上报
                // `Non-zero padding ... before section of type 8193`。
                //
                // ⚠️ replaceBody：**不拷原指令**，totalInsns 只算 prefix。
                val keepOldInsns = !(isPatchTarget && insnPatch!!.replaceBody)
                val totalInsns = (prefix?.size ?: 0) + if (keepOldInsns) insnsSize else 0
                codeItemBuf.u32(totalInsns.toLong())
                if (prefix != null) {
                    // 指令模板里每条 invoke 的 method_idx 那一位是占位 0，
                    // 这里按 `methodIdxWords[i] → newMethodIdxByRef[i]` 逐条填入。
                    //
                    // ⚠️ 之前只填一个下标（写死 1）：
                    //   · 多条 calls → 其余 invoke 留着 0，指向池里第 0 个方法
                    //   · 3rc → 新下标被写进「起始寄存器」字（3rc 的索引在字 2）
                    // 两种都产出「结构合法但运行必炸」的 dex。
                    val backfill = HashMap<Int, Int>(insnPatch!!.methodIdxWords.size * 2)
                    insnPatch.methodIdxWords.forEachIndexed { i, w ->
                        if (w in 0 until prefix.size) backfill[w] = newMethodIdxByRef[i]
                    }
                    // const-string / const-string/jumbo 的 string_idx 回填：
                    // 池重排后字符串下标全变了，不回填就是「loadLibrary(别的字符串)」。
                    // 与 method_idx 回填共用同一个 backfill 表（字下标互不重叠：
                    // 35c 的 method_idx 在字 1，const-string 的 string_idx 也在字 1，
                    // 但那是**两条不同指令**的字，不会撞）。
                    val sWordsP = insnPatch.newInsnsStringIdxWords
                    if (sWordsP != null) {
                        val sRefsP = insnPatch.newInsnsStringIdxRefs
                            ?: return Result.Failed("newInsnsStringIdxWords 缺 newInsnsStringIdxRefs")
                        if (sRefsP.size != sWordsP.size) {
                            return Result.Failed(
                                "newInsnsStringIdxWords(${sWordsP.size}) 与 " +
                                    "newInsnsStringIdxRefs(${sRefsP.size}) 不等长"
                            )
                        }
                        sWordsP.forEachIndexed { i, w ->
                            if (w !in 0 until prefix.size) {
                                return Result.Failed("newInsnsStringIdxWords[$i]=$w 越界（prefix=${prefix.size}）")
                            }
                            val s = strings.getOrNull(sRefsP[i])
                                ?: return Result.Failed("newInsnsStringIdxRefs[$i]=${sRefsP[i]} 越界（strings=${strings.size}）")
                            backfill[w] = strIdx(s)
                        }
                    }
                    prefix.forEachIndexed { i, w ->
                        val v = backfill[i] ?: w.toInt()
                        codeItemBuf.u16(v and 0xFFFF)
                    }
                }
                codeItemBuf.bytes(
                    // ⚠️ replaceBody：不拷原指令（原方法体整个丢掉）
                    if (keepOldInsns) {
                        dexBytes.copyOfRange(co + DexFormat.CI_INSNS, co + DexFormat.CI_INSNS + insnsSize * 2)
                    } else {
                        ByteArray(0)
                    }
                )
                // tries 区
                // ⚠️ replaceBody 时上面已把 tries_size 写 0 —— 这里也不能写 tries 字节，
                //    否则多出来的那段会被当成下一个 code_item（结构合法、语义全错）。
                if (triesSize > 0 && keepOldInsns) {
                    // 奇数条指令后要补 2 字节，tries 区才是 4 对齐
                    if ((totalInsns and 1) != 0) codeItemBuf.u16(0)
                    // ⚠️ 方法头插了 `prefix.size` 个**字**：所有指令序号都 +prefix.size
                    // （这是单一 delta —— 头插时的特例）。
                    // 不平移的表现：try 仍指着原来的指令序号 → catch 覆盖区间漂到
                    // 别的指令上（`dex` 合法、dexlib2 能读，**只有运行时行为全变**）。
                    val r2 = if (isPatchTarget && (prefix?.size ?: 0) > 0) {
                        TryBlockRemapper.remap(dexBytes, co, typeIndexMap) { old -> old + prefix!!.size }
                    } else r
                    if (r2 != null) {
                        codeItemBuf.bytes(r2.tries)
                        codeItemBuf.bytes(r2.handlers)
                    } else {
                        return Result.Failed("code_item@$co 有 tries 但重映射失败，产物会非法")
                    }
                }
                // code_item 按 4 对齐，写完补对齐（下一项起点必须 4 对齐）
                codeItemBuf.align(4)
            }

            // ── 10b-4. 新建类的方法：造 code_item ──
            // 新方法没有「旧 code_item」可搬，得用 CodeItemBuilder 现场造。
            // 指令里的 `method_idx` 若是「本轮登记的方法引用」，按 InsnPatch 同一规则回填。
            //
            // 注意：classMethodRefs 是 `effectiveRefs` 里 `refs.size` 之后的那一段，
            // 与 `newClasses.flatMap { it.methods }` 一一对应。
            val newMethodCodeRel = HashMap<String, Int>()   // "类名->方法名签名" → code_item 段内偏移

            /**
             * 造一个**新方法**的 code_item（回填 method_idx / string_idx 之后），
             * 返回它在 code_item 段里的偏移。
             *
             * 新建类的方法（[newClasses]）与往已有类加的方法（[addMethods]）
             * 走的是同一套逻辑 —— 前者按 `newClasses.flatMap` 的顺序展开，
             * 后者按 `addMethods` 的顺序展开。
             *
             * @param refIdx 这个方法自身在 `effectiveRefs` 里的下标
             *               （`methodIdxWords` 缺省时按顺序对应用它）
             */
            fun buildNewMethodCodeItem(
                ownerClass: String, m: NewMethod, refIdx: Int,
            ): Result.Failed? {
                if (m.insns == null) return null   // native/abstract：无方法体
                val insns = m.insns
                // 回填 method_idx（同 InsnPatch 的规则：words/refs 一一对应）
                val words = m.methodIdxWords
                val refIds = m.methodIdxRefs
                if (words != null) {
                    if (words.size != (refIds?.size ?: words.size)) {
                        return Result.Failed("$ownerClass.${m.name} 的 methodIdxWords 与 methodIdxRefs 不等长")
                    }
                    words.forEachIndexed { wi, w ->
                        if (w !in insns.indices) return Result.Failed("$ownerClass.${m.name} 的 methodIdxWord $w 越界")
                        val ri = refIds?.get(wi) ?: refIdx
                        val mi = newMethodIdxByRef.getOrNull(ri)
                            ?: return Result.Failed("$ownerClass.${m.name} 引用了不存在的 ref[$ri]")
                        insns[w] = mi.toShort()
                    }
                }
                // 回填 string_idx（const-string / const-string/jumbo 的池下标位）
                // stringIdxRefs 的下标指的是入参 `strings` 的索引。
                val sWords = m.stringIdxWords
                if (sWords != null) {
                    val sRefs = m.stringIdxRefs
                    if (sRefs != null && sRefs.size != sWords.size) {
                        return Result.Failed(
                            "$ownerClass.${m.name} 的 stringIdxWords 与 stringIdxRefs 不等长"
                        )
                    }
                    sWords.forEachIndexed { wi, w ->
                        if (w !in insns.indices) {
                            return Result.Failed("$ownerClass.${m.name} 的 stringIdxWord $w 越界")
                        }
                        val si = sRefs?.get(wi)
                            ?: return Result.Failed("$ownerClass.${m.name} 的 stringIdxWords 缺 stringIdxRefs")
                        val s = strings.getOrNull(si)
                            ?: return Result.Failed("$ownerClass.${m.name} 引用了不存在的 strings[$si]")
                        val newStrIdx = strIdx(s)   // 合并排序后的新池下标
                        insns[w] = newStrIdx.toShort()
                    }
                }
                // registers_size / ins_size：参数个数 + this（非 static）
                val isStatic = (m.accessFlags and 0x8) != 0
                // ⚠️ `J` / `D` 各占 **2 个**寄存器（不是 1）—— 用 dexlib2 的
                //    `MethodUtil.getParameterRegisterCount`（权威），别用 paramTypes.size。
                //    原先写 `m.paramTypes.size + (if isStatic 0 else 1)` → `(I, J)` 算出 3（应 4）
                //    → ins_size 偏小 + registers_size 跟着偏小 → ART verifier 拒。
                val insSize = com.android.tools.smali.dexlib2.util.MethodUtil
                    .getParameterRegisterCount(m.paramTypes, isStatic)
                val registers = maxOf(insSize, highestRegisterUsed(insns, ops) + 1)
                val outs = InstructionEncoder.requiredOuts(insns, ops)
                // try/catch（0.1.9）：异常类型是描述符 → 换成**重排后**的 type_idx
                val trySpecs = m.tries.orEmpty().map { t ->
                    CodeItemBuilder.TrySpec(
                        startAddr = t.startAddr,
                        insnCount = t.insnCount,
                        handlers = t.handlers.map { h -> typeIdx(h.type) to h.addr },
                        catchAllAddr = t.catchAllAddr,
                    )
                }
                codeItemBuf.align(4)
                val rel = codeItemBuf.position
                newMethodCodeRel["$ownerClass->${m.name}(" +
                    m.paramTypes.joinToString("") + ")${m.returnType}"] = rel
                codeItemBuf.bytes(
                    CodeItemBuilder.build(registers, insSize, outs, insns, 0L, trySpecs)
                )
                codeItemBuf.align(4)
                return null
            }

            run {
                var flat = 0
                for (c in newClasses) {
                    for (m in c.methods) {
                        val refIdx = refs.size + flat   // effectiveRefs 里的下标
                        flat++
                        buildNewMethodCodeItem(c.className, m, refIdx)?.let { return it }
                    }
                }
                // 往已有类里加的方法（`effectiveRefs` 里排在 newClasses 方法之后）
                val baseIdx = refs.size + classMethodRefs.size
                addMethods.forEachIndexed { i, a ->
                    buildNewMethodCodeItem(a.className, a.method, baseIdx + i)
                        ?.let { return it }
                }
            }

            // ── 10b. class_data 的重写留到 11c ──
            // class_data 里的 `code_off` 是 uleb128 变长字段，必须写成**最终绝对偏移**，
            // 排版后无法原地补丁。而 code_item 段基址依赖后面几个段的大小，
            // 所以等各段都产出完再统一生成。

            lap("10b-codeitem-done")
            // ── 10b-2. 重写注解 ──
            // 注解里是 type_idx + 元素名的 string_idx + 元素值，池重排后全部错位。
            // 表现：@kotlin.Metadata 变成 @java.util.Iterator，Kotlin 反射与 Compose 全废。
            //
            // 四种结构必须各自成段、各自连续（ART 要求同 type 连续）：
            //   annotation_item → annotation_set_item → annotation_set_ref_list
            //   → annotations_directory_item
            val annotationCache = HashMap<Int, Int>()
            val newAnnotationsOffsets = HashMap<Int, Int>()
            var annotationItemCount = 0
            var annotationSetCount = 0
            var annotationSetRefCount = 0
            val annSink = object : AnnotationRemapper.Sink {
                override fun item(buf: ByteSink, len: Int): Int {
                    annotationItemBuf.align(1)
                    val p = annotationItemBuf.position
                    // 直接按长度写入，不走 toByteArray() —— 那是 3.5 万次多余的复制。
                    // ByteSink 的内部数组长度可能大于 len，所以必须显式传长度。
                    annotationItemBuf.bytes(buf.raw(), 0, len)
                    annotationItemCount++
                    // annotation_item 按 1 对齐（ART 规定），无需补
                    return p
                }

                override fun set(buf: GrowableBuffer, len: Int): Int {
                    annotationSetBuf.align(4)
                    val p = annotationSetBuf.position
                    annotationSetBuf.bytes(buf.raw(), 0, len)
                    annotationSetBuf.align(4)      // 每项起点必须 4 对齐
                    annotationSetCount++
                    return p
                }

                override fun refList(buf: GrowableBuffer, len: Int): Int {
                    annotationSetRefBuf.align(4)
                    val p = annotationSetRefBuf.position
                    annotationSetRefBuf.bytes(buf.raw(), 0, len)
                    annotationSetRefBuf.align(4)
                    annotationSetRefCount++
                    return p
                }
            }
            var annDirCount = 0
            val tAnn0 = System.nanoTime()
            sec.classDefs.forEach { cd ->
                if (cd.annotationsOff == 0L) return@forEach
                val dirOff = cd.annotationsOff.toInt()
                if (newAnnotationsOffsets.containsKey(dirOff)) return@forEach
                annDirCount++
                val bytes = AnnotationRemapper.remapDirectory(
                    dexBytes, dirOff, evMaps, annotationCache, annSink
                )
                annotationDirBuf.align(4)
                val p = annotationDirBuf.position
                annotationDirBuf.bytes(bytes)
                newAnnotationsOffsets[dirOff] = p
            }

            // code_item 的指令区原样保留，但里面的 string_idx 是池下标。
            // 这里只收集「哪个 code_item 的哪条指令要改」，等指令区都落到输出后
            // 再统一回填（见 10d）。
            // ── 10b-3. 收集指令里所有需要重映射的池索引 ──
            // 用 dexlib2 的 instructionStart（文件绝对偏移）定位，不自己做「宽度表 + code_off」推算
            // —— 第一版那样做时所有 patch 静默跳过，产物指令全部错位。
            //
            // ⚠️ 用 `(Opcodes, byte[])` 构造器 —— **不要** `fromInputStream(Opcodes, dexBytes.inputStream())`：
            //    后者内部 `InputStreamUtil.toByteArray` 会把整个 dex **再复制一份**
            //    （7MB 样本多 7MB、30MB 大 dex 多 30MB）—— 与本文件反复强调的
            //    「手机上一次多分配 30MB 就 OOM」相悖。实测 2026-12-30 审查查出。
            val dfForInsns = com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile(
                ops, dexBytes,
            )

            // 下面两个 lambda 已废弃（collect 改为直接读指令字节里的索引），
            // 保留签名只是为了不改动 InstructionRefRemapper 的接口。

            // ⚠️ 这里**不再构建 field/proto/method 三张查找表**。
            //
            // 那三张表的 key 是拼出来的字符串（`"类|名|类型"`、`"类|名|(参数)返回"`），
            // 建表要遍历 2.5 万个字段 + 9642 个 proto + 5.9 万个方法，
            // 手机上实测光是建表就花掉 1466ms。
            //
            // 它们存在的唯一理由是：`InstructionRefRemapper.collect` 需要从
            // `ref.definingClass` / `ref.parameterTypes` 这些**对象**反查旧索引。
            // 现在 collect 直接从指令字节里读索引（`input[start+2..3]`），
            // 这三张表连同它们的 lambda 已完全无用。

            val insnPatches = InstructionRefRemapper.collect(
                dfForInsns,
                dexBytes,
                codeOffMap = movedCodeItems,
                maps = evMaps,
            )
            // 自检：有方法却一条都没收集到，说明定位失败（静默跳过是致命错误）
            //
            // ⚠️ 例外：池没有重排时（方法已在池里、没有新增条目），
            // 所有索引本来就不变，`collect` 会全部跳过，此时 0 条是正确的。
            // 判据是「本次是否新增了池条目」，而不是「有没有产生 patch」。
            //
            // ⚠️ 第二个例外：**新建类**时新类型往往排在池末尾（type_ids 按
            // descriptor_idx 升序），旧的 type/method/string 下标**一个都没动** →
            // collect 全部跳过 → 0 条也是正确的。判据应是「有没有哪张表的
            // 映射真的把某个旧下标搬走了」，而不是「池是否新增了条目」。
            // ⚠️ 判据是「dexlib2 真的枚举到指令了吗」，**不是**「有没有产生 patch」。
            // 后者会误报：新建类时池里多了 string/type（排在末尾 → 旧下标不动），
            // 而那些表在指令里没被引用（比如只有 invoke-static 引 method_idx，
            // 而 method_idx 没变）→ collect 正确地返回 0 条。
            // 真要区分的是「instructionStart 不可用」（dexlib2 一条指令都读不到）。
            val sawAnyInsn = run {
                var n = 0
                for (cls in dfForInsns.classes) {
                    for (m in cls.methods) {
                        val impl = m.implementation ?: continue
                        n += impl.instructions.count()
                        if (n > 0) break
                    }
                    if (n > 0) break
                }
                n > 0
            }
            if (insnPatches.isEmpty() && !sawAnyInsn && sec.methods.isNotEmpty()) {
                return Result.Failed(
                    "指令池引用收集失败（dexlib2 一条指令都读不到），instructionStart 定位不可用；" +
                        "若继续将会产出索引全错的 dex。请改用全量写入"
                )
            }

            lap("10b-annot-done $annDirCount")
            // ── 10c. 重写所有 type_list ──
            // proto_ids[i].parameters_off 与 class_def.interfaces_off 都指向 type_list，
            // 而 type_list 里存的是 type_idx（u16）—— type_ids 重排后它们全部失效。
            // 不修这一处，读出来的方法签名会完全不对，表现为「找不到目标方法」。
            val typeListOffsets = LinkedHashSet<Int>()
            var typeListCount = 0
            sec.protos.forEach { p ->
                if (p.parametersOff > 0 && p.parametersOff < Int.MAX_VALUE) {
                    typeListOffsets += p.parametersOff.toInt()
                }
            }
            sec.classDefs.forEach { c ->
                if (c.interfacesOff > 0 && c.interfacesOff < Int.MAX_VALUE) {
                    typeListOffsets += c.interfacesOff.toInt()
                }
            }
            // 自检：每个 offsets 都必须是**真正的** type_list 起点。
            // 判据：把原包 type_list 段按物理顺序逐项展开，收集所有起点。
            // 混进非起点时（例如某个 proto 的 parameters_off 越界），
            // 会读出一个荒唐的 size，写得下去但 ART 报
            // `Bad index for type_list.type`，且极难回溯。
            run {
                val oldMapOff = src.u32AsInt(DexFormat.H_MAP_OFF, "map_off")
                val mapCount = src.u32AsInt(oldMapOff, "map_count")
                var tlStart = -1
                var tlCount = 0
                for (k in 0 until mapCount) {
                    val mo = oldMapOff + 4 + k * DexFormat.MAP_ITEM_WIDTH
                    if (src.u16(mo) == DexFormat.TYPE_TYPE_LIST) {
                        tlStart = src.u32AsInt(mo + 8, "tl_off")
                        tlCount = src.u32AsInt(mo + 4, "tl_count")
                        break
                    }
                }
                if (tlStart > 0) {
                    val valid = HashSet<Int>(tlCount * 2)
                    var q = tlStart
                    repeat(tlCount) {
                        valid += q
                        val n = src.u32AsInt(q, "tl_n")
                        q += 4 + n * 2
                        q = (q + 3) and 3.inv()
                    }
                    val bogus = typeListOffsets.filter { it !in valid }
                    if (bogus.isNotEmpty()) {
                        return Result.Failed(
                            "有 ${bogus.size} 个 type_list 偏移不是真正的起点" +
                                "（如 ${bogus.take(3)}）；说明 proto.parameters_off 或 " +
                                "class_def.interfaces_off 指向了非法位置"
                        )
                    }
                }
            }
            val typeListItemOffsets = ArrayList<Int>()
            val newTypeListOffsets = TypeListRemapper.remapAll(
                dexBytes, typeIndexMap, typeListOffsets
            ) { bytes ->
                typeListBuf.align(4)
                val pos = typeListBuf.position
                typeListBuf.bytes(bytes)
                // ⚠️ type_list 的长度是 `4 + size*2`，size 为奇数时会落在 2 mod 4 上。
                // ART 的 CheckMap 要求每个 item 的 offset 按 4 对齐（data 段里
                // 除 string_data/debug_info/annotation/class_data/encoded_array 外都是 4），
                // 所以**写完立刻补对齐**，而不是等下个 item 开始前再补——
                // 后者会让「上一个 item 的尾部」把填充算进去，导致读回的大小错位。
                typeListBuf.align(4)
                typeListCount++
                typeListItemOffsets += pos
                pos
            }

            // 新 proto 的参数列表：旧 dex 里没有对应的 type_list，必须新建一个
            // （参数用的是**新** type_idx）。空参数时 parametersOff 保持 0。
            // ⚠️ 只有真的新增了 proto 才写——已存在的 proto 复用旧条目，
            // 多写一个没人引用的 type_list 就是孤儿项。
            // 新增 proto 可能有多个（每条 call 一个签名）→ 建一张「proto 新下标 → type_list 段内偏移」。
            val newProtoParamsOff = HashMap<Int, Long>(newProtos.size * 2)
            newProtos.forEach { np ->
                if (np.entry.paramTypeIdx.isEmpty()) return@forEach
                val tl = GrowableBuffer(4 + np.entry.paramTypeIdx.size * 2)
                tl.u32(np.entry.paramTypeIdx.size.toLong())
                np.entry.paramTypeIdx.forEach { tl.u16(it) }
                typeListBuf.align(4)
                val pos = typeListBuf.position
                typeListBuf.bytes(tl.toByteArray())
                typeListBuf.align(4)
                typeListCount++
                typeListItemOffsets += pos
                newProtoParamsOff[np.idx] = pos.toLong()
            }

            // 新类的接口列表：旧 dex 里没有对应的 type_list，必须新建一个
            // （接口用的是**新** type_idx）。空接口时 interfaces_off 保持 0。
            //
            // ⚠️⚠️ 这段是 0.2.11 补的：此前 `NewClassRequest.interfaces` 只被塞进
            // 字符串池（642）与 `typeWanted`（699），而 `ClassDefEntry.interfacesOff`
            // 写死 `0L`（952）→ **调用方请求的接口被静默丢掉**。
            // 实测：`addClasses(La/Runner;, interfaces=[Ljava/lang/Runnable;])`
            // → `Ok`、`DexVerify clean=true`，读回 `interfaces = []`。
            // 后果：类实现不了接口 → 运行时 `ClassCastException` / `AbstractMethodError`。
            val newClassIfacesOff = HashMap<String, Long>()   // 类名 → type_list 段内偏移
            newClasses.forEach { c ->
                if (c.interfaces.isEmpty()) return@forEach
                // 已被同名的旧类占位（跳过新建）→ 不该写 interfaces（那个类不是我们建的）
                if (newClassEntries.none { it.first === c }) return@forEach
                val tl = GrowableBuffer(4 + c.interfaces.size * 2)
                tl.u32(c.interfaces.size.toLong())
                c.interfaces.forEach { tl.u16(typeIdx(it)) }
                typeListBuf.align(4)
                val pos = typeListBuf.position
                typeListBuf.bytes(tl.toByteArray())
                typeListBuf.align(4)
                typeListCount++
                typeListItemOffsets += pos
                newClassIfacesOff[c.className] = pos.toLong()
            }

            // 有孤儿说明「写了却没人引用」——ART 会报 `Bad index for type_list.type`，
            // 但那时已经很难定位是谁多写的，所以这里提前拦。
            run {
                val referenced = HashSet<Int>(newTypeListOffsets.values)
                newProtoParamsOff.values.forEach { referenced += it.toInt() }
                newClassIfacesOff.values.forEach { referenced += it.toInt() }
                val orphans = typeListItemOffsets.filter { it !in referenced }
                if (orphans.isNotEmpty()) {
                    return Result.Failed(
                        "type_list 段里有 ${orphans.size} 个孤儿项（段内偏移 ${orphans.take(3)}），" +
                            "说明写入了没有 proto/interfaces 引用的项"
                    )
                }
            }

            run {
                // 写入项数 = remapAll 的项数 + 新增 proto 的 type_list + 新类的接口 type_list
                val expected =
                    newTypeListOffsets.size + newProtoParamsOff.size + newClassIfacesOff.size
                if (typeListItemOffsets.size != expected) {
                    return Result.Failed(
                        "type_list 写入项数 ${typeListItemOffsets.size} 与预期 $expected 不一致" +
                            "（映射表 ${newTypeListOffsets.size} + 新增 proto ${newProtoParamsOff.size}" +
                            " + 新类接口 ${newClassIfacesOff.size}）"
                    )
                }
                // ⚠️ 每个项必须有**唯一**起点。起点重复说明后写的内容覆盖了前面的，
                // 映射表里就有多个 key 指向同一处，段内布局必然崩。
                val dup = typeListItemOffsets.groupingBy { it }.eachCount().filter { it.value > 1 }
                if (dup.isNotEmpty()) {
                    return Result.Failed(
                        "type_list 段内有 ${dup.size} 处起点重复（如 ${dup.keys.take(3)}），" +
                            "说明写入位置互相覆盖"
                    )
                }
            }

            // 自检：段内每个 type_list 的 type_idx 都必须落在 type_ids 范围内。
            run {
                val seg = typeListBuf.toByteArray()
                val typeCount = mergedTypeStringIdx.size
                newTypeListOffsets.values.sorted().forEach { rel ->
                    if (rel + 4 > seg.size) {
                        return Result.Failed("type_list 段内偏移 $rel 越界（段长 ${seg.size}）")
                    }
                    val n = (seg[rel].toInt() and 0xFF) or
                        ((seg[rel + 1].toInt() and 0xFF) shl 8) or
                        ((seg[rel + 2].toInt() and 0xFF) shl 16) or
                        ((seg[rel + 3].toInt() and 0xFF) shl 24)
                    if (n < 0 || rel + 4 + n * 2 > seg.size) {
                        return Result.Failed(
                            "type_list@段内$rel 的 size=$n 超出段长 ${seg.size}；" +
                                "说明段内布局错位"
                        )
                    }
                    for (j in 0 until n) {
                        val v = (seg[rel + 4 + j * 2].toInt() and 0xFF) or
                            ((seg[rel + 5 + j * 2].toInt() and 0xFF) shl 8)
                        if (v >= typeCount) {
                            return Result.Failed(
                                "type_list@段内$rel 第 $j 个 type_idx=$v 超过 " +
                                    "type_ids 大小 $typeCount"
                            )
                        }
                    }
                }
            }

            lap("10c-typelist-done")
            // ── 11. 产出各 id 表（写入各自的缓冲，偏移在排版时确定）──
            // ⚠️ 这里必须用 HashMap 查偏移，不能 indexOf——
            // 8.5 万个字符串 × 线性查找 = 72 亿次比较，实测要 14 秒（比全量还慢）。
            val oldStringOffByValue = HashMap<String, Int>(oldStrings.size * 2)
            oldStrings.forEachIndexed { i, s -> oldStringOffByValue.putIfAbsent(s, sec.stringOffsets[i]) }

            // string_ids：指向新 string_data 段内偏移（排版后回填绝对值）
            val stringIdsBuf = GrowableBuffer(mergedStrings.size * 4)
            mergedStrings.forEach { s ->
                val newOff = newStringDataOffsets[s]
                if (newOff != null) {
                    stringIdsBuf.u32(newOff.toLong())        // 新字符串：段内偏移
                } else {
                    val oldOff = oldStringOffByValue[s] ?: error("字符串 '$s' 找不到数据偏移")
                    stringIdsBuf.u32((oldStringDataOffsets[oldOff] ?: 0).toLong())
                }
            }
            // ⚠️ string_ids 的每项都必须非 0（string_data_off 为 0 是非法值），
            // 所以这里不需要哨兵；但段内偏移 0 是合法的第一项，
            // 回填时统一加段基址即可（见 12a，那里不做「0 跳过」判断）。

            // type_ids
            val typeIdsBuf = GrowableBuffer(mergedTypeStringIdx.size * 4)
            mergedTypeStringIdx.forEach { typeIdsBuf.u32(it.toLong()) }

            // proto_ids
            val protoIdsBuf = GrowableBuffer(mergedProtos.size * 12)
            mergedProtos.forEachIndexed { pIdx, p ->
                protoIdsBuf.u32(p.shortyString.toLong())
                protoIdsBuf.u32(p.returnTypeIdx.toLong())
                // parameters_off：新 proto 用自己的新 type_list，旧 proto 用重映射后的
                // ⚠️ 这里必须按**下标**判断是不是新 proto，不能用 `p === newProtoEntry`：
                // `protoExists` 为真时列表里没有那个对象，`===` 永不成立，
                // 结果新 type_list 写了却没人引用 → 产物里出现孤儿项，
                // ART 报 `Bad index for type_list.type`。
                val newParams: Long = if (pIdx in newProtoParamsOff) {
                    // 新 type_list 的段内偏移 +1（0 表示没有参数）
                    newProtoParamsOff.getValue(pIdx) + 1
                } else if (p.parametersOff > 0) {
                    val m = newTypeListOffsets[p.parametersOff.toInt()]
                        ?: return Result.Failed(
                            "proto 的 type_list@${p.parametersOff} 未重映射；" +
                                "继续写会产出越界索引"
                        )
                    m.toLong() + 1
                } else {
                    0L
                }
                protoIdsBuf.u32(newParams)
            }

            // field_ids
            val fieldIdsBuf = GrowableBuffer(fieldOrder.size * 8)
            fieldOrder.forEach { e ->
                fieldIdsBuf.u16(e.value.classIdx)
                fieldIdsBuf.u16(e.value.typeIdx)
                fieldIdsBuf.u32(e.value.nameIdx.toLong())
            }

            // method_ids
            val methodIdsBuf = GrowableBuffer(methodOrder.size * 8)
            methodOrder.forEach { e ->
                methodIdsBuf.u16(e.value.classIdx)
                methodIdsBuf.u16(e.value.protoIdx)
                methodIdsBuf.u32(e.value.nameString.toLong())
            }

            lap("11-ids-done")
            // ── 11a. static_values：静态字段初值也是池下标 ──
            // `static final String X = "..."` 的初值存在 encoded_array 里，
            // 元素是 string_idx / type_idx。不改的话常量会变成别的内容
            // —— 实测 `"android:support:activity-result"` 变成了
            // `"android.window.PROPERTY_COMPAT_ALLOW_USER_ASPECT_RATIO_OVERRIDE"`。
            val newStaticValuesOffsets = HashMap<Int, Int>()
            val staticValueArrays = LinkedHashSet<Int>()
            sec.classDefs.forEach { cd ->
                if (cd.staticValuesOff > 0 && cd.staticValuesOff < Int.MAX_VALUE) {
                    staticValueArrays += cd.staticValuesOff.toInt()
                }
            }
            staticValueArrays.forEach { oldOff ->
                val tmp = ByteSink(64)
                var q = oldOff
                val (cnt2, n2) = Leb128.readUleb128(dexBytes, q)
                q += n2
                tmp.uleb128(cnt2)
                repeat(cnt2.toInt()) {
                    q = EncodedValueRemapper.readAndWrite(dexBytes, q, tmp, evMaps)
                }
                // ⚠️ encoded_array_item 是 **1 字节对齐**的段（ART 的
                // CheckIntraSectionIterate 里 alignment = 1）。
                // 这里 align(4) 会在项之间插填充，而 ART 是紧密遍历整段的，
                // 于是后续每项起点都偏移，报
                // `Non-zero padding 1 before section of type 8196`。
                newStaticValuesOffsets[oldOff] = encodedArrayBuf.position
                encodedArrayBuf.bytes(tmp.toByteArray())
            }

            lap("11a-static-values")
            // ── 11c. 生成 class_data（需要 code_item 段的绝对基址）──
            // class_data 里的 `code_off` 是 uleb128 变长字段，必须是**最终绝对偏移**，
            // 排版后无法原地补丁。此时 code_item 段之前的所有段都已产出完毕，
            // 按 sectionOrder 顺序累加就能得到它的基址。
            val codeItemBase = DexSectionLayout.offsetOf(
                DexFormat.HEADER_SIZE,
                sectionOrder,
                mapOf(
                    DexFormat.TYPE_STRING_ID_ITEM to mergedStrings.size * 4,
                    DexFormat.TYPE_TYPE_ID_ITEM to mergedTypeStringIdx.size * 4,
                    DexFormat.TYPE_PROTO_ID_ITEM to mergedProtos.size * 12,
                    DexFormat.TYPE_FIELD_ID_ITEM to fieldOrder.size * 8,
                    DexFormat.TYPE_METHOD_ID_ITEM to methodOrder.size * 8,
                    DexFormat.TYPE_CLASS_DEF_ITEM to classOrder.size * DexFormat.CLASS_DEF_WIDTH,
                    DexFormat.TYPE_STRING_DATA_ITEM to stringDataBuf.size,
                    DexFormat.TYPE_TYPE_LIST to typeListBuf.size,
                    DexFormat.TYPE_ENCODED_ARRAY_ITEM to encodedArrayBuf.size,
                    DexFormat.TYPE_ANNOTATION_ITEM to annotationItemBuf.size,
                    DexFormat.TYPE_ANNOTATION_SET_ITEM to annotationSetBuf.size,
                    DexFormat.TYPE_ANNOTATION_SET_REF_LIST to annotationSetRefBuf.size,
                    DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM to annotationDirBuf.size,
                    DexFormat.TYPE_DEBUG_INFO_ITEM to debugInfoBuf.size,
                    DexFormat.TYPE_CODE_ITEM to codeItemBuf.size,
                ),
                DexFormat.TYPE_CODE_ITEM,
            )
            if (codeItemBase < 0) {
                return Result.Failed("算不出 code_item 段基址，无法确定 class_data 的 code_off")
            }
            val absCodeOffMap = HashMap<Int, Int>(movedCodeItems.size * 2)
            movedCodeItems.forEach { (oldOff, relOff) -> absCodeOffMap[oldOff] = codeItemBase + relOff }
            val remapMaps = ClassDataRemapper.Maps(
                fieldMap = fieldIndexMap,
                methodMap = methodIndexMap,
                codeOffMap = absCodeOffMap,
            )
            val newClassDataOffsets = HashMap<Int, Int>()   // 旧偏移 → 段内偏移

            // ── 「往已有类里加方法」的预处理 ──
            //
            // 把 addMethods 按类名归组，算出每个 (method_idx, accessFlags, 绝对 code_off)。
            // 绝对 code_off 现在才知道（codeItemBase 刚算出来）。
            //
            // ⚠️ 只针对**已存在**的类（`className` 在 class_defs 里能查到）。
            // 若目标类不存在 → Failed（不静默忽略：那是调用方写错了类名）。
            val addMethodsByClass = HashMap<String, MutableList<Triple<Int, Long, Int>>>()
            // 与上面并列：每个类里「哪些是要追加的构造器」（名字判断放在分组时做，
            // 免得在下面重复扫 addMethods）
            val addMethodsCtor = HashMap<String, MutableSet<Int>>()   // 类名 → 构造器的 method_idx
            run {
                val baseIdx = refs.size + classMethodRefs.size
                addMethods.forEachIndexed { i, a ->
                    val mi = newMethodIdxByRef.getOrNull(baseIdx + i)
                        ?: return Result.Failed("无法定位新增方法的 method_idx（${a.className}.${a.method.name}）")
                    val sig = "(" + a.method.paramTypes.joinToString("") + ")${a.method.returnType}"
                    val codeOff: Int = if (a.method.insns == null) 0 else {
                        val rel = newMethodCodeRel["${a.className}->${a.method.name}$sig"]
                            ?: return Result.Failed("${a.className}.${a.method.name}$sig 的 code_item 没生成")
                        codeItemBase + rel
                    }
                    addMethodsByClass.getOrPut(a.className) { ArrayList() }
                        .add(Triple(mi, a.method.accessFlags.toLong(), codeOff))
                    if (a.method.name == "<init>" || a.method.name == "<clinit>") {
                        addMethodsCtor.getOrPut(a.className) { HashSet() }.add(mi)
                    }
                }
                // 目标类必须存在（否则改动的 class_data 挂不到任何 class_def 上）
                //
                // ⚠️ `cd.classIdx` 是**旧**类型下标（`sec.classDefs` 是 `Sections.read`
                // 读出来的原始值，没经过 `typeIndexMap` 重映射）。用它去索引
                // `mergedTypeStringIdx`（新池）会拿到**别的类名** ——
                // 实测报「要加方法的类 Lt/Host; 在 dex 里不存在」。
                // 正确做法：`旧 type_idx → 旧 string_idx → 旧字符串表`。
                fun oldTypeName(oldTypeIdx: Int): String =
                    oldStrings[sec.typeDescriptorIndices[oldTypeIdx]]
                val existingClassNames = sec.classDefs.map { cd ->
                    oldTypeName(cd.classIdx)
                }.toSet()
                addMethodsByClass.keys.forEach { cn ->
                    if (cn !in existingClassNames) {
                        return Result.Failed("要加方法的类 $cn 在 dex 里不存在（addMethods 的类名写错了？）")
                    }
                }
                // ⚠️ 2026-12-23 修（实测踩到）：「类存在但**没有 class_data**」
                //    （class_data_off == 0，即方法/字段都为空的类）。
                //    下面 sec.classDefs.forEach 里是 `if (old == 0L) return@forEach`
                //    → 会**静默跳过**，方法一条没加、返回的却是 Result.Ok。
                //    「静默无效」是最坏的一种：调用方以为成功了。
                //    这里提前拦住并报错（要给它加 class_data 得走「新建 class_data」
                //    的分支，那是另一件事 —— 至少不能假装成功）。
                sec.classDefs.forEach { cd ->
                    if (cd.classDataOff != 0L) return@forEach
                    val clsName = oldTypeName(cd.classIdx)
                    if (addMethodsByClass.containsKey(clsName)) {
                        return Result.Failed(
                            "要给 $clsName 加方法，但它在 dex 里**没有 class_data**" +
                                "（class_data_off=0：字段/方法都是空的）。" +
                                "当前实现不支持给这种类加 class_data —— 请先给它加一个字段或方法，" +
                                "或用 DexClassBuilder 走「新建类」的路"
                        )
                    }
                }
            }

            sec.classDefs.forEach { cd ->
                val old = cd.classDataOff
                if (old == 0L) return@forEach
                val oldOff = old.toInt()
                if (newClassDataOffsets.containsKey(oldOff)) return@forEach
                // 这个类有要追加的方法吗？（按类名匹配，同上：用**旧**下标取名字）
                val clsName = oldStrings[sec.typeDescriptorIndices[cd.classIdx]]
                val extra = addMethodsByClass[clsName]
                val ctors = addMethodsCtor[clsName]
                // direct = static / private / 构造器；其余进 virtual
                // （与 11c-2「新建类的方法」同一判据，别两处不一致）
                val extraDirect = ArrayList<Triple<Int, Long, Long>>()
                val extraVirtual = ArrayList<Triple<Int, Long, Long>>()
                extra?.forEach { (mi, flags, co) ->
                    val isStatic = (flags and 0x8L) != 0L
                    val isPrivate = (flags and 0x2L) != 0L
                    val isCtor = ctors?.contains(mi) == true
                    if (isStatic || isPrivate || isCtor) extraDirect += Triple(mi, flags, co.toLong())
                    else extraVirtual += Triple(mi, flags, co.toLong())
                }
                val rewritten = ClassDataRemapper.remap(
                    dexBytes, oldOff, remapMaps,
                    extraDirect = extraDirect, extraVirtual = extraVirtual,
                )
                // ⚠️ class_data_item 也是 **1 字节对齐**，不能 align(4)：
                // 填充字节会被 ART 当成下一个 class_data 的内容。
                newClassDataOffsets[oldOff] = classDataBuf.position
                classDataBuf.bytes(rewritten)
            }

            lap("11c-classdata")
            // ── 11c-2. 新建类的 class_data ──
            // 旧类走 ClassDataRemapper（重映射）；新类没有旧条目，现场造一份。
            // 需要的东西：字段的最终 field_idx、方法的最终 method_idx、
            // 方法体在 code_item 段的**绝对**偏移（= 段基址 + 段内偏移）。
            //
            // 用「类名 → class_data 段内偏移」挂住，class_defs 那段写 class_data_off 时要用。
            val newClassDataRel = HashMap<String, Int>()    // 类名 → class_data 段内偏移
            run {
                var flat = 0   // classMethodRefs 里的下标
                for (c in newClasses) {
                    if (newClassEntries.none { it.first === c }) {
                        // ⚠️⚠️ **跳过时必须把 flat 推过去**。`classMethodRefs`
                        // （见 613 的 `newClasses.flatMap { … }`）是**全量展开**的，
                        // 而 `newClassEntries` 里没有「已存在同名类」。
                        // 不推 → 后面所有新类的方法 `method_idx` 整体错位。
                        // 实测：`addClasses([Lt/Host;(已存在), La/New;(bbb, ccc)])`
                        // → 产物 `La/New;` 的 methods 变成 `[bbb, aaa]`（`aaa` 是
                        // Lt/Host; 那个方法）—— dex 合法、dexlib2 能读，方法归属全错。
                        flat += c.methods.size
                        continue
                    }
                    val instFields = ArrayList<Pair<Int, Long>>()   // (field_idx, accessFlags)
                    val staticFields = ArrayList<Pair<Int, Long>>()
                    c.fields.forEach { f ->
                        val fi = newFieldIdxOf(c.className, f.name, f.type)
                        if (f.isStatic) staticFields += fi to f.accessFlags.toLong()
                        else instFields += fi to f.accessFlags.toLong()
                    }
                    // 方法：direct = static / private / 构造器；其余进 virtual
                    val directM = ArrayList<Triple<Int, Long, Long>>()   // (method_idx, accessFlags, code_off)
                    val virtualM = ArrayList<Triple<Int, Long, Long>>()
                    for (m in c.methods) {
                        val ri = refs.size + flat
                        flat++
                        val mi = newMethodIdxByRef[ri]
                        val sig = "(" + m.paramTypes.joinToString("") + ")" + m.returnType
                        val isStatic = (m.accessFlags and 0x8) != 0
                        val isPrivate = (m.accessFlags and 0x2) != 0
                        val isCtor = m.name == "<init>" || m.name == "<clinit>"
                        val isDirect = isStatic || isPrivate || isCtor
                        val codeOff: Long = if (m.insns == null) 0L else {
                            val rel = newMethodCodeRel["${c.className}->${m.name}$sig"]
                                ?: return Result.Failed("${c.className}.${m.name}$sig 的 code_item 没生成")
                            (codeItemBase + rel).toLong()
                        }
                        val triple = Triple(mi, m.accessFlags.toLong(), codeOff)
                        if (isDirect) directM += triple else virtualM += triple
                    }
                    // 按 method_idx 排序（ART 要求 method_idx_diff 非负 → 必须递增）
                    directM.sortBy { it.first }
                    virtualM.sortBy { it.first }
                    instFields.sortBy { it.first }
                    staticFields.sortBy { it.first }

                    // 编码 class_data_item（与 ClassDataItem.rebuild 同一格式，但这里手写更直接）
                    val tmp = mutableListOf<Byte>()
                    Leb128.writeUleb128(tmp, staticFields.size.toLong())
                    Leb128.writeUleb128(tmp, instFields.size.toLong())
                    Leb128.writeUleb128(tmp, directM.size.toLong())
                    Leb128.writeUleb128(tmp, virtualM.size.toLong())
                    var prev = 0
                    staticFields.forEach { (idx, fl) ->
                        Leb128.writeUleb128(tmp, (idx - prev).toLong())
                        Leb128.writeUleb128(tmp, fl); prev = idx
                    }
                    prev = 0
                    instFields.forEach { (idx, fl) ->
                        Leb128.writeUleb128(tmp, (idx - prev).toLong())
                        Leb128.writeUleb128(tmp, fl); prev = idx
                    }
                    prev = 0
                    directM.forEach { (idx, fl, co) ->
                        Leb128.writeUleb128(tmp, (idx - prev).toLong())
                        Leb128.writeUleb128(tmp, fl)
                        Leb128.writeUleb128(tmp, co); prev = idx
                    }
                    prev = 0
                    virtualM.forEach { (idx, fl, co) ->
                        Leb128.writeUleb128(tmp, (idx - prev).toLong())
                        Leb128.writeUleb128(tmp, fl)
                        Leb128.writeUleb128(tmp, co); prev = idx
                    }
                    // ⚠️ class_data_item 是 1 字节对齐的段（同旧类那条注释）
                    newClassDataRel[c.className] = classDataBuf.position
                    classDataBuf.bytes(tmp.toByteArray())
                }
            }

            // ── 11b. class_defs ──
            val classDefsBuf = GrowableBuffer(classOrder.size * DexFormat.CLASS_DEF_WIDTH)
            classOrder.forEach { e ->
                val c = e.value
                classDefsBuf.u32(c.classIdx.toLong())
                classDefsBuf.u32(c.accessFlags.toLong())
                // -1 表示 NO_INDEX，写回 0xFFFFFFFF
                classDefsBuf.u32(if (c.superIdx < 0) DexFormat.NO_INDEX else c.superIdx.toLong())
                // interfaces_off 也指向 type_list（段内偏移，排版后回填）
                // ⚠️ 段内偏移可能是 0（段的第一项），与「没有」冲突，
                // 所以统一用 `值 + 1`，0 仍表示没有。回填时减 1。
                val newIfaces = if (c.interfacesOff > 0) {
                    (newTypeListOffsets[c.interfacesOff.toInt()]?.let { it + 1 })?.toLong() ?: 0L
                } else {
                    // 新建类：interfacesOff 是 0 占位，真正的接口 type_list 在
                    // newClassIfacesOff 里（按类名查）。⚠️ 0.2.11 补 —— 此前这段缺失
                    // → 新类的接口被静默丢掉（见 1946 那段注释）。
                    val clsName = mergedStrings[
                        mergedTypeStringIdx[c.classIdx]
                    ]
                    newClassIfacesOff[clsName]?.let { it + 1 } ?: 0L
                }
                classDefsBuf.u32(newIfaces)
                classDefsBuf.u32(if (c.sourceFileIdx < 0) DexFormat.NO_INDEX else c.sourceFileIdx.toLong())
                // annotations_off 指向重写后的 directory
                val newAnn = if (c.annotationsOff > 0) {
                    (newAnnotationsOffsets[c.annotationsOff.toInt()]?.let { it + 1 })?.toLong() ?: 0L
                } else 0L
                classDefsBuf.u32(newAnn)
                // ⚠️ 这里把「段内偏移」写成 `值 + 1`，用 0 表示「没有」。
                // 因为 class_data 段的第一项段内偏移就是 0，与「无 class_data」冲突。
                // 回填时统一减 1 并加段基址。
                val newCdo = if (c.classDataOff > 0) {
                    newClassDataOffsets[c.classDataOff.toInt()]?.let { it + 1 } ?: 0
                } else {
                    // 新建类：classDataOff 是 0 占位，真正的段内偏移在 newClassDataRel 里
                    // （按 classIdx 找类名，再查 class_data 段内偏移）
                    val clsName = mergedStrings[
                        mergedTypeStringIdx[c.classIdx]
                    ]
                    newClassDataRel[clsName]?.let { it + 1 } ?: 0
                }
                classDefsBuf.u32(newCdo.toLong())
                // static_values_off
                val newSv = if (c.staticValuesOff > 0) {
                    (newStaticValuesOffsets[c.staticValuesOff.toInt()]?.let { it + 1 })?.toLong() ?: 0L
                } else 0L
                classDefsBuf.u32(newSv)
            }

            lap("11b-classdefs-buf")
            // ── 12. 按规范段序排版 ──
            //
            // 段序照抄 dexlib2 的 DexWriter.writeTo()：它写出的文件必然通过 ART 校验。
            // 六张 id 表在前，之后是 data 区（data_off 指向第一个 data 段），最后 map_list。
            val sections = listOf(
                // ⚠️ 用 `raw()` + 长度直接写入，**不要** `toByteArray()`。
                // `string_data` 和 `code_item` 各 15MB 级别，每段复制一次
                // 就是两次 15MB 分配；手机上这些大对象会直接进老年代，
                // 引发长时间 GC —— 实测同一份代码两次注入差了近 2 倍时间。
                DexSectionLayout.Section(DexFormat.TYPE_STRING_ID_ITEM, mergedStrings.size, stringIdsBuf.size) { t -> t.bytes(stringIdsBuf.raw(), 0, stringIdsBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_TYPE_ID_ITEM, mergedTypeStringIdx.size, typeIdsBuf.size) { t -> t.bytes(typeIdsBuf.raw(), 0, typeIdsBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_PROTO_ID_ITEM, mergedProtos.size, protoIdsBuf.size) { t -> t.bytes(protoIdsBuf.raw(), 0, protoIdsBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_FIELD_ID_ITEM, fieldOrder.size, fieldIdsBuf.size) { t -> t.bytes(fieldIdsBuf.raw(), 0, fieldIdsBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_METHOD_ID_ITEM, methodOrder.size, methodIdsBuf.size) { t -> t.bytes(methodIdsBuf.raw(), 0, methodIdsBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_CLASS_DEF_ITEM, classOrder.size, classDefsBuf.size) { t -> t.bytes(classDefsBuf.raw(), 0, classDefsBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_STRING_DATA_ITEM, mergedStrings.size, stringDataBuf.size) { t -> t.bytes(stringDataBuf.raw(), 0, stringDataBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_TYPE_LIST, typeListCount, typeListBuf.size) { t -> t.bytes(typeListBuf.raw(), 0, typeListBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_ENCODED_ARRAY_ITEM, staticValueArrays.size, encodedArrayBuf.size) { t -> t.bytes(encodedArrayBuf.raw(), 0, encodedArrayBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_ANNOTATION_ITEM, annotationItemCount, annotationItemBuf.size) { t -> t.bytes(annotationItemBuf.raw(), 0, annotationItemBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_ANNOTATION_SET_ITEM, annotationSetCount, annotationSetBuf.size) { t -> t.bytes(annotationSetBuf.raw(), 0, annotationSetBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_ANNOTATION_SET_REF_LIST, annotationSetRefCount, annotationSetRefBuf.size) { t -> t.bytes(annotationSetRefBuf.raw(), 0, annotationSetRefBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM, newAnnotationsOffsets.size, annotationDirBuf.size) { t -> t.bytes(annotationDirBuf.raw(), 0, annotationDirBuf.size) },
                DexSectionLayout.Section(DexFormat.TYPE_DEBUG_INFO_ITEM, debugInfoCache.size, debugInfoBuf.size) { t -> t.bytes(debugInfoBuf.raw(), 0, debugInfoBuf.size) },
                // ⚠️ **新造**的 code_item（新建类的方法 + 往已有类加的方法）也要算进 count。
                // 原先只写 `codeItemsToBuild.size`（= 重建的旧 code_item 数）——
                // map 的 count 比实际少 → ART 校验器 `CheckIntraSection` 遍历时
                // 发现段的实际长度与声明不符 → 拒收。
                // 这类错 **dexlib2 读不出来**（它能解析），只有 ART / 严格解析器才报。
                //
                // 实测：`DexClassBuilder` 自 0.1.2 起就有这个缺陷（新建 1 个方法体 →
                // map 的 code_item 计数少 1）。`MapCountConsistencyTest` 补了两条断言。
                DexSectionLayout.Section(
                    DexFormat.TYPE_CODE_ITEM,
                    codeItemsToBuild.size + newMethodCodeRel.size,
                    codeItemBuf.size,
                ) { t -> t.bytes(codeItemBuf.raw(), 0, codeItemBuf.size) },
                DexSectionLayout.Section(
                    DexFormat.TYPE_CLASS_DATA_ITEM,
                    newClassDataOffsets.size + newClassDataRel.size,
                    classDataBuf.size,
                ) { t -> t.bytes(classDataBuf.raw(), 0, classDataBuf.size) },
            )

            val laid = DexSectionLayout.layout(DexFormat.HEADER_SIZE, dexBytes, sections)
            val out = laid.buffer

            lap("12-layout")
            lap("12a-before-fillback")
            // ── 12a. 把「段内偏移」回填成绝对偏移 ──
            // 每个段里引用了别的段的位置，排版前只知道段内偏移，现在加上段基址。
            fun base(type: Int) = laid.base(type)

            // string_ids：每项指向 string_data 段内偏移
            var p = base(DexFormat.TYPE_STRING_ID_ITEM)
            repeat(mergedStrings.size) {
                val rel = out.peekU32(p)
                out.patchU32(p, (base(DexFormat.TYPE_STRING_DATA_ITEM) + rel).toLong())
                p += 4
            }
            // type_ids / field_ids / method_ids 只含池下标，无需回填
            // proto_ids.parameters_off → type_list（写入时是段内偏移 +1）
            p = base(DexFormat.TYPE_PROTO_ID_ITEM)
            repeat(mergedProtos.size) {
                val rel = out.peekU32(p + 8)
                if (rel != 0) out.patchU32(p + 8, (base(DexFormat.TYPE_TYPE_LIST) + rel - 1).toLong())
                p += 12
            }
            // class_defs: interfaces_off / annotations_off / class_data_off / static_values_off
            // ⚠️ 这些字段写入的是「段内偏移 + 1」，0 表示没有。回填时减 1 再加段基址。
            p = base(DexFormat.TYPE_CLASS_DEF_ITEM)
            repeat(classOrder.size) {
                val ifaces = out.peekU32(p + DexFormat.CD_INTERFACES_OFF)
                if (ifaces != 0) out.patchU32(
                    p + DexFormat.CD_INTERFACES_OFF,
                    (base(DexFormat.TYPE_TYPE_LIST) + ifaces - 1).toLong(),
                )
                val ann = out.peekU32(p + DexFormat.CD_ANNOTATIONS_OFF)
                if (ann != 0) out.patchU32(
                    p + DexFormat.CD_ANNOTATIONS_OFF,
                    (base(DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM) + ann - 1).toLong(),
                )
                val cdo = out.peekU32(p + DexFormat.CD_CLASS_DATA_OFF)
                if (cdo != 0) out.patchU32(
                    p + DexFormat.CD_CLASS_DATA_OFF,
                    (base(DexFormat.TYPE_CLASS_DATA_ITEM) + cdo - 1).toLong(),
                )
                val sv = out.peekU32(p + DexFormat.CD_STATIC_VALUES_OFF)
                if (sv != 0) out.patchU32(
                    p + DexFormat.CD_STATIC_VALUES_OFF,
                    (base(DexFormat.TYPE_ENCODED_ARRAY_ITEM) + sv - 1).toLong(),
                )
                p += DexFormat.CLASS_DEF_WIDTH
            }
            // code_item.debug_info_off → debug_info 段
            p = base(DexFormat.TYPE_CODE_ITEM)
            var co = p
            // ⚠️ 这里不能靠「累加 code_item 长度」推算每个 code_item 的位置：
            // code_item 长度依赖 tries/handlers 的重编码结果，一处算错后面全错，
            // 而且错误表现为 `Bad index for debug_info_item parameter_name`
            // （debug_info_off 指到了别处），完全不像「偏移算错」。
            // 改为在生成时把新偏移记进 movedCodeItems，直接按映射表回填。
            val codeItemBaseForDbg = base(DexFormat.TYPE_CODE_ITEM)
            val debugInfoBase = base(DexFormat.TYPE_DEBUG_INFO_ITEM)
            movedCodeItems.forEach { (_, relCo) ->
                val newCo = codeItemBaseForDbg + relCo
                val dbgSentinel = out.peekU32(newCo + DexFormat.CI_DEBUG_INFO_OFF)
                if (dbgSentinel != 0) {
                    out.patchU32(
                        newCo + DexFormat.CI_DEBUG_INFO_OFF,
                        // 写入时是「段内偏移 + 1」，这里减 1 再加段基址
                        (debugInfoBase + dbgSentinel - 1).toLong(),
                    )
                }
            }

            // 注解内部引用：annotation_set / ref_list / directory 都指向别的段的段内偏移
            // （这些在 remapDirectory 时就按段内偏移记录，现在统一加基址）
            // ⚠️ 这里必须严格按**各自段的实际长度**扫描：
            // 越界一步就会写到紧邻的其它段（实测把 type_list 覆盖成随机值，
            // 表现为 `Bad index for type_list.type`，而段级自检全部通过）。
            // item → annotation_item 段自身；set 里的条目指向 annotation_item
            run {
                val setBase = base(DexFormat.TYPE_ANNOTATION_SET_ITEM)
                val setLen = annotationSetBuf.size
                var sp = 0
                while (sp + 4 <= setLen) {
                    val n = out.peekU32(setBase + sp)
                    sp += 4
                    if (n < 0 || sp + n * 4 > setLen) {
                        return Result.Failed(
                            "annotation_set 扫描越界：第 $sp 字节处 size=$n 超出段长 $setLen"
                        )
                    }
                    repeat(n) {
                        val rel = out.peekU32(setBase + sp)
                        // 写入时是「段内偏移 + 1」，0 表示没有（见 AnnotationRemapper）
                        out.patchU32(
                            setBase + sp,
                            (base(DexFormat.TYPE_ANNOTATION_ITEM) + rel - 1).toLong(),
                        )
                        sp += 4
                    }
                }
            }
            // ref_list 里的条目指向 annotation_set
            run {
                val refBase = base(DexFormat.TYPE_ANNOTATION_SET_REF_LIST)
                val refLen = annotationSetRefBuf.size
                var rp = 0
                while (rp + 4 <= refLen) {
                    val n = out.peekU32(refBase + rp)
                    rp += 4
                    if (n < 0 || rp + n * 4 > refLen) {
                        return Result.Failed(
                            "annotation_set_ref_list 扫描越界：size=$n 超出段长 $refLen"
                        )
                    }
                    repeat(n) {
                        val rel = out.peekU32(refBase + rp)
                        if (rel != 0) {
                            out.patchU32(
                                refBase + rp,
                                (base(DexFormat.TYPE_ANNOTATION_SET_ITEM) + rel - 1).toLong(),
                            )
                        }
                        rp += 4
                    }
                }
            }
            // directory 里的 class_annotations_off / field/method/param 的 set 偏移
            run {
                val dirBase = base(DexFormat.TYPE_ANNOTATIONS_DIRECTORY_ITEM)
                val dirLen = annotationDirBuf.size
                var dp = 0
                while (dp + 16 <= dirLen) {
                    val classAnn = out.peekU32(dirBase + dp)
                    if (classAnn != 0) out.patchU32(
                        dirBase + dp,
                        (base(DexFormat.TYPE_ANNOTATION_SET_ITEM) + classAnn - 1).toLong(),
                    )
                    val fs = out.peekU32(dirBase + dp + 4)
                    val ms = out.peekU32(dirBase + dp + 8)
                    val ps = out.peekU32(dirBase + dp + 12)
                    var q = dp + 16
                    val entries = fs + ms + ps
                    if (entries < 0 || q + entries * 8 > dirLen) {
                        return Result.Failed(
                            "annotations_directory 扫描越界：fs=$fs ms=$ms ps=$ps 超出段长 $dirLen"
                        )
                    }
                    repeat(fs) {
                        val setOff = out.peekU32(dirBase + q + 4)
                        if (setOff != 0) out.patchU32(
                            dirBase + q + 4,
                            (base(DexFormat.TYPE_ANNOTATION_SET_ITEM) + setOff - 1).toLong(),
                        )
                        q += 8
                    }
                    repeat(ms) {
                        val setOff = out.peekU32(dirBase + q + 4)
                        if (setOff != 0) out.patchU32(
                            dirBase + q + 4,
                            (base(DexFormat.TYPE_ANNOTATION_SET_ITEM) + setOff - 1).toLong(),
                        )
                        q += 8
                    }
                    repeat(ps) {
                        val refOff = out.peekU32(dirBase + q + 4)
                        if (refOff != 0) out.patchU32(
                            dirBase + q + 4,
                            (base(DexFormat.TYPE_ANNOTATION_SET_REF_LIST) + refOff - 1).toLong(),
                        )
                        q += 8
                    }
                    dp = q
                }
            }

            lap("12a-fillback-done")
            // ── 12b. 回填指令里的池索引 ──
            // 指令里的索引现在是**池下标**，不需要加段基址，但要按映射表换算。
            // code_item 被整体重建过，所以 patch 位置要按「新 code_off + 区内偏移」重算。
            val insnMaps = EncodedValueRemapper.Maps(
                stringMap = stringIndexMap,
                typeMap = typeIndexMap,
                fieldMap = fieldIndexMap,
                methodMap = methodIndexMap,
                protoMap = protoIndexMap,
            )
            // ⚠️ 只处理能定位到新 code_item 的 patch。
            // 找不到映射的 patch 其 `absOffset` 是**原文件**的绝对偏移，
            // 若照它去写新文件，就会把别的段（实测是 type_list）覆盖成随机值——
            // 表现为 `Bad index for type_list.type: 56c >= 14e`，
            // 而所有段级自检都是通过的，极难定位。
            val codeBase = base(DexFormat.TYPE_CODE_ITEM)
            val codeItemRange = codeBase until (codeBase + codeItemBuf.size)
            // 目标方法前面插了几个 16 位字（用于修正它体内原指令的位置）
            val insnPrefixWords = if (patchCodeOff >= 0) (insnPatch?.newInsns?.size ?: 0) else 0
            // ⚠️ `insertBeforeReturn`（多点插入）的 per-指令平移表（键 = 原 code_off）。
            // 见下面 12b 的注释。
            val beforeRetAddr = if (patchCodeOff >= 0) {
                insertBeforeReturnAddr[patchCodeOff]
            } else null
            val shiftedPatches = ArrayList<InstructionRefRemapper.Patch>(insnPatches.size)

            insnPatches.forEach { patch ->
                // ⚠️ replaceBody：目标方法体内的**原指令已被丢弃**，
                // 那些「原指令里的池下标」的 patch 无处可写（也无需写）。
                // 若不跳过：absOffset 会落到新 code_item 之外（实测报
                // `…后得到 362，落在段 316..359 之外`）。
                if (patch.ownerCodeOff == patchCodeOff && insnPatch?.replaceBody == true) {
                    return@forEach
                }
                // ⚠️ `collect` 已经把 absOffset 算成「新 code_item 的**段内**位置」：
                // 它用 `shift = newCodeOff - oldCodeOff` 修正过，而那个 newCodeOff
                // 来自 movedCodeItems，本来就是段内偏移。
                // 所以这里只加段基址，**不能再做一次位移** ——
                // 第一版在这里又加了 `newBase + inItem`，等于双重位移，
                // 结果指令索引被写到 type_list 段里（偏移 98374 落在 96376..99326），
                // ART 报 `Bad index for type_list.type`，段级自检全绿却查不出来。
                // ⚠️ 目标方法前面插了新指令，它体内所有原指令都后移了 prefixWords 个字。
                // 不补这个偏移，patch 会落到**前一条指令上**，把它的寄存器字段写坏
                // —— 实测把 `invoke-super {v4,v5}` 改成了 `{v0,v10}`，
                // 运行时报 `invalid reg index (10) in non-range invoke`。
                // ⚠️ 目标方法前面插了新指令，它体内的原指令全部后移。
                // `absOffset` 是按**原**区内偏移算的，所以要补上插入的**字节数**。
                //
                // 这里踩过两个坑：
                //   1. 不加 → patch 落到前一条指令上，把它的寄存器字段写坏
                //   2. 加了但按「字」而不是「字节」→ 只后移 3 字节，
                //      正好错开半个字，写到指令中间，把 op 改成了别的值
                //      （实测 `invoke-super` 的 0x6f 变成 0x00，变成 nop）
                // dex 里的偏移单位是**字节**，所以必须 ×2。
                //
                // ⚠️⚠️ **多点插入（`insertBeforeReturn`）不能用 `prefix` 这一个 delta**：
                //      各 return 前插的块数不同 → 每条旧指令的平移量都不同。
                //      原先这里只看 `newInsns.size` → 12b 的 patch 位置整体偏 →
                //      实测（`const-string aa; return; const-string bb; return` +
                //      在每条 return 前插 invoke）：
                //        `const-string aa ; invoke ; return ; const-string aa ; invoke ; return`
                //      —— 第二个 `bb` 被写成 `aa`（patch 落到了前一条 const-string 上）。
                //      修法：拿 `addrMap[ii]`（旧指令序号 → 新指令序号，字）算实际 delta。
                //
                //   `absOffset` 的构成（见 InstructionRefRemapper.collect）：
                //        base = start + shift = newCodeOff + (start - oldCodeOff)
                //             = newCodeOff + CI_INSNS(16) + 指令在 insns 区内的字节偏移
                //        absOffset = base + 2（池下标那一个字）
                //      ⚠️ 那个 **+16 是 code_item 的头部**，别漏（漏了会算出越界的 ii）。
                //      于是旧指令序号 ii = (absOffset - newCodeOff - 16 - 2) / 2，
                //      新位置 = absOffset + (addrMap[ii] - ii) * 2。
                val insertBytes: Int = if (patch.ownerCodeOff == patchCodeOff && beforeRetAddr != null) {
                    val newCo = movedCodeItems[patch.ownerCodeOff]
                        ?: return Result.Failed(
                            "code_item@${patch.ownerCodeOff} 没有新位置（movedCodeItems 缺项）"
                        )
                    val ii = (patch.absOffset - newCo - DexFormat.CI_INSNS - 2) / 2
                    if (ii !in beforeRetAddr.indices) {
                        return Result.Failed(
                            "指令 patch 的旧指令序号 $ii 不在 addrMap（0..${beforeRetAddr.size - 1}）内" +
                                "（absOffset=${patch.absOffset}, newCodeOff=$newCo）"
                        )
                    }
                    val newIi = beforeRetAddr[ii]
                    if (newIi < 0) {
                        return Result.Failed(
                            "指令 patch 的旧指令序号 $ii 不在指令边界（addrMap[$ii] = -1）"
                        )
                    }
                    (newIi - ii) * 2
                } else if (patch.ownerCodeOff == patchCodeOff) {
                    insnPrefixWords * 2
                } else 0
                val shifted = codeBase + patch.absOffset + insertBytes
                if (shifted !in codeItemRange) {
                    return Result.Failed(
                        "指令 patch 段内偏移 ${patch.absOffset} 加上 code_item 基址 $codeBase " +
                            "后得到 $shifted，落在段 $codeItemRange 之外"
                    )
                }
                shiftedPatches += patch.copy(absOffset = shifted)
            }
            InstructionRefRemapper.patch(
                out,
                shiftedPatches,
                insnMaps,
                codeItemRange,
            )?.let { return Result.Failed(it) }

            lap("12b-insn-patch")
            // ── 13. 写 map_list 与 header ──
            // map 必须在所有交叉引用回填之后写：它记录的是各段起点，
            // 而段内回填不改起点，所以放在最后即可。
            val mapEnd = DexSectionLayout.appendMap(laid)
            out.patchU32(DexFormat.H_MAP_OFF, laid.mapOffset.toLong())
            // file_size 用 map 的真实结束位置，而不是缓冲区长度：
            // 预留区里没被 map 项填满的零字节要裁掉，否则 map_list 不是最后一项
            val finalSize = mapEnd
            out.patchU32(DexFormat.H_FILE_SIZE, finalSize.toLong())
            out.patchU32(DexFormat.H_STRING_IDS_SIZE, mergedStrings.size.toLong())
            out.patchU32(DexFormat.H_STRING_IDS_OFF, base(DexFormat.TYPE_STRING_ID_ITEM).toLong())
            out.patchU32(DexFormat.H_TYPE_IDS_SIZE, mergedTypeStringIdx.size.toLong())
            out.patchU32(DexFormat.H_TYPE_IDS_OFF, base(DexFormat.TYPE_TYPE_ID_ITEM).toLong())
            out.patchU32(DexFormat.H_PROTO_IDS_SIZE, mergedProtos.size.toLong())
            out.patchU32(DexFormat.H_PROTO_IDS_OFF, base(DexFormat.TYPE_PROTO_ID_ITEM).toLong())
            out.patchU32(DexFormat.H_FIELD_IDS_SIZE, fieldOrder.size.toLong())
            out.patchU32(DexFormat.H_FIELD_IDS_OFF, base(DexFormat.TYPE_FIELD_ID_ITEM).toLong())
            out.patchU32(DexFormat.H_METHOD_IDS_SIZE, methodOrder.size.toLong())
            out.patchU32(DexFormat.H_METHOD_IDS_OFF, base(DexFormat.TYPE_METHOD_ID_ITEM).toLong())
            out.patchU32(DexFormat.H_CLASS_DEFS_SIZE, classOrder.size.toLong())
            out.patchU32(DexFormat.H_CLASS_DEFS_OFF, base(DexFormat.TYPE_CLASS_DEF_ITEM).toLong())
            out.patchU32(DexFormat.H_DATA_OFF, laid.dataOffset.toLong())
            out.patchU32(DexFormat.H_DATA_SIZE, laid.dataSize.toLong())

            // ⚠️ 只要一次复制。写成 `toByteArray().copyOf(finalSize)` 会复制两次 30MB：
            // 第一次 toByteArray 复制出完整长度，第二次 copyOf 再复制成 finalSize。
            // 手机上两次 30MB 分配足以触发明显的 GC 停顿。
            val raw = out.toByteArray()
            val result = if (raw.size == finalSize) raw else raw.copyOf(finalSize)
            fixChecksums(result)

            // ── 12b'. 结构自检（0.2.8 新）──
            //
            // ⚠️ **L3 这条路上原本完全没有自检**：`DexVerify` 只接在 L2
            //    （`DexEdit.prependInsns`）上。但三个消费方真正跑的是 **L3**
            //    （`PoolInjector`：池注入 + 全段重排）——
            //    历史上「dexlib2 能读、只有 ART 拒收」的 bug（map 计数漏项、
            //    class_def 排序、3rc 字序、outs_size）**全都在 L3**。
            //
            // 实测（真实样本 7259004 B）：`DexVerify.check` ~46ms
            //   （0.2.8 优化后）；`addMethodRefs` 本身 ~350ms → 加 13%，可接受。
            //
            // ⚠️ 自检失败 → `Failed`（不交出坏 dex）。**不许静默返回 Ok** ——
            //    那正是「安装包做出来才发现被拒收」的来源。
            if (verifyResult) {
                val v = DexVerify.check(result)
                if (!v.clean) {
                    return Result.Failed(
                        "产物结构自检失败（已放弃，不交出坏 dex）：${v.problems.take(5)}"
                    )
                }
            }

            Result.Ok(
                dex = result,
                // ⚠️ refs 可以为空（如 stripDebugInfo 只剥 debug_info 时）
                methodIdx = newMethodIdxByRef.firstOrNull() ?: -1,
                methodIdxs = newMethodIdxByRef.toList(),
                newStringCount = newStringsToAdd.size,
                newTypeCount = newTypesFinal.size,
                note = buildString {
                    append("+${newStringsToAdd.size} 字符串 +${newTypesFinal.size} 类型 ")
                    append("${dexBytes.size} → ${result.size} 字节")
                    // 分段耗时：用户看到「注入慢」时能知道慢在哪一段
                    append(" ｜ ")
                    append(laps.joinToString(" ") { "${it.first}=${it.second}ms" })
                },
            )
        } catch (e: Exception) {
            // ⚠️ 把「异常类 + 首个栈帧」也拼进去 —— 原先是 `e.message ?: simpleName`，
            //    所有 `error("…")` 抛的 `IllegalStateException` 只剩一句 message
            //    （定位信息全丢，与本文件几百行「失败原因要能定位」的注释相反）。
            //
            // ⚠️ `onStage` 是**外部回调**（UI）：它抛异常不该被当成「池注入失败」。
            //    见 lap() 里的 `runCatching { onStage?.invoke(name) }`。
            val frame = e.stackTrace.firstOrNull()?.let { " @ ${it.className}.${it.methodName}:${it.lineNumber}" }
                ?: ""
            Result.Failed(
                "池注入失败：${e.javaClass.simpleName}: ${e.message}$frame"
            )
        }
    }

    // ────────────────────── 数据结构 ──────────────────────

    private data class ProtoEntry(
        val shortyString: Int,
        val returnTypeIdx: Int,
        val paramTypeIdx: List<Int>,
        /** type_list 在数据段的偏移，0 表示无参数 */
        val parametersOff: Long = 0,
    ) : Comparable<ProtoEntry> {
        /**
         * 把池下标重映射到新池。
         *
         * ⚠️ `shortyString` 也必须映射——它是 **string_idx**，
         * 字符串池重排后原下标会指向别的字符串。
         * 漏掉它的表现是 ART 报 `Bad shorty character: 'T'`
         * （shorty 只允许 `VZBSCIJFD` 和 `L` 这几类字符）。
         */
        fun remap(typeMap: IntArray, stringMap: IntArray) = copy(
            shortyString = stringMap[shortyString],
            returnTypeIdx = typeMap[returnTypeIdx],
            paramTypeIdx = paramTypeIdx.map { typeMap[it] },
        )

        override fun compareTo(other: ProtoEntry): Int {
            if (returnTypeIdx != other.returnTypeIdx) return returnTypeIdx - other.returnTypeIdx
            val n = minOf(paramTypeIdx.size, other.paramTypeIdx.size)
            for (i in 0 until n) {
                if (paramTypeIdx[i] != other.paramTypeIdx[i]) {
                    return paramTypeIdx[i] - other.paramTypeIdx[i]
                }
            }
            return paramTypeIdx.size - other.paramTypeIdx.size
        }
    }

    private data class FieldEntry(
        val classIdx: Int,
        val typeIdx: Int,
        val nameIdx: Int,
    ) : Comparable<FieldEntry> {
        fun remap(typeMap: IntArray, stringMap: IntArray) = FieldEntry(
            classIdx = typeMap[classIdx],
            typeIdx = typeMap[typeIdx],
            nameIdx = stringMap[nameIdx],
        )

        override fun compareTo(other: FieldEntry): Int {
            if (classIdx != other.classIdx) return classIdx - other.classIdx
            if (nameIdx != other.nameIdx) return nameIdx - other.nameIdx
            return typeIdx - other.typeIdx
        }
    }

    private data class MethodEntry(
        val classIdx: Int,
        val protoIdx: Int,
        val nameString: Int,
    ) : Comparable<MethodEntry> {
        fun remap(typeMap: IntArray, protoMap: IntArray, stringMap: IntArray) = MethodEntry(
            classIdx = typeMap[classIdx],
            protoIdx = protoMap[protoIdx],
            nameString = stringMap[nameString],
        )

        override fun compareTo(other: MethodEntry): Int {
            if (classIdx != other.classIdx) return classIdx - other.classIdx
            if (nameString != other.nameString) return nameString - other.nameString
            return protoIdx - other.protoIdx
        }
    }

    private data class ClassDefEntry(
        val classIdx: Int,
        val accessFlags: Int,
        val superIdx: Int,
        val interfacesOff: Long,
        val sourceFileIdx: Int,
        val annotationsOff: Long,
        val classDataOff: Long,
        val staticValuesOff: Long,
    ) {
        fun remap(typeMap: IntArray, stringMap: IntArray) = copy(
            classIdx = typeMap[classIdx],
            // -1 表示 NO_INDEX，不能拿去索引数组
            superIdx = if (superIdx >= 0) typeMap[superIdx] else superIdx,
            sourceFileIdx = if (sourceFileIdx >= 0) stringMap[sourceFileIdx] else sourceFileIdx,
        )
    }

    private class Sections(
        val stringOffsets: List<Int>,
        val typeDescriptorIndices: List<Int>,
        val protos: List<ProtoEntry>,
        val fields: List<FieldEntry>,
        val methods: List<MethodEntry>,
        val classDefs: List<ClassDefEntry>,
    ) {
        companion object {
            fun read(src: DexBuffer): Sections {
                val stringSize = src.u32AsInt(DexFormat.H_STRING_IDS_SIZE, "strings")
                val stringOff = src.u32AsInt(DexFormat.H_STRING_IDS_OFF, "strings_off")
                val stringOffsets = (0 until stringSize).map {
                    src.u32AsInt(stringOff + it * 4, "string_data_off")
                }

                val typeSize = src.u32AsInt(DexFormat.H_TYPE_IDS_SIZE, "types")
                val typeOff = src.u32AsInt(DexFormat.H_TYPE_IDS_OFF, "types_off")
                val typeDesc = (0 until typeSize).map { src.u32AsInt(typeOff + it * 4, "desc_idx") }

                val protoSize = src.u32AsInt(DexFormat.H_PROTO_IDS_SIZE, "protos")
                val protoOff = src.u32AsInt(DexFormat.H_PROTO_IDS_OFF, "protos_off")
                val protos = (0 until protoSize).map { i ->
                    val o = protoOff + i * 12
                    val shorty = src.u32AsInt(o, "shorty")
                    val ret = src.u32AsInt(o + 4, "ret")
                    val paramsOff = src.u32(o + 8)
                    val params = if (paramsOff == 0L) emptyList() else {
                        val n = src.u32AsInt(paramsOff.toInt(), "params_n")
                        (0 until n).map { src.u16(paramsOff.toInt() + 4 + it * 2) }
                    }
                    ProtoEntry(shorty, ret, params, paramsOff)
                }

                val fieldSize = src.u32AsInt(DexFormat.H_FIELD_IDS_SIZE, "fields")
                val fieldOff = src.u32AsInt(DexFormat.H_FIELD_IDS_OFF, "fields_off")
                val fields = (0 until fieldSize).map { i ->
                    val o = fieldOff + i * 8
                    FieldEntry(src.u16(o), src.u16(o + 2), src.u32AsInt(o + 4, "fname"))
                }

                val methodSize = src.u32AsInt(DexFormat.H_METHOD_IDS_SIZE, "methods")
                val methodOff = src.u32AsInt(DexFormat.H_METHOD_IDS_OFF, "methods_off")
                val methods = (0 until methodSize).map { i ->
                    val o = methodOff + i * 8
                    MethodEntry(src.u16(o), src.u16(o + 2), src.u32AsInt(o + 4, "mname"))
                }

                val classSize = src.u32AsInt(DexFormat.H_CLASS_DEFS_SIZE, "classes")
                val classOff = src.u32AsInt(DexFormat.H_CLASS_DEFS_OFF, "classes_off")
                val classDefs = (0 until classSize).map { i ->
                    val o = classOff + i * 32
                    // ⚠️ source_file_idx / superclass_idx 可以是 NO_INDEX(0xFFFFFFFF)
                    // 表示「无」，必须按 Long 读再判断，不能直接 u32AsInt——那会抛越界。
                    val superRaw = src.u32(o + 8)
                    val sourceRaw = src.u32(o + 16)
                    ClassDefEntry(
                        classIdx = src.u32AsInt(o, "class_idx"),
                        accessFlags = src.u32AsInt(o + 4, "flags"),
                        superIdx = if (superRaw == DexFormat.NO_INDEX) -1 else superRaw.toInt(),
                        interfacesOff = src.u32(o + 12),
                        sourceFileIdx = if (sourceRaw == DexFormat.NO_INDEX) -1 else sourceRaw.toInt(),
                        annotationsOff = src.u32(o + 20),
                        classDataOff = src.u32(o + 24),
                        staticValuesOff = src.u32(o + 28),
                    )
                }

                return Sections(stringOffsets, typeDesc, protos, fields, methods, classDefs)
            }
        }
    }

    // ────────────────────── 工具 ──────────────────────

    /**
     * 一组指令里用到的最大寄存器号（-1 表示没用到寄存器）。
     *
     * 只用于「新建方法 / replaceBody」时算 `registers_size`。算法是保守扫描：
     * 对每条指令，按它的 **dexlib2 `Format`** 取寄存器字段；不认识的就跳过。
     *
     * 【为什么需要它】`CodeItemBuilder.build(registers, …)` 要求 registers_size
     * 覆盖所有被引用的寄存器，否则 ART 校验器报 `registers_size too small`。
     * 新方法是我们自己写的指令，没有「原 registers_size」可抄。
     *
     * **保守策略**：宁可多算（registers_size 偏大只是多占几个槽，偏小才被拒）。
     *
     * ⚠️⚠️ **判据必须是 dexlib2 的 `Format`**（不是手写 opcode 表）。
     * 手写表曾漏掉 139 个 opcode；**更严重的是 35c 的 A 字段读错**：
     * 35c 的 unit0 是 `op | A<<12 | G<<8`，**A（寄存器个数）在 bit12..15**，
     * G（第 5 个寄存器）在 bit8..11。曾写 `val cnt = (u0 ushr 8) and 0xF`（读到 G，
     * 多数为 0）→ 循环一次不跑 → 返回 -1 → `registers_size = 0/1`，
     * 而指令里明明用了 v10 —— 产物 dex 合法、dexlib2 能读、`DexVerify` clean，
     * **只有 ART verifier 报 `v10 out of range`**（实测真实 dex 的
     * `xiApplication.onCreate` regs=11 → 产物 regs=1 用 v10）。
     *
     * @param ops 该 dex 自己的 `Opcodes`（`DexOpcodes.forBytes(dex)`）
     */
    internal fun highestRegisterUsed(
        insns: ShortArray,
        ops: com.android.tools.smali.dexlib2.Opcodes,
    ): Int {
        var max = -1
        var i = 0
        while (i < insns.size) {
            val u0 = insns[i].toInt() and 0xFFFF
            val opcode = DexOpcodes.opcodeAt(ops, u0)
            val fmt = opcode?.format
            val w = InstructionEncoder.widthAt(insns, i, ops)
            if (fmt != null) {
                val u1 = if (w > 1) insns[i + 1].toInt() and 0xFFFF else 0
                val u2 = if (w > 2) insns[i + 2].toInt() and 0xFFFF else 0
                when (fmt) {
                    // ── 35c 家族：A=u0[12..15] 是**个数**，G=u0[8..11]；C/D/E/F 在 u2 的 4 个 nibble ──
                    com.android.tools.smali.dexlib2.Format.Format35c,
                    com.android.tools.smali.dexlib2.Format.Format35mi,
                    com.android.tools.smali.dexlib2.Format.Format35ms,
                    -> {
                        val cnt = (u0 ushr 12) and 0xF
                        val g = (u0 ushr 8) and 0xF
                        val c = u2 and 0xF
                        val d = (u2 ushr 4) and 0xF
                        val e = (u2 ushr 8) and 0xF
                        val f = (u2 ushr 12) and 0xF
                        val regs = intArrayOf(c, d, e, f, g)
                        for (k in 0 until minOf(cnt, 5)) max = maxOf(max, regs[k])
                    }
                    // ── 45cc：同 35c 的寄存器布局（多一个字是 proto 索引）──
                    com.android.tools.smali.dexlib2.Format.Format45cc -> {
                        val cnt = (u0 ushr 12) and 0xF
                        val g = (u0 ushr 8) and 0xF
                        val c = u2 and 0xF
                        val d = (u2 ushr 4) and 0xF
                        val e = (u2 ushr 8) and 0xF
                        val f = (u2 ushr 12) and 0xF
                        val regs = intArrayOf(c, d, e, f, g)
                        for (k in 0 until minOf(cnt, 5)) max = maxOf(max, regs[k])
                    }
                    // ── 3rc 家族：AA=u0[8..15] 是**个数**，起始寄存器在 u2 ──
                    com.android.tools.smali.dexlib2.Format.Format3rc,
                    com.android.tools.smali.dexlib2.Format.Format3rmi,
                    com.android.tools.smali.dexlib2.Format.Format3rms,
                    com.android.tools.smali.dexlib2.Format.Format4rcc,
                    -> {
                        val cnt = (u0 ushr 8) and 0xFF
                        if (cnt > 0) max = maxOf(max, u2 + cnt - 1)
                    }
                    // ── AA|op：寄存器号就是 u0[8..15]（11x / 21t / 21s / 21ih / 21lh /
                    //    21c / 31i / 31t / **31c** / 51l）──
                    com.android.tools.smali.dexlib2.Format.Format11x,
                    com.android.tools.smali.dexlib2.Format.Format21t,
                    com.android.tools.smali.dexlib2.Format.Format21s,
                    com.android.tools.smali.dexlib2.Format.Format21ih,
                    com.android.tools.smali.dexlib2.Format.Format21lh,
                    com.android.tools.smali.dexlib2.Format.Format21c,
                    com.android.tools.smali.dexlib2.Format.Format31i,
                    com.android.tools.smali.dexlib2.Format.Format31t,
                    com.android.tools.smali.dexlib2.Format.Format31c,
                    com.android.tools.smali.dexlib2.Format.Format51l,
                    -> max = maxOf(max, (u0 ushr 8) and 0xFF)
                    // ── 12x / 22c / 22cs / 22s / 22t / 22b：A=u0[8..11]，B=u0[12..15] ──
                    com.android.tools.smali.dexlib2.Format.Format12x,
                    com.android.tools.smali.dexlib2.Format.Format22c,
                    com.android.tools.smali.dexlib2.Format.Format22cs,
                    com.android.tools.smali.dexlib2.Format.Format22s,
                    com.android.tools.smali.dexlib2.Format.Format22t,
                    com.android.tools.smali.dexlib2.Format.Format22b,
                    -> {
                        max = maxOf(max, (u0 ushr 8) and 0xF, (u0 ushr 12) and 0xF)
                    }
                    // ── 11n：A=u0[8..11]（u0 的低 4 位是字面量，**不是**寄存器）──
                    com.android.tools.smali.dexlib2.Format.Format11n ->
                        max = maxOf(max, (u0 ushr 8) and 0xF)
                    // ── 23x：AA=u0[8..15]，BB=u1[0..7]，CC=u1[8..15] ──
                    com.android.tools.smali.dexlib2.Format.Format23x -> {
                        max = maxOf(
                            max,
                            (u0 ushr 8) and 0xFF,
                            u1 and 0xFF,
                            (u1 ushr 8) and 0xFF,
                        )
                    }
                    // ── 22x：AA=u0[8..15]，BBBB=u1 ──
                    com.android.tools.smali.dexlib2.Format.Format22x ->
                        max = maxOf(max, (u0 ushr 8) and 0xFF, u1)
                    // ── 32x：AAAA=u1，BBBB=u2 ──
                    com.android.tools.smali.dexlib2.Format.Format32x ->
                        max = maxOf(max, u1, u2)
                    // ── 无寄存器 / payload：跳过 ──
                    else -> Unit
                }
            }
            i += w
        }
        return max
    }

    private fun buildShorty(returnType: String, params: List<String>): String =
        buildString {
            append(shortyChar(returnType))
            params.forEach { append(shortyChar(it)) }
        }

    private fun shortyChar(type: String): Char = when (type) {
        "V" -> 'V'
        "Z" -> 'Z'
        "B" -> 'B'
        "S" -> 'S'
        "C" -> 'C'
        "I" -> 'I'
        "J" -> 'J'
        "F" -> 'F'
        "D" -> 'D'
        else -> 'L'
    }

    private fun validate(src: DexBuffer) {
        require(src.size >= DexFormat.HEADER_SIZE) { "dex 太小" }
        require(src.matches(DexFormat.H_MAGIC, DexFormat.MAGIC_PREFIX)) { "不是 dex" }
        require(src.u32(DexFormat.H_FILE_SIZE) == src.size.toLong()) { "file_size 不符" }
    }

    private fun fixChecksums(dex: ByteArray) {
        val sha1 = java.security.MessageDigest.getInstance("SHA-1")
        sha1.update(dex, 0x20, dex.size - 0x20)
        System.arraycopy(sha1.digest(), 0, dex, 0x0C, 20)
        val adler = java.util.zip.Adler32()
        adler.update(dex, 0x0C, dex.size - 0x0C)
        val sum = adler.value
        dex[0x08] = (sum and 0xFF).toByte()
        dex[0x09] = ((sum ushr 8) and 0xFF).toByte()
        dex[0x0A] = ((sum ushr 16) and 0xFF).toByte()
        dex[0x0B] = ((sum ushr 24) and 0xFF).toByte()
    }
}
