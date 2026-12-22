package dexpatcher

/**
 * **新建类 / 字段 / 方法**在字节层的入口（smali 里「写一个新 .smali 文件」的等价物）。
 *
 * ## 它解决谁的活
 *
 * 消费方有两处要做这件事：
 * - **Dex2C**：注入 `DccApplication` 加载器类（`<clinit>` 里 `loadLibrary("stub")`）
 * - **artifact-pipeline**：注入字符串加密的**解密桩类**（整个类 + 一堆方法）
 *
 * 以前只能走 apktool 解包 → 写 smali → 回编（13.2 s/趟）。本类提供字节层做法。
 *
 * ## 底层怎么做的
 *
 * 走 [PoolInjector.addClasses] —— 复用它的整套能力（重建 6 张 id 表、按规范
 * 排序、全段重写、回填绝对偏移）。本类只是把它包成对外可用的 API。
 *
 * ⚠️ 这是「全段重写」而不是 L2/L3 那种真正的增量（架构文档 §3.3 里还没实现）：
 * 耗时与 `FastInjector` 同量级（~900 ms 对 7 MB dex），但仍远快于 apktool 的往返。
 *
 * ## 典型用法（Dex2C 的加载器）
 *
 * ```kotlin
 * val r = DexClassBuilder.addClasses(dex, listOf(
 *     DexClassBuilder.ClassDef(
 *         className = "Lamimo/dcc/DccApplication;",
 *         superClass = "Landroid/app/Application;",
 *         methods = listOf(
 *             DexClassBuilder.Method(
 *                 name = "<init>",
 *                 accessFlags = 0x10001,      // public constructor
 *                 insns = shortArrayOf(0x0e), // return-void
 *             ),
 *             DexClassBuilder.Method(
 *                 name = "init",
 *                 accessFlags = 0x10009,      // public static native
 *                 insns = null,               // 无方法体 → code_off = 0
 *             ),
 *         ),
 *     ),
 * ))
 * ```
 */
object DexClassBuilder {

    /** 一个要新建的类。字段同 [PoolInjector.NewClassRequest]，这里对外复制一份（`PoolInjector` 是 internal）。 */
    data class ClassDef(
        /** 类描述符，如 `Lamimo/dcc/DccApplication;` */
        val className: String,
        /** 父类描述符，如 `Landroid/app/Application;` */
        val superClass: String,
        /** 类 access_flags（0x1 = public，0x11 = public final） */
        val accessFlags: Int = 0x1,
        /** 源文件名（如 `DccApplication.java`），可空 */
        val sourceFile: String? = null,
        /** 实现的接口（空 = 无） */
        val interfaces: List<String> = emptyList(),
        val methods: List<Method> = emptyList(),
        val fields: List<Field> = emptyList(),
    )

    /**
     * 新类里的一个方法。
     *
     * @param insns 方法体的指令字（16 位）。`null` = 无方法体（native / abstract）→ `code_off = 0`
     * @param methodIdxWords `insns` 里哪些字是 `method_idx` 位置（要回填）。
     *                       用 [InstructionEncoder] 编码时会报出来；手写指令时填 `null`
     * @param methodIdxRefs 与 `methodIdxWords` 一一对应：每个 `method_idx` 字**引用**
     *                      哪个 [refs] 条目（默认 `null` = 按顺序对应）
     */
    // ⚠️ `@JvmOverloads` 必须留着：0.1.9 加了 `tries`（第 10 个参数）后，
    //    Java 侧（Dex2C 的 d2cbridge、artifact-pipeline 的 ProtectBridge）用的是
    //    **9 个位置参数**的构造器 —— 不加的话它们编译/运行直接 `NoSuchMethodError`。
    data class Method @JvmOverloads constructor(
        val name: String,
        val paramTypes: List<String> = emptyList(),
        val returnType: String = "V",
        val accessFlags: Int = 0x1,
        val insns: ShortArray? = null,
        val methodIdxWords: List<Int>? = null,
        val methodIdxRefs: List<Int>? = null,
        /** `insns` 里哪些字是 `string_idx`（const-string 的池下标位） */
        val stringIdxWords: List<Int>? = null,
        /** 与 [stringIdxWords] 一一对应：引用 `strings` 里的第几个 */
        val stringIdxRefs: List<Int>? = null,
        /**
         * try/catch 块（0.1.9 新增）。
         *
         * 以前这里没有 → 带 try 的注入类（`LoaderInit` 20 个 try、`Guard` 4 个）
         * 只能走 dexlib2 的 `SmaliBuilder` 单独汇编成 `classes2.dex`。
         * 现在可以直接合进大 dex 了。
         *
         * ⚠️ 偏移都是**指令序号**（`insns` 的下标，单位 16 位字），不是字节。
         */
        val tries: List<TryBlock>? = null,
    )

    /** 新类里的一个字段。 */
    data class Field(
        val name: String,
        val type: String,
        val accessFlags: Int = 0x1,
        val isStatic: Boolean = false,
    )

    /**
     * 一个 try/catch 块（0.1.9 新增）。
     *
     * 对应 smali 里的：
     * ```smali
     * :try_start_0
     *   ...
     * :try_end_0
     * .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_0
     * ```
     *
     * @param startAddr 起始**指令序号**（`insns` 的下标，单位 16 位字）
     * @param insnCount 覆盖的指令**字**数（= end - start，按字不按条）
     * @param handlers catch 的 (类型, 处理器地址) 列表；空 = 只有 catch_all
     * @param catchAllAddr `catch_all` 的指令序号；null = 没有
     */
    data class TryBlock(
        val startAddr: Int,
        val insnCount: Int,
        val handlers: List<ExceptionHandler> = emptyList(),
        val catchAllAddr: Int? = null,
    )

    /**
     * 一个 `catch (Type)` 条目。
     *
     * @param type 异常类型描述符（如 `Ljava/lang/Exception;`）。
     *             ⚠️ 它会进 `type_ids` —— 本类的 `addClasses` 会自动登记。
     * @param addr 处理器第一条指令的**指令序号**
     */
    data class ExceptionHandler(
        val type: String,
        val addr: Int,
    )

    sealed interface Result {
        data class Ok(
            val dex: ByteArray,
            /** 与 `classes[*].methods[*]` 的扁平顺序一一对应的 method_idx */
            val methodIdxs: List<Int>,
            val note: String,
        ) : Result {
            override fun toString(): String = "Ok(dex=${dex.size}B, methodIdxs=$methodIdxs)"
        }

        data class Failed(val reason: String) : Result
    }

    /**
     * 往 [dexBytes] 里加入这些类。
     *
     * @param extraRefs 方法体里引用的**其他方法**（不在新类里、也不在原 dex 池里的）。
     *                  这些引用会一并登记进 `method_ids`；`methods[*].methodIdxRefs`
     *                  下标指的是 `extraRefs` 的索引。
     */
    fun addClasses(
        dexBytes: ByteArray,
        classes: List<ClassDef>,
        extraRefs: List<Ref> = emptyList(),
        /**
         * 新方法体里 `const-string` 引用的字符串（`Method.stringIdxRefs` 的下标
         * 指的是这个列表的下标）。会被加进 `string_ids`。
         */
        strings: List<String> = emptyList(),
    ): Result {
        if (classes.isEmpty()) return Result.Failed("没有要新建的类")
        val internalClasses = classes.map { c ->
            PoolInjector.NewClassRequest(
                className = c.className,
                superClass = c.superClass,
                accessFlags = c.accessFlags,
                sourceFile = c.sourceFile,
                interfaces = c.interfaces,
                fields = c.fields.map {
                    PoolInjector.NewField(it.name, it.type, it.accessFlags, it.isStatic)
                },
                methods = c.methods.map { m ->
                    PoolInjector.NewMethod(
                        name = m.name,
                        paramTypes = m.paramTypes,
                        returnType = m.returnType,
                        accessFlags = m.accessFlags,
                        insns = m.insns,
                        methodIdxWords = m.methodIdxWords,
                        methodIdxRefs = m.methodIdxRefs,
                        stringIdxWords = m.stringIdxWords,
                        stringIdxRefs = m.stringIdxRefs,
                        tries = m.tries,
                    )
                },
            )
        }
        val r = PoolInjector.addClassesWithRefs(
            dexBytes,
            extraRefs.map { PoolInjector.MethodRefRequest(it.owner, it.name, it.paramTypes, it.returnType) },
            internalClasses,
            strings = strings,
        )
        return when (r) {
            is PoolInjector.Result.Ok -> Result.Ok(r.dex, r.methodIdxs.toList(), r.note)
            is PoolInjector.Result.Failed -> Result.Failed(r.reason)
        }
    }

    /** 方法体里要引用的一个外部方法（与 [PoolInjector.MethodRefRequest] 同形）。 */
    data class Ref(
        val owner: String,
        val name: String,
        val paramTypes: List<String> = emptyList(),
        val returnType: String = "V",
    )

    /**
     * 往**已存在的类**里加方法（`addClasses` 是新建整个类，这个不是）。
     *
     * 用途：artifact-pipeline 的 `--dex2c` 路径 —— `mark-native` 把转译过的
     * 方法标成 native 后，要给这些类插 `System.loadLibrary("nc")`（在 `<clinit>` 里）。
     * 真实 dex 里多数类**没有 `<clinit>`**（实测样本 3 个转译类里 2 个没有），
     * 那时必须新建一个 —— 而 [addClasses] 只能新建**整个类**。
     *
     * @param methods 要加的 (类名 → 方法) 列表；`className` 必须是 dex 里**已有**的类，
     *                找不到就 `Failed`（不静默忽略）
     * @param extraRefs 新方法体里引用的**外部方法**（如 `System.loadLibrary`）——
     *                  `Method.methodIdxRefs` 的下标指的是这个列表
     * @param strings 新方法体里 `const-string` 引用的字符串
     *                （`Method.stringIdxRefs` 的下标指的是这个列表）
     */
    fun addMethodsToClasses(
        dexBytes: ByteArray,
        methods: List<TargetMethod>,
        extraRefs: List<Ref> = emptyList(),
        strings: List<String> = emptyList(),
    ): Result {
        if (methods.isEmpty()) return Result.Failed("没有要添加的方法")
        val reqs = methods.map { t ->
            PoolInjector.AddMethodRequest(
                className = t.className,
                method = PoolInjector.NewMethod(
                    name = t.method.name,
                    paramTypes = t.method.paramTypes,
                    returnType = t.method.returnType,
                    accessFlags = t.method.accessFlags,
                    insns = t.method.insns,
                    methodIdxWords = t.method.methodIdxWords,
                    methodIdxRefs = t.method.methodIdxRefs,
                    stringIdxWords = t.method.stringIdxWords,
                    stringIdxRefs = t.method.stringIdxRefs,
                    tries = t.method.tries,
                ),
            )
        }
        val r = PoolInjector.addMethods(
            dexBytes,
            reqs,
            extraRefs = extraRefs.map {
                PoolInjector.MethodRefRequest(it.owner, it.name, it.paramTypes, it.returnType)
            },
            strings = strings,
        )
        return when (r) {
            is PoolInjector.Result.Ok -> Result.Ok(r.dex, r.methodIdxs.toList(), r.note)
            is PoolInjector.Result.Failed -> Result.Failed(r.reason)
        }
    }

    /** [addMethodsToClasses] 的一项：往哪个类加哪个方法。 */
    data class TargetMethod(
        val className: String,
        val method: Method,
    )
}
