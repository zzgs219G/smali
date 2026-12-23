package dexpatcher

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.iface.debug.DebugItem
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableExceptionHandler
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.ImmutableTryBlock
import com.android.tools.smali.dexlib2.immutable.debug.ImmutableLineNumber
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21s
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction20t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction30t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutablePackedSwitchPayload
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableSwitchElement
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool

/**
 * 合成 dex 的测试夹具。
 *
 * 【为什么需要它】原来的 14 条用例全部依赖 `~/i.apk` 之类的外部样本，
 * 样本不在仓库里时用 `assumeTrue` 跳过 —— `./gradlew test` 显示
 * `BUILD SUCCESSFUL` 但**一条断言都没跑**（实测 started=14 skipped=13）。
 *
 * 这里用 dexlib2 的 `DexPool` 现场编一个几百字节的 dex：
 * 一个类 `Lt/Host;` + 一个小方法。不依赖任何外部文件，
 * 所有与「多条 call / 3rc / outs_size / debug_info」相关的回归测试都能真跑。
 */
internal object SynthDex {

    /** 一条指令的构造辅助：`invoke-static {}` 调宿主自己的方法。 */
    private fun invokeStatic(owner: String, name: String): Instruction = ImmutableInstruction35c(
        Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
        ImmutableMethodReference(owner, name, emptyList(), "V"),
    )

    fun method(
        owner: String,
        name: String,
        params: List<String> = emptyList(),
        ret: String = "V",
        registers: Int = 1,
        insns: List<Instruction> = listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)),
        debug: List<DebugItem>? = null,
        accessFlags: Int = 0x1,
        tryBlocks: List<ImmutableTryBlock>? = null,
    ): ImmutableMethod = ImmutableMethod(
        owner, name,
        params.map { ImmutableMethodParameter(it, null, null) },
        ret, accessFlags, null, null,
        ImmutableMethodImplementation(registers, insns, tryBlocks, debug),
    )

    /**
     * 最小宿主 dex：`Lt/Host;` 里放
     *  - `helper()V` —— 一个空方法（让指令里有个真实的 method_idx 作对照）
     *  - `run()V`    —— 注入目标，registers=4，带两行行号信息（测 debug_info 保留）
     *
     * 用 4 个方法寄存器而非 1 个，是为了 `p0` 落在 v3（<=15），走 35c 形态。
     */
    fun host(registers: Int = 4, debug: Boolean = true): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = registers,
                insns = listOf(
                    invokeStatic("Lt/Host;", "helper"),
                    ImmutableInstruction10x(Opcode.RETURN_VOID),
                ),
                debug = if (debug) {
                    listOf(ImmutableLineNumber(0, 42), ImmutableLineNumber(1, 43))
                } else null,
            ),
        )
    )

    /**
     * 带**两个 `return-void`** 的方法（无 debug_info）—— 测 `insertBeforeReturn`：
     * 「每个 return 前都插」而不是只插最后一个。
     *
     * `run` 里：`if-eqz p0, :ret1` → `return-void`  → `:ret1` → `return-void`
     * （用 10t = goto/16 的 if-eqz 不好构造，直接用两条 return-void 相邻 —— 
     *  目的只是让指令流里出现 **2 个** return-void。）
     */
    fun hostTwoReturns(registers: Int = 4): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = registers,
                insns = listOf(
                    ImmutableInstruction10x(Opcode.NOP),   // 占位（让第 1 条不是 return）
                    ImmutableInstruction10x(Opcode.RETURN_VOID),
                    ImmutableInstruction10x(Opcode.NOP),
                    ImmutableInstruction10x(Opcode.RETURN_VOID),
                ),
                debug = null,
            ),
        )
    )

    /**
     * §1.4 夹具 A：`if-eqz p0, :skip` → 中间有 2 条 `const-string`（作为插入点）→
     * `:skip` → `return-void`。
     *
     * 用途：测「按 addrMap 重算**相对分支偏移**」—— 插入点被分支跨过时，
     * `if-eqz` 的 offset 必须跟着变（否则跳到别的地方 → dex 合法、运行时行为全变）。
     *
     * 布局（registers=4，`p0` = v3）：
     * ```
     * 0   if-eqz p0, +6        ← 21t：offset=6（指向 :skip 的地址）
     * 2   const-string v0, "a" ← 2 字（插入点）
     * 4   const-string v0, "b" ← 2 字（插入点）
     * 6   :skip
     * 6   return-void
     * ```
     */
    fun hostBranchOverConstStrings(registers: Int = 4): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = registers,
                insns = listOf(
                    ImmutableInstruction21t(Opcode.IF_EQZ, 3, 6),   // if-eqz p0(v3), :skip(+6)
                    ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("a")),
                    ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("b")),
                    ImmutableInstruction10x(Opcode.RETURN_VOID),
                ),
                debug = null,
            ),
        )
    )

    /**
     * §1.4 夹具 C：`goto/32`（30t）+ 一条 `if-*`（21t）—— 验证没漏 format。
     *
     * 布局：
     * ```
     * 0   goto/32 +5           ← 30t，3 字：offset 在字 1+2
     * 3   nop
     * 4   nop
     * 5   :target
     * 5   if-eqz p0, +2        ← 21t
     * 7   return-void
     * 8   return-void          ← 第 2 个 return（让 insertBeforeReturn 插 2 处 = 多点）
     * ```
     */
    fun hostGoto32AndIf(registers: Int = 4): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = registers,
                insns = listOf(
                    ImmutableInstruction30t(Opcode.GOTO_32, 5),   // 3 字 @0..2
                    ImmutableInstruction10x(Opcode.NOP),         // @3
                    ImmutableInstruction10x(Opcode.NOP),         // @4
                    ImmutableInstruction21t(Opcode.IF_EQZ, 3, 2),// @5..6 → 指向 @7
                    ImmutableInstruction10x(Opcode.RETURN_VOID),  // @7
                    ImmutableInstruction10x(Opcode.RETURN_VOID),  // @8
                ),
                debug = null,
            ),
        )
    )

    /**
     * §1.4 夹具 B（**跨插入点**）：`if-eqz` 的目标在**插入点之后** →
     * 它的 offset **必须变**（这才是 BranchOffsetRemapper 真正起作用的地方）。
     *
     * 布局（原，registers=4）：
     * ```
     * @0  if-eqz p0, +5   ← 21t，目标 @5
     * @2  return-void     ← 插入点 ①（插 3 字后 → 新 @5..7，return 在 @8）
     * @3  nop
     * @4  nop
     * @5  return-void     ← 插入点 ②（addrMap[5]=8，插 3 字 → return 在 @11）
     * ```
     * `insertBeforeReturn` 之后：offset 必须从 5 → 8（= addrMap[5]）。
     * 不重算 → 仍是 5 → 落到 nop 上（dex 合法、运行时行为全变）。
     */
    fun hostBranchCrossingInsertPoint(registers: Int = 4): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = registers,
                insns = listOf(
                    ImmutableInstruction21t(Opcode.IF_EQZ, 3, 5), // @0..1 → @5
                    ImmutableInstruction10x(Opcode.RETURN_VOID),  // @2  ← 插入点①
                    ImmutableInstruction10x(Opcode.NOP),          // @3
                    ImmutableInstruction10x(Opcode.NOP),          // @4
                    ImmutableInstruction10x(Opcode.RETURN_VOID),  // @5  ← 插入点②
                ),
                debug = null,
            ),
        )
    )

    /**
     * §1.4 夹具 D：一条分支的目标在**插入点之前**、一条在**之后**。
     *
     * 布局：
     * ```
     * 0   :before  target
     * 0   nop
     * 1   goto +4              ← 目标 @5（在插入点之后）→ offset 变大
     * 2   const-string v0,"x"  ← 插入点（@2..3）
     * 4   nop
     * 5   :after
     * 5   if-eqz p0, -5        ← 目标 @0（在插入点**之前**）→ offset 变小
     * 7   return-void
     * ```
     */
    fun hostBranchTargetsBothSides(registers: Int = 4): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = registers,
                insns = listOf(
                    ImmutableInstruction10x(Opcode.NOP),          // @0  :before
                    ImmutableInstruction10t(Opcode.GOTO, 4),      // @1 → @5
                    ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("x")), // @2..3
                    ImmutableInstruction10x(Opcode.NOP),          // @4
                    ImmutableInstruction21t(Opcode.IF_EQZ, 3, -5),// @5..6 → @0
                    ImmutableInstruction10x(Opcode.RETURN_VOID),   // @7
                ),
                debug = null,
            ),
        )
    )

    /**
     * **带 packed-switch 的方法**（0.2.6 加）—— 测 `BranchOffsetRemapper` 的 payload 支持。
     *
     * 布局（`registers=4`，`p0` = v3）：
     * ```
     * 0   packed-switch p0, +5    ← 31t，3 字：[u0=0x2b|p0<<8, off 低, off 高]
     *                              offset = +5 → payload 在 @5
     * 3   return-void             ← case 0 目标（@3）
     * 4   return-void             ← case 1 目标（@4）
     * 5   packed-switch-payload   ← 4 字头 + 2 个 target（每项 2 字）→ 共 4+4 = 8 字
     *     ident=0x0100 | size=2<<16
     *     first_key = 0
     *     target[0] = 3 - 0 = +3   （相对 switch 指令 @0）
     *     target[1] = 4 - 0 = +4
     * ```
     * 用途：插了指令之后
     *  · `31t` 的 offset（指向 payload）要变（payload 被推后了）
     *  · payload 里两个 target 也要变（它们相对 switch 指令，目标是 @3/@4）
     */
    fun hostPackedSwitch(registers: Int = 4): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = registers,
                insns = listOf(
                    // 31t：packed-switch v3(p0), +5 → payload @5
                    ImmutableInstruction31t(Opcode.PACKED_SWITCH, 3, 5),   // @0, 3 字
                    ImmutableInstruction10x(Opcode.RETURN_VOID),             // @3
                    ImmutableInstruction10x(Opcode.RETURN_VOID),             // @4
                    ImmutablePackedSwitchPayload(
                        listOf(
                            ImmutableSwitchElement(0, 3),   // case 0 → @3（相对 @0）
                            ImmutableSwitchElement(1, 4),   // case 1 → @4
                        )
                    ),                                                       // @5, 8 字
                ),
                debug = null,
            ),
        )
    )

    /**
     * `run()` 里有一条**操作数低字节恰好是 `0x0e`** 的指令（`const/16 v0, 0xe`）
     * + 一条真的 `return-void`。
     *
     * 用途：测 `insertBeforeReturn` 必须**按指令边界**扫 return-void。
     * 首版按 word 扫低字节 0x0e → 会在 `const/16` 的**字面量字**前面误插 3 个字，
     * 把整条指令切成两半（dex 合法、dexlib2 能读，**只有运行时才炸**）。
     */
    fun hostReturnWith0eOperand(): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = 4,
                insns = listOf(
                    ImmutableInstruction21s(Opcode.CONST_16, 0, 0x0e),
                    ImmutableInstruction10x(Opcode.RETURN_VOID),
                ),
                debug = null,
            ),
        )
    )

    /** `run()` 里**没有** return-void（只有一条 throw）→ 没有可插点。 */
    fun hostNoReturn(): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = 4,
                insns = listOf(
                    ImmutableInstruction11x(Opcode.THROW, 0),
                ),
                debug = null,
            ),
        )
    )

    /**
     * `run()` **带 try/catch 且 try 区间里包含 return-void**。
     *
     * 用途：测 `insertBeforeReturn` 的 try 重映射 —— 插入后 try 的
     * `start_addr` / `insn_count` 必须跟着挪，否则 catch 覆盖的指令区间会漂。
     *
     * 布局（registers=4）：
     * ```
     * 0  try_start:
     *    invoke-static {}        ← 3 字 (0,1,2)
     *    return-void             ← 3 字（1 条）
     *    try_end
     * 5  catch 处理器: return-void  ← 也是 return-void（会被插入！）
     * ```
     * 所以**两个** return-void 都在 try 覆盖范围内/之后，插入后
     * try 的 `insn_count` 必须从 4 变成 7（+3 字）。
     */
    fun hostTryWithReturn(): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method(
                "Lt/Host;", "run", registers = 4,
                insns = listOf(
                    invokeStatic("Lt/Host;", "helper"),        // 3 字 @0
                    ImmutableInstruction10x(Opcode.RETURN_VOID),  // 1 字 @3
                    ImmutableInstruction10x(Opcode.NOP),       // 1 字 @4
                    ImmutableInstruction10x(Opcode.RETURN_VOID),  // 1 字 @5（catch 块）
                ),
                debug = null,
                tryBlocks = listOf(
                    ImmutableTryBlock(0, 4, listOf(
                        ImmutableExceptionHandler("Ljava/lang/Exception;", 5)
                    ))
                ),
            ),
        )
    )

    /** 只含 `helper()` 的极简 dex（没有可注入的目标方法，测「方法不存在」的分支）。 */
    fun hostOnlyHelper(): ByteArray = build(listOf(method("Lt/Host;", "helper")))

    /**
     * `Lt/Host;` 里**没有 `<clinit>`**（只有 `helper` 与 `run`）——
     * 测「往已有类里加一个 `<clinit>`」（[PoolInjector.AddMethodRequest]）。
     *
     * 这是 artifact-pipeline `--dex2c` 路径的真实场景：`mark-native` 要给
     * 转译过的类插 `System.loadLibrary("nc")`，而实测样本 3 个转译类里
     * **2 个没有 `<clinit>`**。
     */
    fun hostNoClinit(): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method("Lt/Host;", "run", registers = 4),
        )
    )

    /**
     * `run()` 只有 **1 个寄存器**（实例方法的 `this`，`ins_size=1`）→
     * **没有局部寄存器**。测 `tryInjectLoadLibrary` 的「插 `const-string v0`
     * 会覆盖参数」拒绝分支（同 `inject-loadlib.py` 的 `no-local-register`）。
     */
    fun hostNoLocalRegisters(): ByteArray = build(
        listOf(
            method("Lt/Host;", "helper"),
            method("Lt/Host;", "run", registers = 1),
        )
    )

    /** 内部构建器（测试可以调，如 ReplaceBodyTest 要造「返回 I 的方法」）。 */
    internal fun build(methods: List<ImmutableMethod>): ByteArray =
        build("Lt/Host;", "Ljava/lang/Object;", methods)

    /**
     * 带自定义**父类**的 dex 构建器（2026-12-23 加，给「新建方法要补 invoke-super」用）。
     *
     * @param clsType  这个类的描述符（`Lt/Sub;`）
     * @param superType 它的父类（`Lt/Host;`）—— 必须**也在同一个 dex 里**，
     *                  否则 `PoolInjector` 登记 type 时会把它当新类型塞进去（能跑，但不是本用例想要的）。
     */
    internal fun build(
        clsType: String,
        superType: String,
        methods: List<ImmutableMethod>,
        superMethods: List<ImmutableMethod> = emptyList(),
        /**
         * 目标 dex 版本（由 api 映射，见 dexlib2 的 `VersionMap`）。
         *
         * ⚠️ 默认 **21 → dex 035**：ART 的「父类/接口必须先于实现类出现」
         * （`Invalid class definition ordering`）只在 **dex ≥ 037** 时检查
         * （`DexFile::kClassDefinitionOrderEnforcedVersion`）——
         * 要测那条判据必须用 api ≥ 25。**别的用例保持默认**，
         * 因为 035 是最宽松的形态、也最接近「老包」。
         */
        dexApi: Int = 21,
    ): ByteArray {
        val classes = mutableListOf<ImmutableClassDef>()
        if (superMethods.isNotEmpty() || superType != "Ljava/lang/Object;") {
            classes += ImmutableClassDef(
                superType, 0x1, "Ljava/lang/Object;", null, null, null, null,
                if (superMethods.isNotEmpty()) superMethods else listOf(method(superType, "ctor")),
            )
        }
        // ⚠️ `methods` 传空 → 这个类**没有 class_data_item**（`class_data_off == 0`）。
        //    **2026-12-23 起 `addMethods` 对这种情况报 Failed**（原先静默跳过，是个 bug）。
        //    要测「加方法能成」的用例得自己给类放一个方法（让它有 class_data）。
        classes += ImmutableClassDef(
            clsType, 0x1, superType, null, null, null, null, methods,
        )
        val store = MemoryDataStore(64 * 1024)
        DexPool.writeTo(store, ImmutableDexFile(Opcodes.forApi(dexApi), classes))
        return store.data
    }

    /** 解析产物 dex（dexlib2 能读 = 结构自洽的第一道检查）。 */
    fun parse(dex: ByteArray): com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile =
        com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
            .fromInputStream(DexOpcodes.forBytes(dex), dex.inputStream())

    /** 取某方法的 code_item 偏移（首条指令的 instructionStart - 16）。 */
    fun codeOff(dex: ByteArray, cls: String, name: String): Int {
        val c = parse(dex).classes.first { it.type == cls }
        val m = c.methods.first { it.name == name }
        val first = m.implementation!!.instructions.first()
            as com.android.tools.smali.dexlib2.dexbacked.instruction.DexBackedInstruction
        return first.instructionStart - DexFormat.CODE_ITEM_HEADER
    }

    /** 取某方法 code_item 头里的 outs_size。 */
    fun outsSize(dex: ByteArray, cls: String, name: String): Int {
        val co = codeOff(dex, cls, name)
        return DexBuffer(dex).u16(co + DexFormat.CI_OUTS_SIZE)
    }

    /** 取某方法 code_item 头里的 debug_info_off。 */
    fun debugInfoOff(dex: ByteArray, cls: String, name: String): Int {
        val co = codeOff(dex, cls, name)
        return DexBuffer(dex).u32AsInt(co + DexFormat.CI_DEBUG_INFO_OFF, "dbg")
    }

    /** 产物里某方法的指令列表（供断言「invoke 指向谁」）。 */
    fun insns(dex: ByteArray, cls: String, name: String): List<Instruction> {
        val c = parse(dex).classes.first { it.type == cls }
        return c.methods.first { it.name == name }.implementation!!.instructions.toList()
    }

    /** 指令里的方法引用全名（`Lt/Ext;->a()V` 形态）；非引用指令返回 null。 */
    fun refName(insn: Instruction): String? {
        val ref = (insn as? com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction)
            ?.reference as? com.android.tools.smali.dexlib2.iface.reference.MethodReference
            ?: return null
        return ref.definingClass + "->" + ref.name +
            "(" + ref.parameterTypes.joinToString("") + ")" + ref.returnType
    }
}
