package dexpatcher

import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference

/**
 * 幂等判定：「方法**开头**是不是**已经**是我们那条 inject」。
 *
 * ── 为什么需要它（§1.5 B，2026-12-23）──
 * `FastInjector.tryInject` / `DexCallInjector.inject` 都是「**不检查就插**」——
 * 对同一个包连点两次「开始注入」（或批量队列里同一包被收两次），产物会变成：
 *
 * ```
 * invoke-static {p0}, Lpayload;->inject(...)   ← 第二次注入加进来的
 * invoke-static {p0}, Lpayload;->inject(...)   ← 第一次注入的产物
 * ... 原有指令
 * ```
 *
 * 载荷被调用两次：弹窗弹两遍、初始化跑两遍。这不是崩溃，是**行为翻倍**。
 *
 * 这段逻辑原来**只在 jian_box 里**（`dex/InjectIdempotency.kt`，130 行）；
 * 搬进本库 = 两个消费方（jian_box 与 artifact-pipeline）都能用 ——
 * artifact-pipeline 那边靠「跑一次管线」隐性保证不重复，没有这个检查。
 *
 * ── 判据（照抄 jian_box 论证过的，**不要"优化"**）──
 * - 只看方法**开头连续**的 `calls.size` 条指令 —— 注入点就在最前面，
 *   身体深处相同的指令是宿主自己的
 * - 一条算命中 = `(insn as ReferenceInstruction).reference` 是 `MethodReference`
 *   且 `definingClass / name / parameterTypes / returnType` **四项全等**
 *   （不是比类名就算 —— 同一类可有 `inject`/`init` 两个方法）
 * - `calls` 为空 → false（别把空列表当「已注入」）
 * - ⚠️ **不要**为 `REPLACE_BODY` 开特例（它的产物是 `super + 注入 + return`，
 *   重跑照样叠加）
 * - ⚠️ **不要**改成「有没有调过这个类」—— 太宽（用户可能故意插两次打点计数）
 */
object Idempotency {

    /**
     * 目标方法开头是不是已经全是我们这几条 call。
     *
     * 「**全部**出现在开头」才算 —— 只出现前一半不算：
     * 用户可能第一次插了 A、这次想在 A 前再插 B，那属于合法新增。
     *
     * @param calls 与 `FastInjector.tryInject` 的入参同形（`SmaliCallParser.Call`）
     * @return true = 已经是了（再插就会叠加）
     */
    fun isAlreadyInjected(
        dexBytes: ByteArray,
        classType: String,
        methodName: String,
        methodSignature: String,
        calls: List<SmaliCallParser.Call>,
    ): Boolean {
        if (calls.isEmpty()) return false
        val df = try {
            DexBackedDexFile.fromInputStream(DexOpcodes.forBytes(dexBytes), dexBytes.inputStream())
        } catch (_: Exception) {
            return false
        }
        val cls = df.classes.firstOrNull { it.type == classType } ?: return false
        val impl = cls.methods.firstOrNull {
            it.name == methodName && signatureOf(it) == methodSignature
        }?.implementation ?: return false

        // 只比方法**开头**连续的那几条：注入点就在最前面，
        // 深处的相同指令是宿主自己的代码，与重复注入无关。
        val leading = impl.instructions.take(calls.size).toList()
        if (leading.size < calls.size) return false
        return leading.all { insn ->
            val ref = (insn as? ReferenceInstruction)?.reference as? MethodReference
                ?: return@all false
            calls.any { call ->
                ref.definingClass == call.owner &&
                    ref.name == call.name &&
                    ref.parameterTypes.map { it.toString() } == call.paramTypes &&
                    ref.returnType == call.returnType
            }
        }
    }

    private fun signatureOf(m: com.android.tools.smali.dexlib2.iface.Method): String =
        "(" + m.parameterTypes.joinToString("") + ")" + m.returnType
}
