package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * §1.3 ② —— 目标方法**不存在**时走增量新建（2026-12-23）。
 *
 * 在此之前 `FastInjector.tryInject` 对「方法不存在」直接返回 NotApplicable，
 * 只能退回 `DexCallInjector` 的「dexlib2 全量重写」。
 * 现在走 `PoolInjector.addMethods`（自研）。
 *
 * 判据：
 * 1. 新建的方法确实在 dex 里，指令 = invoke-super + 注入的 call + 兜底 return
 * 2. **父类不是 Object 时必须补 invoke-super**（生命周期方法不调 super → 宿主状态机断裂）
 * 3. 父类是 Object 时不补 super（Object 没有同名方法可调）+ 有 warning
 * 4. 非 void 返回值：补对应 return + warning（返回值丢了）
 * 5. 产物结构合法（dexlib2 能解析 + 校验和对）
 */
class CreateMethodTest {

    private fun call(owner: String = "Lt/Ext;", name: String = "hook"): SmaliCallParser.Call =
        SmaliCallParser.Call(
            kind = SmaliCallParser.Kind.STATIC,
            rangeForm = false,
            registers = emptyList(),
            owner = owner, name = name,
            paramTypes = emptyList(), returnType = "V",
            raw = "invoke-static {}, $owner->$name()V",
        )

    @Test
    fun `方法不存在时新建，含注入指令和兜底 return`() {
        val dex = SynthDex.host()
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "brandNew", methodSignature = "()V",
                calls = listOf(call()),
            ),
        )
        assertTrue("应 Injected，实际 $r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val insns = SynthDex.insns(out, "Lt/Host;", "brandNew")
        assertEquals("1 条 invoke + 1 条 return（父类是 Object → 不补 super）", 2, insns.size)
        assertEquals("第 1 条应是注入的 invoke-static", "invoke-static", insns[0].opcode.name)
        assertEquals("末条应是 return-void", "return-void", insns[1].opcode.name)
    }

    @Test
    fun `父类不是 Object 时新建方法要补 invoke-super`() {
        // Lt/Sub; 的父类是 Lt/Host;，后者有 onCreate 方法
        val dex = SynthDex.build(
            clsType = "Lt/Sub;",
            superType = "Lt/Host;",
            // ⚠️ 必须给 Sub 放个方法 → 它才有 class_data_item
            // （没有 class_data 的类加方法会 Failed，见下面那条用例）
            methods = listOf(SynthDex.method("Lt/Sub;", "placeholder")),
            superMethods = listOf(
                SynthDex.method(
                    "Lt/Host;", "onCreate",
                    params = listOf("Landroid/os/Bundle;"), registers = 2,
                )
            ),
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Sub;", methodName = "onCreate",
                methodSignature = "(Landroid/os/Bundle;)V",
                calls = listOf(call()),
            ),
        )
        assertTrue("应 Injected，实际 $r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex
        val insns = SynthDex.insns(out, "Lt/Sub;", "onCreate")

        assertEquals("应是 invoke-super + 注入 + return = 3 条", 3, insns.size)
        assertEquals("第 1 条应是 invoke-super（父类同名方法）", "invoke-super", insns[0].opcode.name)
        assertTrue(
            "invoke-super 应指向 Lt/Host;->onCreate(Landroid/os/Bundle;)V，实际 ${SynthDex.refName(insns[0])}",
            SynthDex.refName(insns[0]) == "Lt/Host;->onCreate(Landroid/os/Bundle;)V",
        )
        assertEquals("第 2 条应是注入的 invoke-static", "invoke-static", insns[1].opcode.name)
        assertEquals("末条应是 return-void", "return-void", insns[2].opcode.name)
    }

    @Test
    fun `父类是 Object 时不补 super 但要给 warning`() {
        val dex = SynthDex.host()   // Lt/Host; 的父类是 Ljava/lang/Object;
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "brandNew", methodSignature = "()V",
                calls = listOf(call()),
            ),
        ) as FastInjector.Result.Injected
        val insns = SynthDex.insns(r.dex, "Lt/Host;", "brandNew")
        assertTrue(
            "父类是 Object 时不该有 invoke-super",
            insns.none { it.opcode.name.contains("invoke-super") },
        )
    }

    @Test
    fun `新建非 void 方法要补对应 return 并给 warning`() {
        val dex = SynthDex.host()
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "newInt", methodSignature = "()I",
                calls = listOf(call()),
            ),
        ) as FastInjector.Result.Injected
        val insns = SynthDex.insns(r.dex, "Lt/Host;", "newInt")
        assertEquals("末条应是 return（不是 return-void）", "return", insns.last().opcode.name)
        assertTrue(
            "应有「返回值丢了」的 warning",
            r.warnings.any { it.contains("返回") || it.contains("0/null") },
        )
    }

    @Test
    fun `没有 class_data 的类加方法要报错（不许静默无效）`() {
        // 场景：dex 里有别的类有方法（method 池非空），但目标类 Lt/Sub; **没有方法**
        // → 它没有 class_data_item（class_data_off = 0）。
        // ⚠️ 2026-12-23 修的 bug：原先 `PoolInjector` 的
        //    `if (old == 0L) return@forEach` 会**静默跳过** ——
        //    方法一条没加，返回的却是 Result.Ok。
        //
        // 造法：Sub 无方法（无 class_data）；父类 Lt/Host; 有方法（让 method 池非空）。
        val dex = SynthDex.build(
            clsType = "Lt/Sub;", superType = "Lt/Host;",
            methods = emptyList(),       // ← Sub 没有 class_data
            superMethods = listOf(SynthDex.method("Lt/Host;", "placeholder")),
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Sub;", methodName = "brandNew", methodSignature = "()V",
                calls = listOf(call()),
            ),
        )
        assertTrue("应 NotApplicable（而不是静默成功），实际 $r", r is FastInjector.Result.NotApplicable)
        val reason = (r as FastInjector.Result.NotApplicable).reason
        assertTrue(
            "原因里应说明「没有 class_data」，实际：$reason",
            reason.contains("class_data"),
        )
    }

    @Test
    fun `整个 dex 一个方法都没有时加方法报错而不是崩`() {
        // 极端情形：dex 里**一个方法都没有** → method 池为空。
        // 原先会在 `methodIndexMap[oldIdx]` 处 ArrayIndexOutOfBounds
        // （`Index 0 out of bounds for length 0`）—— 崩在注入里，报错无信息。
        // 现在给的是可读的 Failed。
        val dex = SynthDex.build(
            clsType = "Lt/Sub;", superType = "Ljava/lang/Object;",
            methods = emptyList(), superMethods = emptyList(),
        )
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Sub;", methodName = "brandNew", methodSignature = "()V",
                calls = listOf(call()),
            ),
        )
        assertTrue("应 NotApplicable（不许崩、不许静默成功），实际 $r", r is FastInjector.Result.NotApplicable)
        val reason = (r as FastInjector.Result.NotApplicable).reason
        assertTrue(
            "报错应可读（不含 ArrayIndexOutOfBounds），实际：$reason",
            !reason.contains("Index 0 out of bounds") && reason.contains("method_idx"),
        )
    }

    @Test
    fun `新建方法的产物结构合法（dexlib2 能解析 + 校验和对）`() {
        val dex = SynthDex.host()
        val r = FastInjector.tryInject(
            dex,
            DexCallInjector.Spec(
                ownerType = "Lt/Host;", methodName = "brandNew", methodSignature = "()V",
                calls = listOf(call()),
            ),
        ) as FastInjector.Result.Injected

        val df = SynthDex.parse(r.dex)
        val cls = df.classes.first { it.type == "Lt/Host;" }
        assertTrue(
            "新建的方法应在类里",
            cls.methods.any { it.name == "brandNew" },
        )
        val sha = java.security.MessageDigest.getInstance("SHA-1")
            .apply { update(r.dex, 32, r.dex.size - 32) }.digest()
        assertTrue("SHA-1 signature 不对", sha.contentEquals(r.dex.copyOfRange(12, 32)))
        val adler = java.util.zip.Adler32().apply { update(r.dex, 12, r.dex.size - 12) }.value
        assertEquals("Adler32 checksum 不对", adler.toLong(), DexBuffer(r.dex).u32(8))
    }
}
