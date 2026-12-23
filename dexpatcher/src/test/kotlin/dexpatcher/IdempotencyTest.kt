package dexpatcher

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [Idempotency.isAlreadyInjected]（§1.5 B，2026-12-23）。
 *
 * 判据（照抄 jian_box `dex/InjectIdempotency.kt` 论证过的）：
 * - 只看方法**开头连续** `calls.size` 条
 * - 一条算命中 = `MethodReference` 的 `definingClass/name/parameterTypes/returnType` 四项全等
 * - `calls` 为空 → false
 * - 只插了前一半 → false（「全部出现在开头」才算）
 */
class IdempotencyTest {

    private val hook = SmaliCallParser.Call(
        kind = SmaliCallParser.Kind.STATIC,
        rangeForm = false,
        registers = listOf("p0"),
        owner = "Lt/Payload;", name = "inject",
        paramTypes = listOf("Lt/Host;"), returnType = "V",
        raw = "invoke-static {p0}, Lt/Payload;->inject(Lt/Host;)V",
    )

    private fun spec(calls: List<SmaliCallParser.Call>, replaceBody: Boolean = false) =
        DexCallInjector.Spec(
            ownerType = "Lt/Host;", methodName = "run", methodSignature = "()V",
            calls = calls, replaceBody = replaceBody,
        )

    @Test
    fun `干净 dex 返回 false`() {
        val dex = SynthDex.host(debug = false)
        assertFalse(
            Idempotency.isAlreadyInjected(dex, "Lt/Host;", "run", "()V", listOf(hook)),
        )
    }

    @Test
    fun `插一次后返回 true`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.tryInject(dex, spec(listOf(hook)))
        assertTrue(r is FastInjector.Result.Injected)
        assertTrue(
            "插一次后 isAlreadyInjected 应为 true",
            Idempotency.isAlreadyInjected(
                (r as FastInjector.Result.Injected).dex, "Lt/Host;", "run", "()V", listOf(hook),
            ),
        )
    }

    @Test
    fun `连插两次（叠加）仍返回 true`() {
        val dex = SynthDex.host(debug = false)
        val r1 = FastInjector.tryInject(dex, spec(listOf(hook))) as FastInjector.Result.Injected
        // 第二次：本应被 isAlreadyInjected 拦住的，这里故意再插一次模拟「叠加」
        val r2 = FastInjector.tryInject(r1.dex, spec(listOf(hook)))
        assertTrue(r2 is FastInjector.Result.Injected)
        assertTrue(
            Idempotency.isAlreadyInjected(
                (r2 as FastInjector.Result.Injected).dex, "Lt/Host;", "run", "()V", listOf(hook),
            ),
        )
    }

    @Test
    fun `只插了前一半返回 false`() {
        val dex = SynthDex.host(debug = false)
        val two = listOf(
            hook,
            SmaliCallParser.Call(
                kind = SmaliCallParser.Kind.STATIC, rangeForm = false,
                registers = listOf("p0"),
                owner = "Lt/Payload;", name = "init",
                paramTypes = listOf("Lt/Host;"), returnType = "V",
                raw = "invoke-static {p0}, Lt/Payload;->init(Lt/Host;)V",
            ),
        )
        // 只插 1 条（第一条）
        val r = FastInjector.tryInject(dex, spec(listOf(two[0]))) as FastInjector.Result.Injected
        assertFalse(
            "只插了前一半 → 不算已注入",
            Idempotency.isAlreadyInjected(r.dex, "Lt/Host;", "run", "()V", two),
        )
    }

    @Test
    fun `calls 为空返回 false`() {
        val dex = SynthDex.host(debug = false)
        assertFalse(Idempotency.isAlreadyInjected(dex, "Lt/Host;", "run", "()V", emptyList()))
    }

    @Test
    fun `方法不存在返回 false`() {
        val dex = SynthDex.host(debug = false)
        assertFalse(
            Idempotency.isAlreadyInjected(dex, "Lt/Host;", "noSuchMethod", "()V", listOf(hook)),
        )
    }

    @Test
    fun `类不存在返回 false`() {
        val dex = SynthDex.host(debug = false)
        assertFalse(
            Idempotency.isAlreadyInjected(dex, "Lt/NoSuchClass;", "run", "()V", listOf(hook)),
        )
    }

    @Test
    fun `replaceBody 的产物也照样判为已注入（不开特例）`() {
        val dex = SynthDex.host(debug = false)
        val r = FastInjector.tryInject(dex, spec(listOf(hook), replaceBody = true))
            as FastInjector.Result.Injected
        assertTrue(
            "replaceBody 产物 = invoke + return → 开头就是那条 invoke → true",
            Idempotency.isAlreadyInjected(r.dex, "Lt/Host;", "run", "()V", listOf(hook)),
        )
    }
}
