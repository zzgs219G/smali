package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Modifier

/**
 * **Java 兼容性守卫** —— 公开 API 的「位置参数个数」不许缩水（0.2.9 加）。
 *
 * ## 为什么要有这条
 *
 * 0.2.1 → 0.2.3 踩过：给 `InsnPatch` 加了第 11 个参数 `replaceBody`，
 * Java 侧（artifact-pipeline 的 `ProtectBridge.java`）原来写全 10 个**位置参数**的
 * 调用就编不过了：
 * ```
 *   error: constructor InsnPatch ... cannot be applied to given types
 *     required: String,...,List,List,boolean
 *     found:    ...,<null>,<null>
 * ```
 * 0.2.8 → 0.2.9 **又踩了一次**：给 `PoolInjector.addMethodRefs` 加了第 7 个参数
 * `verifyResult` → `ProtectBridge.java:163` 的 6 参调用编不过。
 *
 * 修法都一样：`@JvmOverloads`（给「后缀带默认值的参数」逐个生成重载）。
 *
 * ## 这条测试守什么
 *
 * Kotlin 的**默认参数**对 Java 没有意义 —— Java 只能看到「完整参数」那一个重载，
 * 除非有 `@JvmOverloads`。所以判据是：
 * > 每个「带默认参数的公开 fun/data class」在 JVM 上必须有**参数个数更少**的重载
 *
 * ⚠️ 这不是「测实现细节」：缺了它，三个消费方的 Java 桥会在**发布之后**才编不过
 *   （本地 Kotlin 测试全绿 —— 因为 Kotlin 侧用默认参数不受影响）。
 */
class ApiJavaCompatTest {

    /** 从类里找出「参数最多的同名方法」与「更少参数的同名重载」。 */
    private fun hasShorterOverload(cls: Class<*>, name: String): Boolean {
        val methods = cls.methods.filter { it.name == name && Modifier.isPublic(it.modifiers) }
        if (methods.isEmpty()) return false
        val max = methods.maxOf { it.parameterCount }
        return methods.any { it.parameterCount < max }
    }

    @Test
    fun `PoolInjector 的四个公开入口都有更少参数的重载（@JvmOverloads）`() {
        val c = PoolInjector::class.java
        for (name in listOf("addMethodRefs", "addClasses", "addClassesWithRefs", "addMethods")) {
            assertTrue(
                "PoolInjector.$name 只有一种参数个数 —— 说明 @JvmOverloads 丢了；" +
                    "Java 侧（ProtectBridge / d2cbridge）会编不过",
                hasShorterOverload(c, name),
            )
        }
    }

    @Test
    fun `InsnPatch 有更少参数的重载（0_2_3 修的那条不能退回去）`() {
        val c = PoolInjector.InsnPatch::class.java
        val ctors = c.constructors
        assertTrue("InsnPatch 应有多个构造器（@JvmOverloads）", ctors.size >= 2)
        val max = ctors.maxOf { it.parameterCount }
        assertTrue(
            "InsnPatch 应有「比 $max 参更少」的构造器（Java 侧 10 参调用靠它）",
            ctors.any { it.parameterCount == max - 1 } || ctors.any { it.parameterCount < max },
        )
    }

    @Test
    fun `DexClassBuilder 的 Method 有更少参数的重载（0_1_9）`() {
        val c = DexClassBuilder.Method::class.java
        val ctors = c.constructors
        assertTrue("Method 应有多个构造器（@JvmOverloads）", ctors.size >= 2)
    }

    @Test
    fun `FastInjector 的 tryInject 有更少参数的重载（0_2_9 加的 @JvmOverloads）`() {
        // tryInject(dex, spec) —— 第 3 个参数（onStage）有默认值 → 应有 2 参重载
        assertTrue(
            "FastInjector.tryInject 应有 2 参重载（onStage 有默认值）",
            hasShorterOverload(FastInjector::class.java, "tryInject"),
        )
    }

    @Test
    fun `Spec 的构造器在 Java 侧只有一个真重载（calls 没有默认值，夹在中间）`() {
        // ⚠️ 这条是**说明性**的：`Spec` 的 `calls`（第 4 位）没有默认值，
        //    而 `methodSignature`（第 3 位）有 → `@JvmOverloads` 生成不了任何重载
        //    （它只认**末尾连续**的默认参数）。
        //    所以 Java 侧必须写全 5 个参数（三个消费方就是这么写的）——
        //    这里是把这个事实钉住：**不要**以为加了 `@JvmOverloads` 就完事。
        val real = FastInjector.Spec::class.java.constructors
            .filter { it.parameterTypes.none { p -> p.name.contains("DefaultConstructorMarker") } }
        assertEquals(
            "Spec 在 JVM 上应只有一个真构造器（5 参）—— 多了说明 @JvmOverloads 生效了，" +
                "那意味着有人删了 calls 的必填（Kotlin 侧会漏编译错误）",
            1, real.size,
        )
        assertEquals("那个真构造器应是 5 参", 5, real[0].parameterCount)
    }
}
