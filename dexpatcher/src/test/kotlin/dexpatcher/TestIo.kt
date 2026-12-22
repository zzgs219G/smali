package dexpatcher

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream

/** 本地 JVM 测试用的最小 IO 封装（注入核心不含 Android API，可直接在此验证）。 */
internal object TestIo {

    /**
     * 找外部样本文件（`i.apk` / `o.apk` / `orig.apk` / `sample-release.apk` /
     * `fixture-in.apk` / `n_orig.dex` …）。
     *
     * ── 为什么要这个函数（2026-12-23 并入 smali fork 时加）──
     * 原先 8 个测试类各自写 `File(System.getProperty("user.home"), "i.apk")`。
     * 样本（真实 APK）不进 git，所以 CI / 换机后一律 `assumeTrue` 跳过 ——
     * 102 条测试里 13 条**从来没跑过**（AGENTS 铁律 #2：skip 的测试 = 没有这个测试）。
     *
     * 现在按顺序找（**先 tmpdir**）：
     *   1. `-Dsample.dir=<dir>` / `SAMPLE_DIR=<dir>`（显式指定）
     *   2. `java.io.tmpdir`（Termux = `$PREFIX/tmp`；Linux = `/tmp`）
     *   3. `user.home`（旧位置，兼容）
     *   4. 仓库根 `tmp/`
     *
     * 放样本的方法（本机）：
     *   cp ../artifact-pipeline/scripts/样本.apk $PREFIX/tmp/i.apk     # 等 4 个名字
     * 或直接 `-Dsample.dir=` 指一个已放好样本的目录。
     *
     * @return 找到的文件；找不到返回 null（调用方照旧 `assumeTrue` 跳过）
     */
    fun sample(name: String): File? {
        val explicit = System.getProperty("sample.dir") ?: System.getenv("SAMPLE_DIR")
        val dirs = buildList {
            if (explicit != null) add(File(explicit))
            System.getProperty("java.io.tmpdir")?.let { add(File(it)) }
            System.getProperty("user.home")?.let { add(File(it)) }
            add(File("tmp"))        // 仓库根（`./gradlew :dexpatcher:test` 的 cwd 是仓库根）
            add(File("../tmp"))     // 模块目录下跑（cwd = dexpatcher/）
        }
        return dirs.map { File(it, name) }.firstOrNull { it.isFile }
    }

    /**
     * 同 [sample] 但**找不到就 assumeTrue 跳过**（返回非空的 File，调用方不用再判空）。
     * 跳过会在报告里留 `Assumption failed` 计数 —— 不会把"没测"伪装成"测过了"。
     */
    fun requireSample(name: String): File =
        sample(name) ?: run {
            org.junit.Assume.assumeTrue(
                "缺少样本 $name（放到 java.io.tmpdir / user.home / 仓库根 tmp/，" +
                    "或用 -Dsample.dir=<目录> 指定）",
                false,
            )
            error("unreachable")
        }

    fun readEntry(apk: File, name: String): ByteArray? {
        java.util.zip.ZipFile(apk).use { zip ->
            val e = zip.getEntry(name) ?: return null
            return zip.getInputStream(e).use { drain(it) }
        }
    }

    fun copy(src: File, dst: File): File {
        dst.parentFile?.mkdirs()
        FileInputStream(src).use { i -> dst.outputStream().use { o -> i.copyTo(o) } }
        return dst
    }

    /**
     * 定位"靶子 APK"—— 一组测试要往一个真实包上做注入/去校验。
     *
     * ── 2026-11 迁入 jian_box 时的重要变更 ──
     * 原来每个测试类各自写一份 `locateApk()`，找不到就 `throw AssertionError`。
     * 这在 ApkForge 单工程里没问题（靶子就是它自己 `build/outputs/apk/` 里的产物）。
     *
     * 但迁进 `:apkforge-core` 后，本模块**没有任何 apk 构建产物**（它是 java-library），
     * 那 9 个测试会从"验证注入正确性"退化成"永远红的环境错误"——
     * 红的原因与代码正确性无关，只与"你在哪个目录跑"有关。
     *
     * 因此改为：[System.getProperty] / 环境变量显式指定时照旧用它（CI 与本地都可注入）；
     * 否则再试几个相对候选路径；**全都找不到则 assumeTrue 跳过**。
     *
     * 为何用 assume 而不是静默 return：跳过会在测试报告里留下醒目的
     * `Assumption failed` 计数，既不会把"没测"伪装成"测过了"，
     * 也不会因为缺一个靶子包就让整个模块的测试任务失败。
     *
     * 用法（在工程根或模块目录下）：
     *   ./gradlew :apkforge-core:test -Dapkforge.testApk=/path/to/any.apk
     *   或 APKFORGE_TEST_APK=/path/to/any.apk ./gradlew :apkforge-core:test
     *
     * @param candidate 该测试类自己关心的候选路径（通常指向历史的构建产物位置）
     * @return 找到的 APK；找不到时本函数不会返回（JUnit 以 AssumptionViolated 终止该用例）
     */
    fun requireTargetApk(vararg candidate: File): File {
        val fromProp = System.getProperty("apkforge.testApk") ?: System.getenv("APKFORGE_TEST_APK")
        if (fromProp != null) {
            val f = File(fromProp)
            if (f.isFile) return f
        }
        candidate.firstOrNull { it.isFile }?.let { return it }

        // 兜底：模块自身目录与工程根的常见产物位置。
        // 迁入 jian_box 后这些通常不存在，保留是为了 ApkForge 侧继续用同一份代码时不退化。
        val fallback = listOf(
            File("build/outputs/apk/debug/app-debug.apk"),
            File("../app/build/outputs/apk/debug/app-debug.apk"),
            File("../app/build/outputs/apk/release/app-release-unsigned.apk"),
        ).firstOrNull { it.isFile }
        if (fallback != null) return fallback

        org.junit.Assume.assumeTrue(
            "缺少靶子 APK，跳过。用 -Dapkforge.testApk=<path> 或 " +
                "APKFORGE_TEST_APK=<path> 指定任意 APK 后重跑",
            false,
        )
        // assumeTrue(false) 必然抛 AssumptionViolatedException，此处仅为满足返回类型
        error("unreachable")
    }

    private fun drain(input: InputStream): ByteArray {
        val buf = ByteArrayOutputStream(8192)
        val tmp = ByteArray(8192)
        while (true) {
            val n = input.read(tmp)
            if (n < 0) break
            buf.write(tmp, 0, n)
        }
        return buf.toByteArray()
    }
}
