package dexpatcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `map_list` 里的 `code_item` / `class_data_item` 计数必须与实际条目一致。
 *
 * 【为什么需要这条】历史事故：结构自检全绿，但产物在真机闪退。原因是
 * `map_list` 里 `code_item` / `class_data_item` 的计数比实际多 1
 * （把「替换引用」误当成「新增条目」而 +1）。
 *
 * 这类错误 **dexlib2 读不出来、自身的结构断言也发现不了**，只有 ART 校验器
 * 或 jadx 这类严格解析器才会报。所以这里直接从字节反推：
 * 数一遍被 `class_data` 引用的唯一 `code_off` / `class_data_off`，跟 map 声明比。
 *
 * 用合成 dex（[SynthDex]），不依赖外部样本 APK —— 在 CI 里也真跑。
 */
class MapCountConsistencyTest {

    /** 从字节反推：唯一 code_off 与 class_data_off 的数量。 */
    private fun actualCounts(d: ByteArray): Pair<Int, Int> {
        val buf = DexBuffer(d)
        val cdOff = buf.u32AsInt(DexFormat.H_CLASS_DEFS_OFF, "o")
        val cdSize = buf.u32AsInt(DexFormat.H_CLASS_DEFS_SIZE, "s")
        val codeOffs = HashSet<Int>()
        val classDataOffs = HashSet<Int>()
        repeat(cdSize) { i ->
            val item = cdOff + i * 32
            val cd = buf.u32AsInt(item + DexFormat.CD_CLASS_DATA_OFF, "cdo")
            if (cd == 0) return@repeat
            classDataOffs += cd
            var p = cd
            fun rd(): Int {
                val (v, n) = Leb128.readUleb128(d, p)
                p += n
                return v.toInt()
            }
            val sf = rd(); val inf = rd(); val dm = rd(); val vm = rd()
            repeat(sf + inf) { rd(); rd() }
            repeat(dm + vm) {
                rd(); rd()
                val co = rd()
                if (co != 0) codeOffs += co
            }
        }
        return codeOffs.size to classDataOffs.size
    }

    private fun mapCount(d: ByteArray, type: Int): Int {
        val buf = DexBuffer(d)
        val mapOff = buf.u32AsInt(DexFormat.H_MAP_OFF, "map")
        val cnt = buf.u32AsInt(mapOff, "cnt")
        repeat(cnt) { i ->
            val o = mapOff + 4 + i * DexFormat.MAP_ITEM_WIDTH
            if (buf.u16(o) == type) return buf.u32AsInt(o + 4, "size")
        }
        return -1
    }

    /**
     * 注入后 map 的 code_item / class_data_item 计数必须**不小于**实际被引用的数量，
     * 也不能多太多；`map_list` 必须是文件的最后一个结构。
     */
    @Test
    fun `注入后 map 计数与实际条目一致`() {
        val dex = SynthDex.host()
        val spec = DexCallInjector.Spec(
            ownerType = "Lt/Host;",
            methodName = "run",
            methodSignature = "()V",
            calls = SmaliCallParser.parseAll(
                "invoke-static {p0}, Lt/Ext;->inject()V"
            ).first,
        )
        val r = FastInjector.tryInject(dex, spec)
        assertTrue("注入应成功，实际 $r", r is FastInjector.Result.Injected)
        val out = (r as FastInjector.Result.Injected).dex

        val (codeCount, classDataCount) = actualCounts(out)
        val mapCode = mapCount(out, DexFormat.TYPE_CODE_ITEM)
        val mapClassData = mapCount(out, DexFormat.TYPE_CLASS_DATA_ITEM)

        assertTrue(
            "map 的 code_item 声明($mapCode) 少于实际被引用的($codeCount)，ART 会拒收",
            mapCode >= codeCount,
        )
        assertTrue(
            "map 的 class_data 声明($mapClassData) 少于实际被引用的($classDataCount)，ART 会拒收",
            mapClassData >= classDataCount,
        )
        // 本路径最多追加 2 个孤儿（code_item + class_data），超出说明计数算错
        assertTrue("code_item 声明比引用多太多：$mapCode vs $codeCount", mapCode - codeCount <= 2)
        assertTrue(
            "class_data 声明比引用多太多：$mapClassData vs $classDataCount",
            mapClassData - classDataCount <= 2,
        )

        // map_list 必须是文件的最后一个结构（dex 规范）
        val buf = DexBuffer(out)
        val mapOff = buf.u32AsInt(DexFormat.H_MAP_OFF, "map")
        val cnt = buf.u32AsInt(mapOff, "cnt")
        assertEquals(
            "map_list 必须在文件末尾（ART 用它算有效长度）",
            out.size,
            mapOff + 4 + cnt * DexFormat.MAP_ITEM_WIDTH,
        )
    }

    /**
     * 同一条判据，但走 [DexClassBuilder.addClasses]（新建类 + 方法体）——
     * 「新建的 code_item 有没有进 map 计数」。
     */
    @Test
    fun `DexClassBuilder 的 map code_item 计数包含新建类的方法`() {
        val dex = SynthDex.hostNoClinit()
        val before = mapCount(dex, DexFormat.TYPE_CODE_ITEM)
        val r = DexClassBuilder.addClasses(
            dex,
            listOf(
                DexClassBuilder.ClassDef(
                    className = "Lt/New;",
                    superClass = "Ljava/lang/Object;",
                    methods = listOf(
                        DexClassBuilder.Method(
                            name = "<init>", accessFlags = 0x10001,
                            insns = shortArrayOf(0x0e),
                        ),
                    ),
                ),
            ),
        )
        assertTrue("应成功，实际 $r", r is DexClassBuilder.Result.Ok)
        val after = mapCount((r as DexClassBuilder.Result.Ok).dex, DexFormat.TYPE_CODE_ITEM)
        assertEquals("新建类的一个有方法体的方法 → map code_item 应 +1", before + 1, after)
    }
}
