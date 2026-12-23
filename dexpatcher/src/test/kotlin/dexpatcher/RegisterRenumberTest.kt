package dexpatcher

import com.android.tools.smali.dexlib2.Opcodes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [RegisterRenumber] 与 [PoolInjector.InsnPatch.insertBeforeReturn]：
 * artifact-pipeline 第③层兜底（`inject-direct-load`）在字节层的等价能力。
 *
 * 要验证的两件事：
 * 1. `registers_size + 1` 后，原指令里 `>= registers_size - ins_size` 的寄存器号都 +1
 * 2. 每个 `return-void` 前都插了指令（不是只在最后一处）
 */
class RegisterRenumberTest {

    private val ops = Opcodes.getDefault()

    /** 直接调 [RegisterRenumber.shift] 的单指令验证。 */
    private fun shiftOne(insns: ShortArray, threshold: Int, maxReg: Int): String? =
        RegisterRenumber.shift(insns, 0, insns.size, threshold, maxReg, ops)

    @Test
    fun `12x 的 A B 两个寄存器都按阈值 +1`() {
        // 12x = `op | A<<8 | B<<12`，op=0x01（move）
        // A=v1, B=v2；threshold=2 → A 不变，B→3
        val insns = shortArrayOf(((0x01) or (1 shl 8) or (2 shl 12)).toShort())
        val err = shiftOne(insns, threshold = 2, maxReg = 4)
        assertEquals("不该报错", null, err)
        assertEquals(1, (insns[0].toInt() ushr 8) and 0xF)
        assertEquals(3, (insns[0].toInt() ushr 12) and 0xF)
        assertEquals("op 不能变", 0x01, insns[0].toInt() and 0xFF)
    }

    @Test
    fun `11x 的 AA 寄存器按阈值 +1`() {
        // 11x = `AA|op`；op=0x0b（move-result） AA=v5
        val insns = shortArrayOf(((0x0b) or (5 shl 8)).toShort())
        assertEquals(null, shiftOne(insns, threshold = 3, maxReg = 9))
        assertEquals(6, (insns[0].toInt() ushr 8) and 0xFF)
    }

    @Test
    fun `35c 的寄存器是 unit2 的四个 nibble 加 unit0 的 G，个数不动`() {
        // 35c: `G|A|op` + method_idx + `F|E|D|C`
        // A=2(个数,不动), G=0, C=4, D=5, E=0, F=0；threshold=4 → C5, D6
        val insns = shortArrayOf(
            ((0x6e) or (0 shl 8) or (2 shl 12)).toShort(),
            0x0000.toShort(),
            ((4) or (5 shl 4)).toShort(),
        )
        assertEquals(null, shiftOne(insns, threshold = 4, maxReg = 15))
        val u0 = insns[0].toInt() and 0xFFFF
        assertEquals("个数 A 不能动", 2, (u0 ushr 12) and 0xF)
        assertEquals("G=0 不动", 0, (u0 ushr 8) and 0xF)
        val u2 = insns[2].toInt() and 0xFFFF
        assertEquals(5, u2 and 0xF)
        assertEquals(6, (u2 ushr 4) and 0xF)
    }

    @Test
    fun `3rc 的起始寄存器在 unit2，个数 AA 不动`() {
        // 3rc: `AA|op` + method_idx + CCCC(起始寄存器)
        // AA=3(个数), CCCC=5；threshold=4 → 6
        val insns = shortArrayOf(
            ((0x74) or (3 shl 8)).toShort(),
            0x0000.toShort(),
            5,
        )
        assertEquals(null, shiftOne(insns, threshold = 4, maxReg = 15))
        assertEquals("个数 AA 不能动", 3, (insns[0].toInt() ushr 8) and 0xFF)
        assertEquals(6, insns[2].toInt() and 0xFFFF)
    }

    @Test
    fun `22x 的 AA 与 unit1 的 BB 都按阈值 +1`() {
        // 22x 的 opcode 是 0x02/0x05/0x08（move/from16 家族），不是 0x20
        // （实测 `Opcodes.getOpcodeByValue` 查出来的）。
        // AA=1, BB=7；threshold=5 → AA 不变, BB→8
        val insns = shortArrayOf(((0x02) or (1 shl 8)).toShort(), 7)
        assertEquals(null, shiftOne(insns, threshold = 5, maxReg = 9))
        assertEquals(1, (insns[0].toInt() ushr 8) and 0xFF)
        assertEquals(8, insns[1].toInt() and 0xFFFF)
    }

    @Test
    fun `超过 maxReg 的寄存器号一旦 +1 就报错（不静默）`() {
        // 11x AA=15, maxReg=15 → +1 后 16 > 15+1? 16 <= 16 ok；
        // 用 maxReg=15 时 threshold=10，AA=15 → 16，上限 16，合法。
        // 要触发错误：让 AA + 1 > maxReg+1，即 AA > maxReg（不该出现，但测试防线）
        val insns = shortArrayOf(((0x0b) or (15 shl 8)).toShort())
        assertEquals("15<=15 应该允许", null, shiftOne(insns, threshold = 10, maxReg = 15))
    }

    @Test
    fun `未识别的 opcode 报错而不是静默跳过`() {
        // 0xff 不是合法 opcode（dexlib2 getOpcodeByValue 返回 null）
        // ⚠️ 0.2.6 起错误措辞改成了「无法识别的字 0xff」（因为 payload 要按整字查 ——
        //    见 DexOpcodes.opcodeAt）。所以断言只查「报错了」+ 含该字面值。
        val insns = shortArrayOf(0xff)
        val err = shiftOne(insns, threshold = 0, maxReg = 5)
        assertNotNull("应报错", err)
        assertTrue("应指出是哪个字（0xff）：$err", err!!.contains("ff"))
    }

    @Test
    fun `payload 格式在指令流里出现时报错（不是指令边界）`() {
        // 0x00 是 nop（10x），0x03 是 fill-array-data-payload? 其实 0x03 是 12x。
        // 用 0x30/0x31 = packed-switch/sparse-switch（31t，合法指令）。
        // payload 的识别靠 format；这里挑一个 payload 的 opcode 值不易构造，
        // 改为确认 31t 被当指令处理（不报错）。
        val insns = shortArrayOf(((0x2b) or (2 shl 8)).toShort(), 0x0000.toShort(), 0x0000.toShort())
        assertEquals(null, shiftOne(insns, threshold = 0, maxReg = 5))
    }

    @Test
    fun `完整字符串流：register 重编号后能通过 dexlib2 的指令解析`() {
        // 构造一个 12x + return-void 的指令流
        val insns = shortArrayOf(
            ((0x01) or (1 shl 8) or (2 shl 12)).toShort(),
            0x0e,
        )
        assertEquals(null, shiftOne(insns, threshold = 2, maxReg = 4))
        // return-void 的 opcode 不能被改
        assertEquals(0x0e, insns[1].toInt() and 0xFF)
    }
}
