import dexpatcher.PoolInjector;
import java.nio.file.*;
import java.util.*;

/**
 * 第③层的**完整形态**：方法头插 `move-object vN, p0` + 每个 return 前
 * 插 `invoke-static {vN}, LoaderInit->load(Context)V`。
 *
 * xiApplication.onCreate: registers_size=11, ins_size=1
 *   → +1 后 12，p0 = v(12-1) = v11，新局部寄存器 = v10
 */
public class Step3b {
  public static void main(String[] a) throws Exception {
    byte[] dex = Files.readAllBytes(Path.of(a[0]));
    String cls = a[1], name = a[2], sig = a[3];
    int oldRegs = Integer.parseInt(a[4]), insSize = Integer.parseInt(a[5]);
    int newLocal = oldRegs - insSize;        // +1 后腾出来的那个局部寄存器
    int p0After = oldRegs - insSize + 1;     // +1 之后 p0 的物理编号

    // 12x: move-object v<newLocal>, v<p0After>
    //   unit0 = op(0x07) | B<<12 | A<<8   （A=目的, B=源）
    short[] prefix = new short[]{
        (short)(0x07 | (newLocal << 8) | (p0After << 12))
    };
    // 35c: invoke-static {v<newLocal>}, <method_idx@1>, regC=newLocal
    short[] beforeRet = new short[]{
        (short)(0x71 | (1 << 12)), 0, (short)newLocal
    };
    var ref = new PoolInjector.MethodRefRequest(
        "Lcom/android/support/loader/LoaderInit;", "load",
        List.of("Landroid/content/Context;"), "V");
    var patch = new PoolInjector.InsnPatch(
        cls, name, sig, prefix, List.of(), beforeRet, 1, 0, null, null);
    var r = PoolInjector.INSTANCE.addMethodRefs(dex, List.of(ref), patch, null, List.of(), false);
    if (r instanceof PoolInjector.Result.Ok ok) {
      Files.write(Path.of(a[6]), ok.getDex());
      System.out.println("OK -> " + a[6] + " (" + ok.getDex().length + " B)");
      System.out.println("prefix: move-object v" + newLocal + ", v" + p0After
        + " ; invoke-static {v" + newLocal + "}");
    } else {
      System.out.println("FAIL: " + ((PoolInjector.Result.Failed) r).getReason());
    }
  }
}
