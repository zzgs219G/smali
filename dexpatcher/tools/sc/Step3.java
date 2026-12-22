import dexpatcher.PoolInjector;
import java.nio.file.*;
import java.util.*;

/** 第③层（insertBeforeReturn）在真实 dex 上的验证（xiApplication.onCreate）。 */
public class Step3 {
  public static void main(String[] a) throws Exception {
    byte[] dex = Files.readAllBytes(Path.of(a[0]));
    String cls = a[1], name = a[2], sig = a[3];
    int regs = Integer.parseInt(a[4]), ins = Integer.parseInt(a[5]);
    int newReg = regs - ins;   // +1 后的最后一个局部寄存器

    short[] beforeRet = new short[]{
        (short)(0x71 | (1 << 12)), 0, (short)newReg };
    var ref = new PoolInjector.MethodRefRequest(
        "Lcom/android/support/loader/LoaderInit;", "load",
        List.of("Landroid/content/Context;"), "V");
    var patch = new PoolInjector.InsnPatch(
        cls, name, sig, new short[0], List.of(), beforeRet, 1, 0, null, null);
    var r = PoolInjector.INSTANCE.addMethodRefs(dex, List.of(ref), patch, null, List.of(), false);
    if (r instanceof PoolInjector.Result.Ok ok) {
      Files.write(Path.of(a[6]), ok.getDex());
      System.out.println("OK → " + a[6] + " (" + ok.getDex().length + " B)");
      System.out.println(ok.getNote());
    } else {
      System.out.println("FAIL: " + ((PoolInjector.Result.Failed) r).getReason());
    }
  }
}
