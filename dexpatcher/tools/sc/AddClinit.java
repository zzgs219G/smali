import dexpatcher.PoolInjector;
import kotlin.Triple;
import java.nio.file.*;
import java.util.*;

/**
 * 真实 dex 验证：给没有 <clinit> 的类加一个 <clinit>（含 const-string + loadLibrary）。
 */
public class AddClinit {
  public static void main(String[] a) throws Exception {
    byte[] dex = Files.readAllBytes(Path.of(a[0]));
    String cls = a[1];
    // <clinit>: const-string v0, "nc" ; invoke-static {v0}, System.loadLibrary ; return-void
    short[] insns = new short[]{
      (short)(0x1a | (0 << 8)), 0,
      (short)(0x71 | (1 << 12)), 0, 0,
      0x0e
    };
    var m = new PoolInjector.NewMethod(
      "<clinit>", List.of(), "V", 0x10008, insns,
      List.of(3), List.of(0), List.of(1), List.of(0),
      List.of());   // tries（0.1.9 新增；不带 try）
    var req = new PoolInjector.AddMethodRequest(cls, m);
    var ref = new PoolInjector.MethodRefRequest(
      "Ljava/lang/System;", "loadLibrary", List.of("Ljava/lang/String;"), "V");
    var r = PoolInjector.INSTANCE.addMethods(dex, List.of(req), null, List.of("nc"), List.of(ref));
    if (r instanceof PoolInjector.Result.Ok ok) {
      Files.write(Path.of(a[2]), ok.getDex());
      System.out.println("OK -> " + a[2] + " (" + ok.getDex().length + " B)");
    } else {
      System.out.println("FAIL: " + ((PoolInjector.Result.Failed) r).getReason());
    }
  }
}
