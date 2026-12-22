import dexpatcher.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * 手工验证「完整字节层链」（artifact-pipeline 的 --dex2c 路径）：
 *   ① MarkNative（compiled_methods.txt）
 *   ② FastInjector.tryInject（javacheck 调用点：MainActivity.onCreate 头插 NativeGuard->c）
 *   ③ FastInjector.tryInjectLoadLibrary（第①层：xiApplication.onCreate 头插 loadLibrary("nc")）
 *   ④ PoolInjector.insertBeforeReturn（第③层：xiApplication.onCreate 每个 return 前插 LoaderInit->load）
 */
public class Full {
  public static void main(String[] a) throws Exception {
    byte[] dex = Files.readAllBytes(Path.of(a[0]));

    // ① MarkNative
    List<kotlin.Triple<String,String,String>> ts = new ArrayList<>();
    for (String l : Files.readAllLines(Path.of(a[1]), StandardCharsets.UTF_8)) {
      l = l.trim(); if (l.isEmpty()) continue;
      int s = l.indexOf(';');
      String cls = l.substring(0, s+1), rest = l.substring(s+1);
      int p = rest.indexOf('(');
      ts.add(new kotlin.Triple<>(cls, rest.substring(0, p), rest.substring(p)));
    }
    var mr = MarkNative.INSTANCE.mark(dex, ts);
    if (!(mr instanceof MarkNative.Result.Ok mok)) { System.out.println("① Fail: "+mr); return; }
    dex = mok.getDex();
    System.out.println("① MarkNative: " + mok.getMarkedCount() + " 个方法 → native");

    // ② javacheck 调用点
    var parsed = SmaliCallParser.INSTANCE.parseAll(
        "invoke-static {p0}, Lcom/xixin/box/NativeGuard;->c(Landroid/content/Context;)V");
    var spec = new DexCallInjector.Spec(
        "Lcom/xixin/box/MainActivity;", "onCreate", "(Landroid/os/Bundle;)V",
        parsed.getFirst(), false);
    var fr = FastInjector.INSTANCE.tryInject(dex, spec, null);
    if (!(fr instanceof FastInjector.Result.Injected finj)) { System.out.println("② Fail: "+fr); return; }
    dex = finj.getDex();
    System.out.println("② javacheck 调用点: " + finj.getInjectedCount() + " 条");

    // ③ 第①层 loadLibrary
    var lr = FastInjector.INSTANCE.tryInjectLoadLibrary(
        dex, "Lcom/xixin/box/xiApplication;", "onCreate", "()V", "nc", null);
    if (!(lr instanceof FastInjector.Result.Injected linj)) { System.out.println("③ Fail: "+lr); return; }
    dex = linj.getDex();
    System.out.println("③ 第①层 loadLibrary: OK");

    // ④ 第③层 insertBeforeReturn（每个 return 前插 LoaderInit->load）
    short[] beforeRet = new short[]{
        (short)(0x71 | (1 << 12)), 0, (short)11 };   // v11 = 新局部寄存器
    var ref = new PoolInjector.MethodRefRequest(
        "Lcom/android/support/loader/LoaderInit;", "load",
        List.of("Landroid/content/Context;"), "V");
    var patch = new PoolInjector.InsnPatch(
        "Lcom/xixin/box/xiApplication;", "onCreate", "()V",
        new short[0], List.of(), beforeRet, 1, 0, null, null);
    var pr = PoolInjector.INSTANCE.addMethodRefs(dex, List.of(ref), patch, null, List.of(), false);
    if (!(pr instanceof PoolInjector.Result.Ok pok)) {
      System.out.println("④ Fail: " + ((PoolInjector.Result.Failed) pr).getReason()); return;
    }
    dex = pok.getDex();
    System.out.println("④ 第③层 insertBeforeReturn: OK");

    Files.write(Path.of(a[2]), dex);
    System.out.println("→ " + a[2] + " (" + dex.length + " B)");
  }
}
