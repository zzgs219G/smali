import dexpatcher.*;
import java.nio.file.*; import java.util.*;
/** 只插 javacheck 调用点（不动 registers_size/第③层）。 */
public class OnlyJc {
  public static void main(String[] a) throws Exception {
    byte[] dex = Files.readAllBytes(Path.of(a[0]));
    var parsed = SmaliCallParser.INSTANCE.parseAll(
        "invoke-static {p0}, Lcom/xixin/box/NativeGuard;->c(Landroid/content/Context;)V");
    var spec = new DexCallInjector.Spec(
        "Lcom/xixin/box/MainActivity;", "onCreate", "(Landroid/os/Bundle;)V",
        parsed.getFirst(), false);
    var fr = FastInjector.INSTANCE.tryInject(dex, spec, null);
    if (fr instanceof FastInjector.Result.Injected i) {
      Files.write(Path.of(a[1]), i.getDex());
      System.out.println("OK " + i.getDex().length);
    } else System.out.println("NA: " + fr);
  }
}
