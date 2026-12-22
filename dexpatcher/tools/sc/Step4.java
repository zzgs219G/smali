import dexpatcher.FastInjector;
import java.nio.file.*;

/** 第①层（loadLibrary）在真实 dex 上的验证。 */
public class Step4 {
  public static void main(String[] a) throws Exception {
    byte[] dex = Files.readAllBytes(Path.of(a[0]));
    String cls = a[1], name = a[2], sig = a[3], so = a[4];
    var r = FastInjector.INSTANCE.tryInjectLoadLibrary(dex, cls, name, sig, so, null);
    if (r instanceof FastInjector.Result.Injected i) {
      Files.write(Path.of(a[5]), i.getDex());
      System.out.println("OK " + i.getDex().length + " B");
      System.out.println(i.getNote());
    } else {
      System.out.println("NA: " + ((FastInjector.Result.NotApplicable) r).getReason());
    }
  }
}
