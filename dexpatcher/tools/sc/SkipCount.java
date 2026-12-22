import org.junit.runner.*;
import org.junit.runner.notification.*;
public class SkipCount {
  public static void main(String[] a) throws Exception {
    int[] c = new int[3];
    JUnitCore core = new JUnitCore();
    core.addListener(new RunListener() {
      public void testStarted(Description d) { c[0]++; }
      public void testAssumptionFailure(Failure f) { c[1]++; System.out.println("SKIP " + f.getDescription()); }
      public void testFailure(Failure f) { c[2]++; System.out.println("FAIL " + f.getDescription() + "\n  " + f.getMessage()); }
    });
    Class<?>[] cs = new Class<?>[a.length];
    for (int i=0;i<a.length;i++) cs[i] = Class.forName(a[i]);
    core.run(cs);
    System.out.println("started=" + c[0] + " skipped=" + c[1] + " failed=" + c[2]);
  }
}
