import dexpatcher.DexClassBuilder;
import java.nio.file.*;
import java.util.*;
import org.junit.*;

public class MapChk {
  public static void main(String[] a) throws Exception {
    byte[] dex = Files.readAllBytes(Path.of(a[0]));
    int before = mapCount(dex);
    System.out.println("before map code_item count = " + before);
  }
  static int mapCount(byte[] d) {
    int mapOff = u4(d, 0x34); int n = u4(d, mapOff);
    for (int i=0;i<n;i++) {
      int o = mapOff + 4 + i*12;
      if (u2(d,o) == 0x2001) return u4(d, o+4);
    }
    return -1;
  }
  static int u4(byte[] d, int o){return (d[o]&0xFF)|((d[o+1]&0xFF)<<8)|((d[o+2]&0xFF)<<16)|((d[o+3]&0xFF)<<24);}
  static int u2(byte[] d, int o){return (d[o]&0xFF)|((d[o+1]&0xFF)<<8);}
}
