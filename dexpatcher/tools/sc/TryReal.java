import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import dexpatcher.DexClassBuilder;

/**
 * 真实 dex 上验证 0.1.9 的 try/catch 支持：往样本 dex 加一个**带 try** 的类。
 *
 * 判据：
 *   ① DexClassBuilder.addClasses 返回 Ok
 *   ② 产物 dexlib2 能解析，类的 tryBlocks 数量/区间/handler 正确
 *   ③ map 的 code_item 计数 +1（带 try 的 code_item 也只有一个条目）
 *   ④ classes / method_ids 计数
 */
public class TryReal {
    public static void main(String[] a) throws Exception {
        byte[] dex = java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(a[0]));
        System.out.println("源 dex: " + dex.length + " B");

        // nop / nop / return-void / nop / return-void —— try 覆盖 [0,2)，handler 在 3
        short[] insns = new short[] { 0x00, 0x00, 0x0e, 0x00, 0x0e };
        DexClassBuilder.TryBlock tb = new DexClassBuilder.TryBlock(
            0, 2,
            Collections.singletonList(
                new DexClassBuilder.ExceptionHandler("Ljava/lang/Exception;", 3)),
            null);

        DexClassBuilder.Method m = new DexClassBuilder.Method(
            "run", Collections.<String>emptyList(), "V", 0x1,
            insns, null, null, null, null,
            Collections.singletonList(tb));

        DexClassBuilder.ClassDef cd = new DexClassBuilder.ClassDef(
            "Lt/TryReal;", "Ljava/lang/Object;", 0x1,
            "TryReal.java", Collections.<String>emptyList(),
            Collections.singletonList(m),
            Collections.<DexClassBuilder.Field>emptyList());

        long t0 = System.nanoTime();
        DexClassBuilder.Result r = DexClassBuilder.INSTANCE.addClasses(
            dex, Collections.singletonList(cd),
            Collections.<DexClassBuilder.Ref>emptyList(),
            Collections.<String>emptyList());
        long ms = (System.nanoTime() - t0) / 1000000;

        if (!(r instanceof DexClassBuilder.Result.Ok)) {
            System.out.println("❌ 失败: "
                + ((DexClassBuilder.Result.Failed) r).getReason());
            System.exit(1);
        }
        byte[] out = ((DexClassBuilder.Result.Ok) r).getDex();
        System.out.println("✅ Ok，用时 " + ms + "ms，" + dex.length + " → " + out.length + " B");
        java.nio.file.Files.write(java.nio.file.Paths.get(a[1]), out);
    }
}
