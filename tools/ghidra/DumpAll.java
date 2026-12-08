// Dump every function's decompiled C to a single file.
// @category REA
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import java.io.FileWriter;
import java.io.BufferedWriter;

public class DumpAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = (args.length > 0) ? args[0]
            : "C:\\Users\\huibing\\Documents\\deepseek-harness\\default-workspace\\blf-re\\gh\\all_funcs.txt";

        DecompInterface di = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        di.setOptions(opts);
        if (!di.openProgram(currentProgram)) {
            println("openProgram failed: " + di.getLastMessage());
            return;
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        long imageBase = currentProgram.getImageBase().getOffset();
        int total = fm.getFunctionCount();
        println("functions=" + total + " imageBase=0x" + Long.toHexString(imageBase));

        BufferedWriter w = new BufferedWriter(new FileWriter(outPath));
        int done = 0, failed = 0;
        for (Function f : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            Address ep = f.getEntryPoint();
            long rva = ep.getOffset() - imageBase;
            w.write("// ==== FUNC rva=0x" + Long.toHexString(rva)
                    + " va=" + ep + " name=" + f.getName()
                    + " size=" + f.getBody().getNumAddresses() + "\n");
            try {
                DecompileResults r = di.decompileFunction(f, 90, monitor);
                if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                    w.write(r.getDecompiledFunction().getC());
                } else {
                    w.write("// DECOMPILE_FAILED " + (r == null ? "null" : r.getErrorMessage()) + "\n");
                    failed++;
                }
            } catch (Exception e) {
                w.write("// DECOMPILE_EXCEPTION " + e + "\n");
                failed++;
            }
            w.write("\n");
            done++;
            if ((done % 100) == 0) {
                println("progress " + done + "/" + total);
                w.flush();
            }
        }
        w.close();
        di.dispose();
        println("DONE written=" + done + " failed=" + failed + " -> " + outPath);
    }
}