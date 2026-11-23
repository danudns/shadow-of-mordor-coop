// Read-only (project opened -readOnly, nothing saved): disassemble and create a function at each given RVA if
// Ghidra has none there (code reached only through data tables), then decompile it.
// Args: <outfile> <rva+rva+...>
// @category CoopLab
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class SomDecompileAt extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        PrintWriter out = new PrintWriter(new FileWriter(a[0]));
        long base = currentProgram.getImageBase().getOffset();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        for (String s : a[1].split("[+:]")) {
            if (s.trim().isEmpty()) continue;
            Address ad = sp.getAddress(base + Long.parseLong(s.trim(), 16));
            if (currentProgram.getListing().getInstructionAt(ad) == null) disassemble(ad);
            Function f = getFunctionAt(ad);
            if (f == null) f = createFunction(ad, "COOP_" + s.trim());
            out.println("//==== " + s + " ====");
            if (f == null) { out.println("// could not create a function"); continue; }
            DecompileResults r = di.decompileFunction(f, 120, monitor);
            out.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// decompile failed: " + r.getErrorMessage());
        }
        di.dispose();
        out.close();
    }
}
