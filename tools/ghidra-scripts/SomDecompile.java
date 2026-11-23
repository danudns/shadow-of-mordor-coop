// Read-only: decompile functions at given RVAs and dump qwords at given data RVAs.
// Args: <outfile> <comma-separated function RVAs (hex)> <comma-separated data RVAs (hex), each dumped as 16 qwords>
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.io.*;

public class SomDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        PrintWriter out = new PrintWriter(new FileWriter(a[0]));
        long base = currentProgram.getImageBase().getOffset();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        if (a.length > 1 && !a[1].isEmpty()) {
            for (String s : a[1].split("[+:]")) {
                Address ad = sp.getAddress(base + Long.parseLong(s.trim(), 16));
                Function f = getFunctionContaining(ad);
                if (f == null) { out.printf("// no function at %s%n", s); continue; }
                DecompileResults r = di.decompileFunction(f, 120, monitor);
                out.printf("//==== %s (rva %x) ====%n", f.getName(), f.getEntryPoint().getOffset() - base);
                out.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// decompile failed: " + r.getErrorMessage());
            }
        }
        if (a.length > 2 && !a[2].isEmpty()) {
            Memory m = currentProgram.getMemory();
            for (String s : a[2].split("[+:]")) {
                long rva = Long.parseLong(s.trim(), 16);
                out.printf("//==== qwords at rva %x ====%n", rva);
                for (int i = 0; i < 16; i++) {
                    Address ad = sp.getAddress(base + rva + i * 8);
                    long v = m.getLong(ad);
                    String note = "";
                    if (v >= base && v < base + 0x2000000) {
                        Address t = sp.getAddress(v);
                        Data d = getDataAt(t);
                        Function f = getFunctionAt(t);
                        if (f != null) note = "-> func " + f.getName();
                        else if (d != null && d.hasStringValue()) note = "-> \"" + d.getValue() + "\"";
                        else note = String.format("-> rva %x", v - base);
                    }
                    out.printf("  +%02x %016x %s%n", i * 8, v, note);
                }
            }
        }
        out.close();
    }
}
