// Read-only: every reference to the given data RVAs, with access type, containing function and
// that function's first strings. Args: <outfile> <rva+rva+...>
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class SomDataRefs extends GhidraScript {
    long base;
    String rva(Address a) { return String.format("%x", a.getOffset() - base); }
    String strs(Function f) {
        List<String> found = new ArrayList<>();
        for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            for (Reference r : ins.getReferencesFrom()) {
                Data d = getDataAt(r.getToAddress());
                if (d != null && d.hasStringValue()) {
                    String s = String.valueOf(d.getValue()).replace("\n", "\\n");
                    if (s.length() > 50) s = s.substring(0, 50) + "...";
                    if (!found.contains(s)) found.add(s);
                }
            }
            if (found.size() >= 3) break;
        }
        return found.isEmpty() ? "" : " " + found;
    }
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        PrintWriter out = new PrintWriter(new FileWriter(a[0]));
        base = currentProgram.getImageBase().getOffset();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        ReferenceManager rm = currentProgram.getReferenceManager();
        for (String s : a[1].split("[+:]")) {
            Address ad = sp.getAddress(base + Long.parseLong(s.trim(), 16));
            out.println("==== data " + s);
            for (Reference r : rm.getReferencesTo(ad)) {
                Function f = getFunctionContaining(r.getFromAddress());
                Instruction ins = getInstructionAt(r.getFromAddress());
                out.printf("  %-6s at %s in %s%s :: %s%n", r.getReferenceType().isWrite() ? "WRITE" : r.getReferenceType().isRead() ? "read" : r.getReferenceType().toString(),
                    rva(r.getFromAddress()), f == null ? "<data>" : f.getName() + "@" + rva(f.getEntryPoint()),
                    f == null ? "" : strs(f), ins == null ? "" : ins.toString());
            }
        }
        out.close();
    }
}
