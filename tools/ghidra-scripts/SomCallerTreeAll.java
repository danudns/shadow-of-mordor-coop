// Read-only (copy of SomCallerTree without the 8-caller limit; optional 4th arg = max strings per function): caller trees for given function RVAs, labelled with the strings each function uses
// and with vtable membership (function pointer stored in data).
// Args: <outfile> <depth> <rva+rva+...>
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class SomCallerTreeAll extends GhidraScript {
    PrintWriter out;
    int maxStr = 4;
    long base;
    AddressSpace sp;
    Set<Long> printed = new HashSet<>();

    String rva(Address a) { return String.format("%x", a.getOffset() - base); }

    String strings(Function f) {
        List<String> found = new ArrayList<>();
        Listing l = currentProgram.getListing();
        for (Instruction ins : l.getInstructions(f.getBody(), true)) {
            for (Reference r : ins.getReferencesFrom()) {
                Data d = getDataAt(r.getToAddress());
                if (d != null && d.hasStringValue()) {
                    String s = String.valueOf(d.getValue()).replace("\n", "\\n");
                    if (s.length() > 60) s = s.substring(0, 60) + "...";
                    if (!found.contains(s)) found.add(s);
                }
            }
            if (found.size() >= maxStr) break;
        }
        return found.isEmpty() ? "" : " strings=" + found;
    }

    void walk(Function f, int depth, int max, String indent) {
        long key = f.getEntryPoint().getOffset();
        boolean again = !printed.add(key);
        ReferenceManager rm = currentProgram.getReferenceManager();
        List<String> dataRefs = new ArrayList<>();
        Set<Function> callers = new LinkedHashSet<>();
        for (Reference r : rm.getReferencesTo(f.getEntryPoint())) {
            Function c = getFunctionContaining(r.getFromAddress());
            if (c != null && r.getReferenceType().isCall()) callers.add(c);
            else if (c == null) dataRefs.add(rva(r.getFromAddress()));
            else if (c != null) callers.add(c);  // address taken inside code (callbacks, thread entry)
        }
        out.printf("%s%s@%s%s%s%s%n", indent, f.getName(), rva(f.getEntryPoint()),
            dataRefs.isEmpty() ? "" : " in-data@" + dataRefs, again ? " (seen)" : "", again ? "" : strings(f));
        if (again || depth >= max) return;
        int n = 0;
        for (Function c : callers) {
            n++;
            walk(c, depth + 1, max, indent + "  ");
        }
    }

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        out = new PrintWriter(new FileWriter(a[0]));
        int depth = Integer.parseInt(a[1]);
        if (a.length > 3) maxStr = Integer.parseInt(a[3]);
        base = currentProgram.getImageBase().getOffset();
        sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        for (String s : a[2].split("[+:]")) {
            Function f = getFunctionContaining(sp.getAddress(base + Long.parseLong(s.trim(), 16)));
            out.println("==== target " + s);
            if (f == null) { out.println("  no function"); continue; }
            walk(f, 0, depth, "");
            out.println();
        }
        out.close();
    }
}
