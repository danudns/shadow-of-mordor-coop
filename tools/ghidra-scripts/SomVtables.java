// Read-only: walk a data range of function-pointer tables. For every qword that points at a
// function, print slot info; for every address in the range referenced from CODE (a vtable
// start: constructors/destructors store it), print the referencing functions and their strings.
// Args: <outfile> <startRva> <endRva>
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class SomVtables extends GhidraScript {
    long base;
    String rva(Address a) { return String.format("%x", a.getOffset() - base); }

    String strs(Function f, int max) {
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
            if (found.size() >= max) break;
        }
        return found.isEmpty() ? "" : " " + found;
    }

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        PrintWriter out = new PrintWriter(new FileWriter(a[0]));
        base = currentProgram.getImageBase().getOffset();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        long start = Long.parseLong(a[1], 16), end = Long.parseLong(a[2], 16);
        Memory m = currentProgram.getMemory();
        ReferenceManager rm = currentProgram.getReferenceManager();
        int slot = 0;
        for (long r = start; r < end; r += 8) {
            Address ad = sp.getAddress(base + r);
            List<String> codeRefs = new ArrayList<>();
            for (Reference ref : rm.getReferencesTo(ad)) {
                Function f = getFunctionContaining(ref.getFromAddress());
                if (f != null) codeRefs.add(f.getName() + "@" + rva(f.getEntryPoint()) + strs(f, 3));
            }
            if (!codeRefs.isEmpty()) {
                out.printf("---- table start %x, referenced from code by:%n", r);
                for (String c : codeRefs) out.println("       " + c);
                slot = 0;
            }
            long v = m.getLong(ad);
            Function f = (v >= base && v < base + 0x2000000) ? getFunctionAt(sp.getAddress(v)) : null;
            if (f != null) {
                out.printf("  %x [%2d] %s@%s%s%n", r, slot, f.getName(), rva(f.getEntryPoint()), strs(f, 2));
            } else {
                out.printf("  %x      %016x%n", r, v);
            }
            slot++;
        }
        out.close();
    }
}
