// Read-only: strings containing any of the given needles (case-sensitive), with every reference to
// them (containing function, or for data references one hop further).
// Args: <outfile> <needle+needle+...> [maxStringsPerNeedle]
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class SomStrRefs extends GhidraScript {
    long base;
    String rva(Address a) { return String.format("%x", a.getOffset() - base); }
    String fn(Address a) {
        Function f = getFunctionContaining(a);
        return f == null ? "<data>" : String.format("%s@%x", f.getName(), f.getEntryPoint().getOffset() - base);
    }
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        PrintWriter out = new PrintWriter(new FileWriter(a[0]));
        base = currentProgram.getImageBase().getOffset();
        String[] needles = a[1].split("\\+");
        int max = a.length > 2 ? Integer.parseInt(a[2]) : 60;
        Map<String, Integer> hits = new HashMap<>();
        ReferenceManager rm = currentProgram.getReferenceManager();
        DataIterator it = currentProgram.getListing().getDefinedData(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Data d = it.next();
            if (!d.hasStringValue()) continue;
            String s;
            try { s = String.valueOf(d.getValue()); } catch (Exception e) { continue; }
            for (String n : needles) {
                if (!s.contains(n)) continue;
                int c = hits.merge(n, 1, Integer::sum);
                if (c > max) break;
                out.printf("STR [%s] %s \"%s\"%n", n, rva(d.getAddress()), s.length() > 100 ? s.substring(0, 100) + "..." : s.replace("\n", "\\n"));
                int k = 0;
                for (Reference r : rm.getReferencesTo(d.getAddress())) {
                    if (k++ >= 10) { out.println("    ..."); break; }
                    out.printf("    from %s in %s%n", rva(r.getFromAddress()), fn(r.getFromAddress()));
                    if (getFunctionContaining(r.getFromAddress()) == null) {
                        int j = 0;
                        for (Reference r2 : rm.getReferencesTo(r.getFromAddress())) {
                            if (j++ >= 6) break;
                            out.printf("        <- %s in %s%n", rva(r2.getFromAddress()), fn(r2.getFromAddress()));
                        }
                    }
                }
                break;
            }
        }
        for (String n : needles) out.printf("needle [%s]: %d strings%n", n, hits.getOrDefault(n, 0));
        out.close();
    }
}
