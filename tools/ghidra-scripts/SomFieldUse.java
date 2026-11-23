// Read-only: list functions whose instructions use a memory operand with the given displacement(s)
// (e.g. a struct field offset), with the instructions and the function's first strings.
// Args: <outfile> <hexOffset+hexOffset+...>
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class SomFieldUse extends GhidraScript {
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
        Set<Long> offs = new HashSet<>();
        for (String s : a[1].split("[+:]")) offs.add(Long.parseLong(s.trim(), 16));
        Map<Function, List<String>> hits = new LinkedHashMap<>();
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            if (monitor.isCancelled()) break;
            for (int i = 0; i < ins.getNumOperands(); i++) {
                int t = ins.getOperandType(i);
                if ((t & OperandType.DYNAMIC) == 0) continue;  // memory operand [reg+disp]
                boolean hit = false;
                for (Object o : ins.getOpObjects(i)) {
                    if (o instanceof Scalar && offs.contains(((Scalar) o).getUnsignedValue())) hit = true;
                }
                if (hit) {
                    Function f = getFunctionContaining(ins.getAddress());
                    if (f == null) continue;
                    hits.computeIfAbsent(f, k -> new ArrayList<>()).add(rva(ins.getAddress()) + " " + ins);
                }
            }
        }
        out.println("functions: " + hits.size());
        for (Map.Entry<Function, List<String>> e : hits.entrySet()) {
            Function f = e.getKey();
            out.println(f.getName() + "@" + rva(f.getEntryPoint()) + strs(f));
            for (String s : e.getValue()) out.println("    " + s);
        }
        out.close();
    }
}
