// Read-only (project opened -readOnly, nothing saved): disassemble at each given RVA (code Ghidra did not mark,
// e.g. reached only through data tables) and list the first N instructions with bytes; calls and jumps marked.
// Args: <outfile> <count> <rva+rva+...>
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class SomDisasm extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        PrintWriter out = new PrintWriter(new FileWriter(a[0]));
        int count = Integer.parseInt(a[1].trim());
        long base = currentProgram.getImageBase().getOffset();
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Listing lst = currentProgram.getListing();
        for (String s : a[2].split("[+:]")) {
            if (s.trim().isEmpty()) continue;
            Address ad = sp.getAddress(base + Long.parseLong(s.trim(), 16));
            if (lst.getInstructionAt(ad) == null) disassemble(ad);
            out.println("==== " + s);
            Instruction ins = lst.getInstructionAt(ad);
            int off = 0;
            for (int i = 0; i < count && ins != null; ++i) {
                StringBuilder hex = new StringBuilder();
                for (byte b : ins.getBytes()) hex.append(String.format("%02X ", b));
                String text = ins.toString();
                String mark = "";
                if (ins.getFlowType().isCall() || ins.getFlowType().isJump()) {
                    Address[] fl = ins.getFlows();
                    mark = "   <-- " + (fl.length > 0 ? "to rva " + Long.toHexString(fl[0].getOffset() - base) : "indirect");
                }
                out.println(String.format("  +%02X  %-36s %s%s", off, hex.toString().trim(), text, mark));
                off += ins.getLength();
                if (ins.getFlowType().isTerminal()) break;
                ins = ins.getNext();
            }
        }
        out.close();
    }
}
