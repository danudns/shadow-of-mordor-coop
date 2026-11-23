// Read-only: list the first N instructions at each given RVA, with bytes, and mark RIP-relative operands.
// Args: <outfile> <count> <rva+rva+...>
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class SomAsm extends GhidraScript {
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
            Function f = getFunctionContaining(ad);
            out.println("==== " + s + " in " + (f == null ? "?" : f.getName() + "@" + Long.toHexString(f.getEntryPoint().getOffset() - base)));
            Instruction ins = lst.getInstructionAt(ad);
            int off = 0;
            for (int i = 0; i < count && ins != null; ++i) {
                StringBuilder hex = new StringBuilder();
                for (byte b : ins.getBytes()) hex.append(String.format("%02X ", b));
                String text = ins.toString();
                boolean rip = text.contains("RIP") || (ins.getFlowType().isCall() || ins.getFlowType().isJump());
                out.println(String.format("  +%02X  %-36s %s%s", off, hex.toString().trim(), text, rip ? "   <-- RIP-relative or branch" : ""));
                off += ins.getLength();
                ins = ins.getNext();
            }
        }
        out.close();
    }
}
