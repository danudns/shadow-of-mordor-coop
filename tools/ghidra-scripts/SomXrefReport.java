// Read-only report: functions that reference key strings, LCG constant sites, and
// call sites of selected imports. Output: <scriptArg0> (a text file).
// @category CoopLab
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.scalar.Scalar;
import java.io.*;
import java.util.*;

public class SomXrefReport extends GhidraScript {
    PrintWriter out;
    long base;

    String fn(Address a) {
        Function f = getFunctionContaining(a);
        if (f == null) return "<no function>";
        return String.format("%s@%x", f.getName(), f.getEntryPoint().getOffset() - base);
    }

    String rva(Address a) { return String.format("%x", a.getOffset() - base); }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        out = new PrintWriter(new FileWriter(args[0]));
        base = currentProgram.getImageBase().getOffset();
        String[] needles = {
            "Faction.Dump", "Faction.AddEvent", "Faction.Save", "Faction.Load", "Faction.AdvanceTime",
            "FactionMember.Save", "FactionMember.Load", "QuestMgr", "Teleport",
            "SlowMO.Start", "GameServerShell.AdvanceTimeOfDay", "CGameServerShell::ResetWorld",
            "NetMeshGamePort", "Net.NSM.HostVote.Timeout", "Host vote failed",
            "reached kNetState_Start for mesh", "PREGAMELOBBY", "GameData.sav",
            "DetectCorruptedSaveGame", "LoadSaveGameFailed", "Specifies the port",
            "RollResurrection", "Resurrect", "Promot"
        };
        Listing listing = currentProgram.getListing();
        ReferenceManager rm = currentProgram.getReferenceManager();
        out.println("== String references");
        DataIterator it = listing.getDefinedData(true);
        int scanned = 0;
        while (it.hasNext() && !monitor.isCancelled()) {
            Data d = it.next();
            if (!d.hasStringValue()) continue;
            scanned++;
            String s;
            try { s = String.valueOf(d.getValue()); } catch (Exception e) { continue; }
            for (String n : needles) {
                if (!s.contains(n)) continue;
                out.printf("STR %s \"%s\"%n", rva(d.getAddress()), s.length() > 90 ? s.substring(0, 90) + "..." : s);
                int c = 0;
                for (Reference r : rm.getReferencesTo(d.getAddress())) {
                    if (c++ >= 12) { out.println("    ..."); break; }
                    out.printf("    from %s in %s%n", rva(r.getFromAddress()), fn(r.getFromAddress()));
                    // one more hop: what data points at this reference site (registry entries are data)
                    if (getFunctionContaining(r.getFromAddress()) == null) {
                        for (Reference r2 : rm.getReferencesTo(r.getFromAddress())) {
                            out.printf("        <- %s in %s%n", rva(r2.getFromAddress()), fn(r2.getFromAddress()));
                        }
                    }
                }
                break;
            }
        }
        out.printf("(scanned %d strings)%n", scanned);

        out.println("== LCG multiplier 0x0BB38435 sites (first 40) and memory operands nearby");
        InstructionIterator ii = listing.getInstructions(true);
        int lcg = 0;
        Map<String, Integer> funcs = new TreeMap<>();
        Map<String, Integer> globals = new TreeMap<>();
        while (ii.hasNext() && !monitor.isCancelled()) {
            Instruction ins = ii.next();
            boolean hit = false;
            for (int i = 0; i < ins.getNumOperands() && !hit; i++) {
                for (Object o : ins.getOpObjects(i)) {
                    if (o instanceof Scalar && ((Scalar) o).getUnsignedValue() == 0x0BB38435L) hit = true;
                }
            }
            if (!hit) continue;
            lcg++;
            funcs.merge(fn(ins.getAddress()), 1, Integer::sum);
            // look back up to 8 instructions for a RIP-relative global load (the LCG state)
            Instruction p = ins;
            for (int k = 0; k < 8 && p != null; k++) {
                for (Reference r : p.getReferencesFrom()) {
                    if (r.getReferenceType().isData() && r.getToAddress().isMemoryAddress()) {
                        globals.merge(rva(r.getToAddress()), 1, Integer::sum);
                    }
                }
                p = p.getPrevious();
            }
            if (lcg <= 40) out.printf("LCG %s in %s: %s%n", rva(ins.getAddress()), fn(ins.getAddress()), ins);
        }
        out.printf("LCG sites total %d%n", lcg);
        out.println("-- functions containing LCG step (count)");
        funcs.entrySet().stream().sorted((a, b) -> b.getValue() - a.getValue()).limit(25)
            .forEach(e -> out.printf("   %4d %s%n", e.getValue(), e.getKey()));
        out.println("-- data globals referenced within 8 instructions before LCG step (count)");
        globals.entrySet().stream().sorted((a, b) -> b.getValue() - a.getValue()).limit(15)
            .forEach(e -> out.printf("   %4d %s%n", e.getValue(), e.getKey()));

        out.println("== Import call sites");
        String[] imports = {"SteamRemoteStorage", "SteamNetworking", "SteamMatchmaking", "SteamGameServer_Init",
            "SteamGameServer", "SHGetFolderPathA", "CreateFileA", "CreateFileW", "getaddrinfo"};
        SymbolTable st = currentProgram.getSymbolTable();
        for (String imp : imports) {
            for (Symbol sym : st.getExternalSymbols(imp)) {
                out.printf("IMPORT %s%n", imp);
                Set<String> seen = new LinkedHashSet<>();
                for (Reference r : rm.getReferencesTo(sym.getAddress())) {
                    // thunk/IAT pointer: follow references to the IAT slot too
                    seen.add(fn(r.getFromAddress()));
                    for (Reference r2 : rm.getReferencesTo(r.getFromAddress())) seen.add(fn(r2.getFromAddress()));
                }
                int c = 0;
                for (String s : seen) { if (c++ >= 20) { out.println("    ..."); break; } out.println("    " + s); }
            }
        }
        out.close();
        println("report written: " + args[0]);
    }
}
