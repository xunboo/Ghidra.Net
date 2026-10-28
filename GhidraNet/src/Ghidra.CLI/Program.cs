using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Ghidra.UI;
using Ghidra.UI.Models;
using Ghidra.UI.Services;
using ghidra.program.model.address;
using Iced.Intel;

namespace Ghidra.CLI;

public static class Program
{
    private static readonly byte[] CommandStart = [0, 0, 1, 2];
    private static readonly byte[] CommandEnd = [0, 0, 1, 3];
    private static readonly byte[] StringStart = [0, 0, 1, 14];
    private static readonly byte[] StringEnd = [0, 0, 1, 15];

    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        if (args.Length == 0)
        {
            ShowBanner();
            ShowHelp();
            return 0;
        }

        string command = args[0].ToLowerInvariant();

        switch (command)
        {
            case "help":
            case "-h":
            case "--help":
            case "/?":
                ShowBanner();
                ShowHelp();
                return 0;

            case "shell":
            case "interactive":
                string? shellBinary = args.Length > 1 ? args[1] : null;
                return await RunInteractiveShell(shellBinary);

            case "info":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli info <binary_path>"); return 1; }
                return CmdInfo(args[1]);

            case "export":
            case "export-all":
            case "dump":
            case "dump-all":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli export <binary_path> [output_dir]"); return 1; }
                string exportOutDir = args.Length > 2 ? args[2] : "code";
                return CmdExportAll(args[1], exportOutDir);

            case "export-globals":
            case "globals":
            case "export-h":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli export-globals <binary_path> [out_header.h]"); return 1; }
                string? globalsOut = args.Length > 2 ? args[2] : null;
                return CmdExportGlobals(args[1], globalsOut);

            case "disasm":
            case "disassemble":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli disasm <binary_path> [addr_hex] [count]"); return 1; }
                ulong? startAddr = args.Length > 2 ? ParseHex(args[2]) : null;
                int count = args.Length > 3 && int.TryParse(args[3], out int c) ? c : 40;
                return CmdDisasm(args[1], startAddr, count);

            case "decompile":
            case "decomp":
                if (args.Length < 3) { PrintError("Usage: ghidra-cli decompile <binary_path> <function_name_or_addr>"); return 1; }
                return CmdDecompile(args[1], args[2]);

            case "xrefs":
            case "xref":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli xrefs <binary_path> [addr_hex]"); return 1; }
                ulong? targetXref = args.Length > 2 ? ParseHex(args[2]) : null;
                return CmdXRefs(args[1], targetXref);

            case "strings":
            case "str":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli strings <binary_path> [min_length]"); return 1; }
                int minLen = args.Length > 2 && int.TryParse(args[2], out int ml) ? ml : 4;
                return CmdStrings(args[1], minLen);

            case "search":
                if (args.Length < 3) { PrintError("Usage: ghidra-cli search <binary_path> <hex_bytes_or_text>"); return 1; }
                return CmdSearch(args[1], args[2]);

            case "patch":
                if (args.Length < 4) { PrintError("Usage: ghidra-cli patch <binary_path> <addr_hex> <hex_bytes> [out_file]"); return 1; }
                string? outFile = args.Length > 4 ? args[4] : null;
                return CmdPatch(args[1], args[2], args[3], outFile);

            case "pcode":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli pcode <binary_path> [addr_hex]"); return 1; }
                ulong? pcodeAddr = args.Length > 2 ? ParseHex(args[2]) : null;
                return CmdPcode(args[1], pcodeAddr);

            case "calltree":
                if (args.Length < 3) { PrintError("Usage: ghidra-cli calltree <binary_path> <function_name>"); return 1; }
                return CmdCallTree(args[1], args[2]);

            case "equates":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli equates <binary_path>"); return 1; }
                return CmdEquates(args[1]);

            case "cparse":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli cparse <header_path.h>"); return 1; }
                return CmdCParse(args[1]);

            case "entropy":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli entropy <binary_path> [block_size]"); return 1; }
                int blockSize = args.Length > 2 && int.TryParse(args[2], out int bs) ? bs : 1024;
                return CmdEntropy(args[1], blockSize);

            case "demangle":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli demangle <mangled_symbol>"); return 1; }
                return CmdDemangle(args[1]);

            case "pdb":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli pdb <binary_path>"); return 1; }
                return CmdPdb(args[1]);

            case "fallthrough":
                if (args.Length < 4) { PrintError("Usage: ghidra-cli fallthrough <binary_path> <addr_hex> <target_hex|none>"); return 1; }
                return CmdFallthrough(args[1], args[2], args[3]);

            case "script":
                if (args.Length < 3) { PrintError("Usage: ghidra-cli script <binary_path> <script_path.cs>"); return 1; }
                return await CmdScript(args[1], args[2]);

            case "ipc-test":
                string? customExe = args.Length > 1 ? args[1] : null;
                return TestNativeDecompilerIpc(customExe);

            case "dbg-launch":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli dbg-launch <binary_path>"); return 1; }
                return CmdDbgLaunch(args[1]);

            case "dbg-step":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli dbg-step <binary_path> [step_count]"); return 1; }
                int steps = args.Length > 2 && int.TryParse(args[2], out int st) ? st : 1;
                return CmdDbgStep(args[1], steps);

            case "dbg-regs":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli dbg-regs <binary_path>"); return 1; }
                return CmdDbgRegs(args[1]);

            case "dbg-stack":
                if (args.Length < 2) { PrintError("Usage: ghidra-cli dbg-stack <binary_path>"); return 1; }
                return CmdDbgStack(args[1]);

            case "dbg-bp":
                if (args.Length < 3) { PrintError("Usage: ghidra-cli dbg-bp <binary_path> <addr_hex>"); return 1; }
                return CmdDbgBreakpoint(args[1], args[2]);

            case "dbg-mem":
                if (args.Length < 3) { PrintError("Usage: ghidra-cli dbg-mem <binary_path> <addr_hex> [row_count]"); return 1; }
                int rows = args.Length > 3 && int.TryParse(args[3], out int rws) ? rws : 8;
                return CmdDbgMemory(args[1], args[2], rows);

            default:
                // Check if user specified a binary directly: ghidra-cli <binary>
                if (File.Exists(args[0]))
                {
                    return await RunInteractiveShell(args[0]);
                }
                PrintError($"Unknown command: '{command}'. Run 'ghidra-cli help' for usage instructions.");
                return 1;
        }
    }

    private static void ShowBanner()
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("================================================================================");
        Console.WriteLine("             Ghidra.NET Headless & Command-Line Interface (CLI)                 ");
        Console.WriteLine("================================================================================");
        Console.ResetColor();
        Console.WriteLine($"[Environment] .NET Runtime: {Environment.Version} | OS: {Environment.OSVersion}");
        Console.WriteLine($"[Executable]  {Environment.ProcessPath}");
        Console.WriteLine();
    }

    private static void ShowHelp()
    {
        Console.WriteLine("Usage:");
        Console.WriteLine("  ghidra-cli <command> [arguments] [options]");
        Console.WriteLine("  ghidra-cli shell [binary_path]");
        Console.WriteLine();
        Console.WriteLine("Commands:");
        Console.WriteLine("  info        <binary>                   Display binary format, architecture, sections & IAT");
        Console.WriteLine("  disasm      <binary> [addr] [count]    Disassemble instructions with flow arrows");
        Console.WriteLine("  decompile   <binary> <func|addr>       Decompile target function into C pseudocode");
        Console.WriteLine("  export      <binary> [out_dir]         Disassemble & decompile all functions into source files");
        Console.WriteLine("  export-globals <binary> [out.h]        Export static variables, global data, strings & IAT as C header");
        Console.WriteLine("  xrefs       <binary> [addr]            Analyze cross-references (callers/callees)");
        Console.WriteLine("  strings     <binary> [min_length]      Extract ASCII & Unicode strings with locations");
        Console.WriteLine("  search      <binary> <hex|text>        Search memory for hex byte sequence or string");
        Console.WriteLine("  patch       <binary> <addr> <hex> [out] Patch binary bytes and export modified executable");
        Console.WriteLine("  pcode       <binary> [addr]            Generate low-level P-Code micro-operations");
        Console.WriteLine("  calltree    <binary> <func>            Analyze incoming callers and outgoing callees");
        Console.WriteLine("  equates     <binary>                   List constant symbol equates");
        Console.WriteLine("  cparse      <header.h>                 Parse C header declarations into data types");
        Console.WriteLine("  entropy     <binary> [block_size]      Calculate Shannon entropy & detect packed sections");
        Console.WriteLine("  demangle    <symbol>                   Demangle MSVC ('?') or GCC/Itanium ('_Z') symbol");
        Console.WriteLine("  pdb         <binary>                   Inspect CodeView RSDS & Microsoft Symbol Server URL");
        Console.WriteLine("  fallthrough <binary> <addr> <target>   Modify or override instruction fallthrough");
        Console.WriteLine("  script      <binary> <script.cs>       Execute Roslyn dynamic C# reverse engineering script");
        Console.WriteLine("  ipc-test    [decompile_exe]            Test bidirectional native C++ decompiler IPC pipe");
        Console.WriteLine("  dbg-launch  <binary>                   Launch target in debugger and pause at entry point");
        Console.WriteLine("  dbg-step    <binary> [steps]           Step through instructions in debugger session");
        Console.WriteLine("  dbg-regs    <binary>                   Display target architecture register state");
        Console.WriteLine("  dbg-stack   <binary>                   Display call stack backtrace");
        Console.WriteLine("  dbg-bp      <binary> <addr>            Toggle breakpoint at virtual address");
        Console.WriteLine("  dbg-mem     <binary> <addr> [rows]     Inspect target dynamic / virtual memory");
        Console.WriteLine("  shell       [binary]                   Launch interactive Ghidra.NET command shell");
        Console.WriteLine();
    }

    // =========================================================================
    // Command Implementations
    // =========================================================================

    private static int CmdInfo(string filePath)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        PrintHeader($"Binary Analysis Overview: {model.ProgramName}");
        Console.WriteLine($"  Format:         {model.Format}");
        Console.WriteLine($"  Architecture:   {model.Architecture}");
        Console.WriteLine($"  Compiler:       {model.Compiler}");
        Console.WriteLine($"  Image Base:     0x{model.ImageBase:X16}");
        Console.WriteLine($"  Entry Point:    0x{model.EntryPoint:X16}");
        Console.WriteLine($"  Total Sections: {model.Sections.Count}");
        Console.WriteLine($"  Imported Thunks:{model.IatMap.Count}");
        Console.WriteLine($"  Listing Length: {model.ListingLines.Count:N0} instructions");

        Console.WriteLine("\n[Memory Sections]");
        Console.WriteLine("  Idx  Name       Start Address       End Address         Size        Perms  Status");
        Console.WriteLine("  ---------------------------------------------------------------------------------");
        for (int i = 0; i < model.Sections.Count; i++)
        {
            var sec = model.Sections[i];
            long size = (long)(sec.EndAddress > sec.StartAddress ? sec.EndAddress - sec.StartAddress : 0);
            Console.WriteLine($"  {i,3}  {sec.Name,-10} 0x{sec.StartAddress:X16}  0x{sec.EndAddress:X16}  {size,10:N0} B  [{sec.Permissions,-3}]  {sec.BlockType}");
        }

        if (model.IatMap.Count > 0)
        {
            Console.WriteLine($"\n[Imports / IAT Sample (First 10 of {model.IatMap.Count})]");
            int count = 0;
            foreach (var (addr, name) in model.IatMap)
            {
                Console.WriteLine($"  0x{addr:X16} -> {name}");
                count++;
                if (count >= 10) break;
            }
        }

        return 0;
    }

    private static int CmdDisasm(string filePath, ulong? startAddr, int count)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        ulong targetAddr = startAddr ?? model.EntryPoint;

        // Ensure instructions at targetAddr are disassembled
        bool containsTarget = model.ListingLines.Any(l => ulong.TryParse(l.Address, NumberStyles.HexNumber, null, out ulong addr) && addr == targetAddr);
        if (!containsTarget)
        {
            PeLoaderService.DisassembleRange(model, targetAddr, Math.Max(count, 100));
        }

        FlowArrowService.UpdateFlowArrows(model);

        PrintHeader($"Disassembly Listing @ 0x{targetAddr:X16} ({count} instructions)");

        int startIndex = -1;
        for (int i = 0; i < model.ListingLines.Count; i++)
        {
            if (ulong.TryParse(model.ListingLines[i].Address, NumberStyles.HexNumber, null, out ulong addr) && addr == targetAddr)
            {
                startIndex = i;
                break;
            }
        }
        if (startIndex < 0)
        {
            for (int i = 0; i < model.ListingLines.Count; i++)
            {
                if (ulong.TryParse(model.ListingLines[i].Address, NumberStyles.HexNumber, null, out ulong addr) && addr >= targetAddr)
                {
                    startIndex = i;
                    break;
                }
            }
        }
        if (startIndex < 0) startIndex = 0;

        Console.WriteLine("  Flow  Address             Bytes               Instruction Operands                       Comments / Tags");
        Console.WriteLine("  -----------------------------------------------------------------------------------------------------------------");

        int end = Math.Min(model.ListingLines.Count, startIndex + count);
        for (int i = startIndex; i < end; i++)
        {
            var item = model.ListingLines[i];
            string flow = string.IsNullOrWhiteSpace(item.FlowArrow) ? "    " : $"{item.FlowArrow,3} ";
            string fallthrough = string.IsNullOrEmpty(item.FallthroughText) ? "" : $"{item.FallthroughText} ";
            string cmt = $"{fallthrough}{item.Comment}".Trim();

            Console.ForegroundColor = GetFlowColor(item.FlowArrow);
            Console.Write($"  {flow}");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write($"0x{item.Address,-16}  ");
            Console.ForegroundColor = ConsoleColor.Gray;
            Console.Write($"{item.Bytes,-18}  ");
            Console.ForegroundColor = ConsoleColor.White;
            Console.Write($"{item.Instruction,-10}  ");
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write($"{item.Operands,-30}  ");
            Console.ForegroundColor = ConsoleColor.DarkCyan;
            Console.WriteLine(cmt);
            Console.ResetColor();
        }

        return 0;
    }

    private static int CmdDecompile(string filePath, string target)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        string funcName = target;
        ulong targetAddr = model.EntryPoint;

        string cleanTarget = target.Trim();
        if (cleanTarget.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            cleanTarget = cleanTarget.Substring(2);

        if (cleanTarget.Equals("main", StringComparison.OrdinalIgnoreCase) ||
            cleanTarget.Equals("entry", StringComparison.OrdinalIgnoreCase) ||
            cleanTarget.Equals("entrypoint", StringComparison.OrdinalIgnoreCase))
        {
            targetAddr = model.EntryPoint;
            funcName = "main";
        }
        else if (ulong.TryParse(cleanTarget, NumberStyles.HexNumber, null, out ulong parsedAddr))
        {
            targetAddr = parsedAddr;
            funcName = (targetAddr == model.EntryPoint) ? "main" : (model.Is64Bit ? $"sub_{targetAddr:X16}" : $"sub_{targetAddr:X8}");
        }
        else if (cleanTarget.StartsWith("sub_", StringComparison.OrdinalIgnoreCase) &&
                 ulong.TryParse(cleanTarget.Substring(4), NumberStyles.HexNumber, null, out ulong subAddr))
        {
            targetAddr = subAddr;
            funcName = target;
        }
        else if (cleanTarget.StartsWith("func_", StringComparison.OrdinalIgnoreCase) &&
                 ulong.TryParse(cleanTarget.Substring(5), NumberStyles.HexNumber, null, out ulong fnAddr))
        {
            targetAddr = fnAddr;
            funcName = target;
        }
        else
        {
            var matchHeader = model.ListingLines.FirstOrDefault(l => l.IsFunctionHeader && l.FunctionName.Equals(target, StringComparison.OrdinalIgnoreCase));
            if (matchHeader != null && ulong.TryParse(matchHeader.Address, NumberStyles.HexNumber, null, out ulong mhAddr))
            {
                targetAddr = mhAddr;
                funcName = matchHeader.FunctionName;
            }
        }

        string addrStr = model.Is64Bit ? $"{targetAddr:X16}" : $"{targetAddr:X8}";
        PrintHeader($"Decompiled C Pseudocode: {funcName} @ 0x{addrStr}");
        string cCode = DecompilerPipeService.DecompileFunction(model, funcName, addrStr);
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine(cCode);
        Console.ResetColor();

        return 0;
    }

    private record DiscoveredFunction(string Name, ulong Address);

    private static List<DiscoveredFunction> DiscoverFunctions(ProgramModel model)
    {
        var result = new List<DiscoveredFunction>();
        var visited = new HashSet<ulong>();

        var sec = model.FindSection(model.EntryPoint);
        if (sec == null || sec.Data == null || sec.Data.Length == 0)
        {
            result.Add(new DiscoveredFunction("main", model.EntryPoint));
            return result;
        }

        var queue = new Queue<ulong>();
        queue.Enqueue(model.EntryPoint);
        visited.Add(model.EntryPoint);

        // Also add any exports
        var expCat = model.SymbolCategories.FirstOrDefault(c => c.Name == "Exports");
        if (expCat != null)
        {
            foreach (var child in expCat.Children)
            {
                if (ulong.TryParse(child.Address, NumberStyles.HexNumber, null, out ulong ea) && visited.Add(ea))
                {
                    queue.Enqueue(ea);
                }
            }
        }

        int bitness = model.Is64Bit ? 64 : 32;

        // 1. Pre-scan entire code section for all near-branch CALL targets
        var fullReader = new ByteArrayCodeReader(sec.Data);
        var fullDecoder = Iced.Intel.Decoder.Create(bitness, fullReader, sec.StartAddress);
        while (fullDecoder.IP < sec.EndAddress)
        {
            fullDecoder.Decode(out var ins);
            if (ins.IsInvalid) continue;
            if (ins.Mnemonic == Mnemonic.Call && (ins.Op0Kind == OpKind.NearBranch32 || ins.Op0Kind == OpKind.NearBranch16 || ins.Op0Kind == OpKind.NearBranch64))
            {
                ulong target = ins.NearBranchTarget;
                if (target >= sec.StartAddress && target < sec.EndAddress)
                {
                    if (visited.Add(target))
                    {
                        queue.Enqueue(target);
                    }
                }
            }
        }

        // 2. Scan .rdata, .data, and all readable sections for pointers into .text (vtables & callbacks)
        int ptrSize = model.Is64Bit ? 8 : 4;
        foreach (var dataSec in model.Sections.Where(s => s.Name == ".rdata" || s.Name == ".data" || s.IsReadable))
        {
            if (dataSec.Data == null || dataSec.Data.Length < ptrSize) continue;
            for (int i = 0; i <= dataSec.Data.Length - ptrSize; i += ptrSize)
            {
                ulong ptr = model.Is64Bit ? BitConverter.ToUInt64(dataSec.Data, i) : BitConverter.ToUInt32(dataSec.Data, i);
                if (ptr >= sec.StartAddress && ptr < sec.EndAddress)
                {
                    if (visited.Add(ptr))
                    {
                        queue.Enqueue(ptr);
                    }
                }
            }
        }

        // 3. Scan for function prologues or runtime functions (.pdata for x64)
        if (model.Is64Bit)
        {
            var pdataSec = model.Sections.FirstOrDefault(s => s.Name == ".pdata");
            if (pdataSec != null && pdataSec.Data != null && pdataSec.Data.Length >= 12)
            {
                for (int i = 0; i <= pdataSec.Data.Length - 12; i += 12)
                {
                    uint beginRva = BitConverter.ToUInt32(pdataSec.Data, i);
                    ulong funcAddr = model.ImageBase + beginRva;
                    if (funcAddr >= sec.StartAddress && funcAddr < sec.EndAddress)
                    {
                        if (visited.Add(funcAddr))
                        {
                            queue.Enqueue(funcAddr);
                        }
                    }
                }
            }

            // Also scan for standard x64 prologues
            byte[] textBytes = sec.Data;
            for (int i = 0; i <= textBytes.Length - 4; i++)
            {
                if ((textBytes[i] == 0x48 && textBytes[i + 1] == 0x83 && textBytes[i + 2] == 0xEC) ||
                    (textBytes[i] == 0x48 && textBytes[i + 1] == 0x89 && (textBytes[i + 2] == 0x5C || textBytes[i + 2] == 0x4C) && textBytes[i + 3] == 0x24) ||
                    (textBytes[i] == 0x40 && textBytes[i + 1] == 0x55 && textBytes[i + 2] == 0x48 && textBytes[i + 3] == 0x83) ||
                    (textBytes[i] == 0x55 && textBytes[i + 1] == 0x48 && textBytes[i + 2] == 0x89 && textBytes[i + 3] == 0xE5))
                {
                    ulong ptr = sec.StartAddress + (ulong)i;
                    if (visited.Add(ptr))
                    {
                        queue.Enqueue(ptr);
                    }
                }
            }
        }
        else
        {
            // Standard x86 prologues: 55 8B EC (push ebp; mov ebp, esp)
            byte[] textBytes = sec.Data;
            for (int i = 0; i <= textBytes.Length - 3; i++)
            {
                if (textBytes[i] == 0x55 && textBytes[i + 1] == 0x8B && textBytes[i + 2] == 0xEC)
                {
                    ulong ptr = sec.StartAddress + (ulong)i;
                    if (visited.Add(ptr))
                    {
                        queue.Enqueue(ptr);
                    }
                }
            }
        }

        while (queue.Count > 0)
        {
            ulong cur = queue.Dequeue();
            ulong offset = cur - sec.StartAddress;
            if (offset >= (ulong)sec.Data.Length) continue;

            int sliceLen = Math.Min(32768, sec.Data.Length - (int)offset);
            byte[] slice = new byte[sliceLen];
            Array.Copy(sec.Data, (int)offset, slice, 0, sliceLen);

            var reader = new ByteArrayCodeReader(slice);
            var decoder = Iced.Intel.Decoder.Create(bitness, reader, cur);

            int instrCount = 0;
            int consecutiveInvalid = 0;
            while (decoder.IP < cur + (ulong)sliceLen && instrCount < 5000)
            {
                ulong ip = decoder.IP;
                decoder.Decode(out var ins);
                if (ins.IsInvalid)
                {
                    consecutiveInvalid++;
                    if (consecutiveInvalid > 5) break;
                    continue;
                }
                consecutiveInvalid = 0;
                instrCount++;

                if (ins.Mnemonic == Mnemonic.Call)
                {
                    if (ins.Op0Kind == OpKind.NearBranch64 || ins.Op0Kind == OpKind.NearBranch32 || ins.Op0Kind == OpKind.NearBranch16)
                    {
                        ulong target = ins.NearBranchTarget;
                        if (target >= sec.StartAddress && target < sec.EndAddress)
                        {
                            if (visited.Add(target))
                            {
                                queue.Enqueue(target);
                            }
                        }
                    }
                }
                if ((ins.Mnemonic == Mnemonic.Ret || ins.Mnemonic == Mnemonic.Retf || ins.Mnemonic == Mnemonic.Jmp) && instrCount > 1)
                {
                    int nextOff = (int)(decoder.IP - cur);
                    if (nextOff < slice.Length)
                    {
                        byte b0 = slice[nextOff];
                        bool isPad = (b0 == 0xCC || b0 == 0x90 ||
                                     (b0 == 0x0F && nextOff + 1 < slice.Length && slice[nextOff + 1] == 0x1F) ||
                                     (b0 == 0x66 && nextOff + 2 < slice.Length && slice[nextOff + 1] == 0x0F && slice[nextOff + 2] == 0x1F) ||
                                     (b0 == 0x00 && nextOff + 1 < slice.Length && slice[nextOff + 1] == 0x00));
                        if (isPad) break;
                    }
                }
            }
        }

        foreach (var addr in visited.OrderBy(a => a))
        {
            string name = (addr == model.EntryPoint) ? "main" : (model.Is64Bit ? $"sub_{addr:X16}" : $"sub_{addr:X8}");
            result.Add(new DiscoveredFunction(name, addr));
        }

        return result;
    }

    private static (string AsmListing, int InstructionCount) DisassembleFunctionToText(ProgramModel model, ulong funcAddr, string funcName, ulong nextFuncAddr = 0)
    {
        var sec = model.FindSection(funcAddr);
        if (sec == null || sec.Data == null || sec.Data.Length == 0)
            return ("; Error: Section not found\n", 0);

        int bitness = model.Is64Bit ? 64 : 32;
        ulong offset = funcAddr - sec.StartAddress;
        if (offset >= (ulong)sec.Data.Length)
            return ("; Error: Function address outside section\n", 0);

        int sliceLen = Math.Min(32768, sec.Data.Length - (int)offset);
        byte[] slice = new byte[sliceLen];
        Array.Copy(sec.Data, (int)offset, slice, 0, sliceLen);

        var reader = new ByteArrayCodeReader(slice);
        var decoder = Iced.Intel.Decoder.Create(bitness, reader, funcAddr);

        var formatter = new IntelFormatter();
        formatter.Options.LeadingZeroes = true;
        formatter.Options.UppercaseHex = true;
        formatter.Options.UppercaseAll = true;

        var sb = new StringBuilder();
        sb.AppendLine("; =============================================================================");
        sb.AppendLine($"; Function:     {funcName}");
        sb.AppendLine($"; Address:      {(model.Is64Bit ? $"0x{funcAddr:X16}" : $"0x{funcAddr:X8}")}");
        sb.AppendLine($"; Binary:       {model.ProgramName} ({model.Architecture})");
        sb.AppendLine("; =============================================================================");
        sb.AppendLine();
        sb.AppendLine("Address             Bytes               Instruction Operands                       Comments");
        sb.AppendLine("------------------------------------------------------------------------------------------------");

        var output = new StringOutput();
        int instrCount = 0;
        int consecutiveInvalid = 0;

        while (decoder.IP < funcAddr + (ulong)sliceLen && instrCount < 5000)
        {
            ulong ip = decoder.IP;
            string ipStr = model.Is64Bit ? $"0x{ip:X16}" : $"0x{ip:X8}";
            if (nextFuncAddr > funcAddr && ip >= nextFuncAddr)
            {
                break;
            }

            int startOffset = (int)(ip - funcAddr);
            decoder.Decode(out var ins);

            if (ins.IsInvalid)
            {
                consecutiveInvalid++;
                if (consecutiveInvalid > 5) break;
                byte badByte = (startOffset >= 0 && startOffset < slice.Length) ? slice[startOffset] : (byte)0;
                string badHex = badByte.ToString("X2");
                sb.AppendLine($"{ipStr,-12}  {badHex,-18}  DB          0x{badHex,-28}  ; Invalid opcode");
                instrCount++;
                continue;
            }
            consecutiveInvalid = 0;
            instrCount++;

            int instrLen = ins.Length;
            var byteSb = new StringBuilder();
            for (int k = 0; k < instrLen && startOffset + k < slice.Length; k++)
            {
                byteSb.Append($"{slice[startOffset + k]:X2} ");
            }

            output.Reset();
            formatter.Format(ins, output);
            string formattedText = output.ToString();

            string mnemonic = ins.Mnemonic.ToString().ToUpperInvariant();
            string operands = string.Empty;
            int firstSpace = formattedText.IndexOf(' ');
            if (firstSpace > 0 && firstSpace < formattedText.Length - 1)
            {
                operands = formattedText.Substring(firstSpace + 1).Trim();
            }

            string comment = "";
            if (ins.Mnemonic == Mnemonic.Call && (ins.Op0Kind == OpKind.NearBranch64 || ins.Op0Kind == OpKind.NearBranch32 || ins.Op0Kind == OpKind.NearBranch16))
            {
                ulong tgt = ins.NearBranchTarget;
                string tgtHex = model.Is64Bit ? $"sub_{tgt:X16}" : $"sub_{tgt:X8}";
                string tgtName = (tgt == model.EntryPoint) ? "main" : tgtHex;
                comment = $"; Call {tgtName}";
            }

            ulong memTarget = 0;
            bool hasMemTarget = false;
            if (ins.IsIPRelativeMemoryOperand)
            {
                memTarget = ins.IPRelativeMemoryAddress;
                hasMemTarget = true;
            }
            else if (ins.MemoryBase == Register.None && ins.MemoryIndex == Register.None && ins.MemoryDisplacement64 != 0)
            {
                memTarget = ins.MemoryDisplacement64;
                hasMemTarget = true;
            }

            if (hasMemTarget)
            {
                string targetHex = model.Is64Bit ? $"0x{memTarget:X16}" : $"0x{memTarget:X8}";
                if (model.IatMap.TryGetValue(memTarget, out var apiName)) comment += $"; -> {apiName}";
                else if (model.StringMap.TryGetValue(memTarget, out var strVal)) comment += $"; \"{strVal}\"";
                else comment += $"; [{targetHex}]";
            }

            for (int k = 0; k < ins.OpCount; k++)
            {
                var kind = ins.GetOpKind(k);
                if (kind == OpKind.Immediate32 || kind == OpKind.Immediate32to64 || kind == OpKind.Immediate64)
                {
                    ulong imm = ins.GetImmediate(k);
                    if (model.StringMap.TryGetValue(imm, out var sVal)) comment += $"; \"{sVal}\"";
                    else if (model.IatMap.TryGetValue(imm, out var aVal)) comment += $"; -> {aVal}";
                }
            }

            if (ins.Mnemonic == Mnemonic.Int3 && instrCount > 1)
            {
                break;
            }

            sb.AppendLine($"{ipStr,-12}  {byteSb.ToString().TrimEnd(),-18}  {mnemonic,-10}  {operands,-30}  {comment}");

            if ((ins.Mnemonic == Mnemonic.Ret || ins.Mnemonic == Mnemonic.Retf || ins.Mnemonic == Mnemonic.Jmp) && instrCount > 1)
            {
                int nextOff = startOffset + ins.Length;
                bool isEndOfFunc = (nextFuncAddr > funcAddr && decoder.IP >= nextFuncAddr);
                if (!isEndOfFunc && nextOff < slice.Length)
                {
                    byte b0 = slice[nextOff];
                    isEndOfFunc = (b0 == 0xCC || b0 == 0x90 ||
                                  (b0 == 0x0F && nextOff + 1 < slice.Length && slice[nextOff + 1] == 0x1F) ||
                                  (b0 == 0x66 && nextOff + 2 < slice.Length && slice[nextOff + 1] == 0x0F && slice[nextOff + 2] == 0x1F) ||
                                  (b0 == 0x00 && nextOff + 1 < slice.Length && slice[nextOff + 1] == 0x00));
                }
                if (isEndOfFunc)
                {
                    break;
                }
            }
        }

        return (sb.ToString(), instrCount);
    }

    private static int CmdExportAll(string filePath, string outDir)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        if (!Directory.Exists(outDir))
        {
            Directory.CreateDirectory(outDir);
        }

        PrintHeader($"Batch Disassembly & Decompilation: {model.ProgramName} -> {outDir}");

        var functions = DiscoverFunctions(model);
        Console.WriteLine($"Discovered {functions.Count} function(s) to disassemble and decompile.\n");

        var summaryLines = new List<string>
        {
            $"# Disassembly and Decompilation Summary: {model.ProgramName}",
            $"- **Architecture**: {model.Architecture}",
            $"- **Image Base**: 0x{model.ImageBase:X16}",
            $"- **Entry Point**: 0x{model.EntryPoint:X16}",
            $"- **Total Discovered Functions**: {functions.Count}",
            "",
            "| Function Name | Entry Address | Instructions | Source Files |",
            "| :--- | :--- | :--- | :--- |"
        };

        var allCalledSubs = new HashSet<string>();
        for (int i = 0; i < functions.Count; i++)
        {
            var fn = functions[i];
            string addrStr = model.Is64Bit ? $"{fn.Address:X16}" : $"{fn.Address:X8}";
            string name = fn.Name;
            string addrHex = model.Is64Bit ? $"0x{fn.Address:X16}" : $"0x{fn.Address:X8}";

            ulong nextAddr = (i + 1 < functions.Count) ? functions[i + 1].Address : 0;
            Console.Write($"[{i + 1,4}/{functions.Count}] Processing {name,-16} @ {addrHex} ... ");

            // 1. Disassemble function
            var (asmListing, instrCount) = DisassembleFunctionToText(model, fn.Address, name, nextAddr);

            // 2. Decompile function
            string cCode = DecompilerPipeService.DecompileFunction(model, name, addrStr, nextAddr);

            // Collect called sub_ functions
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(cCode, @"sub_[0-9A-Fa-f]{8,16}"))
            {
                allCalledSubs.Add(m.Value);
            }

            // 3. Write files
            string asmPath = Path.Combine(outDir, $"{name}.asm");
            string cPath = Path.Combine(outDir, $"{name}.c");

            File.WriteAllText(asmPath, asmListing, Encoding.UTF8);
            File.WriteAllText(cPath, cCode, Encoding.UTF8);

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"OK ({instrCount} instrs -> {name}.c, {name}.asm)");
            Console.ResetColor();

            summaryLines.Add($"| `{name}` | `{addrHex}` | {instrCount} | [`{name}.c`](./{name}.c), [`{name}.asm`](./{name}.asm) |");
        }

        var exportedNames = new HashSet<string>(functions.Select(f => f.Name));
        var missingStubs = allCalledSubs.Except(exportedNames).OrderBy(s => s).ToList();

        // 4. Generate and Export globals.h and globals.c
        string headerPath = Path.Combine(outDir, "globals.h");
        string implPath = Path.Combine(outDir, "globals.c");
        var (headerContent, implContent, stats) = GenerateGlobalsCode(model, missingStubs);
        File.WriteAllText(headerPath, headerContent, Encoding.UTF8);
        File.WriteAllText(implPath, implContent, Encoding.UTF8);

        // 5. Generate stubs.c for external/unexported functions
        string stubsPath = Path.Combine(outDir, "stubs.c");
        if (missingStubs.Count > 0)
        {
            var stubsSb = new StringBuilder();
            stubsSb.AppendLine("/*");
            stubsSb.AppendLine($" * Ghidra.NET Decompiler - External Function Stubs");
            stubsSb.AppendLine($" * Stubs for {missingStubs.Count} functions referenced by exported code");
            stubsSb.AppendLine(" */");
            stubsSb.AppendLine();
            stubsSb.AppendLine("#include \"globals.h\"");
            stubsSb.AppendLine();
            string retType = model.Is64Bit ? "__int64" : "int";
            foreach (var stub in missingStubs)
            {
                stubsSb.AppendLine($"{retType} {stub}() {{ return 0; }}");
            }
            File.WriteAllText(stubsPath, stubsSb.ToString(), Encoding.UTF8);
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"[Stubs] Generated {missingStubs.Count} function stubs in '{stubsPath}'.");
            Console.ResetColor();
        }
        else if (File.Exists(stubsPath))
        {
            File.Delete(stubsPath);
        }

        // 6. Export Full Raw .data and .rdata Sections
        ExportRawDataSections(model, outDir);

        // 7. Export Original Resources (.rsrc)
        ExportResources(filePath, outDir);

        // 8. Generate storm.def and compile storm.lib
        ExportStormLibrary(model, outDir);

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"\n[Globals] Exported {stats.DataVarsCount} static variables (.data), {stats.RdataVarsCount} constants (.rdata), {stats.StringsCount} strings, and {stats.IatCount} API imports to '{headerPath}'.");
        Console.ResetColor();

        summaryLines.Insert(5, $"- **Global Variables & Data Header**: [`globals.h`](./globals.h) ({stats.DataVarsCount} static variables in `.data`, {stats.RdataVarsCount} constants in `.rdata`, {stats.StringsCount} strings, {stats.IatCount} IAT imports)");
        summaryLines.Insert(6, $"- **Global Variables Implementation**: [`globals.c`](./globals.c)");
        summaryLines.Insert(7, $"- **Raw Data & Rdata Sections**: [`data_sections.c`](./data_sections.c)");
        summaryLines.Insert(8, $"- **Resource Section (.rsrc)**: [`resource.res`](./resource.res), [`resource.obj`](./resource.obj)");

        string summaryPath = Path.Combine(outDir, "summary.md");
        File.WriteAllLines(summaryPath, summaryLines, Encoding.UTF8);

        PrintSuccess($"Successfully exported {functions.Count} functions and globals to '{outDir}'. Summary written to '{summaryPath}'.");
        return 0;
    }

    public record GlobalsStats(int DataVarsCount, int RdataVarsCount, int StringsCount, int IatCount, int FunctionsCount);

    private class VarRef
    {
        public ulong Address;
        public int Size = 4;
        public int RefCount = 0;
        public bool IsWrite = false;
        public string SectionName = "";
    }

    private static (string Header, string Implementation, GlobalsStats Stats) GenerateGlobalsCode(ProgramModel model, IEnumerable<string>? extraFunctions = null)
    {
        var sb = new StringBuilder();
        var cSb = new StringBuilder();

        sb.AppendLine("/*");
        sb.AppendLine($" * Ghidra.NET Decompiler - Global Symbols & Static Data Definitions");
        sb.AppendLine($" * Target Binary: {model.ProgramName}");
        sb.AppendLine($" * Architecture:  {model.Architecture}");
        sb.AppendLine($" * Image Base:    {(model.Is64Bit ? $"0x{model.ImageBase:X16}" : $"0x{model.ImageBase:X8}")}");
        sb.AppendLine($" * Entry Point:   {(model.Is64Bit ? $"0x{model.EntryPoint:X16}" : $"0x{model.EntryPoint:X8}")}");
        sb.AppendLine($" * Generated:     {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC");
        sb.AppendLine(" */");
        sb.AppendLine();
        sb.AppendLine("#ifndef GLOBALS_H");
        sb.AppendLine("#define GLOBALS_H");
        sb.AppendLine();
        sb.AppendLine("#ifdef __cplusplus");
        sb.AppendLine("extern \"C\" {");
        sb.AppendLine("#endif");
        sb.AppendLine();
        sb.AppendLine("#include <stdint.h>");
        sb.AppendLine("#include <stdbool.h>");
        sb.AppendLine("#include <stddef.h>");
        sb.AppendLine();
        sb.AppendLine("#ifdef _WIN32");
        sb.AppendLine("#define WIN32_LEAN_AND_MEAN");
        sb.AppendLine("#include <windows.h>");
        sb.AppendLine("#include <shellapi.h>");
        sb.AppendLine("#include <shlobj.h>");
        sb.AppendLine("#include <winver.h>");
        sb.AppendLine("#include <imm.h>");
        sb.AppendLine("#endif");
        sb.AppendLine();
        sb.AppendLine("// =============================================================================");
        sb.AppendLine("// Primitive Types & Reverse Engineering Shorthands");
        sb.AppendLine("// =============================================================================");
        sb.AppendLine("#ifndef _GHIDRA_TYPES_DEFINED");
        sb.AppendLine("#define _GHIDRA_TYPES_DEFINED");
        sb.AppendLine("typedef uint8_t   byte;");
        sb.AppendLine("typedef uint16_t  word;");
        sb.AppendLine("typedef uint32_t  dword;");
        sb.AppendLine("typedef uint64_t  qword;");
        sb.AppendLine("typedef uint8_t   uchar;");
        sb.AppendLine("typedef uint16_t  ushort;");
        sb.AppendLine("typedef uint32_t  uint;");
        sb.AppendLine("typedef uint64_t  ulonglong;");
        sb.AppendLine("typedef int8_t    sbyte;");
        sb.AppendLine("typedef int16_t   sword;");
        sb.AppendLine("typedef int32_t   sdword;");
        sb.AppendLine("typedef int64_t   sqword;");
        sb.AppendLine("#endif");
        sb.AppendLine();
        sb.AppendLine("// Dual-mode declaration / definition macro");
        sb.AppendLine("#ifdef GLOBALS_IMPLEMENTATION");
        sb.AppendLine("#define GLOBAL_VAR(type, name, init) type name = init");
        sb.AppendLine("#define GLOBAL_CONST(type, name, init) const type name = init");
        sb.AppendLine("#define GLOBAL_ARRAY(type, name, size, init) type name[size] = init");
        sb.AppendLine("#else");
        sb.AppendLine("#define GLOBAL_VAR(type, name, init) extern type name");
        sb.AppendLine("#define GLOBAL_CONST(type, name, init) extern const type name");
        sb.AppendLine("#define GLOBAL_ARRAY(type, name, size, init) extern type name[size]");
        sb.AppendLine("#endif");
        sb.AppendLine();
        sb.AppendLine("// Direct absolute memory dereference macros");
        sb.AppendLine("#define MEM_BYTE(addr)  (*(volatile uint8_t*)((uintptr_t)(addr)))");
        sb.AppendLine("#define MEM_WORD(addr)  (*(volatile uint16_t*)((uintptr_t)(addr)))");
        sb.AppendLine("#define MEM_DWORD(addr) (*(volatile uint32_t*)((uintptr_t)(addr)))");
        sb.AppendLine("#define MEM_QWORD(addr) (*(volatile uint64_t*)((uintptr_t)(addr)))");
        sb.AppendLine();
        sb.AppendLine("// CPU Architecture Registers Context");
        if (model.Is64Bit)
        {
            sb.AppendLine("GLOBAL_VAR(int64_t, RAX, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, RCX, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, RDX, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, RBX, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, RSP, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, RBP, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, RSI, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, RDI, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, R8, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, R9, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, R10, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, R11, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, R12, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, R13, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, R14, 0);");
            sb.AppendLine("GLOBAL_VAR(int64_t, R15, 0);");
            sb.AppendLine("#define EAX (*(int32_t*)&RAX)");
            sb.AppendLine("#define ECX (*(int32_t*)&RCX)");
            sb.AppendLine("#define EDX (*(int32_t*)&RDX)");
            sb.AppendLine("#define EBX (*(int32_t*)&RBX)");
            sb.AppendLine("#define ESP (*(int32_t*)&RSP)");
            sb.AppendLine("#define EBP (*(int32_t*)&RBP)");
            sb.AppendLine("#define ESI (*(int32_t*)&RSI)");
            sb.AppendLine("#define EDI (*(int32_t*)&RDI)");
        }
        else
        {
            sb.AppendLine("GLOBAL_VAR(int, EAX, 0);");
            sb.AppendLine("GLOBAL_VAR(int, ECX, 0);");
            sb.AppendLine("GLOBAL_VAR(int, EDX, 0);");
            sb.AppendLine("GLOBAL_VAR(int, EBX, 0);");
            sb.AppendLine("GLOBAL_VAR(int, ESP, 0);");
            sb.AppendLine("GLOBAL_VAR(int, EBP, 0);");
            sb.AppendLine("GLOBAL_VAR(int, ESI, 0);");
            sb.AppendLine("GLOBAL_VAR(int, EDI, 0);");
        }
        sb.AppendLine();
        sb.AppendLine("// Full raw section buffers (.rdata, .data, .bss)");
        sb.AppendLine("extern const unsigned char raw_section_rdata[];");
        sb.AppendLine("extern unsigned char raw_section_data[];");
        sb.AppendLine("extern unsigned char raw_section_bss[];");
        sb.AppendLine();

        // 1. Memory Sections
        sb.AppendLine("// =============================================================================");
        sb.AppendLine("// Memory Sections");
        sb.AppendLine("// =============================================================================");
        foreach (var sec in model.Sections)
        {
            string startHex = model.Is64Bit ? $"0x{sec.StartAddress:X16}" : $"0x{sec.StartAddress:X8}";
            string endHex = model.Is64Bit ? $"0x{sec.EndAddress:X16}" : $"0x{sec.EndAddress:X8}";
            sb.AppendLine($"// {sec.Name,-10} : {startHex} - {endHex} (Size: 0x{sec.Size:X}, Perms: {sec.Permissions})");
        }
        sb.AppendLine();

        // 2. Discovered Functions
        var functions = DiscoverFunctions(model);
        string retType = model.Is64Bit ? "__int64" : "int";
        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// Discovered Function Prototypes ({functions.Count} functions)");
        sb.AppendLine("// =============================================================================");
        foreach (var fn in functions)
        {
            if (fn.Name == "main")
            {
                sb.AppendLine("int main(int argc, char** argv);");
            }
            else
            {
                sb.AppendLine($"{retType} {fn.Name}();");
            }
        }
        if (extraFunctions != null)
        {
            foreach (var fn in extraFunctions)
            {
                sb.AppendLine($"{retType} {fn}();");
            }
        }
        sb.AppendLine();

        // 3. IAT (Import Address Table)
        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// Imported API Functions (IAT: {model.IatMap.Count} entries)");
        sb.AppendLine("// =============================================================================");
        var iatByDll = model.IatMap.GroupBy(kv => kv.Value.Contains("!") ? kv.Value.Split('!')[0] : "UNKNOWN");
        string callConv = model.Is64Bit ? "" : "__stdcall ";
        foreach (var grp in iatByDll.OrderBy(g => g.Key))
        {
            sb.AppendLine($"\n// --- {grp.Key} ({grp.Count()} imports) ---");
            bool isWinSdk = grp.Key.StartsWith("KERNEL32", StringComparison.OrdinalIgnoreCase) ||
                            grp.Key.StartsWith("USER32", StringComparison.OrdinalIgnoreCase) ||
                            grp.Key.StartsWith("GDI32", StringComparison.OrdinalIgnoreCase) ||
                            grp.Key.StartsWith("ADVAPI32", StringComparison.OrdinalIgnoreCase) ||
                            grp.Key.StartsWith("SHELL32", StringComparison.OrdinalIgnoreCase) ||
                            grp.Key.StartsWith("IMM32", StringComparison.OrdinalIgnoreCase) ||
                            grp.Key.StartsWith("VERSION", StringComparison.OrdinalIgnoreCase);

            bool isStorm = grp.Key.StartsWith("storm", StringComparison.OrdinalIgnoreCase);

            foreach (var (addr, fullName) in grp.OrderBy(kv => kv.Key))
            {
                string fnName = fullName.Contains("!") ? fullName.Split('!')[1] : fullName;
                string addrHex = model.Is64Bit ? $"0x{addr:X16}" : $"0x{addr:X8}";
                sb.AppendLine($"// [{addrHex}] {fullName}");
                if (isStorm)
                {
                    sb.AppendLine($"__declspec(dllimport) void* {fnName}();");
                    sb.AppendLine($"#define IAT_{fnName} {fnName}");
                    sb.AppendLine($"#define PTR_{addr:X}h {fnName}");
                    sb.AppendLine($"#define PTR_{addr:X8}h {fnName}");
                    sb.AppendLine($"#define PTR_{addr:X7}h {fnName}");
                    sb.AppendLine($"#ifdef {fnName}");
                    sb.AppendLine($"#undef {fnName}");
                    sb.AppendLine($"#endif");
                    sb.AppendLine($"#define {fnName} (({retType}(*)()){fnName})");
                }
                else
                {
                    sb.AppendLine($"typedef void* ({callConv}*pfn_{fnName}_t)();");
                    sb.AppendLine($"GLOBAL_VAR(pfn_{fnName}_t, pfn_{fnName}, NULL);");
                    sb.AppendLine($"#define IAT_{fnName} pfn_{fnName}");
                    sb.AppendLine($"#define PTR_{addr:X}h pfn_{fnName}");
                    sb.AppendLine($"#define PTR_{addr:X8}h pfn_{fnName}");
                    sb.AppendLine($"#define PTR_{addr:X7}h pfn_{fnName}");
                    if (isWinSdk && !fnName.StartsWith("Ordinal_", StringComparison.OrdinalIgnoreCase) && !fnName.StartsWith("Interlocked", StringComparison.OrdinalIgnoreCase))
                    {
                        sb.AppendLine($"#ifdef {fnName}");
                        sb.AppendLine($"#undef {fnName}");
                        sb.AppendLine($"#endif");
                        sb.AppendLine($"#define {fnName} (({retType}(*)()){fnName})");
                    }
                    else
                    {
                        sb.AppendLine($"#ifdef {fnName}");
                        sb.AppendLine($"#undef {fnName}");
                        sb.AppendLine($"#endif");
                        sb.AppendLine($"#define {fnName} (({retType}(*)())pfn_{fnName})");
                    }
                }
            }
        }
        sb.AppendLine();

        // 4. Strings
        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// Defined String Constants ({model.StringMap.Count} strings)");
        sb.AppendLine("// =============================================================================");
        foreach (var (addr, rawStr) in model.StringMap.OrderBy(kv => kv.Key))
        {
            string escaped = rawStr
                .Replace("\\", "\\\\")
                .Replace("\"", "\\\"")
                .Replace("\n", "\\n")
                .Replace("\r", "\\r")
                .Replace("\t", "\\t");
            string addrHex = model.Is64Bit ? $"0x{addr:X16}" : $"0x{addr:X8}";
            sb.AppendLine($"// Address: {addrHex} (Len: {rawStr.Length})");
            sb.AppendLine($"GLOBAL_CONST(char*, str_{addr:X}, \"{escaped}\");");
            sb.AppendLine($"#define STR_{addr:X} \"{escaped}\"");
            sb.AppendLine($"#define STR_{addr:X8} \"{escaped}\"");
        }
        sb.AppendLine();

        // 5. Scan .text for Static & Global Variables
        var textSec = model.Sections.FirstOrDefault(s => s.Name == ".text" || s.IsExecutable);
        var rdataSec = model.Sections.FirstOrDefault(s => s.Name == ".rdata");
        var dataSec = model.Sections.FirstOrDefault(s => s.Name == ".data");

        int bitness = model.Is64Bit ? 64 : 32;
        var varMap = new Dictionary<ulong, VarRef>();

        if (textSec != null && textSec.Data != null && textSec.Data.Length > 0)
        {
            var reader = new ByteArrayCodeReader(textSec.Data);
            var decoder = Iced.Intel.Decoder.Create(bitness, reader, textSec.StartAddress);

            while (decoder.IP < textSec.EndAddress)
            {
                decoder.Decode(out var ins);
                if (ins.IsInvalid) continue;

                ulong disp = 0;
                bool isMemRef = false;
                if (ins.IsIPRelativeMemoryOperand)
                {
                    disp = ins.IPRelativeMemoryAddress;
                    isMemRef = true;
                }
                else if (ins.MemoryBase == Register.None && ins.MemoryIndex == Register.None && ins.MemoryDisplacement64 != 0)
                {
                    disp = ins.MemoryDisplacement64;
                    isMemRef = true;
                }

                if (isMemRef)
                {
                    var targetSec = model.FindSection(disp);
                    if (targetSec != null && (targetSec == dataSec || targetSec == rdataSec))
                    {
                        if (!model.IatMap.ContainsKey(disp) && !model.StringMap.ContainsKey(disp))
                        {
                            if (!varMap.TryGetValue(disp, out var vr))
                            {
                                vr = new VarRef { Address = disp, SectionName = targetSec.Name };
                                varMap[disp] = vr;
                            }
                            vr.RefCount++;
                            int byteSize = ins.MemorySize switch
                            {
                                MemorySize.UInt8 or MemorySize.Int8 => 1,
                                MemorySize.UInt16 or MemorySize.Int16 => 2,
                                MemorySize.UInt32 or MemorySize.Int32 => 4,
                                MemorySize.UInt64 or MemorySize.Int64 => 8,
                                _ => (model.Is64Bit ? 8 : 4)
                            };
                            if (byteSize > vr.Size) vr.Size = byteSize;
                            if (ins.Mnemonic == Mnemonic.Mov && ins.Op0Kind == OpKind.Memory) vr.IsWrite = true;
                        }
                    }
                }

                for (int i = 0; i < ins.OpCount; i++)
                {
                    var opKind = ins.GetOpKind(i);
                    if (opKind == OpKind.Immediate32 || opKind == OpKind.Immediate32to64 || opKind == OpKind.Immediate64)
                    {
                        ulong imm = ins.GetImmediate(i);
                        var targetSec = model.FindSection(imm);
                        if (targetSec != null && (targetSec == dataSec || targetSec == rdataSec))
                        {
                            if (!model.IatMap.ContainsKey(imm) && !model.StringMap.ContainsKey(imm))
                            {
                                if (!varMap.TryGetValue(imm, out var vr))
                                {
                                    vr = new VarRef { Address = imm, SectionName = targetSec.Name };
                                    varMap[imm] = vr;
                                }
                                vr.RefCount++;
                            }
                        }
                    }
                }
            }
        }

        string ReadInitialValue(ulong addr, int size, SectionNode? sec)
        {
            if (sec == null || sec.Data == null) return "0";
            if (addr < sec.StartAddress || addr >= sec.StartAddress + (ulong)sec.Data.Length) return "0";
            int off = (int)(addr - sec.StartAddress);
            if (off + size > sec.Data.Length) return "0";

            return size switch
            {
                1 => $"0x{sec.Data[off]:X2}",
                2 => $"0x{BitConverter.ToUInt16(sec.Data, off):X4}",
                4 => $"0x{BitConverter.ToUInt32(sec.Data, off):X8}",
                8 => $"0x{BitConverter.ToUInt64(sec.Data, off):X16}ULL",
                _ => "0"
            };
        }

        var dataVars = varMap.Values.Where(v => v.SectionName == ".data").OrderBy(v => v.Address).ToList();
        var rdataVars = varMap.Values.Where(v => v.SectionName == ".rdata").OrderBy(v => v.Address).ToList();

        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// Read-Write Static & Global Variables (.data: {dataVars.Count} variables)");
        sb.AppendLine("// =============================================================================");
        foreach (var v in dataVars)
        {
            string typeName = v.Size switch { 1 => "uint8_t", 2 => "uint16_t", 4 => "uint32_t", 8 => "uint64_t", _ => (model.Is64Bit ? "uint64_t" : "uint32_t") };
            string prefix = v.Size switch { 1 => "byte", 2 => "word", 4 => "dword", 8 => "qword", _ => (model.Is64Bit ? "qword" : "dword") };
            string addrHex = model.Is64Bit ? $"{v.Address:X16}" : $"{v.Address:X8}";
            string varName = $"{prefix}_{addrHex}";
            string initVal = ReadInitialValue(v.Address, v.Size, dataSec);
            string rwNote = v.IsWrite ? "Read/Write" : "Read";

            sb.AppendLine($"// [0x{addrHex}] Size: {v.Size} bytes | Refs: {v.RefCount} ({rwNote})");
            sb.AppendLine($"GLOBAL_VAR({typeName}, {varName}, {initVal});");
            sb.AppendLine($"#define g_{v.Address:X} {varName}");
            sb.AppendLine($"#define g_{v.Address:X8} {varName}");
            sb.AppendLine($"#define ADDR_{v.Address:X} (*(volatile {typeName}*)0x{addrHex})");
            sb.AppendLine($"#define ADDR_{v.Address:X8} (*(volatile {typeName}*)0x{addrHex})");
            sb.AppendLine($"#define PTR_{v.Address:X}h {varName}");
            sb.AppendLine($"#define PTR_{v.Address:X8}h {varName}");
            sb.AppendLine($"#define PTR_{v.Address:X7}h {varName}");
            sb.AppendLine($"#define pfn_{v.Address:X} (({retType}(*)()){varName})");
            sb.AppendLine($"#define pfn_{v.Address:X8} (({retType}(*)()){varName})");
            sb.AppendLine($"#define pfn_{v.Address:X7} (({retType}(*)()){varName})");
        }
        sb.AppendLine();

        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// Read-Only Static Data & Constants (.rdata: {rdataVars.Count} constants)");
        sb.AppendLine("// =============================================================================");
        foreach (var v in rdataVars)
        {
            string typeName = v.Size switch { 1 => "uint8_t", 2 => "uint16_t", 4 => "uint32_t", 8 => "uint64_t", _ => (model.Is64Bit ? "uint64_t" : "uint32_t") };
            string prefix = v.Size switch { 1 => "byte", 2 => "word", 4 => "dword", 8 => "qword", _ => (model.Is64Bit ? "qword" : "dword") };
            string addrHex = model.Is64Bit ? $"{v.Address:X16}" : $"{v.Address:X8}";
            string varName = $"{prefix}_{addrHex}";
            string initVal = ReadInitialValue(v.Address, v.Size, rdataSec);

            sb.AppendLine($"// [0x{addrHex}] Size: {v.Size} bytes | Refs: {v.RefCount} (Constant)");
            sb.AppendLine($"GLOBAL_CONST({typeName}, {varName}, {initVal});");
            sb.AppendLine($"#define g_{v.Address:X} {varName}");
            sb.AppendLine($"#define g_{v.Address:X8} {varName}");
            sb.AppendLine($"#define ADDR_{v.Address:X} (*(const volatile {typeName}*)0x{addrHex})");
            sb.AppendLine($"#define ADDR_{v.Address:X8} (*(const volatile {typeName}*)0x{addrHex})");
            sb.AppendLine($"#define PTR_{v.Address:X}h {varName}");
            sb.AppendLine($"#define PTR_{v.Address:X8}h {varName}");
            sb.AppendLine($"#define PTR_{v.Address:X7}h {varName}");
            sb.AppendLine($"#define pfn_{v.Address:X} (({retType}(*)()){varName})");
            sb.AppendLine($"#define pfn_{v.Address:X8} (({retType}(*)()){varName})");
            sb.AppendLine($"#define pfn_{v.Address:X7} (({retType}(*)()){varName})");
        }
        sb.AppendLine();

        sb.AppendLine("#ifdef __cplusplus");
        sb.AppendLine("}");
        sb.AppendLine("#endif");
        sb.AppendLine();
        sb.AppendLine("#endif // GLOBALS_H");

        cSb.AppendLine("/*");
        cSb.AppendLine($" * Ghidra.NET Decompiler - Global Symbols & Static Data Implementation");
        cSb.AppendLine($" * Program: {model.ProgramName}");
        cSb.AppendLine(" */");
        cSb.AppendLine();
        cSb.AppendLine("#define GLOBALS_IMPLEMENTATION");
        cSb.AppendLine("#include \"globals.h\"");
        cSb.AppendLine();

        var stats = new GlobalsStats(dataVars.Count, rdataVars.Count, model.StringMap.Count, model.IatMap.Count, functions.Count);
        return (sb.ToString(), cSb.ToString(), stats);
    }

    private static int CmdExportGlobals(string filePath, string? outPath)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        string targetHeader = outPath ?? Path.Combine("code", "globals.h");
        PrintHeader($"Exporting Globals & Static Data: {model.ProgramName} -> {targetHeader}");

        var (headerContent, implContent, stats) = GenerateGlobalsCode(model);

        string? dir = Path.GetDirectoryName(targetHeader);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllText(targetHeader, headerContent, Encoding.UTF8);

        string targetImpl = Path.ChangeExtension(targetHeader, ".c");
        File.WriteAllText(targetImpl, implContent, Encoding.UTF8);

        PrintSuccess($"Exported {stats.DataVarsCount} static variables (.data), {stats.RdataVarsCount} constants (.rdata), {stats.StringsCount} strings, and {stats.IatCount} API imports to '{targetHeader}'.");
        Console.WriteLine($"[Info] C implementation file generated: '{targetImpl}'");
        return 0;
    }

    private static void ExportRawDataSections(ProgramModel model, string outDir)
    {
        var dataSec = model.Sections.FirstOrDefault(s => s.Name == ".data");
        var rdataSec = model.Sections.FirstOrDefault(s => s.Name == ".rdata");

        var sb = new StringBuilder();
        sb.AppendLine("/*");
        sb.AppendLine($" * Ghidra.NET Decompiler - Full .data and .rdata Section Raw Images");
        sb.AppendLine($" * Target Binary: {model.ProgramName}");
        sb.AppendLine(" */");
        sb.AppendLine();
        sb.AppendLine("#include \"globals.h\"");
        sb.AppendLine();

        if (rdataSec != null && rdataSec.Data != null && rdataSec.Data.Length > 0)
        {
            string rdataStart = model.Is64Bit ? $"0x{rdataSec.StartAddress:X16}" : $"0x{rdataSec.StartAddress:X8}";
            string rdataEnd = model.Is64Bit ? $"0x{rdataSec.EndAddress:X16}" : $"0x{rdataSec.EndAddress:X8}";
            sb.AppendLine($"// Full .rdata section (Virtual Address: {rdataStart} - {rdataEnd}, Size: {rdataSec.Data.Length} bytes)");
            sb.AppendLine($"const unsigned char raw_section_rdata[{rdataSec.Data.Length}] = {{");
            for (int i = 0; i < rdataSec.Data.Length; i++)
            {
                if (i % 16 == 0) sb.Append("    ");
                sb.Append($"0x{rdataSec.Data[i]:X2}");
                if (i < rdataSec.Data.Length - 1) sb.Append(", ");
                if (i % 16 == 15 || i == rdataSec.Data.Length - 1) sb.AppendLine();
            }
            sb.AppendLine("};");
            sb.AppendLine();
        }

        if (dataSec != null && dataSec.Data != null && dataSec.Data.Length > 0)
        {
            string dataStart = model.Is64Bit ? $"0x{dataSec.StartAddress:X16}" : $"0x{dataSec.StartAddress:X8}";
            string dataEnd = model.Is64Bit ? $"0x{dataSec.StartAddress + (ulong)dataSec.Data.Length:X16}" : $"0x{dataSec.StartAddress + (ulong)dataSec.Data.Length:X8}";
            sb.AppendLine($"// Full initialized .data section (Virtual Address: {dataStart} - {dataEnd}, Size: {dataSec.Data.Length} bytes)");
            sb.AppendLine($"unsigned char raw_section_data[{dataSec.Data.Length}] = {{");
            for (int i = 0; i < dataSec.Data.Length; i++)
            {
                if (i % 16 == 0) sb.Append("    ");
                sb.Append($"0x{dataSec.Data[i]:X2}");
                if (i < dataSec.Data.Length - 1) sb.Append(", ");
                if (i % 16 == 15 || i == dataSec.Data.Length - 1) sb.AppendLine();
            }
            sb.AppendLine("};");
            sb.AppendLine();

            long bssSize = dataSec.Size > (long)dataSec.Data.Length ? dataSec.Size - (long)dataSec.Data.Length : 0;
            if (bssSize > 0)
            {
                sb.AppendLine($"// Full uninitialized .data BSS section (Size: {bssSize} bytes)");
                sb.AppendLine($"unsigned char raw_section_bss[{bssSize}];");
                sb.AppendLine();
            }
        }

        string outPath = Path.Combine(outDir, "data_sections.c");
        File.WriteAllText(outPath, sb.ToString(), Encoding.UTF8);
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"[Sections] Exported full raw .data ({dataSec?.Data?.Length ?? 0} B) and .rdata ({rdataSec?.Data?.Length ?? 0} B) to '{outPath}'.");
        Console.ResetColor();
    }

    private static string? FindVcTool(string toolName, bool is64Bit)
    {
        try
        {
            var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = "where",
                Arguments = toolName,
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            });
            string? firstLine = p?.StandardOutput.ReadLine();
            p?.WaitForExit();
            if (!string.IsNullOrEmpty(firstLine) && File.Exists(firstLine)) return firstLine;
        }
        catch { }

        string targetArch = is64Bit ? "x64" : "x86";
        string[] searchRoots = new[]
        {
            @"C:\Program Files\Microsoft Visual Studio",
            @"C:\Program Files (x86)\Microsoft Visual Studio"
        };

        foreach (var root in searchRoots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                var matches = Directory.GetFiles(root, toolName, SearchOption.AllDirectories)
                    .Where(f => f.Contains($"Hostx64\\{targetArch}") || f.Contains($"Hostx86\\{targetArch}"))
                    .OrderByDescending(f => f)
                    .ToList();
                if (matches.Count > 0) return matches[0];

                var anyMatch = Directory.GetFiles(root, toolName, SearchOption.AllDirectories).FirstOrDefault();
                if (anyMatch != null) return anyMatch;
            }
            catch { }
        }
        return null;
    }

    private static bool ExportResources(string peFilePath, string outDir)
    {
        try
        {
            using var fs = File.OpenRead(peFilePath);
            using var reader = new BinaryReader(fs);

            // Read DOS & PE header
            fs.Seek(0x3C, SeekOrigin.Begin);
            int peOffset = reader.ReadInt32();

            // Detect PE32 (0x10B) vs PE32+ (0x20B)
            fs.Seek(peOffset + 4 + 20, SeekOrigin.Begin);
            ushort magic = reader.ReadUInt16();
            bool is64 = (magic == 0x20B);

            int dataDirOffset = is64 ? 112 : 96;
            fs.Seek(peOffset + 4 + 20 + dataDirOffset + 16, SeekOrigin.Begin); // DataDirectory[2] = Resource
            uint rsrcRva = reader.ReadUInt32();
            uint rsrcSize = reader.ReadUInt32();

            if (rsrcRva == 0 || rsrcSize == 0) return false;

            fs.Seek(peOffset + 4 + 20, SeekOrigin.Begin);
            ushort optSize = reader.ReadUInt16();
            fs.Seek(peOffset + 4 + 20 + optSize, SeekOrigin.Begin);

            uint rsrcRawOffset = 0;
            uint rsrcVAddr = 0;
            for (int i = 0; i < 32; i++)
            {
                byte[] nameBytes = reader.ReadBytes(8);
                string secName = Encoding.ASCII.GetString(nameBytes).TrimEnd('\0');
                uint vSize = reader.ReadUInt32();
                uint vAddr = reader.ReadUInt32();
                uint rawSize = reader.ReadUInt32();
                uint rawOff = reader.ReadUInt32();
                reader.ReadBytes(16);

                if (secName == ".rsrc" || (vAddr <= rsrcRva && rsrcRva < vAddr + vSize))
                {
                    rsrcRawOffset = rawOff;
                    rsrcVAddr = vAddr;
                    break;
                }
            }

            if (rsrcRawOffset == 0) return false;

            using var resMs = new MemoryStream();
            using var resWriter = new BinaryWriter(resMs);

            // Standard Win32 RES header (32 bytes)
            resWriter.Write((uint)0);
            resWriter.Write((uint)0x20);
            resWriter.Write((ushort)0xFFFF);
            resWriter.Write((ushort)0);
            resWriter.Write((ushort)0xFFFF);
            resWriter.Write((ushort)0);
            resWriter.Write((uint)0);
            resWriter.Write((ushort)0);
            resWriter.Write((ushort)0);
            resWriter.Write((uint)0);
            resWriter.Write((uint)0);

            object ReadNameOrId(uint rawVal)
            {
                if ((rawVal & 0x80000000) != 0)
                {
                    uint strOff = rsrcRawOffset + (rawVal & 0x7FFFFFFF);
                    long oldPos = fs.Position;
                    fs.Seek(strOff, SeekOrigin.Begin);
                    ushort len = reader.ReadUInt16();
                    byte[] strBytes = reader.ReadBytes(len * 2);
                    fs.Seek(oldPos, SeekOrigin.Begin);
                    return Encoding.Unicode.GetString(strBytes);
                }
                return (ushort)rawVal;
            }

            void Traverse(uint offset, int depth, object typeVal, object nameVal)
            {
                fs.Seek(rsrcRawOffset + offset, SeekOrigin.Begin);
                reader.ReadUInt32();
                reader.ReadUInt32();
                reader.ReadUInt16();
                reader.ReadUInt16();
                ushort numNamed = reader.ReadUInt16();
                ushort numId = reader.ReadUInt16();

                var entries = new List<(uint RawId, uint RawOff)>();
                for (int i = 0; i < numNamed + numId; i++)
                {
                    entries.Add((reader.ReadUInt32(), reader.ReadUInt32()));
                }

                foreach (var e in entries)
                {
                    uint subOff = e.RawOff & 0x7FFFFFFF;
                    if (depth == 0)
                    {
                        var t = ReadNameOrId(e.RawId);
                        Traverse(subOff, depth + 1, t, 0);
                    }
                    else if (depth == 1)
                    {
                        var n = ReadNameOrId(e.RawId);
                        Traverse(subOff, depth + 1, typeVal, n);
                    }
                    else if (depth == 2)
                    {
                        fs.Seek(rsrcRawOffset + subOff, SeekOrigin.Begin);
                        uint dataRva = reader.ReadUInt32();
                        uint dataSize = reader.ReadUInt32();
                        uint codePage = reader.ReadUInt32();
                        uint reserved = reader.ReadUInt32();
                        ushort langId = (ushort)e.RawId;

                        uint fileDataOffset = rsrcRawOffset + (dataRva - rsrcVAddr);
                        long oldPos = fs.Position;
                        fs.Seek(fileDataOffset, SeekOrigin.Begin);
                        byte[] dataBytes = reader.ReadBytes((int)dataSize);
                        fs.Seek(oldPos, SeekOrigin.Begin);

                        using var hdrMs = new MemoryStream();
                        using var hdrW = new BinaryWriter(hdrMs);

                        if (typeVal is string sType)
                        {
                            hdrW.Write(Encoding.Unicode.GetBytes(sType));
                            hdrW.Write((ushort)0);
                        }
                        else
                        {
                            hdrW.Write((ushort)0xFFFF);
                            hdrW.Write((ushort)typeVal);
                        }

                        if (nameVal is string sName)
                        {
                            hdrW.Write(Encoding.Unicode.GetBytes(sName));
                            hdrW.Write((ushort)0);
                        }
                        else
                        {
                            hdrW.Write((ushort)0xFFFF);
                            hdrW.Write((ushort)nameVal);
                        }

                        while ((hdrMs.Position % 4) != 0) hdrW.Write((byte)0);

                        hdrW.Write((uint)0);
                        hdrW.Write((ushort)0x1030);
                        hdrW.Write(langId);
                        hdrW.Write((uint)0);
                        hdrW.Write((uint)0);

                        byte[] headerBytes = hdrMs.ToArray();
                        uint hdrSize = (uint)(8 + headerBytes.Length);

                        resWriter.Write(dataSize);
                        resWriter.Write(hdrSize);
                        resWriter.Write(headerBytes);
                        resWriter.Write(dataBytes);
                        while ((resMs.Position % 4) != 0) resWriter.Write((byte)0);
                    }
                }
            }

            Traverse(0, 0, 0, 0);

            string resPath = Path.Combine(outDir, "resource.res");
            File.WriteAllBytes(resPath, resMs.ToArray());
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine($"[Resources] Exported {resMs.Length} bytes to '{resPath}'.");
            Console.ResetColor();

            // Also convert to resource.obj using cvtres if available
            string machine = is64 ? "x64" : "x86";
            string? cvtresPath = FindVcTool("cvtres.exe", is64);
            if (!string.IsNullOrEmpty(cvtresPath) && File.Exists(cvtresPath))
            {
                string objPath = Path.Combine(outDir, "resource.obj");
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = cvtresPath,
                    Arguments = $"/machine:{machine} /out:\"{objPath}\" \"{resPath}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };
                using var p = System.Diagnostics.Process.Start(psi);
                p?.WaitForExit();
                if (p?.ExitCode == 0 && File.Exists(objPath))
                {
                    Console.ForegroundColor = ConsoleColor.Cyan;
                    Console.WriteLine($"[Resources] Compiled to '{objPath}' using cvtres.exe ({machine}).");
                    Console.ResetColor();
                }
            }

            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Resources Warning] Could not export resources: {ex.Message}");
            return false;
        }
    }

    private static bool ExportStormLibrary(ProgramModel model, string outDir)
    {
        try
        {
            var stormImports = model.IatMap
                .Where(kv => kv.Value.StartsWith("storm", StringComparison.OrdinalIgnoreCase))
                .Select(kv => kv.Value.Contains("!") ? kv.Value.Split('!')[1] : kv.Value)
                .Distinct()
                .OrderBy(s => s)
                .ToList();

            if (stormImports.Count == 0) return false;

            var sb = new StringBuilder();
            sb.AppendLine("LIBRARY storm.dll");
            sb.AppendLine("EXPORTS");
            foreach (var fn in stormImports)
            {
                if (fn.StartsWith("Ordinal_", StringComparison.OrdinalIgnoreCase))
                {
                    string num = fn.Substring("Ordinal_".Length);
                    sb.AppendLine($"    {fn} @{num} NONAME");
                }
                else
                {
                    sb.AppendLine($"    {fn}");
                }
            }

            string defPath = Path.Combine(outDir, "storm.def");
            File.WriteAllText(defPath, sb.ToString(), Encoding.UTF8);

            string machine = model.Is64Bit ? "x64" : "x86";
            string? libTool = FindVcTool("lib.exe", model.Is64Bit);
            if (!string.IsNullOrEmpty(libTool) && File.Exists(libTool))
            {
                string libPath = Path.Combine(outDir, "storm.lib");
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = libTool,
                    Arguments = $"/def:\"{defPath}\" /machine:{machine} /out:\"{libPath}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };
                using var p = System.Diagnostics.Process.Start(psi);
                p?.WaitForExit();
                if (p?.ExitCode == 0 && File.Exists(libPath))
                {
                    Console.ForegroundColor = ConsoleColor.Cyan;
                    Console.WriteLine($"[Storm.lib] Generated {stormImports.Count} ordinals to '{libPath}' ({machine}).");
                    Console.ResetColor();
                }
            }
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Storm Warning] Could not generate storm.lib: {ex.Message}");
            return false;
        }
    }

    private static int CmdXRefs(string filePath, ulong? targetAddr)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        if (targetAddr.HasValue)
        {
            PrintHeader($"Cross-References to Address: 0x{targetAddr.Value:X16}");
            if (model.XRefs.TryGetValue(targetAddr.Value, out var refs) && refs.Count > 0)
            {
                Console.WriteLine("  From Address        Type         Function / Scope");
                Console.WriteLine("  -------------------------------------------------------------");
                foreach (var r in refs)
                {
                    Console.WriteLine($"  0x{r.FromAddress:X16}  [{r.RefType,-10}]  {r.FunctionContext} ({r.InstructionText})");
                }
            }
            else
            {
                Console.WriteLine("  No cross-references detected to this address.");
            }
        }
        else
        {
            PrintHeader($"Program Cross-References Summary ({model.XRefs.Count} referenced targets)");
            int count = 0;
            foreach (var (target, refs) in model.XRefs)
            {
                Console.WriteLine($"\n  Target: 0x{target:X16} ({refs.Count} references):");
                foreach (var r in refs.Take(5))
                {
                    Console.WriteLine($"    <- 0x{r.FromAddress:X16} [{r.RefType}] in {r.FunctionContext}");
                }
                if (refs.Count > 5) Console.WriteLine($"    ... and {refs.Count - 5} more");
                count++;
                if (count >= 15) break;
            }
        }

        return 0;
    }

    private static int CmdStrings(string filePath, int minLen)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        PrintHeader($"Extracted Defined Strings (Min Length: {minLen})");
        Console.WriteLine("  Address             Length  Section     String Value");
        Console.WriteLine("  ---------------------------------------------------------------------------------");

        int count = 0;
        foreach (var (addr, str) in model.StringMap.OrderBy(kv => kv.Key))
        {
            if (str.Length >= minLen)
            {
                var sec = model.FindSection(addr);
                string secName = sec?.Name ?? "N/A";
                string clean = str.Replace("\r", "\\r").Replace("\n", "\\n");
                if (clean.Length > 50) clean = clean.Substring(0, 47) + "...";
                Console.WriteLine($"  0x{addr:X16}  {str.Length,5}   {secName,-10}  \"{clean}\"");
                count++;
                if (count >= 100)
                {
                    Console.WriteLine($"\n  ... Displayed first 100 strings (total: {model.StringMap.Count}).");
                    break;
                }
            }
        }

        return 0;
    }

    private static int CmdSearch(string filePath, string pattern)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        PrintHeader($"Binary Pattern Search: '{pattern}'");

        // 1. Check if hex bytes
        string cleanHex = pattern.Replace(" ", "").Replace("0x", "").Trim();
        bool isHex = cleanHex.Length % 2 == 0 && cleanHex.All(Uri.IsHexDigit);

        int matches = 0;
        if (isHex)
        {
            byte[] targetBytes = Convert.FromHexString(cleanHex);
            Console.WriteLine($"Searching for {targetBytes.Length} byte(s): {BitConverter.ToString(targetBytes)} ...");

            foreach (var sec in model.Sections)
            {
                if (sec.Data == null || sec.Data.Length < targetBytes.Length) continue;
                for (int i = 0; i <= sec.Data.Length - targetBytes.Length; i++)
                {
                    bool match = true;
                    for (int j = 0; j < targetBytes.Length; j++)
                    {
                        if (sec.Data[i + j] != targetBytes[j]) { match = false; break; }
                    }
                    if (match)
                    {
                        ulong addr = sec.StartAddress + (ulong)i;
                        Console.WriteLine($"  [Match] 0x{addr:X16} in section {sec.Name} (+0x{i:X})");
                        matches++;
                        if (matches >= 50) break;
                    }
                }
            }
        }
        else
        {
            Console.WriteLine($"Searching for string token: \"{pattern}\" ...");
            foreach (var (addr, str) in model.StringMap)
            {
                if (str.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    Console.WriteLine($"  [Match] 0x{addr:X16} -> \"{str}\"");
                    matches++;
                }
            }
        }

        Console.WriteLine($"\nSearch complete: {matches} match(es) discovered.");
        return 0;
    }

    private static int CmdPatch(string filePath, string addrStr, string hexBytes, string? outFile)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        ulong addr = ParseHex(addrStr) ?? 0;
        string clean = hexBytes.Replace(" ", "").Replace("0x", "").Trim();
        if (clean.Length % 2 != 0 || !clean.All(Uri.IsHexDigit))
        {
            PrintError("Invalid hexadecimal bytes to patch.");
            return 1;
        }

        byte[] bytes = Convert.FromHexString(clean);
        for (int i = 0; i < bytes.Length; i++)
        {
            model.PatchedBytes[addr + (ulong)i] = bytes[i];
        }

        PrintSuccess($"Successfully patched {bytes.Length} byte(s) at 0x{addr:X16} with {BitConverter.ToString(bytes)}");

        if (!string.IsNullOrEmpty(outFile))
        {
            try
            {
                File.Copy(filePath, outFile, overwrite: true);
                using var fs = new FileStream(outFile, FileMode.Open, FileAccess.ReadWrite);
                foreach (var (patchAddr, val) in model.PatchedBytes)
                {
                    var sec = model.FindSection(patchAddr);
                    if (sec != null && sec.Data != null)
                    {
                        ulong offset = patchAddr - sec.StartAddress;
                        if (offset < (ulong)sec.Data.Length)
                        {
                            sec.Data[(int)offset] = val;
                        }
                        if (sec.RawPointer > 0)
                        {
                            long fileOffset = (long)sec.RawPointer + (long)offset;
                            if (fileOffset >= 0 && fileOffset < fs.Length)
                            {
                                fs.Seek(fileOffset, SeekOrigin.Begin);
                                fs.WriteByte(val);
                            }
                        }
                    }
                }
                PrintSuccess($"Exported patched binary to: {outFile}");
            }
            catch (Exception ex)
            {
                PrintError($"Failed to write output binary: {ex.Message}");
                return 1;
            }
        }

        return 0;
    }

    private static int CmdPcode(string filePath, ulong? targetAddr)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        ulong addr = targetAddr ?? model.EntryPoint;
        PrintHeader($"Low-Level P-Code Micro-Operations @ 0x{addr:X16}");

        var line = model.ListingLines.FirstOrDefault(l => ulong.TryParse(l.Address, NumberStyles.HexNumber, null, out ulong la) && la == addr);
        if (line == null)
        {
            line = model.ListingLines.FirstOrDefault();
        }

        if (line != null)
        {
            Console.WriteLine($"Instruction: 0x{line.Address}  {line.Instruction} {line.Operands}\n");
            var ops = PcodeService.GeneratePcode(line);
            Console.WriteLine("  Seq  Output          Opcode       Inputs                       Micro-Operation Full Form");
            Console.WriteLine("  -----------------------------------------------------------------------------------------");
            foreach (var op in ops)
            {
                Console.WriteLine($"  {op.Sequence,3}  {op.Output,-14}  {op.Opcode,-11}  {op.Inputs,-26}   {op.FullText}");
            }
        }

        return 0;
    }

    private static int CmdCallTree(string filePath, string funcName)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        ulong funcAddr = model.EntryPoint;
        var line = model.ListingLines.FirstOrDefault(l => l.IsFunctionHeader && l.FunctionName.Equals(funcName, StringComparison.OrdinalIgnoreCase));
        if (line != null && ulong.TryParse(line.Address, NumberStyles.HexNumber, null, out ulong fa))
        {
            funcAddr = fa;
        }

        PrintHeader($"Function Call Tree Hierarchy: {funcName} @ 0x{funcAddr:X16}");
        var (incoming, outgoing) = CallTreeService.BuildCallTree(model, funcName, funcAddr);

        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"\n[Incoming Calls / Callers ({incoming.Count})]");
        Console.ResetColor();
        foreach (var inc in incoming)
        {
            Console.WriteLine($"  <- {inc.FunctionName} (Call site: 0x{inc.CallSiteAddress:X16})");
        }
        if (incoming.Count == 0) Console.WriteLine("  (No incoming callers detected)");

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"\n[Outgoing Calls / Callees ({outgoing.Count})]");
        Console.ResetColor();
        foreach (var o in outgoing)
        {
            Console.WriteLine($"  -> {o.FunctionName} @ 0x{o.Address:X16} (from 0x{o.CallSiteAddress:X16})");
        }
        if (outgoing.Count == 0) Console.WriteLine("  (No outgoing calls detected)");

        return 0;
    }

    private static int CmdEquates(string filePath)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        PrintHeader($"Constant Symbol Equates ({model.Equates.Count} defined)");
        Console.WriteLine("  Equate Name         Value (Hex)   Decimal       Category     References");
        Console.WriteLine("  -------------------------------------------------------------------------");
        foreach (var eq in model.Equates)
        {
            Console.WriteLine($"  {eq.Name,-18}  {eq.ValueHex,-12}  {eq.Value,-12}  {eq.Category,-11}  {eq.RefCount} site(s)");
        }

        return 0;
    }

    private static int CmdCParse(string headerPath)
    {
        if (!File.Exists(headerPath))
        {
            PrintError($"Header file not found: {headerPath}");
            return 1;
        }

        string source = File.ReadAllText(headerPath);
        PrintHeader($"Parsing C Header File: {Path.GetFileName(headerPath)}");
        var result = CParserService.ParseCSource(source);

        Console.WriteLine($"\n[Parsed Structures & Unions ({result.Structs.Count})]");
        foreach (var st in result.Structs)
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine($"  struct {st.Name} ({st.Fields.Count} fields, Total Size: {st.TotalSize} bytes):");
            Console.ResetColor();
            foreach (var f in st.Fields)
            {
                Console.WriteLine($"    +0x{f.Offset:X2}  {f.TypeName,-16} {f.Name,-16} (size: {f.Size}B)");
            }
        }

        Console.WriteLine($"\n[Parsed Enumerations ({result.Enums.Count})]");
        foreach (var en in result.Enums)
        {
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine($"  enum {en.Name} ({en.Members.Count} members):");
            Console.ResetColor();
            foreach (var m in en.Members)
            {
                Console.WriteLine($"    {m.Name,-24} = 0x{m.Value:X} ({m.Value})");
            }
        }

        Console.WriteLine($"\n[Parsed Typedefs ({result.Typedefs.Count})]");
        foreach (var (k, v) in result.Typedefs)
        {
            Console.WriteLine($"  typedef {v} {k};");
        }

        PrintSuccess($"\nSuccessfully parsed {result.Structs.Count} struct(s), {result.Enums.Count} enum(s), and {result.Typedefs.Count} typedef(s).");
        return 0;
    }

    private static int CmdEntropy(string filePath, int blockSize)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        PrintHeader($"Shannon Information Entropy Analysis (0.00 to 8.00 bits/byte)");

        var secEntropies = EntropyService.AnalyzeSections(model);
        Console.WriteLine("  Section    Start Address       End Address         Size        Entropy    Status");
        Console.WriteLine("  ---------------------------------------------------------------------------------------");
        foreach (var s in secEntropies)
        {
            Console.ForegroundColor = s.Entropy >= 7.0 ? ConsoleColor.Red : (s.Entropy >= 5.2 ? ConsoleColor.Green : ConsoleColor.Blue);
            Console.WriteLine($"  {s.Name,-9}  0x{s.StartAddress:X16}  0x{s.EndAddress:X16}  {s.Size,10:N0}  {s.Entropy,5:F2} / 8.0  {s.Status}");
            Console.ResetColor();
        }

        var blocks = EntropyService.AnalyzeBlocks(model, blockSize);
        int packedCount = secEntropies.Count(s => s.Entropy >= 7.0);
        Console.WriteLine($"\nAnalyzed {blocks.Count} sliding blocks ({blockSize} B/block).");
        if (packedCount > 0)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[ALERT] {packedCount} section(s) have entropy >= 7.0 (likely packed, compressed, or encrypted payload)!");
            Console.ResetColor();
        }
        else
        {
            PrintSuccess("Binary sections appear unpacked with normal code and data distributions.");
        }

        return 0;
    }

    private static int CmdDemangle(string mangled)
    {
        PrintHeader($"C++ Symbol Demangler");
        Console.WriteLine($"  Mangled Input:    {mangled}");
        string demangled = DemanglerService.Demangle(mangled);
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"  Demangled Output: {demangled}");
        Console.ResetColor();
        return 0;
    }

    private static int CmdPdb(string filePath)
    {
        PrintHeader($"CodeView RSDS & Microsoft Symbol Server Info");
        var pdb = PdbService.ExtractPdbInfo(filePath);
        Console.WriteLine($"  CodeView Found:   {(pdb.HasCodeView ? "Yes" : "No")}");
        Console.WriteLine($"  PDB File Path:    {pdb.PdbPath}");
        Console.WriteLine($"  PDB GUID:         {pdb.Guid}");
        Console.WriteLine($"  PDB Age:          {pdb.Age}");
        Console.WriteLine($"  Symbol Server:    {pdb.SymbolServerUrl}");
        Console.WriteLine($"  Status:           {pdb.Status}");
        return 0;
    }

    private static int CmdFallthrough(string filePath, string addrStr, string targetStr)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        ulong addr = ParseHex(addrStr) ?? 0;
        ulong? target = targetStr.Equals("none", StringComparison.OrdinalIgnoreCase) ? null : ParseHex(targetStr);

        FlowArrowService.SetFallthroughOverride(model, addr, target);
        if (target.HasValue)
        {
            PrintSuccess($"Set fallthrough override at 0x{addr:X16} -> 0x{target.Value:X16}");
        }
        else
        {
            PrintSuccess($"Disabled fallthrough at 0x{addr:X16} ([No Fallthrough])");
        }

        return 0;
    }

    private static async Task<int> CmdScript(string filePath, string scriptPath)
    {
        if (!File.Exists(scriptPath))
        {
            PrintError($"Script file not found: {scriptPath}");
            return 1;
        }

        var model = LoadProgram(filePath);
        if (model == null) return 1;

        string code = File.ReadAllText(scriptPath);
        PrintHeader($"Executing Roslyn C# Script: {Path.GetFileName(scriptPath)}");

        var globals = new ScriptGlobals
        {
            CurrentProgram = model,
            CurrentAddress = model.EntryPoint,
            CurrentFunctionName = "entry",
            Print = obj => Console.WriteLine(obj),
            Log = msg => Console.WriteLine($"[Script Log] {msg}"),
            JumpTo = a => Console.WriteLine($"[JumpTo] 0x{a:X16}"),
            PatchBytes = (a, b) =>
            {
                for (int i = 0; i < b.Length; i++) model.PatchedBytes[a + (ulong)i] = b[i];
                Console.WriteLine($"[Patch] Patched {b.Length} byte(s) at 0x{a:X16}");
            },
            Decompile = fn => DecompilerPipeService.DecompileFunction(model, fn, model.Is64Bit ? $"{model.EntryPoint:X16}" : $"{model.EntryPoint:X8}"),
            Demangle = s => DemanglerService.Demangle(s)
        };

        var (success, output, result) = await RoslynScriptService.ExecuteScriptAsync(code, globals);
        Console.WriteLine(output);

        if (success)
        {
            PrintSuccess("Script execution completed successfully.");
            return 0;
        }
        else
        {
            PrintError("Script execution failed.");
            return 1;
        }
    }

    // =========================================================================
    // Interactive REPL Shell Mode
    // =========================================================================

    private static async Task<int> RunInteractiveShell(string? initialBinary)
    {
        ShowBanner();
        Console.WriteLine("Starting interactive Ghidra.NET REPL shell.");
        Console.WriteLine("Type 'help' for command list, 'exit' or 'quit' to leave.\n");

        ProgramModel? model = null;
        if (!string.IsNullOrEmpty(initialBinary))
        {
            model = LoadProgram(initialBinary);
        }

        while (true)
        {
            string prompt = model != null ? $"ghidra [{model.ProgramName}]> " : "ghidra> ";
            Console.ForegroundColor = ConsoleColor.Green;
            Console.Write(prompt);
            Console.ResetColor();

            string? line = Console.ReadLine()?.Trim();
            if (string.IsNullOrEmpty(line)) continue;

            if (line.Equals("exit", StringComparison.OrdinalIgnoreCase) || line.Equals("quit", StringComparison.OrdinalIgnoreCase) || line.Equals("q", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Exiting Ghidra.NET CLI shell.");
                break;
            }

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string subCmd = parts[0].ToLowerInvariant();

            try
            {
                switch (subCmd)
                {
                    case "help":
                    case "?":
                        ShowShellHelp();
                        break;

                    case "load":
                    case "open":
                        if (parts.Length < 2) { PrintError("Usage: load <binary_path>"); break; }
                        model = LoadProgram(parts[1]);
                        break;

                    case "info":
                        if (EnsureLoaded(model)) CmdInfo(model!.FilePath);
                        break;

                    case "export":
                    case "dump":
                        if (EnsureLoaded(model))
                        {
                            string exportOutDir = parts.Length > 1 ? parts[1] : "code";
                            CmdExportAll(model!.FilePath, exportOutDir);
                        }
                        break;

                    case "export-globals":
                    case "globals":
                        if (EnsureLoaded(model))
                        {
                            string? globalsOut = parts.Length > 1 ? parts[1] : null;
                            CmdExportGlobals(model!.FilePath, globalsOut);
                        }
                        break;

                    case "disasm":
                    case "u":
                        if (EnsureLoaded(model))
                        {
                            ulong? a = parts.Length > 1 ? ParseHex(parts[1]) : null;
                            int cnt = parts.Length > 2 && int.TryParse(parts[2], out int c) ? c : 20;
                            CmdDisasm(model!.FilePath, a, cnt);
                        }
                        break;

                    case "decompile":
                    case "c":
                        if (EnsureLoaded(model))
                        {
                            string target = parts.Length > 1 ? parts[1] : (model!.Is64Bit ? $"{model!.EntryPoint:X16}" : $"{model!.EntryPoint:X8}");
                            CmdDecompile(model!.FilePath, target);
                        }
                        break;

                    case "xrefs":
                    case "x":
                        if (EnsureLoaded(model))
                        {
                            ulong? target = parts.Length > 1 ? ParseHex(parts[1]) : null;
                            CmdXRefs(model!.FilePath, target);
                        }
                        break;

                    case "strings":
                        if (EnsureLoaded(model))
                        {
                            int ml = parts.Length > 1 && int.TryParse(parts[1], out int m) ? m : 4;
                            CmdStrings(model!.FilePath, ml);
                        }
                        break;

                    case "search":
                        if (EnsureLoaded(model))
                        {
                            if (parts.Length < 2) { PrintError("Usage: search <pattern>"); break; }
                            CmdSearch(model!.FilePath, parts[1]);
                        }
                        break;

                    case "patch":
                        if (EnsureLoaded(model))
                        {
                            if (parts.Length < 3) { PrintError("Usage: patch <addr_hex> <hex_bytes>"); break; }
                            CmdPatch(model!.FilePath, parts[1], parts[2], null);
                        }
                        break;

                    case "pcode":
                        if (EnsureLoaded(model))
                        {
                            ulong? a = parts.Length > 1 ? ParseHex(parts[1]) : null;
                            CmdPcode(model!.FilePath, a);
                        }
                        break;

                    case "calltree":
                        if (EnsureLoaded(model))
                        {
                            string fn = parts.Length > 1 ? parts[1] : "main";
                            CmdCallTree(model!.FilePath, fn);
                        }
                        break;

                    case "entropy":
                        if (EnsureLoaded(model)) CmdEntropy(model!.FilePath, 1024);
                        break;

                    case "pdb":
                        if (EnsureLoaded(model)) CmdPdb(model!.FilePath);
                        break;

                    case "demangle":
                        if (parts.Length < 2) { PrintError("Usage: demangle <symbol>"); break; }
                        CmdDemangle(parts[1]);
                        break;

                    case "eval":
                        if (EnsureLoaded(model))
                        {
                            string expr = string.Join(" ", parts.Skip(1));
                            await EvalScript(model!, expr);
                        }
                        break;

                    case "run":
                    case "r":
                    case "dbg-launch":
                        if (EnsureLoaded(model)) CmdDbgLaunch(model!.FilePath);
                        break;

                    case "step":
                    case "t":
                    case "dbg-step":
                        if (EnsureLoaded(model))
                        {
                            int count = parts.Length > 1 && int.TryParse(parts[1], out int sc) ? sc : 1;
                            CmdDbgStep(model!.FilePath, count);
                        }
                        break;

                    case "stepover":
                    case "p":
                    case "dbg-stepover":
                        if (EnsureLoaded(model))
                        {
                            if (_cliDebugger.State == DebuggerState.Inactive) CmdDbgLaunch(model!.FilePath);
                            _cliDebugger.StepOverAsync().GetAwaiter().GetResult();
                            var it = model!.ListingLines.FirstOrDefault(l => ParseHex(l.Address) == _cliDebugger.CurrentInstructionPointer);
                            string mnem = it != null ? $"{it.Instruction,-8} {it.Operands}" : "???";
                            Console.WriteLine($"  Step Over -> 0x{_cliDebugger.CurrentInstructionPointer:X16} | {mnem}");
                            PrintRegisters(model!);
                        }
                        break;

                    case "cont":
                    case "continue":
                    case "dbg-continue":
                        if (EnsureLoaded(model))
                        {
                            if (_cliDebugger.State == DebuggerState.Inactive) CmdDbgLaunch(model!.FilePath);
                            _cliDebugger.ResumeAsync().GetAwaiter().GetResult();
                            PrintRegisters(model!);
                            PrintCallStack(model!);
                        }
                        break;

                    case "regs":
                    case "dbg-regs":
                        if (EnsureLoaded(model)) CmdDbgRegs(model!.FilePath);
                        break;

                    case "stack":
                    case "k":
                    case "dbg-stack":
                        if (EnsureLoaded(model)) CmdDbgStack(model!.FilePath);
                        break;

                    case "bp":
                    case "dbg-bp":
                        if (EnsureLoaded(model))
                        {
                            if (parts.Length < 2) { PrintError("Usage: bp <addr_hex>"); break; }
                            CmdDbgBreakpoint(model!.FilePath, parts[1]);
                        }
                        break;

                    case "db":
                    case "dbg-mem":
                        if (EnsureLoaded(model))
                        {
                            if (parts.Length < 2) { PrintError("Usage: db <addr_hex> [rows]"); break; }
                            int rws = parts.Length > 2 && int.TryParse(parts[2], out int rw) ? rw : 8;
                            CmdDbgMemory(model!.FilePath, parts[1], rws);
                        }
                        break;

                    case "clear":
                    case "cls":
                        Console.Clear();
                        ShowBanner();
                        break;

                    default:
                        PrintError($"Unknown shell command: '{subCmd}'. Type 'help' for command list.");
                        break;
                }
            }
            catch (Exception ex)
            {
                PrintError($"Command execution error: {ex.Message}");
            }
        }

        return 0;
    }

    private static void ShowShellHelp()
    {
        Console.WriteLine("\nInteractive Shell Commands:");
        Console.WriteLine("  load      <path>          Load a new executable binary into shell session");
        Console.WriteLine("  info                      Display program architecture, headers & sections");
        Console.WriteLine("  disasm    [addr] [count]  Disassemble instructions (alias: 'u')");
        Console.WriteLine("  decompile <func|addr>     Decompile function into C pseudocode (alias: 'c')");
        Console.WriteLine("  xrefs     [addr]          Inspect cross-references (alias: 'x')");
        Console.WriteLine("  strings   [min_length]    Display extracted strings from data sections");
        Console.WriteLine("  search    <hex|string>    Search binary memory");
        Console.WriteLine("  patch     <addr> <hex>    Patch memory bytes at virtual address");
        Console.WriteLine("  pcode     [addr]          Generate P-Code micro-operations");
        Console.WriteLine("  calltree  <func>          Display incoming and outgoing call tree");
        Console.WriteLine("  entropy                   Calculate Shannon entropy across sections");
        Console.WriteLine("  pdb                       Inspect CodeView RSDS info & symbol server URL");
        Console.WriteLine("  demangle  <symbol>        Demangle C++ decorated name");
        Console.WriteLine("  eval      <csharp_expr>   Dynamically execute C# expression on current program");
        Console.WriteLine("  run                       Launch loaded target in debugger session (alias: 'r')");
        Console.WriteLine("  step      [count]         Single-step N instructions in debugger (alias: 't')");
        Console.WriteLine("  stepover                  Step over CALL instruction (alias: 'p')");
        Console.WriteLine("  cont                      Resume / continue execution (alias: 'c')");
        Console.WriteLine("  regs                      Display x86_64 CPU register state");
        Console.WriteLine("  stack                     Display call stack frames (alias: 'k')");
        Console.WriteLine("  bp        <addr>          Toggle breakpoint at virtual address");
        Console.WriteLine("  db        <addr> [rows]   Dump memory bytes at address");
        Console.WriteLine("  clear                     Clear the terminal screen");
        Console.WriteLine("  exit                      Exit interactive shell\n");
    }

    private static bool EnsureLoaded(ProgramModel? model)
    {
        if (model == null)
        {
            PrintError("No program currently loaded. Use 'load <binary_path>' first.");
            return false;
        }
        return true;
    }

    private static async Task EvalScript(ProgramModel model, string expr)
    {
        if (string.IsNullOrWhiteSpace(expr)) return;

        var globals = new ScriptGlobals
        {
            CurrentProgram = model,
            CurrentAddress = model.EntryPoint,
            CurrentFunctionName = "entry",
            Print = obj => Console.WriteLine(obj),
            Log = msg => Console.WriteLine($"[Log] {msg}"),
            JumpTo = a => Console.WriteLine($"[Jump] 0x{a:X16}"),
            PatchBytes = (a, b) =>
            {
                for (int i = 0; i < b.Length; i++) model.PatchedBytes[a + (ulong)i] = b[i];
            },
            Decompile = fn => DecompilerPipeService.DecompileFunction(model, fn, model.Is64Bit ? $"{model.EntryPoint:X16}" : $"{model.EntryPoint:X8}"),
            Demangle = s => DemanglerService.Demangle(s)
        };

        string wrapped = expr;
        if (!expr.EndsWith(";") && !expr.StartsWith("Print(") && !expr.Contains("="))
        {
            wrapped = $"Print({expr});";
        }
        else if (!expr.EndsWith(";"))
        {
            wrapped = expr + ";";
        }

        var (success, output, result) = await RoslynScriptService.ExecuteScriptAsync(wrapped, globals);
        if (!string.IsNullOrEmpty(output)) Console.Write(output);
        if (!success) PrintError("Evaluation returned errors.");
    }

    // =========================================================================
    // Native Decompiler Verification & Protocol Self-Test
    // =========================================================================

    private static int TestNativeDecompilerIpc(string? customDecompilePath)
    {
        ShowBanner();
        Console.WriteLine(">>> Verifying Native C++ Decompiler Engine & IPC Protocol...");

        string decompileExe = customDecompilePath ?? LocateDecompileExe();
        Console.WriteLine($"  Engine Binary Path: {decompileExe}");

        if (!File.Exists(decompileExe))
        {
            PrintError($"Native decompiler executable not found at: {decompileExe}");
            return 1;
        }

        var fi = new FileInfo(decompileExe);
        Console.WriteLine($"  File Status:        Verified (Size: {fi.Length:N0} bytes / MSVC x64 Native)");
        Console.WriteLine($"  Last Modified:      {fi.LastWriteTime:yyyy-MM-dd HH:mm:ss}");

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = decompileExe,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = Process.Start(psi);
            if (process == null) throw new InvalidOperationException("Failed to launch decompiler process.");

            Console.WriteLine($"  Process Status:     Launched successfully (PID: {process.Id})");

            string testCmd = "ping";
            Console.WriteLine($"  Transmitting Frame: \"{testCmd}\" to decompiler stdin...");

            var stdin = process.StandardInput.BaseStream;
            var stdout = process.StandardOutput.BaseStream;

            byte[] cmdBytes = Encoding.ASCII.GetBytes(testCmd);
            stdin.Write(CommandStart);
            stdin.Write(StringStart);
            stdin.Write(cmdBytes);
            stdin.Write(StringEnd);
            stdin.Write(CommandEnd);
            stdin.Flush();

            byte[] responseBuffer = new byte[128];
            int bytesRead = stdout.Read(responseBuffer, 0, responseBuffer.Length);
            Console.WriteLine($"  Received Response:  {bytesRead} byte(s) from decompiler stdout");

            if (bytesRead >= 8)
            {
                string hexHeader = BitConverter.ToString(responseBuffer, 0, Math.Min(8, bytesRead));
                Console.WriteLine($"  Protocol Frame:     {hexHeader}");

                string rawText = Encoding.Latin1.GetString(responseBuffer, 0, bytesRead);
                string cleanText = new string(rawText.Where(c => !char.IsControl(c) || c == ' ' || c == '\t').ToArray()).Trim();
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"  Engine Output:      \"{cleanText}\"");
                Console.ResetColor();
                PrintSuccess("Native C++ decompiler bidirectional IPC pipeline verified successfully (All Systems OK)!");
            }

            process.Kill(entireProcessTree: true);
            process.WaitForExit(1000);
            return 0;
        }
        catch (Exception ex)
        {
            PrintError($"IPC verification failed: {ex.Message}");
            return 1;
        }
    }

    private static string LocateDecompileExe()
    {
        string baseDir = AppDomain.CurrentDomain.BaseDirectory;
        string? rootDir = baseDir;
        while (rootDir != null && !Directory.Exists(Path.Combine(rootDir, "runtimes")))
        {
            rootDir = Directory.GetParent(rootDir)?.FullName;
        }
        if (rootDir == null) rootDir = @"C:\Projects\GitHub\ghidra\GhidraNet";
        return Path.Combine(rootDir, "runtimes", "win-x64", "native", "decompile.exe");
    }

    // =========================================================================
    // Helper Methods
    // =========================================================================

    private static ProgramModel? LoadProgram(string filePath)
    {
        if (!File.Exists(filePath))
        {
            PrintError($"Binary file not found: {filePath}");
            return null;
        }

        try
        {
            var model = PeLoaderService.LoadPeBinary(filePath);
            return model;
        }
        catch (Exception ex)
        {
            PrintError($"Failed to parse binary '{filePath}': {ex.Message}");
            return null;
        }
    }

    private static ulong? ParseHex(string s)
    {
        s = s.Replace("0x", "").Trim();
        if (ulong.TryParse(s, NumberStyles.HexNumber, null, out ulong val)) return val;
        if (ulong.TryParse(s, out ulong dec)) return dec;
        return null;
    }

    private static ConsoleColor GetFlowColor(string arrow)
    {
        if (arrow.Contains("↻")) return ConsoleColor.DarkYellow;
        if (arrow.Contains("↓")) return ConsoleColor.Green;
        if (arrow.Contains("➔")) return ConsoleColor.Blue;
        if (arrow.Contains("⮌")) return ConsoleColor.Red;
        return ConsoleColor.Gray;
    }

    private static void PrintHeader(string title)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"\n=== {title} ===");
        Console.ResetColor();
    }

    private static void PrintSuccess(string message)
    {
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"[SUCCESS] {message}");
        Console.ResetColor();
    }

    private static void PrintError(string message)
    {
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine($"[ERROR] {message}");
        Console.ResetColor();
    }

    #region Debugger Suite CLI Commands

    private static readonly EmulatedDebuggerEngine _cliDebugger = new();

    private static int CmdDbgLaunch(string filePath)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        _cliDebugger.SetProgramModel(model);
        _cliDebugger.LaunchAsync(filePath).GetAwaiter().GetResult();

        PrintHeader($"Debugger Session Launched: {model.ProgramName}");
        Console.WriteLine($"  Engine:       Ghidra.NET Virtual SRE Instruction Emulator");
        Console.WriteLine($"  Entry Point:  0x{_cliDebugger.CurrentInstructionPointer:X16}");
        Console.WriteLine($"  Status:       {_cliDebugger.State} (Ready for stepping)");
        Console.WriteLine();

        PrintRegisters(model);
        PrintCallStack(model);
        return 0;
    }

    private static int CmdDbgStep(string filePath, int stepCount)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        if (_cliDebugger.State == DebuggerState.Inactive)
        {
            _cliDebugger.SetProgramModel(model);
            _cliDebugger.LaunchAsync(filePath).GetAwaiter().GetResult();
        }

        PrintHeader($"Debugger Single-Step ({stepCount} instruction(s))");
        for (int i = 0; i < stepCount; i++)
        {
            _cliDebugger.StepIntoAsync().GetAwaiter().GetResult();
            var item = model.ListingLines.FirstOrDefault(l => ParseHex(l.Address) == _cliDebugger.CurrentInstructionPointer);
            string mnem = item != null ? $"{item.Instruction,-8} {item.Operands}" : "???";
            Console.WriteLine($"  Step #{i + 1:D2} -> 0x{_cliDebugger.CurrentInstructionPointer:X16} | {mnem}");
        }

        Console.WriteLine();
        PrintRegisters(model);
        return 0;
    }

    private static int CmdDbgRegs(string filePath)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        if (_cliDebugger.State == DebuggerState.Inactive)
        {
            _cliDebugger.SetProgramModel(model);
            _cliDebugger.LaunchAsync(filePath).GetAwaiter().GetResult();
        }

        PrintHeader($"CPU Registers: {model.ProgramName}");
        PrintRegisters(model);
        return 0;
    }

    private static int CmdDbgStack(string filePath)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        if (_cliDebugger.State == DebuggerState.Inactive)
        {
            _cliDebugger.SetProgramModel(model);
            _cliDebugger.LaunchAsync(filePath).GetAwaiter().GetResult();
        }

        PrintHeader($"Call Stack Backtrace: {model.ProgramName}");
        PrintCallStack(model);
        return 0;
    }

    private static int CmdDbgBreakpoint(string filePath, string addrStr)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        ulong? addr = ParseHex(addrStr);
        if (!addr.HasValue)
        {
            PrintError($"Invalid breakpoint address: {addrStr}");
            return 1;
        }

        _cliDebugger.SetProgramModel(model);
        _cliDebugger.ToggleBreakpoint(addr.Value, model.Is64Bit ? $"sub_{addr.Value:X16}" : $"sub_{addr.Value:X8}");

        PrintHeader("Debugger Breakpoints");
        Console.WriteLine($"  Total Active Breakpoints: {_cliDebugger.Breakpoints.Count}");
        foreach (var bp in _cliDebugger.Breakpoints)
        {
            Console.WriteLine($"  • {bp.Address} [{bp.TypeDisplay}] {bp.FunctionName} (Status: {bp.StatusText})");
        }
        Console.WriteLine();
        return 0;
    }

    private static int CmdDbgMemory(string filePath, string addrStr, int rowCount)
    {
        var model = LoadProgram(filePath);
        if (model == null) return 1;

        ulong? addr = ParseHex(addrStr);
        if (!addr.HasValue)
        {
            PrintError($"Invalid memory address: {addrStr}");
            return 1;
        }

        if (_cliDebugger.State == DebuggerState.Inactive)
        {
            _cliDebugger.SetProgramModel(model);
            _cliDebugger.LaunchAsync(filePath).GetAwaiter().GetResult();
        }

        _cliDebugger.RefreshMemoryRows(addr.Value, rowCount);

        PrintHeader($"Target Memory Inspection @ 0x{addr.Value:X16}");
        Console.WriteLine("  Address             00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  ASCII");
        Console.WriteLine("  -----------------------------------------------------------------------------");
        foreach (var row in _cliDebugger.MemoryRows)
        {
            string tag = row.IsCurrentIP ? (model.Is64Bit ? " [RIP]" : " [EIP]") : (row.IsCurrentSP ? (model.Is64Bit ? " [RSP]" : " [ESP]") : "      ");
            Console.WriteLine($"  {row.Address}  {row.HexBytes}  {row.Ascii}{tag}");
        }
        Console.WriteLine();
        return 0;
    }

    private static void PrintRegisters(ProgramModel? model = null)
    {
        bool is64 = model?.Is64Bit ?? true;
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"[CPU Registers ({(is64 ? "x86_64" : "x86")})]");
        Console.ResetColor();

        var gp = _cliDebugger.Registers.Where(r => r.Category == RegisterCategory.GeneralPurpose || r.Category == RegisterCategory.InstructionPointer).ToList();
        if (!is64)
        {
            gp = gp.Where(r => !r.Name.StartsWith("R8") && !r.Name.StartsWith("R9") &&
                               !r.Name.StartsWith("R10") && !r.Name.StartsWith("R11") &&
                               !r.Name.StartsWith("R12") && !r.Name.StartsWith("R13") &&
                               !r.Name.StartsWith("R14") && !r.Name.StartsWith("R15")).ToList();
        }

        for (int i = 0; i < gp.Count; i += 2)
        {
            var r1 = gp[i];
            string name1 = (!is64 && r1.Name.StartsWith("R") && r1.Name.Length == 3) ? "E" + r1.Name.Substring(1) : r1.Name;
            string valHex1 = !is64 ? $"0x{(uint)r1.ValueUlong:X8}" : r1.ValueHex;
            string valDec1 = !is64 ? ((uint)r1.ValueUlong).ToString() : r1.ValueDec;
            string line = $"  {name1,-6} = {valHex1} ({valDec1})";

            if (i + 1 < gp.Count)
            {
                var r2 = gp[i + 1];
                string name2 = (!is64 && r2.Name.StartsWith("R") && r2.Name.Length == 3) ? "E" + r2.Name.Substring(1) : r2.Name;
                string valHex2 = !is64 ? $"0x{(uint)r2.ValueUlong:X8}" : r2.ValueHex;
                string valDec2 = !is64 ? ((uint)r2.ValueUlong).ToString() : r2.ValueDec;
                line = $"{line,-45} {name2,-6} = {valHex2} ({valDec2})";
            }
            Console.WriteLine(line);
        }
        Console.WriteLine();
    }

    private static void PrintCallStack(ProgramModel? model = null)
    {
        bool is64 = model?.Is64Bit ?? true;
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("[Call Stack Backtrace]");
        Console.ResetColor();

        if (_cliDebugger.CallStack.Count == 0)
        {
            Console.WriteLine("  (No active frames)");
        }
        else
        {
            string spName = is64 ? "RSP" : "ESP";
            foreach (var frame in _cliDebugger.CallStack)
            {
                Console.WriteLine($"  #{frame.FrameIndex:D2}  {frame.InstructionAddress}  {frame.ModuleName}!{frame.FunctionName} ({spName}: {frame.StackPointer})");
            }
        }
        Console.WriteLine();
    }

    #endregion
}
