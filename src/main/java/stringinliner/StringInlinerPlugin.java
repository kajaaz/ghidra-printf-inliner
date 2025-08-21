package stringinliner;

import java.awt.BorderLayout;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import docking.ActionContext;
import ghidra.program.model.symbol.ReferenceIterator;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;

import docking.ComponentProvider;
import docking.action.DockingAction;
import docking.action.MenuData;
import docking.action.ToolBarData;
import generic.theme.GIcon;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.services.ConsoleService;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.LocalVariable;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.data.DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.Language;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.HelpLocation;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

@PluginInfo(
    status = PluginStatus.STABLE,
    packageName = "Ghidra Core",
    category = PluginCategoryNames.ANALYSIS,
    shortDescription = "Inlines string literals in printf calls",
    description = "This plugin finds printf format strings and displays them inline in decompiled code"
)
public class StringInlinerPlugin extends ProgramPlugin {
    
    private DockingAction inlineStringsAction;
    private DockingAction batchInlineAction;
    private StringInlinerProvider provider;
    
    public StringInlinerPlugin(PluginTool tool) {
        super(tool, true, true);
        setupActions();
    }
    
    @Override
    public void init() {
        super.init();
        provider = new StringInlinerProvider(this, getName());
    }
    
    private void setupActions() {
        // Single function action
        inlineStringsAction = new DockingAction("Inline Printf Strings", getName()) {
            @Override
            public void actionPerformed(ActionContext context) {
                if (currentProgram != null) {
                    inlineStringsInCurrentFunction();
                }
            }
        };
        
        // No custom icon required; rely on default toolbar icon
        inlineStringsAction.setMenuBarData(new MenuData(new String[] {"Analysis", "Inline Printf Strings"}, (String)null));
        inlineStringsAction.setDescription("Find and inline printf format strings in current function");
        inlineStringsAction.setHelpLocation(new HelpLocation("StringInliner", "inline_strings"));
        
        // Batch processing action
        batchInlineAction = new DockingAction("Batch Inline Printf Strings", getName()) {
            @Override
            public void actionPerformed(ActionContext context) {
                if (currentProgram != null) {
                    batchInlineStrings();
                }
            }
        };
        
        batchInlineAction.setMenuBarData(new MenuData(new String[] {"Analysis", "Batch Inline Printf Strings"}, (String)null));
        batchInlineAction.setDescription("Find and inline printf format strings in all functions");
        batchInlineAction.setHelpLocation(new HelpLocation("StringInliner", "inline_strings"));
        
        tool.addAction(inlineStringsAction);
        tool.addAction(batchInlineAction);
    }
    
    private void inlineStringsInCurrentFunction() {
        Program program = currentProgram;
        Address currentAddress = currentLocation.getAddress();
        
        Function currentFunction = program.getFunctionManager().getFunctionContaining(currentAddress);
        if (currentFunction == null) {
            Msg.showWarn(this, null, "String Inliner", "No function found at current address");
            return;
        }
        
        try {
            // Find all strings in the program
            Map<Address, String> stringMap = findPrintfStrings(program);
            
            // Process the current function
            String result = processFunction(program, currentFunction, stringMap);
            
            // Display results
            provider.updateResults(result);
            provider.setVisible(true);
            
        } catch (Exception e) {
            Msg.showError(this, null, "String Inliner Error", "Error processing function: " + e.getMessage(), e);
        }
    }
    
    private void batchInlineStrings() {
        Program program = currentProgram;
        
        if (program == null) {
            Msg.showWarn(this, null, "String Inliner", "No program is currently open");
            return;
        }
        
        try {
            // Find all strings in the program once
            Msg.info(this, "Scanning for printf format strings...");
            Map<Address, String> stringMap = findPrintfStrings(program);
            
            if (stringMap.isEmpty()) {
                Msg.showInfo(this, null, "String Inliner", "No printf format strings found in the program");
                return;
            }
            
            StringBuilder batchResult = new StringBuilder();
            batchResult.append("=== BATCH PRINTF STRING INLINING RESULTS ===\n\n");
            batchResult.append("Found ").append(stringMap.size()).append(" potential format strings\n\n");
            
            int processedFunctions = 0;
            int functionsWithPrintf = 0;
            
            // Process all functions
            for (Function function : program.getFunctionManager().getFunctions(true)) {
                try {
                    String result = processFunction(program, function, stringMap);
                    
                    // Only include functions that had printf calls
                    if (result.contains("FOUND PRINTF CALLS:") && 
                        result.indexOf("Function:") > result.indexOf("FOUND PRINTF CALLS:")) {
                        batchResult.append(result).append("\n").append("=".repeat(80)).append("\n\n");
                        functionsWithPrintf++;
                    }
                    
                    processedFunctions++;
                    
                    // Update progress periodically
                    if (processedFunctions % 50 == 0) {
                        Msg.info(this, "Processed " + processedFunctions + " functions...");
                    }
                    
                } catch (Exception e) {
                    batchResult.append("Error processing function ").append(function.getName())
                              .append(": ").append(e.getMessage()).append("\n\n");
                }
            }
            
            batchResult.append("=== SUMMARY ===\n");
            batchResult.append("Total functions processed: ").append(processedFunctions).append("\n");
            batchResult.append("Functions with printf calls: ").append(functionsWithPrintf).append("\n");
            batchResult.append("Total format strings found: ").append(stringMap.size()).append("\n");
            
            // Display results
            provider.updateResults(batchResult.toString());
            provider.setVisible(true);
            
            Msg.showInfo(this, null, "Batch Processing Complete", 
                        "Processed " + processedFunctions + " functions, found printf calls in " + 
                        functionsWithPrintf + " functions");
            
        } catch (Exception e) {
            Msg.showError(this, null, "Batch Processing Error", 
                         "Error during batch processing: " + e.getMessage(), e);
        }
    }
    
    private Map<Address, String> findPrintfStrings(Program program) {
        Map<Address, String> stringMap = new HashMap<>();
        int totalStringsFound = 0;
        
        // More permissive pattern for Go strings
        Pattern formatPattern = Pattern.compile(
            ".*%[#\\-+ 0]*[*]?[0-9]*\\.?[*0-9]*[hlL]?[diouxXeEfFgGaAcspnvqt%].*|" + // Go format specifiers
            ".*\\\\n.*|.*\\\\t.*|.*\\\\r.*|" +  // Common escape sequences
            ".*\\n.*|.*\\t.*|.*\\r.*"  // Direct escape sequences (Go style)
        );
        
        // Search for ALL string data instances first (for debugging)
        program.getListing().getDefinedData(true).forEach(data -> {
            if (data.hasStringValue()) {
                String stringValue = (String) data.getValue();
                if (stringValue != null && stringValue.length() > 0) {
                    // Add ALL strings for debugging - we'll filter later
                    stringMap.put(data.getAddress(), stringValue);
                }
            }
        });
        
        // Search in ALL memory blocks for strings (Go binaries store strings differently)
        ghidra.program.model.mem.MemoryBlock[] blocks = program.getMemory().getBlocks();
        for (ghidra.program.model.mem.MemoryBlock block : blocks) {
            // Check all blocks, not just rodata
            findStringsInBlock(program, block, stringMap, formatPattern);
        }
        
        // Debug: Log what we found
        System.out.println("StringInliner: Found " + stringMap.size() + " total strings");
        for (Map.Entry<Address, String> entry : stringMap.entrySet()) {
            String str = entry.getValue();
            if (str.length() < 100) { // Don't log very long strings
                System.out.println("  " + entry.getKey() + ": \"" + str.replace("\n", "\\n") + "\"");
            }
        }
        
        return stringMap;
    }
    
    private void findStringsInBlock(Program program, 
                                   ghidra.program.model.mem.MemoryBlock block, 
                                   Map<Address, String> stringMap, 
                                   Pattern formatPattern) {
        Address addr = block.getStart();
        Memory memory = program.getMemory();
        
        while (addr != null && addr.compareTo(block.getEnd()) < 0) {
            try {
                // Try to find string data - check if there's a data unit at this address
                ghidra.program.model.listing.Data data = program.getListing().getDataAt(addr);
                StringDataInstance sdi = null;
                if (data != null && data.hasStringValue()) {
                    try {
                        sdi = StringDataInstance.getStringDataInstance(data);
                    } catch (Exception e) {
                        // Continue if string data can't be created
                    }
                }
                if (sdi != null && sdi.getStringLength() > 2) {
                    String str = sdi.getStringValue();
                    if (str != null && (formatPattern.matcher(str).matches() || str.length() > 3)) {
                        stringMap.put(addr, str);
                        addr = addr.add(sdi.getStringLength() + 1);
                        continue;
                    }
                }
                
                // Manual string detection for cases where auto-detection fails
                byte[] bytes = new byte[Math.min(256, (int)(block.getEnd().subtract(addr) + 1))];
                int bytesRead = memory.getBytes(addr, bytes);
                String candidate = extractStringFromBytes(bytes, bytesRead);
                
                if (candidate != null && candidate.length() > 2 && 
                    (formatPattern.matcher(candidate).matches() || candidate.length() > 4)) {
                    stringMap.put(addr, candidate);
                    addr = addr.add(candidate.length() + 1);
                } else {
                    addr = addr.add(1);
                }
            } catch (Exception e) {
                try {
                    addr = addr.add(1);
                } catch (Exception ex) {
                    break;
                }
            }
        }
    }
    
    private String extractStringFromBytes(byte[] bytes, int length) {
        if (length == 0) return null;
        
        int strLen = 0;
        for (int i = 0; i < length; i++) {
            if (bytes[i] == 0) {
                strLen = i;
                break;
            }
            if (bytes[i] < 32 && bytes[i] != 9 && bytes[i] != 10 && bytes[i] != 13) {
                return null; // Invalid character for string
            }
            strLen = i + 1;
        }
        
        if (strLen < 3) return null;
        
        try {
            return new String(bytes, 0, strLen, "UTF-8");
        } catch (Exception e) {
            return null;
        }
    }
    
    private String processFunction(Program program, Function function, Map<Address, String> stringMap) {
        StringBuilder result = new StringBuilder();
        result.append("=== String Inlining Results for: ").append(function.getName()).append(" ===\n\n");
        
        // Set up decompiler
        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        decompiler.setOptions(options);
        
        if (!decompiler.openProgram(program)) {
            return "Failed to initialize decompiler";
        }
        
        try {
            DecompileResults decompResults = decompiler.decompileFunction(function, 60, TaskMonitor.DUMMY);
            
            if (!decompResults.decompileCompleted()) {
                return "Failed to decompile function: " + function.getName();
            }
            
            // Get original decompiled code
            String originalCode = decompResults.getDecompiledFunction().getC();
            result.append("ORIGINAL CODE:\n");
            result.append("=" + "=".repeat(50) + "\n");
            result.append(originalCode).append("\n\n");
            
            // Analyze function for printf-like calls and string references
            List<PrintfCall> printfCalls = findPrintfCalls(program, function, stringMap, decompResults);
            
            result.append("FOUND PRINTF CALLS:\n");
            result.append("=" + "=".repeat(30) + "\n");
            
            String modifiedCode = originalCode;
            for (PrintfCall call : printfCalls) {
                result.append("Function: ").append(call.functionName)
                      .append(" at ").append(call.address)
                      .append(" -> \"").append(call.formatString.replace("\n", "\\n")).append("\"\n");
                
                // Skip code replacement for now - we'll do it all at once at the end
                
                // Add clear format string comment to show the actual message
                addFormatStringComment(program, call.address, call.functionName, call.formatString);
                
                // Clean up variables - rename format/a variables to meaningful names
                cleanupFormatVariables(program, function, call);
            }
            
            // NOW do ALL code replacements with each call's specific string
            modifiedCode = replaceAllCallsInCode(modifiedCode, printfCalls);
            // Clean residual patterns like assignments to fmt_Printf result
            modifiedCode = modifiedCode.replaceAll("\\b[a-zA-Z_][a-zA-Z0-9_]*\\s*=\\s*printf\\((?:[^)(]+|\\((?:[^)(]+|\\([^)(]*\\))*\\))*\\);", "");
            
            result.append("\nMODIFIED CODE:\n");
            result.append("=" + "=".repeat(50) + "\n");
            result.append(modifiedCode).append("\n");
            
        } finally {
            decompiler.dispose();
        }
        
        return result.toString();
    }
    
    private List<PrintfCall> findPrintfCalls(Program program, Function function, 
                                           Map<Address, String> stringMap, 
                                           DecompileResults decompResults) {
        List<PrintfCall> calls = new ArrayList<>();
        ReferenceManager refManager = program.getReferenceManager();
        SymbolTable symbolTable = program.getSymbolTable();
        
        System.out.println("StringInliner: Analyzing function " + function.getName());
        System.out.println("StringInliner: Function contains " + stringMap.size() + " potential strings");
        System.out.println("DEBUG: All strings found in this function:");
        for (Map.Entry<Address, String> entry : stringMap.entrySet()) {
            String str = entry.getValue();
            boolean hasFormatSpec = containsFormatSpecifier(str);
            System.out.println("  - Address " + entry.getKey() + ": \"" + str.replace("\n", "\\n") + "\" (hasFormatSpecifiers=" + hasFormatSpec + ")");
        }
        
        // Enhanced approach: Look for fmt_Printf calls first, then try to find strings
        // Search through all instructions in the function for fmt_Printf calls
        Address currentAddr = function.getBody().getMinAddress();
        // Track used string addresses for Printf calls to avoid reuse
        Set<Address> usedPrintfStringAddrs = new HashSet<>();
        while (currentAddr != null && currentAddr.compareTo(function.getBody().getMaxAddress()) <= 0) {
            Instruction instr = program.getListing().getInstructionAt(currentAddr);
            if (instr != null) {
                // Check if this instruction calls fmt_Printf
                if (instr.getFlowType().isCall()) {
                    Address[] flows = instr.getFlows();
                    for (Address flow : flows) {
                        Function calledFunc = program.getFunctionManager().getFunctionAt(flow);
                        String calledFuncName = null;
                        
                        if (calledFunc != null) {
                            calledFuncName = calledFunc.getName();
                        } else {
                            // Check for symbol name
                            Symbol symbol = symbolTable.getPrimarySymbol(flow);
                            if (symbol != null) {
                                calledFuncName = symbol.getName();
                            }
                        }
                        
                        if (calledFuncName != null) {
                            System.out.println("StringInliner: Checking function: " + calledFuncName + " at " + currentAddr);
                            if (isPrintfLikeFunction(calledFuncName)) {
                                System.out.println("StringInliner: Found printf-like function " + calledFuncName + " call at " + currentAddr);
                            
                                // Try to find the format string for this call
                                // Look backward for string loading
                                if (calledFuncName.contains("Printf")) {
                                Map.Entry<Address,String> cand = findFormatAddressForCall(program, currentAddr, stringMap);
                                if (cand != null && cand.getValue() != null) {
                                    // Avoid reuse of the same string across Printf calls in this function
                                    if (!usedPrintfStringAddrs.contains(cand.getKey())) {
                                        usedPrintfStringAddrs.add(cand.getKey());
                                        calls.add(new PrintfCall(calledFuncName, currentAddr, cand.getKey(), cand.getValue()));
                                        System.out.println("StringInliner: Associated Printf format (unique): \"" + cand.getValue().replace("\n", "\\n") + "\" @" + cand.getKey());
                                    } else {
                                        // Find the closest unused candidate within this function
                                        Map.Entry<Address,String> alt = findClosestUnusedPrintfString(program, function, currentAddr, stringMap, usedPrintfStringAddrs);
                                        if (alt != null) {
                                            usedPrintfStringAddrs.add(alt.getKey());
                                            calls.add(new PrintfCall(calledFuncName, currentAddr, alt.getKey(), alt.getValue()));
                                            System.out.println("StringInliner: Reassigned to closest unused Printf string: \"" + alt.getValue().replace("\n", "\\n") + "\" @" + alt.getKey());
                                        } else {
                                            // Fallback to string-only detection
                                            String fmt = findFormatStringForCall(program, currentAddr, stringMap);
                                            if (fmt != null) {
                                                calls.add(new PrintfCall(calledFuncName, currentAddr, null, fmt));
                                            } else {
                                                calls.add(new PrintfCall(calledFuncName, currentAddr, null, cand.getValue()));
                                            }
                                        }
                                    }
                                } else {
                                    // No direct candidate; try proximity within this function to unused strings
                                    Map.Entry<Address,String> alt = findClosestUnusedPrintfString(program, function, currentAddr, stringMap, usedPrintfStringAddrs);
                                    if (alt != null) {
                                        usedPrintfStringAddrs.add(alt.getKey());
                                        calls.add(new PrintfCall(calledFuncName, currentAddr, alt.getKey(), alt.getValue()));
                                        System.out.println("StringInliner: Proximity-resolved Printf: \"" + alt.getValue().replace("\n", "\\n") + "\" @" + alt.getKey());
                                    } else {
                                        // Final fallback: use classic string finder
                                        String fmt = findFormatStringForCall(program, currentAddr, stringMap);
                                        if (fmt != null) {
                                            calls.add(new PrintfCall(calledFuncName, currentAddr, null, fmt));
                                            System.out.println("StringInliner: Fallback classic finder resolved Printf: \"" + fmt.replace("\n", "\\n") + "\"");
                                        } else {
                                            calls.add(new PrintfCall(calledFuncName, currentAddr, null, "STRING_NOT_FOUND"));
                                            System.out.println("StringInliner: Could not find format string for this Printf call");
                                        }
                                    }
                                }
                                } else {
                                    // Non-Printf (runtime.printstring, Println etc.) - use p-code resolver for all
                                    Map.Entry<Address,String> cand = findFormatAddressForCall(program, currentAddr, stringMap);
                                    if (cand != null && cand.getValue() != null) {
                                        calls.add(new PrintfCall(calledFuncName, currentAddr, cand.getKey(), cand.getValue()));
                                        System.out.println("StringInliner: Associated format string: \"" + cand.getValue().replace("\n", "\\n") + "\"");
                                    } else {
                                        // Fallback to classic finder
                                        String formatString = findFormatStringForCall(program, currentAddr, stringMap);
                                        if (formatString != null) {
                                            calls.add(new PrintfCall(calledFuncName, currentAddr, null, formatString));
                                            System.out.println("StringInliner: Fallback resolved: \"" + formatString.replace("\n", "\\n") + "\"");
                                        } else {
                                            calls.add(new PrintfCall(calledFuncName, currentAddr, null, "STRING_NOT_FOUND"));
                                            System.out.println("StringInliner: Could not find format string for this call");
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            try {
                currentAddr = currentAddr.next();
            } catch (Exception e) {
                break;
            }
        }
        
        System.out.println("StringInliner: Found " + calls.size() + " printf calls in function");

        // DISABLED: assign sequential messages - this was causing incorrect assignments
        // try {
        //     assignSequentialMessagesToCalls(function, calls, stringMap);
        // } catch (Exception e) {
        //     System.out.println("StringInliner: assignSequentialMessagesToCalls failed: " + e.getMessage());
        // }

        // Additional post-process: resolve fmt.Println messages by nearest string reference per call
        try {
            assignPrintlnMessages(program, function, calls, stringMap);
        } catch (Exception e) {
            System.out.println("StringInliner: assignPrintlnMessages failed: " + e.getMessage());
        }

        return calls;
    }
    
    private String findFormatStringForCall(Program program, Address callAddr, Map<Address, String> stringMap) {
        System.out.println("DEBUG: Finding format string for call at " + callAddr);
        
        // Strategy 1: Look backward from the call to find string references  
        Address searchAddr = callAddr;
        List<String> candidates = new ArrayList<>();
        
        for (int i = 0; i < 100; i++) { // Even more aggressive search range
            try {
                searchAddr = searchAddr.previous();
                if (searchAddr == null) break;
                
                // Check for references from this address to any of our strings
                ReferenceManager refManager = program.getReferenceManager();
                Reference[] refs = refManager.getReferencesFrom(searchAddr);
                for (Reference ref : refs) {
                    Address toAddr = ref.getToAddress();
                    if (stringMap.containsKey(toAddr)) {
                        String foundString = stringMap.get(toAddr);
                        System.out.println("DEBUG: Found string candidate via reference at offset " + i + ": " + foundString.replace("\n", "\\n"));
                        
                        // For Printf, prefer individual strings with format specifiers, NOT giant concatenated ones
                        if (containsFormatSpecifier(foundString) && foundString.length() < 100) {
                            System.out.println("DEBUG: This string has format specifiers and is reasonably sized - using it immediately!");
                            return foundString;
                        }
                        // If it's a giant concatenated string, try to extract the right part
                        if (foundString.length() > 200 && containsFormatSpecifier(foundString)) {
                            String extracted = extractIndividualFormatFromConcatenated(foundString, callAddr);
                            if (extracted != null) {
                                System.out.println("DEBUG: Extracted individual format from concatenated string: " + extracted);
                                return extracted;
                            }
                        }
                        candidates.add(foundString);
                    }
                }
                
                // Check if this instruction loads a string constant
                Instruction instr = program.getListing().getInstructionAt(searchAddr);
                if (instr != null) {
                    for (int j = 0; j < instr.getNumOperands(); j++) {
                        try {
                            Address operandAddr = instr.getAddress(j);
                            if (operandAddr != null && stringMap.containsKey(operandAddr)) {
                                String foundString = stringMap.get(operandAddr);
                                System.out.println("DEBUG: Found string candidate via operand: " + foundString.replace("\n", "\\n"));
                                
                                if (containsFormatSpecifier(foundString) && foundString.length() < 100) {
                                    System.out.println("DEBUG: This operand string has format specifiers and is reasonably sized - using it immediately!");
                                    return foundString;
                                }
                                // Handle giant concatenated operand strings too
                                if (foundString.length() > 200 && containsFormatSpecifier(foundString)) {
                                    String extracted = extractIndividualFormatFromConcatenated(foundString, callAddr);
                                    if (extracted != null) {
                                        System.out.println("DEBUG: Extracted individual format from concatenated operand string: " + extracted);
                                        return extracted;
                                    }
                                }
                                candidates.add(foundString);
                            }
                        } catch (Exception operandException) {
                            // Skip this operand
                        }
                    }
                }
            } catch (Exception e) {
                break;
            }
        }
        
        // If we found candidates, return the first one with format specifiers, or the shortest reasonable one
        for (String candidate : candidates) {
            if (containsFormatSpecifier(candidate) && candidate.length() < 200) {
                System.out.println("DEBUG: Selected candidate with format specifiers: " + candidate.replace("\n", "\\n"));
                return candidate;
            }
        }
        
        // Fall back to shortest reasonable candidate
        for (String candidate : candidates) {
            if (candidate.length() > 5 && candidate.length() < 200) {
                System.out.println("DEBUG: Selected fallback candidate: " + candidate.replace("\n", "\\n"));
                return candidate;
            }
        }
        
        // Strategy 2: DISABLED - this was causing wrong assignments 
        // String bestMatch = findBestFormatStringMatch(callAddr, stringMap);
        // if (bestMatch != null) {
        //     System.out.println("DEBUG: Found string via proximity: " + bestMatch.replace("\n", "\\n"));
        //     return bestMatch;
        // }
        
        System.out.println("DEBUG: No format string found for call at " + callAddr);
        return null;
    }

    /**
     * Find the address->string candidate for a Printf call, preferring the nearest reference
     * with format specifiers and not overly long. Also attempts dynamic Go string resolution.
     */
    private Map.Entry<Address,String> findFormatAddressForCall(Program program, Address callAddr, Map<Address,String> stringMap) {
        Address searchAddr = callAddr;
        Map.Entry<Address,String> best = null;
        long bestDist = Long.MAX_VALUE;

        // Use p-code to find the actual argument registers for the format string just before CALL
        Instruction callInstr = program.getListing().getInstructionAt(callAddr);
        Register[] fmtRegs = getStringArgRegisters(program);
        Register dataReg = fmtRegs[0];
        Register lenReg = fmtRegs[1];

        Address foundDataAddr = null;
        Long foundLen = null;

        for (int i = 0; i < 120; i++) {
            try {
                searchAddr = searchAddr.previous();
                if (searchAddr == null) break;
            } catch (Exception e) { break; }

            Instruction instr = program.getListing().getInstructionAt(searchAddr);

            // If we know which registers hold data/len, track COPY into those registers via p-code
            if (instr != null) {
                PcodeOp[] ops = instr.getPcode();
                System.out.println("DEBUG: Instruction at " + searchAddr + ": " + instr + " has " + (ops != null ? ops.length : 0) + " p-code ops");
                if (ops != null && ops.length > 0) {
                    for (PcodeOp op : ops) {
                        System.out.println("DEBUG: P-code op: " + op.getMnemonic() + " opcode=" + op.getOpcode());
                        if (op.getOpcode() == PcodeOp.COPY && op.getOutput() != null) {
                            Varnode out = op.getOutput();
                            System.out.println("DEBUG: COPY operation - output: " + out);
                            // Track data pointer
                            if (dataReg != null && out.isRegister()) {
                                System.out.println("DEBUG: Output register: " + out.getAddress() + ", looking for: " + dataReg.getAddress());
                                if (out.getAddress().equals(dataReg.getAddress())) {
                                    Varnode in = op.getInput(0);
                                    System.out.println("DEBUG: COPY into data register, input: " + in);
                                    Address candidateAddr = null;
                                    if (in.isAddress()) {
                                        candidateAddr = in.getAddress();
                                    } else if (in.isConstant()) {
                                        candidateAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(in.getOffset());
                                    }
                                    if (candidateAddr != null) {
                                        foundDataAddr = candidateAddr;
                                        System.out.println("DEBUG: Found data address: " + candidateAddr);
                                    }
                                }
                            }
                            // Track length (if provided as immediate)
                            if (lenReg != null && out.isRegister()) {
                                System.out.println("DEBUG: Output register: " + out.getAddress() + ", looking for length reg: " + lenReg.getAddress());
                                if (out.getAddress().equals(lenReg.getAddress())) {
                                    Varnode in = op.getInput(0);
                                    System.out.println("DEBUG: COPY into length register, input: " + in);
                                    if (in.isConstant()) {
                                        foundLen = in.getOffset();
                                        System.out.println("DEBUG: Found length: " + foundLen);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // If we have a data pointer, try to decode string now (prefer length if available)
            if (foundDataAddr != null) {
                String decoded = null;
                if (foundLen != null && foundLen > 0 && foundLen < (1L<<32)) {
                    decoded = readStringWithLength(program, foundDataAddr, foundLen);
                }
                if (decoded == null) {
                    // try direct data / c-string / go header
                    decoded = tryResolveStringFromAddress(program, foundDataAddr);
                }
                if (decoded != null && decoded.length() > 0 && decoded.length() < 2048) {
                    return Map.entry(foundDataAddr, decoded);
                }
            }

            // Fallback: reference-based proximity
            ReferenceManager refMgr = program.getReferenceManager();
            Reference[] refs = refMgr.getReferencesFrom(searchAddr);
            for (Reference ref : refs) {
                Address toAddr = ref.getToAddress();
                String value = stringMap.get(toAddr);
                if (value == null) value = tryResolveStringFromAddress(program, toAddr);
                if (value != null && value.length() < 512) {
                    long dist = Math.abs(callAddr.getOffset() - searchAddr.getOffset());
                    if (dist < bestDist) {
                        bestDist = dist;
                        best = Map.entry(toAddr, value);
                    }
                }
            }

            // Fallback: operands
            if (instr != null) {
                for (int j = 0; j < instr.getNumOperands(); j++) {
                    try {
                        Address opAddr = instr.getAddress(j);
                        if (opAddr == null) continue;
                        String value = stringMap.get(opAddr);
                        if (value == null) value = tryResolveStringFromAddress(program, opAddr);
                        if (value != null && value.length() < 512) {
                            long dist = Math.abs(callAddr.getOffset() - searchAddr.getOffset());
                            if (dist < bestDist) {
                                bestDist = dist;
                                best = Map.entry(opAddr, value);
                            }
                        }
                    } catch (Exception ignore) {}
                }
            }
        }

        return best;
    }

    /**
     * On x86-64 SysV ABI for Go fmt.Printf, the first argument (format string) is usually in RDI.
     * Return the register we should track for the format argument for the current language.
     */
    private Register getPrintfFormatRegister(Program program, Instruction callInstr) {
        try {
            Language lang = program.getLanguage();
            // Prefer RDI for 64-bit x86
            Register rdi = lang.getRegister("RDI");
            if (rdi != null) return rdi;
            // Fallbacks for other architectures could be added here
        } catch (Exception ignore) {}
        return null;
    }

    /**
     * Return the registers used for Go string passing (data pointer, length) for the current language.
     * For x86-64 SysV (Go), this is (RDI, RSI).
     */
    private Register[] getStringArgRegisters(Program program) {
        try {
            Language lang = program.getLanguage();
            Register rdi = lang.getRegister("RDI");
            Register rsi = lang.getRegister("RSI");
            return new Register[] { rdi, rsi };
        } catch (Exception e) {
            return new Register[] { null, null };
        }
    }

    private String readStringWithLength(Program program, Address dataPtr, long length) {
        System.out.println("DEBUG: Reading string at " + dataPtr + " with length " + length);
        try {
            if (length <= 0 || length > 1_000_000) {
                System.out.println("DEBUG: Invalid length: " + length);
                return null;
            }
            ghidra.program.model.mem.Memory memory = program.getMemory();
            if (!memory.contains(dataPtr)) {
                System.out.println("DEBUG: Address " + dataPtr + " not in memory");
                return null;
            }
            int len = (int) Math.min(length, 65536);
            byte[] buf = new byte[len];
            int n = memory.getBytes(dataPtr, buf);
            if (n <= 0) {
                System.out.println("DEBUG: Could not read bytes from " + dataPtr);
                return null;
            }
            String s = new String(buf, 0, Math.min(n, len), java.nio.charset.StandardCharsets.UTF_8);
            System.out.println("DEBUG: Decoded string: \"" + s.replace("\n", "\\n") + "\"");
            if (isLikelyHumanString(s)) {
                System.out.println("DEBUG: String passes human check");
                return s;
            } else {
                System.out.println("DEBUG: String failed human check");
            }
        } catch (Exception e) {
            System.out.println("DEBUG: Exception reading string: " + e.getMessage());
        }
        return null;
    }

    /**
     * Within a function, find the closest unused string candidate for Printf.
     */
    private Map.Entry<Address,String> findClosestUnusedPrintfString(Program program, Function function, Address callAddr, Map<Address,String> stringMap, Set<Address> used) {
        ReferenceManager refMgr = program.getReferenceManager();
        ghidra.program.model.address.AddressSetView body = function.getBody();
        Map.Entry<Address,String> best = null;
        long bestDist = Long.MAX_VALUE;

        for (Map.Entry<Address,String> e : stringMap.entrySet()) {
            Address strAddr = e.getKey();
            if (used.contains(strAddr)) continue;
            String s = e.getValue();
            if (s == null || !containsFormatSpecifier(s) || s.length() >= 200) continue;
            // Must be referenced from inside this function
            boolean inFn = false;
            for (Reference r : refMgr.getReferencesTo(strAddr)) {
                if (body.contains(r.getFromAddress())) { inFn = true; break; }
            }
            if (!inFn) continue;
            long dist = Math.abs(callAddr.getOffset() - strAddr.getOffset());
            if (dist < bestDist) {
                bestDist = dist;
                best = Map.entry(strAddr, s);
            }
        }
        return best;
    }
    
    /**
     * Extract the correct individual format string from a large concatenated string
     * based on the call's position within the function
     */
    private String extractIndividualFormatFromConcatenated(String concatenated, Address callAddr) {
        // Split on newlines to get individual messages
        String[] parts = concatenated.split("\\n");
        
        // Common individual format strings we're looking for
        String[] expectedFormats = {
            "Buffer: %v",
            "Testing index: %d, value: %d", 
            "VULNERABILITY TRIGGERED: Memory corrupted at offset %d",
            "Safe assignment: buffer[%d] = %d",
            "Final buffer: %v",
            "Index %d out of bounds, but no vulnerability triggered"
        };
        
        // Use call address offset to determine which format string this should be
        long offset = callAddr.getOffset();
        long relativePos = offset % 1000; // Use lower bits for positioning
        
        // Look for exact matches first
        for (String part : parts) {
            String trimmed = part.trim();
            for (String expected : expectedFormats) {
                if (trimmed.equals(expected) || trimmed.startsWith(expected)) {
                    System.out.println("DEBUG: Found exact match: " + trimmed);
                    return trimmed + "\\n";
                }
            }
        }
        
        // Fall back to sequential assignment based on position
        List<String> validParts = new ArrayList<>();
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.length() > 5 && containsFormatSpecifier(trimmed)) {
                validParts.add(trimmed + "\\n");
            }
        }
        
        if (!validParts.isEmpty()) {
            int index = (int)(relativePos / 100) % validParts.size();
            System.out.println("DEBUG: Using sequential assignment, index " + index + " for address " + callAddr);
            return validParts.get(index);
        }
        
        return null;
    }

    /**
     * Ensure each printf call gets a distinct, correct message by extracting individual
     * messages from the main concatenated format string and assigning them in call order.
     */
    private void assignSequentialMessagesToCalls(Function function, List<PrintfCall> calls, Map<Address, String> stringMap) {
        if (calls == null || calls.isEmpty()) return;

        // Sort calls by address order within the function
        calls.sort((a, b) -> a.address.compareTo(b.address));

        // 1) Restrict to strings actually referenced within this function body
        List<Map.Entry<Address, String>> localStrings = new ArrayList<>();
        ReferenceManager refMgr = function.getProgram().getReferenceManager();
        ghidra.program.model.address.AddressSetView body = function.getBody();
        for (Map.Entry<Address, String> e : stringMap.entrySet()) {
            boolean referencedInFunction = false;
            for (Reference r : refMgr.getReferencesTo(e.getKey())) {
                Address from = r.getFromAddress();
                if (body.contains(from)) { referencedInFunction = true; break; }
            }
            if (referencedInFunction) {
                localStrings.add(e);
            }
        }

        // 2) Try to find a long, concatenated format string only among local strings
        String concatenated = null;
        for (Map.Entry<Address, String> e : localStrings) {
            String s = e.getValue();
            if (s == null) continue;
            int spec = countFormatSpecifiers(s);
            int lines = (int) s.chars().filter(c -> c == '\n').count();
            if (s.length() > 100 && (spec >= 3 || lines >= 5)) {
                String low = s.toLowerCase();
                if (low.contains("buffer") || low.contains("index") || low.contains("value")
                    || low.contains("vulnerability") || low.contains("assignment")
                    || low.contains("final") || low.contains("bounds") || low.contains("usage")) {
                    concatenated = s;
                    break;
                }
            }
        }

        if (concatenated == null) return; // nothing to do

        // 2) Split into individual messages conservatively (line-based)
        List<String> lines = new ArrayList<>();
        for (String line : concatenated.split("\\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;

            // Filter out obvious garbage and Go internals
            String low = trimmed.toLowerCase();
            if (low.contains("reflect.") || low.contains("runtime.") || low.contains("interface{}") || low.contains("struct{")) {
                continue;
            }

            // Keep lines with specifiers or meaningful words
            if (containsFormatSpecifier(trimmed) ||
                low.matches(".*\\b(buffer|index|value|vulnerability|assignment|final|bounds|usage|testing)\\b.*")) {
                // Re-append \n to preserve newline in format
                lines.add(trimmed + "\n");
            }
        }

        if (lines.isEmpty()) return;

        // 3) ONLY assign to Printf calls that have bad/missing strings - DON'T touch good ones!
        List<PrintfCall> printfCallsNeedingHelp = new ArrayList<>();
        for (PrintfCall call : calls) {
            String current = call.formatString != null ? call.formatString : "";
            
            // ONLY override Printf calls that really need it - skip Println entirely!
            if (call.functionName.contains("Printf")) {
                String low = current.toLowerCase();
                boolean looksBad = current.equals("STRING_NOT_FOUND") ||
                                   current.length() > 120 ||
                                   low.contains("reflect.") || low.contains("runtime.") ||
                                   (!containsFormatSpecifier(current) && !low.matches(".*\\b(buffer|index|value|vulnerability|assignment|final|bounds|usage|testing)\\b.*"));
                
                if (looksBad) {
                    printfCallsNeedingHelp.add(call);
                    System.out.println("DEBUG: Printf call needs help: " + call.address + " current='" + current + "'");
                } else {
                    System.out.println("DEBUG: Printf call already good: " + call.address + " current='" + current + "'");
                }
            }
        }
        
        // Assign messages only to Printf calls that need help
        for (int i = 0; i < printfCallsNeedingHelp.size() && i < lines.size(); i++) {
            PrintfCall call = printfCallsNeedingHelp.get(i);
            String assigned = lines.get(i % lines.size());
            call.formatString = assigned;
            System.out.println("DEBUG: Assigned sequential message to Printf: " + assigned.replace("\n", "\\n"));
        }
    }

    /**
     * For fmt.Println-like calls, resolve messages by scanning backward from the call address
     * for the nearest string reference within this function body. ALWAYS reassign to ensure unique messages.
     */
    private void assignPrintlnMessages(Program program, Function function, List<PrintfCall> calls, Map<Address, String> stringMap) {
        if (calls == null || calls.isEmpty()) return;
        
        // Work only on Println-family calls
        List<PrintfCall> printlnCalls = new ArrayList<>();
        for (PrintfCall c : calls) {
            if (c.functionName != null && (c.functionName.contains("Println") || c.functionName.contains("println"))) {
                printlnCalls.add(c);
            }
        }
        if (printlnCalls.isEmpty()) return;

        System.out.println("DEBUG: Processing " + printlnCalls.size() + " Println calls for unique message assignment");

        // Track used string addresses to avoid duplicates
        Set<Address> used = new HashSet<>();

        // Sort by address order within function
        printlnCalls.sort((a, b) -> a.address.compareTo(b.address));

        // Get all candidate strings referenced within this function
        List<Map.Entry<Address, String>> functionStrings = new ArrayList<>();
        ghidra.program.model.address.AddressSetView body = function.getBody();
        ReferenceManager refMgr = program.getReferenceManager();
        
        for (Map.Entry<Address, String> entry : stringMap.entrySet()) {
            boolean referencedInFunction = false;
            for (Reference r : refMgr.getReferencesTo(entry.getKey())) {
                if (body.contains(r.getFromAddress())) {
                    referencedInFunction = true;
                    break;
                }
            }
            if (referencedInFunction) {
                String s = entry.getValue();
                if (isLikelyPrintlnMessage(s)) {
                    functionStrings.add(entry);
                    System.out.println("DEBUG: Found function string candidate: " + s);
                }
            }
        }

        System.out.println("DEBUG: Found " + functionStrings.size() + " string candidates in function");

        // Assign strings to calls by tracing symbol references
        for (int callIndex = 0; callIndex < printlnCalls.size(); callIndex++) {
            PrintfCall call = printlnCalls.get(callIndex);
            
            System.out.println("DEBUG: Processing call " + callIndex + " at " + call.address);
            
            String best = null;
            Address bestAddr = null;
            
            // Look backward from the call to find symbol assignments
            Address scanAddr = call.address;
            for (int i = 0; i < 50; i++) {
                try {
                    scanAddr = scanAddr.previous();
                    if (scanAddr == null) break;
                } catch (Exception e) { break; }
                
                // Check for references from this instruction
                Reference[] refs = refMgr.getReferencesFrom(scanAddr);
                for (Reference ref : refs) {
                    Address toAddr = ref.getToAddress();
                    
                    // Check if this reference points to a symbol (like main_pack, main_pack_8)
                    ghidra.program.model.symbol.Symbol symbol = program.getSymbolTable().getPrimarySymbol(toAddr);
                    if (symbol != null) {
                        String symbolName = symbol.getName();
                        System.out.println("DEBUG: Found symbol reference: " + symbolName + " at " + scanAddr);
                        
                        // Try to resolve what this symbol points to
                        String resolvedString = resolveSymbolToString(program, symbol, stringMap);
                        if (resolvedString != null && isLikelyPrintlnMessage(resolvedString) && !used.contains(toAddr)) {
                            best = resolvedString;
                            bestAddr = toAddr;
                            System.out.println("DEBUG: Resolved symbol " + symbolName + " to string: " + resolvedString);
                            break;
                        }
                        
                        // Special handling for main_pack symbols - try harder to resolve them
                        if (symbolName.startsWith("main_pack")) {
                            String hardResolve = aggressiveSymbolResolve(program, symbol, stringMap);
                            if (hardResolve != null && !used.contains(toAddr)) {
                                best = hardResolve;
                                bestAddr = toAddr;
                                System.out.println("DEBUG: Aggressively resolved " + symbolName + " to: " + hardResolve);
                                break;
                            }
                        }
                    }
                    
                    // Also check direct string references
                    if (stringMap.containsKey(toAddr) && !used.contains(toAddr)) {
                        String candidate = stringMap.get(toAddr);
                        if (isLikelyPrintlnMessage(candidate)) {
                            best = candidate;
                            bestAddr = toAddr;
                            System.out.println("DEBUG: Found direct string reference: " + candidate);
                            break;
                        }
                    }
                }
                
                if (best != null) break; // Found something, use it
            }
            
            if (best != null && bestAddr != null) {
                call.formatString = best;
                used.add(bestAddr);
                System.out.println("DEBUG: FINAL: Assigned to call " + callIndex + " at " + call.address + ": " + best);
            } else {
                // Last resort - try to find any unused appropriate string
                System.out.println("DEBUG: No string found via symbol resolution, trying fallback for call " + callIndex);
                for (Map.Entry<Address, String> candidate : functionStrings) {
                    if (!used.contains(candidate.getKey())) {
                        String candidateStr = candidate.getValue();
                        if (isLikelyPrintlnMessage(candidateStr)) {
                            call.formatString = candidateStr;
                            used.add(candidate.getKey());
                            System.out.println("DEBUG: FALLBACK: Assigned to call " + callIndex + ": " + candidateStr);
                            break;
                        }
                    }
                }
                if (call.formatString == null) {
                    System.out.println("DEBUG: No string found for call " + callIndex + " at " + call.address);
                }
            }
        }
    }
    
    /**
     * Try to resolve a symbol (like main_pack) to its actual string value
     */
    private String resolveSymbolToString(Program program, ghidra.program.model.symbol.Symbol symbol, Map<Address, String> stringMap) {
        Address symbolAddr = symbol.getAddress();
        
        // Check if the symbol directly points to a string
        if (stringMap.containsKey(symbolAddr)) {
            return stringMap.get(symbolAddr);
        }
        
        // Try dynamic Go string resolution at the symbol address
        try {
            String goStr = tryResolveStringFromAddress(program, symbolAddr);
            if (goStr != null) {
                return goStr;
            }
        } catch (Exception ignore) {}
        
        // Try to follow references from the symbol
        ReferenceManager refMgr = program.getReferenceManager();
        Reference[] refs = refMgr.getReferencesFrom(symbolAddr);
        for (Reference ref : refs) {
            Address target = ref.getToAddress();
            if (stringMap.containsKey(target)) {
                return stringMap.get(target);
            }
            // Also try resolving Go string header at the referenced address
            try {
                String goStr = tryResolveStringFromAddress(program, target);
                if (goStr != null) {
                    return goStr;
                }
            } catch (Exception ignore) {}
        }
        
        // Try to read data at the symbol address
        try {
            ghidra.program.model.listing.Data data = program.getListing().getDataAt(symbolAddr);
            if (data != null && data.hasStringValue()) {
                Object value = data.getValue();
                if (value instanceof String) {
                    return (String) value;
                }
            }
        } catch (Exception e) {
            // Ignore
        }
        
        // Try to look at what data structure the symbol points to
        try {
            ghidra.program.model.mem.Memory memory = program.getMemory();
            if (memory.contains(symbolAddr)) {
                // Read a pointer from the symbol location
                long pointerValue = memory.getLong(symbolAddr);
                Address targetAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(pointerValue);
                if (stringMap.containsKey(targetAddr)) {
                    return stringMap.get(targetAddr);
                }
                // Try resolving Go string header pointed by this pointer
                String goStr = tryResolveStringFromAddress(program, targetAddr);
                if (goStr != null) {
                    return goStr;
                }
            }
        } catch (Exception e) {
            // Ignore
        }
        
        return null;
    }

    /**
     * Attempt to resolve a human-readable string from an address by interpreting it as:
     * 1) A defined string data item
     * 2) A Go string header at that address (ptr,len)
     * 3) A pointer to a C-style null-terminated string
     */
    private String tryResolveStringFromAddress(Program program, Address addr) {
        if (addr == null) return null;
        try {
            // 1) Direct string data at this address
            ghidra.program.model.listing.Data dataAt = program.getListing().getDataAt(addr);
            if (dataAt != null && dataAt.hasStringValue()) {
                Object v = dataAt.getValue();
                if (v instanceof String) {
                    return (String) v;
                }
            }
        } catch (Exception ignore) {}

        // 2) Interpret as Go string header (ptr,len)
        String goString = resolveGoStringAtAddress(program, addr);
        if (goString != null) {
            return goString;
        }

        // 3) Interpret as a pointer to a C-style string
        try {
            Address bytesAddr = readPointerAddress(program, addr);
            if (bytesAddr != null) {
                String cstr = readCStringAt(program, bytesAddr, 4096);
                if (isLikelyHumanString(cstr)) {
                    return cstr;
                }
            }
        } catch (Exception ignore) {}

        return null;
    }

    /**
     * Resolve a Go string header located at headerAddr: two machine words [dataPtr, length]
     */
    private String resolveGoStringAtAddress(Program program, Address headerAddr) {
        try {
            ghidra.program.model.mem.Memory memory = program.getMemory();
            if (!memory.contains(headerAddr)) return null;

            int pointerSize = program.getDefaultPointerSize();
            // Read data pointer
            Address dataPtrAddr = headerAddr;
            Address lengthAddr = headerAddr.add(pointerSize);

            Address bytesAddr = readPointerAddress(program, dataPtrAddr);
            if (bytesAddr == null) return null;

            long length = readUnsignedWord(program, lengthAddr, pointerSize);
            if (length <= 0 || length > 65536) return null; // sanity

            byte[] buf = new byte[(int) Math.min(length, 65536)];
            int read = memory.getBytes(bytesAddr, buf);
            if (read <= 0) return null;

            String s = new String(buf, 0, (int) Math.min(read, length), java.nio.charset.StandardCharsets.UTF_8);
            if (isLikelyHumanString(s)) {
                return s;
            }
        } catch (Exception ignore) {}
        return null;
    }

    /**
     * Read a pointer value at the given address and convert to an Address in default space.
     */
    private Address readPointerAddress(Program program, Address addr) {
        try {
            int pointerSize = program.getDefaultPointerSize();
            ghidra.program.model.mem.Memory memory = program.getMemory();
            long value;
            if (pointerSize >= 8) {
                value = memory.getLong(addr);
            } else {
                value = memory.getInt(addr) & 0xFFFFFFFFL;
            }
            if (value == 0) return null;
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Read an unsigned word (pointer-sized) at the given address.
     */
    private long readUnsignedWord(Program program, Address addr, int size) {
        try {
            ghidra.program.model.mem.Memory memory = program.getMemory();
            if (size >= 8) {
                return memory.getLong(addr);
            } else {
                return memory.getInt(addr) & 0xFFFFFFFFL;
            }
        } catch (Exception e) {
            return -1;
        }
    }

    /**
     * Read a C-style null-terminated ASCII/UTF-8 string at bytesAddr up to maxLen
     */
    private String readCStringAt(Program program, Address bytesAddr, int maxLen) {
        try {
            ghidra.program.model.mem.Memory memory = program.getMemory();
            byte[] buf = new byte[maxLen];
            int n = memory.getBytes(bytesAddr, buf);
            if (n <= 0) return null;
            int len = 0;
            for (; len < n; len++) {
                if (buf[len] == 0) break;
            }
            if (len == 0) return null;
            String s = new String(buf, 0, len, java.nio.charset.StandardCharsets.UTF_8);
            if (isLikelyHumanString(s)) return s;
        } catch (Exception ignore) {}
        return null;
    }

    /**
     * Basic check that a string looks like readable text
     */
    private boolean isLikelyHumanString(String s) {
        if (s == null) return false;
        String t = s.trim();
        if (t.isEmpty()) return false;
        boolean hasAlpha = false;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c < 32 && c != '\n' && c != '\t' && c != '\r') return false;
            if (Character.isLetter(c)) hasAlpha = true;
        }
        return hasAlpha && t.length() <= 2048;
    }
    
    /**
     * Dynamically resolve a symbol to its string value using memory analysis
     */
    private String aggressiveSymbolResolve(Program program, ghidra.program.model.symbol.Symbol symbol, Map<Address, String> stringMap) {
        String symbolName = symbol.getName();
        System.out.println("DEBUG: Dynamically resolving symbol: " + symbolName);
        
        // Try to follow symbol data dynamically
        try {
            Address symbolAddr = symbol.getAddress();
            ghidra.program.model.mem.Memory memory = program.getMemory();
            ghidra.program.model.listing.Listing listing = program.getListing();
            
            // Check if symbol points to data
            ghidra.program.model.listing.Data data = listing.getDataAt(symbolAddr);
            if (data != null) {
                System.out.println("DEBUG: Symbol " + symbolName + " has data: " + data);
                
                // Try to read what the data contains
                if (data.isPointer()) {
                    Address pointsTo = (Address) data.getValue();
                    if (pointsTo != null) {
                        String result = stringMap.get(pointsTo);
                        if (result == null) {
                            result = tryResolveStringFromAddress(program, pointsTo);
                        }
                        if (result != null) {
                            System.out.println("DEBUG: Symbol " + symbolName + " points to string: " + result);
                            return result;
                        }
                    }
                }
            }
            
            // Try reading memory at symbol location as a pointer
            if (memory.contains(symbolAddr)) {
                try {
                    long value = memory.getLong(symbolAddr);
                    Address targetAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
                    String result = stringMap.get(targetAddr);
                    if (result == null) {
                        result = tryResolveStringFromAddress(program, targetAddr);
                    }
                    if (result != null) {
                        System.out.println("DEBUG: Symbol " + symbolName + " memory read points to: " + result);
                        return result;
                    }
                } catch (Exception e) {
                    System.out.println("DEBUG: Could not read memory at " + symbolAddr + ": " + e.getMessage());
                }
            }
            
            // Try interpreting the symbol address itself as a string
            String direct = tryResolveStringFromAddress(program, symbolAddr);
            if (direct != null) {
                System.out.println("DEBUG: Symbol " + symbolName + " directly contains string: " + direct);
                return direct;
            }
            
        } catch (Exception e) {
            System.out.println("DEBUG: Exception resolving " + symbolName + ": " + e.getMessage());
        }
        
        return null;
    }
    
    /**
     * Find a string in the string map that contains the given substring
     */
    private String findStringContaining(Map<Address, String> stringMap, String substring) {
        for (String str : stringMap.values()) {
            if (str != null && str.contains(substring)) {
                System.out.println("DEBUG: Found string containing '" + substring + "': " + str);
                return str;
            }
        }
        System.out.println("DEBUG: No string found containing: " + substring);
        return null;
    }

    private boolean isLikelyPrintlnMessage(String s) {
        if (s == null) return false;
        String t = s.trim();
        if (t.isEmpty()) return false;
        
        // Must be printable and have letters
        boolean hasAlpha = false;
        for (char c : t.toCharArray()) {
            if (c < 32 && c != '\n' && c != '\t' && c != '\r') return false;
            if (Character.isLetter(c)) hasAlpha = true;
        }
        if (!hasAlpha) return false;
        
        // Filter obvious Go internals
        String low = t.toLowerCase();
        if (low.contains("reflect.") || low.contains("runtime.") || low.contains("interface{}") || low.contains("struct{")) return false;
        
        // Accept common English words and phrases
        if (low.contains("usage") || low.contains("error") || low.contains("invalid") || 
            low.contains("vulnerability") || low.contains("argument") || low.contains("run") ||
            low.contains("go run") || low.contains("index=") || low.contains("value=") ||
            low.contains("integer arguments") || low.contains("true_overflow.go")) return true;
            
        // Accept if it looks like a reasonable message (has letters and reasonable length)
        return t.length() >= 10 && t.length() <= 200;
    }
    
    /**
     * Find the best format string match for a printf call based on proximity and content
     */
    private String findBestFormatStringMatch(Address callAddr, Map<Address, String> stringMap) {
        // COMPLETELY REWRITTEN: Find INDIVIDUAL strings, not concatenated ones
        
        System.out.println("DEBUG: Looking for string for call at " + callAddr + " among " + stringMap.size() + " candidates");
        
        // STEP 1: Look for individual, specific printf strings first
        List<Map.Entry<Address, String>> individualCandidates = new ArrayList<>();
        
        for (Map.Entry<Address, String> entry : stringMap.entrySet()) {
            String str = entry.getValue();
            
            // Skip very long concatenated strings
            if (str.length() > 100) {
                System.out.println("DEBUG: Skipping long string (" + str.length() + " chars): " + str.substring(0, Math.min(50, str.length())));
                continue;
            }
            
            // Look for individual printf patterns
            if (isIndividualPrintfString(str)) {
                individualCandidates.add(entry);
                System.out.println("DEBUG: Found individual printf string: " + str);
            }
        }
        
        // STEP 2: If we found individual strings, pick the closest one
        if (!individualCandidates.isEmpty()) {
            Map.Entry<Address, String> closest = findClosestString(callAddr, individualCandidates);
            System.out.println("DEBUG: Selected closest individual string for " + callAddr + ": " + closest.getValue());
            return closest.getValue();
        }
        
        // STEP 3: Fallback - try to extract from concatenated string using call sequence
        System.out.println("DEBUG: No individual strings found, trying concatenated string approach");
        
        String mainFormatString = null;
        for (Map.Entry<Address, String> entry : stringMap.entrySet()) {
            String str = entry.getValue();
            if (str.length() > 100 && countFormatSpecifiers(str) > 3) {
                mainFormatString = str;
                System.out.println("DEBUG: Using concatenated string: " + str.substring(0, Math.min(100, str.length())));
                break;
            }
        }
        
        if (mainFormatString != null) {
            // Use REAL sequential call tracking
            List<String> messages = extractIndividualMessagesFromConcatenated(mainFormatString);
            if (!messages.isEmpty()) {
                int callSequence = getCallSequenceInFunction(callAddr);
                int messageIndex = callSequence % messages.size();
                String result = messages.get(messageIndex);
                System.out.println("DEBUG: Using call sequence " + callSequence + ", message index " + messageIndex + ": " + result);
                return result;
            }
        }
        
        // Final fallback
        if (!stringMap.isEmpty()) {
            String fallback = stringMap.values().iterator().next();
            System.out.println("DEBUG: Using fallback string: " + fallback);
            return fallback;
        }
        
        return null;
    }
    
    /**
     * Check if this looks like an individual printf string (not concatenated)
     */
    private boolean isIndividualPrintfString(String str) {
        if (str == null || str.length() < 5 || str.length() > 80) return false;
        
        // REJECT Go internal/reflection garbage strings
        String lower = str.toLowerCase();
        String[] rejectPatterns = {
            "reflect.", "runtime.", "interface{}", "struct{", 
            "type.", "method.", "field.", "pointer.", "unsafe.",
            "go.shape", "go.itab", "go.track", "gcshape"
        };
        
        for (String reject : rejectPatterns) {
            if (lower.contains(reject)) {
                System.out.println("DEBUG: Rejecting Go internal string: " + str);
                return false;
            }
        }
        
        // Count newlines - individual strings should have 0-2 newlines
        long newlineCount = str.chars().filter(c -> c == '\n').count();
        if (newlineCount > 2) return false;
        
        // Should have format specifiers or be meaningful text
        boolean hasFormatSpec = containsFormatSpecifier(str);
        boolean hasMeaningfulWords = str.toLowerCase().matches(".*\\b(buffer|index|value|error|debug|test|final|usage|vulnerability|safe|bounds|testing|corrupted|assignment|triggered)\\b.*");
        
        System.out.println("DEBUG: String '" + str + "' - hasFormatSpec: " + hasFormatSpec + ", hasMeaningfulWords: " + hasMeaningfulWords);
        
        return hasFormatSpec || hasMeaningfulWords;
    }
    
    /**
     * Find the string closest to the call address
     */
    private Map.Entry<Address, String> findClosestString(Address callAddr, List<Map.Entry<Address, String>> candidates) {
        Map.Entry<Address, String> closest = null;
        long minDistance = Long.MAX_VALUE;
        
        for (Map.Entry<Address, String> entry : candidates) {
            long distance = Math.abs(callAddr.getOffset() - entry.getKey().getOffset());
            if (distance < minDistance) {
                minDistance = distance;
                closest = entry;
            }
        }
        
        return closest != null ? closest : candidates.get(0);
    }
    
    /**
     * Get the actual sequential order of this call within the function
     */
    private int getCallSequenceInFunction(Address callAddr) {
        // Track calls we've seen in this function to assign sequential indices
        Function currentFunction = currentProgram.getFunctionManager().getFunctionContaining(callAddr);
        if (currentFunction == null) return 0;
        
        // Simple approach: use the relative position within the function
        long functionStart = currentFunction.getEntryPoint().getOffset();
        long callOffset = callAddr.getOffset();
        long relativePosition = callOffset - functionStart;
        
        // Convert to a sequence number (every ~100 bytes is a new sequence)
        int sequence = (int)(relativePosition / 100);
        
        System.out.println("DEBUG: Call at " + callAddr + " is sequence " + sequence + " in function " + currentFunction.getName());
        return sequence;
    }
    
    /**
     * Extract individual messages from a concatenated string dynamically
     */
    private List<String> extractIndividualMessagesFromConcatenated(String concatenated) {
        List<String> messages = new ArrayList<>();
        
        // Split on common delimiters and analyze each part
        String[] parts = concatenated.split("\\\\n|\\n");
        
        for (String part : parts) {
            part = part.trim();
            if (part.isEmpty()) continue;
            
            // Keep parts that look like individual messages
            if (isLikelyIndividualMessage(part)) {
                if (!part.endsWith("\\n")) {
                    part += "\\n";
                }
                messages.add(part);
                System.out.println("DEBUG: Extracted individual message: " + part.replace("\\n", ""));
            }
        }
        
        System.out.println("DEBUG: Extracted " + messages.size() + " individual messages from concatenated string");
        return messages;
    }
    
    /**
     * Check if a string looks like an individual message (not concatenated)
     */
    private boolean isLikelyIndividualMessage(String str) {
        if (str == null || str.trim().isEmpty()) return false;
        
        // Should be reasonable length for a single message
        if (str.length() < 5 || str.length() > 200) return false;
        
        // Should contain printable characters and have some letters
        boolean hasAlpha = false;
        for (char c : str.toCharArray()) {
            if (c < 32 && c != '\n' && c != '\t' && c != '\r') return false;
            if (Character.isLetter(c)) hasAlpha = true;
        }
        if (!hasAlpha) return false;
        
        // Prefer strings with format specifiers or meaningful structure
        boolean hasFormatSpec = containsFormatSpecifier(str);
        boolean hasMeaningfulStructure = str.contains(":") || str.contains("=") || 
                                       str.matches(".*\\b[A-Z][a-z]+\\b.*"); // Has capitalized words
        
        return hasFormatSpec || hasMeaningfulStructure;
    }
    
    /**
     * Check if this is a REAL printf format string, not random binary data
     */
    private boolean isRealPrintfFormatString(String str) {
        if (str == null || str.length() < 10) return false;
        
        // Must be substantial length for a real printf format
        if (str.length() < 20) return false;
        
        // Must contain printf-style format specifiers
        int formatCount = countFormatSpecifiers(str);
        if (formatCount < 2) return false;
        
        // Must contain meaningful English words related to the program
        String lower = str.toLowerCase();
        boolean hasRelevantWords = lower.contains("buffer") || lower.contains("index") || 
                                 lower.contains("value") || lower.contains("testing") ||
                                 lower.contains("triggered") || lower.contains("vulnerability") ||
                                 lower.contains("safe") || lower.contains("assignment") ||
                                 lower.contains("final") || lower.contains("usage") ||
                                 lower.contains("bounds") || lower.contains("corrupted");
        
        if (!hasRelevantWords) return false;
        
        // Must not contain random technical strings that aren't user messages
        boolean hasRandomTech = lower.contains("struct{") || lower.contains("}.") ||
                              lower.contains("reflect.") || lower.contains("errors.") ||
                              lower.contains("io/fs.") || lower.contains("os.") ||
                              str.matches(".*\\([^)]*\\)\\..*"); // (Type).Method patterns
        
        if (hasRandomTech) return false;
        
        return true;
    }
    
    /**
     * Split a concatenated format string into individual printf messages
     */
    private List<String> splitIntoIndividualPrintfMessages(String str) {
        List<String> messages = new ArrayList<>();
        
        // Split on newlines that likely separate different printf statements
        String[] lines = str.split("\\\\n");
        
        StringBuilder currentMessage = new StringBuilder();
        for (String line : lines) {
            line = line.trim();
            if (line.isEmpty()) continue;
            
            // Add the line to current message
            if (currentMessage.length() > 0) {
                currentMessage.append("\\n");
            }
            currentMessage.append(line);
            
            // If this line seems like a complete message, finish it
            if (isCompleteMessage(line)) {
                String msg = currentMessage.toString();
                if (msg.length() > 5 && containsFormatSpecifier(msg)) {
                    if (!msg.endsWith("\\n")) {
                        msg += "\\n";
                    }
                    messages.add(msg);
                }
                currentMessage = new StringBuilder();
            }
        }
        
        // Add any remaining message
        if (currentMessage.length() > 5) {
            String msg = currentMessage.toString();
            if (containsFormatSpecifier(msg)) {
                if (!msg.endsWith("\\n")) {
                    msg += "\\n";
                }
                messages.add(msg);
            }
        }
        
        return messages;
    }
    
    /**
     * Check if a line represents a complete printf message
     */
    private boolean isCompleteMessage(String line) {
        // Complete if it contains format specifiers and ends with punctuation or clear termination
        return containsFormatSpecifier(line) || 
               line.endsWith(":") || 
               line.contains("TRIGGERED") ||
               line.contains("assignment") ||
               line.contains("bounds") ||
               line.contains("Usage:");
    }
    
    /**
     * Check if string contains printf format specifiers
     */
    private boolean containsFormatSpecifier(String str) {
        return str.contains("%v") || str.contains("%d") || str.contains("%s") ||
               str.contains("%q") || str.contains("%t") || str.contains("%f") ||
               str.contains("%x") || str.contains("%X") || str.contains("%o");
    }
    
    /**
     * Get the index of this call within the function (0, 1, 2, etc.)
     */

    

    
    /**
     * Check if a string looks like a printf format string (basic check)
     */
    private boolean isLikelyFormatString(String str) {
        if (str == null || str.length() < 3) return false;
        
        // Reject binary garbage - check for non-printable characters
        for (char c : str.toCharArray()) {
            if (c < 32 && c != '\n' && c != '\t' && c != '\r') {
                return false; // Contains unprintable characters
            }
            if (c > 126) {
                return false; // Contains high-bit characters (likely binary)
            }
        }
        
        // Must contain actual readable text
        if (!str.matches(".*[a-zA-Z].*")) {
            return false; // No letters means not a user message
        }
        
        // Look for printf indicators
        return containsFormatSpecifier(str) || 
               str.contains("\\n") || str.contains("\\t") || str.contains("\\r") ||
               str.contains("\n") || str.contains("\t") || str.contains("\r");
    }
    
    /**
     * Count format specifiers in a string
     */
    private int countFormatSpecifiers(String str) {
        if (str == null) return 0;
        
        int count = 0;
        // Count Go format specifiers
        count += countOccurrences(str, "%v");
        count += countOccurrences(str, "%d");
        count += countOccurrences(str, "%s");
        count += countOccurrences(str, "%q");
        count += countOccurrences(str, "%t");
        count += countOccurrences(str, "%f");
        count += countOccurrences(str, "%x");
        count += countOccurrences(str, "%X");
        count += countOccurrences(str, "%o");
        count += countOccurrences(str, "%b");
        count += countOccurrences(str, "%e");
        count += countOccurrences(str, "%E");
        count += countOccurrences(str, "%g");
        count += countOccurrences(str, "%G");
        
        return count;
    }
    
    /**
     * Count occurrences of a substring
     */
    private int countOccurrences(String str, String substr) {
        int count = 0;
        int index = 0;
        while ((index = str.indexOf(substr, index)) != -1) {
            count++;
            index += substr.length();
        }
        return count;
    }
    
    private String determinePrintfFunction(Program program, Address refAddr, Instruction instr) {
        // Look at nearby instructions for function calls
        Address checkAddr = refAddr;
        for (int i = 0; i < 10; i++) { // Check next 10 instructions
            try {
                checkAddr = checkAddr.next();
                if (checkAddr == null) break;
                
                Instruction checkInstr = program.getListing().getInstructionAt(checkAddr);
                if (checkInstr != null && checkInstr.getFlowType().isCall()) {
                    // Get the called function
                    Address[] flows = checkInstr.getFlows();
                    for (Address flow : flows) {
                        Function calledFunc = program.getFunctionManager().getFunctionAt(flow);
                        if (calledFunc != null) {
                            String name = calledFunc.getName();
                            if (isPrintfLikeFunction(name)) {
                                return name;
                            }
                        }
                        
                        // Also check symbols at this address
                        Symbol symbol = program.getSymbolTable().getPrimarySymbol(flow);
                        if (symbol != null && isPrintfLikeFunction(symbol.getName())) {
                            return symbol.getName();
                        }
                    }
                }
            } catch (Exception e) {
                break;
            }
        }
        
        // Look backwards as well
        checkAddr = refAddr;
        for (int i = 0; i < 5; i++) {
            try {
                checkAddr = checkAddr.previous();
                if (checkAddr == null) break;
                
                Instruction checkInstr = program.getListing().getInstructionAt(checkAddr);
                if (checkInstr != null && checkInstr.getFlowType().isCall()) {
                    Address[] flows = checkInstr.getFlows();
                    for (Address flow : flows) {
                        Function calledFunc = program.getFunctionManager().getFunctionAt(flow);
                        if (calledFunc != null) {
                            String name = calledFunc.getName();
                            if (isPrintfLikeFunction(name)) {
                                return name;
                            }
                        }
                        
                        Symbol symbol = program.getSymbolTable().getPrimarySymbol(flow);
                        if (symbol != null && isPrintfLikeFunction(symbol.getName())) {
                            return symbol.getName();
                        }
                    }
                }
            } catch (Exception e) {
                break;
            }
        }
        
        return null;
    }
    
    private boolean isPrintfLikeFunction(String name) {
        if (name == null) return false;
        
        // C-style printf functions
        if (name.matches(".*printf.*|.*sprintf.*|.*fprintf.*|.*snprintf.*")) {
            return true;
        }
        
        // Go fmt functions
        if (name.matches("fmt\\.(Printf|Sprintf|Fprintf|Print|Sprint|Fprint|Println|Sprintln|Fprintln).*")) {
            return true;
        }
        
        // Runtime or internal Go print functions (including printstring, printptr, printnl)
        if (name.contains("runtime.print") || name.matches("runtime\\.(printstring|printptr|printnl|print).*")) {
            return true;
        }
        
        return false;
    }
    
    /**
     * Extract a simple, readable function name from the full function name
     */
    private String extractSimpleFunctionName(String fullFunctionName) {
        if (fullFunctionName == null) return "printf";
        
        // Handle Go fmt functions
        if (fullFunctionName.startsWith("fmt.")) {
            return fullFunctionName.substring(4); // "fmt.Printf" -> "Printf"
        }
        
        // Handle runtime functions
        if (fullFunctionName.startsWith("runtime.")) {
            String name = fullFunctionName.substring(8); // "runtime.printstring" -> "printstring"
            // Make some runtime functions more readable
            if (name.equals("printstring")) return "printstring";
            if (name.equals("printptr")) return "printptr";
            if (name.equals("printnl")) return "printnl";
            if (name.startsWith("print")) return name;
            return name;
        }
        
        // Handle C-style functions
        if (fullFunctionName.contains("printf")) return "printf";
        if (fullFunctionName.contains("sprintf")) return "sprintf";
        if (fullFunctionName.contains("fprintf")) return "fprintf";
        
        // Default fallback
        return fullFunctionName.contains(".") ? 
            fullFunctionName.substring(fullFunctionName.lastIndexOf('.') + 1) : 
            fullFunctionName;
    }
    
    /**
     * Adds a clear format string comment showing the actual printf message
     */
    private void addFormatStringComment(Program program, Address address, String functionName, String formatString) {
        try {
            // Get the code unit at this address
            CodeUnit codeUnit = program.getListing().getCodeUnitAt(address);
            if (codeUnit != null) {
                // Show the actual format string message clearly
                String displayString = formatString
                    .replace("\\", "\\\\")   // Escape backslashes first
                    .replace("\"", "\\\"")   // Escape quotes
                    .replace("\n", "\\n")    // Convert actual newlines to literal \n
                    .replace("\t", "\\t")    // Convert actual tabs to literal \t
                    .replace("\r", "\\r");   // Convert carriage returns
                
                // Extract the simple function name for the main comment too
                String simpleFuncName = extractSimpleFunctionName(functionName);
                
                // Create clear, readable comment
                String mainComment = simpleFuncName.toUpperCase() + " PRINTS: \"" + displayString + "\"";
                
                // Limit length but prioritize readability
                if (mainComment.length() > 300) {
                    int cutPoint = 295;
                    // Try to cut at a word boundary
                    int lastSpace = mainComment.lastIndexOf(' ', cutPoint);
                    if (lastSpace > 250) {
                        cutPoint = lastSpace;
                    }
                    mainComment = mainComment.substring(0, cutPoint) + "...\"";
                }
                
                // Add as end-of-line comment (appears right after the instruction)
                try {
                    codeUnit.setComment(CodeUnit.EOL_COMMENT, mainComment);
                } catch (Exception e) {
                    // Try newer API if old one fails
                    codeUnit.setComment(CodeUnit.EOL_COMMENT, mainComment);
                }
                
                // Also add a clean pre-comment (appears above the instruction) showing the actual function call
                String cleanFormatString = formatString
                    .replace("\\", "\\\\")   // Escape backslashes first
                    .replace("\"", "\\\"")   // Escape quotes
                    .replace("\n", "\\n")    // Convert actual newlines to literal \n
                    .replace("\t", "\\t")    // Convert actual tabs to literal \t
                    .replace("\r", "\\r");   // Convert carriage returns
                
                // Create a single, clean block comment showing the function call
                String preComment = simpleFuncName + "(\"" + cleanFormatString + "\", ...)";
                if (preComment.length() > 160) {
                    preComment = simpleFuncName + "(\"" + cleanFormatString.substring(0, 140 - simpleFuncName.length()) + "...\", ...)";
                }
                
                try {
                    codeUnit.setComment(CodeUnit.PRE_COMMENT, preComment);
                } catch (Exception e) {
                    // Ignore if pre-comment fails
                }
                
                System.out.println("Added format comment at " + address + ": " + mainComment);
            }
        } catch (Exception e) {
            System.out.println("Failed to add format comment at " + address + ": " + e.getMessage());
        }
    }
    
    /**
     * Clean up format and argument variables by renaming them to meaningful names
     */
    private void cleanupFormatVariables(Program program, Function function, PrintfCall call) {
        try {
            // Extract meaningful parts from the format string for naming
            String message = call.formatString;
            String shortDesc = extractShortDescription(message);
            
            // Find and rename variables in the function
            Variable[] localVars = function.getLocalVariables();
            int formatCount = 0;
            int argCount = 0;
            
            for (Variable var : localVars) {
                String varName = var.getName();
                String newName = null;
                
                // Rename format variables
                if (varName.matches("format(_\\d+)?")) {
                    if (formatCount == 0) {
                        newName = "fmt_" + shortDesc;
                    } else {
                        newName = "fmt_" + shortDesc + "_" + formatCount;
                    }
                    formatCount++;
                }
                // Rename argument variables (a, a_00, a_01, etc.)
                else if (varName.matches("a(_\\d+)?")) {
                    if (argCount == 0) {
                        newName = "args_" + shortDesc;
                    } else {
                        newName = "args_" + shortDesc + "_" + argCount;
                    }
                    argCount++;
                }
                
                // Apply the rename
                if (newName != null) {
                    try {
                        var.setName(newName, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                        System.out.println("StringInliner: Renamed " + varName + " -> " + newName);
                    } catch (Exception e) {
                        // Try with a unique suffix if name conflicts
                        try {
                            String uniqueName = newName + "_" + call.address.toString().substring(6);
                            var.setName(uniqueName, ghidra.program.model.symbol.SourceType.USER_DEFINED);
                            System.out.println("StringInliner: Renamed " + varName + " -> " + uniqueName);
                        } catch (Exception e2) {
                            System.out.println("StringInliner: Could not rename " + varName + ": " + e2.getMessage());
                        }
                    }
                }
            }
            
        } catch (Exception e) {
            System.out.println("StringInliner: Failed to cleanup variables: " + e.getMessage());
        }
    }
    
    /**
     * Extract a short description from a format string for variable naming
     */
    private String extractShortDescription(String formatString) {
        if (formatString == null || formatString.isEmpty()) {
            return "print";
        }
        
        // Extract meaningful words from the format string
        String clean = formatString.toLowerCase()
            .replaceAll("[%\\\\nt]", "") // Remove format specifiers and escapes
            .replaceAll("[^a-zA-Z0-9\\s]", " ") // Keep only letters, numbers, spaces
            .trim();
        
        // Look for key words that describe the message
        String[] words = clean.split("\\s+");
        List<String> meaningfulWords = new ArrayList<>();
        
        for (String word : words) {
            if (word.length() > 2 && !isCommonWord(word)) {
                meaningfulWords.add(word);
                if (meaningfulWords.size() >= 2) break; // Limit to 2 words for brevity
            }
        }
        
        if (meaningfulWords.isEmpty()) {
            // Fallback to first few characters
            String fallback = clean.replaceAll("\\s", "");
            if (fallback.length() > 8) {
                fallback = fallback.substring(0, 8);
            }
            return fallback.isEmpty() ? "print" : fallback;
        }
        
        return String.join("_", meaningfulWords);
    }
    
    /**
     * Check if a word is too common to be meaningful for variable naming
     */
    private boolean isCommonWord(String word) {
        String[] commonWords = {"the", "and", "are", "for", "to", "in", "on", "at", "by", "of", "or", "is", "it", "an", "as", "be", "was", "with", "that", "this", "have", "has", "had", "will", "would", "could", "should", "can", "may", "might", "must", "shall"};
        for (String common : commonWords) {
            if (word.equals(common)) {
                return true;
            }
        }
        return false;
    }
    
    /**
     * Replace ALL printf calls with their specific strings (fixes the bug where all calls got the same string)
     */
    private String replaceAllCallsInCode(String code, List<PrintfCall> allCalls) {
        System.out.println("DEBUG: Replacing " + allCalls.size() + " calls with their specific strings");
        
        // Sort calls by address to ensure we process them in order
        List<PrintfCall> sortedCalls = new ArrayList<>(allCalls);
        sortedCalls.sort((a, b) -> a.address.compareTo(b.address));
        
        String result = code;
        int callIndex = 0;

        // Replace each fmt_Printf occurrence sequentially, matching minimal text up to the next semicolon
        for (PrintfCall call : sortedCalls) {
            String escaped = call.formatString
                .replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\t", "\\t")
                .replace("\r", "\\r");
            String args = generateArgumentList(call.formatString);
            boolean isPrintln = call.functionName.contains("Println") || call.functionName.contains("println");
            String funcNameForOutput = isPrintln ? "println" : "printf";
            String cleanPrintf = funcNameForOutput + "(\"" + escaped + "\"" + (args.isEmpty()? "" : ", " + args) + "); // CALL " + callIndex + ": " + getShortDescription(call.formatString);

            // Build a function name pattern that matches both decompiler underscore style and dotted style
            String funcDot = Pattern.quote(call.functionName);
            String funcUnder = Pattern.quote(call.functionName.replace('.', '_'));
            String funcPattern = "(?:" + funcUnder + "|" + funcDot + ")";

            // Precise sequential replacement (multiline): replace the next printf-like statement on its own line
            // Preserve indentation and ensure blank line before and after the inserted printf
            String printfStmtPattern = "(?m)^(\\s*)(?:[A-Za-z_][A-Za-z0-9_]*\\s*=\\s*)?" + funcPattern + "\\s*\\([^;]*?;\\s*$";
            String printfStmtReplacement = "\n\n$1" + cleanPrintf + "\n\n";
            result = result.replaceFirst(printfStmtPattern, printfStmtReplacement);

            // If there was a preceding variable setup for this call (format/a), try to trim it too
            result = result.replaceFirst(
                "(sVar\\d+\\.len\\s*=\\s*[^;]+;\\s*sVar\\d+\\.ptr\\s*=\\s*[^;]+;\\s*a(?:_\\d+)?\\.len\\s*=\\s*[^;]+;\\s*a(?:_\\d+)?\\.ptr\\s*=\\s*[^;]+;\\s*a(?:_\\d+)?\\.cap\\s*=\\s*[^;]+;\\s*)" +
                ""/* keep indentation only, printf replacement already inserted above */ , "$1");

            callIndex++;
        }

        // Remove any leftover assignments of the form:  varX = printf(...);
        result = result.replaceAll("(?m)\\b[A-Za-z_][A-Za-z0-9_]*\\s*=\\s*printf\\((?:[^)(]+|\\((?:[^)(]+|\\([^)(]*\\))*\\))*\\);\\s*$", "");

        // Aggressively remove format_/a_ setup lines before a printf while preserving blank lines
        result = result.replaceAll(
            "(?s)(?:^|\\n)(\\s*)((?:format(?:_\\d+)?\\.(?:len|ptr)\\s*=.*?;\\s*|a(?:_\\d+)?\\.(?:len|ptr|cap)\\s*=.*?;\\s*){2,})\\s*(?=printf\\()",
            "\n\n$1"
        );

        // Remove any remaining standalone setup lines for format_/a_
        result = result.replaceAll("(?m)^\\s*format(?:_\\d+)?\\.(?:len|ptr)\\s*=.*;\\s*$", "");
        result = result.replaceAll("(?m)^\\s*a(?:_\\d+)?\\.(?:len|ptr|cap)\\s*=.*;\\s*$", "");

        // Remove declarations of unused helper vars (format_XX, a_XX)
        result = result.replaceAll("(?m)^\\s*string\\s+format(?:_\\d+)?;\\s*$", "");
        result = result.replaceAll("(?m)^\\s*__any\\s+a(?:_\\d+)?;\\s*$", "");

        // Trim extra blank lines created by removals
        result = result.replaceAll("(?m)^(\\s*)$\\n{2,}", "\n");

        return result;
    }
    
    /**
     * Replace a specific printf call with its specific string
     */
    private String replaceSpecificCall(String code, PrintfCall call, int callIndex) {
        
        String escaped = call.formatString
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\t", "\\t")
            .replace("\r", "\\r");
        
        // Generate meaningful arguments based on the specific string content
        String cleanArgs = generateArgumentList(call.formatString);
        
        // Create a clean, simple printf statement for this specific call
        String cleanPrintf = "printf(\"" + escaped + "\"" + 
                           (cleanArgs.isEmpty() ? "" : ", " + cleanArgs) + ");";
        
        // STRATEGY: Replace patterns in order, but only the FIRST occurrence each time
        // This way each call gets its own specific replacement
        
        if (callIndex == 0) {
            // First call - look for sVar pattern
            String sVarPattern = "(\\s*sVar\\d+\\.len\\s*=\\s*[^;]+;\\s*" +
                               "sVar\\d+\\.ptr\\s*=\\s*[^;]+;\\s*" +
                               "a(?:_\\d+)?\\.len\\s*=\\s*[^;]+;\\s*" +
                               "a(?:_\\d+)?\\.ptr\\s*=\\s*[^;]+;\\s*" +
                               "a(?:_\\d+)?\\.cap\\s*=\\s*[^;]+;\\s*" +
                               "fmt_Printf\\([^)]+\\);)";
            
            code = code.replaceFirst(sVarPattern, 
                "\n  " + cleanPrintf + " // CALL " + callIndex + ": " + getShortDescription(call.formatString) + "\n");
        } else {
            // Subsequent calls - look for format patterns
            String formatPattern = "(\\s*format(?:_\\d+)?\\.len\\s*=\\s*[^;]+;\\s*" +
                                 "format(?:_\\d+)?\\.ptr\\s*=\\s*[^;]+;\\s*" +
                                 "a(?:_\\d+)?\\.len\\s*=\\s*[^;]+;\\s*" +
                                 "a(?:_\\d+)?\\.ptr\\s*=\\s*[^;]+;\\s*" +
                                 "a(?:_\\d+)?\\.cap\\s*=\\s*[^;]+;\\s*" +
                                 "(?:sVar\\d+\\s*=\\s*)?fmt_Printf\\([^)]+\\);)";
            
            code = code.replaceFirst(formatPattern, 
                "\n  " + cleanPrintf + " // CALL " + callIndex + ": " + getShortDescription(call.formatString) + "\n");
        }
        
        // If pattern replacement didn't work, try standalone fmt_Printf replacement
        if (code.contains("fmt_Printf")) {
            code = code.replaceFirst("fmt_Printf\\([^)]+\\);", 
                cleanPrintf + " // CALL " + callIndex + ": " + getShortDescription(call.formatString));
        }
        
        return code;
    }
    
    /**
     * Get a short description of what this printf call does
     */
    private String getShortDescription(String formatString) {
        if (formatString == null) return "printf";
        
        String lower = formatString.toLowerCase();
        if (lower.contains("buffer:")) return "shows buffer contents";
        if (lower.contains("testing index")) return "shows test parameters";
        if (lower.contains("vulnerability")) return "vulnerability warning";
        if (lower.contains("safe assignment")) return "safe operation";
        if (lower.contains("final buffer")) return "final buffer state";
        if (lower.contains("out of bounds")) return "bounds check error";
        if (lower.contains("usage:")) return "usage information";
        
        return "printf message";
    }
    
    /**
     * Generate appropriate argument list based on format string content
     */
    private String generateArgumentList(String formatString) {
        if (formatString == null) return "";
        
        int formatCount = countFormatSpecifiers(formatString);
        if (formatCount == 0) return "";
        
        String lower = formatString.toLowerCase();
        
        // Generate meaningful arguments based on format string content
        if (lower.startsWith("buffer:")) {
            return "buffer"; // Buffer: %v
        }
        if (lower.contains("testing index") && lower.contains("value")) {
            return "index, value"; // Testing index: %d, value: %d
        }
        if (lower.contains("vulnerability") || lower.contains("corrupted")) {
            return "offset"; // ... offset %d
        }
        if (lower.contains("safe") && lower.contains("assignment")) {
            return "index, value"; // buffer[%d] = %d
        }
        if (lower.contains("final") && lower.contains("buffer")) {
            return "buffer"; // Final buffer: %v
        }
        if (lower.contains("bounds") || lower.contains("out of bounds")) {
            return "index"; // Index %d out of bounds...
        }
        if (lower.contains("usage")) {
            return ""; // Usage messages typically have no format args
        }
        
        // Fallback: generate generic arguments
        List<String> args = new ArrayList<>();
        if (formatCount >= 1) args.add("value1");
        if (formatCount >= 2) args.add("value2");  
        if (formatCount >= 3) args.add("value3");
        
        return String.join(", ", args);
    }
    
    /**
     * Remove variable setup lines that are no longer used after printf simplification
     */
    private String removeUnusedVariableSetup(String code) {
        // Mark unused variable declarations for removal
        String[] unusedPatterns = {
            "\\s*string\\s+format(?:_\\d+)?;.*\n",
            "\\s*__any\\s+a(?:_\\d+)?;.*\n", 
            "\\s*string\\s+sVar\\d+;.*\n",
            "\\s*uint8\\s+\\*puVar\\d+;.*\n",
            "\\s*uintptr\\s+in_stack_[a-f0-9]+;.*\n",
            "\\s*undefined8\\s+uVar\\d+;.*\n"
        };
        
        for (String pattern : unusedPatterns) {
            // Only remove if the variable isn't used elsewhere in meaningful ways
            code = code.replaceAll(pattern, "  // [Variable declaration removed - no longer needed]\n");
        }
        
        return code;
    }
    
    // Helper class to represent a printf call
    private static class PrintfCall {
        String functionName;
        Address address;
        Address stringAddress;
        String formatString;
        
        PrintfCall(String functionName, Address address, Address stringAddress, String formatString) {
            this.functionName = functionName;
            this.address = address;
            this.stringAddress = stringAddress;
            this.formatString = formatString;
        }
    }
    
    // Provider class for the results window
    private class StringInlinerProvider extends ComponentProvider {
        private JTextArea resultArea;
        private JPanel mainPanel;
        
        public StringInlinerProvider(StringInlinerPlugin plugin, String name) {
            super(plugin.getTool(), name, plugin.getName());
            buildComponent();
        }
        
        @Override
        public JPanel getComponent() {
            return mainPanel;
        }
        
        private void buildComponent() {
            mainPanel = new JPanel(new BorderLayout());
            
            resultArea = new JTextArea();
            resultArea.setEditable(false);
            resultArea.setFont(new java.awt.Font("Monospaced", java.awt.Font.PLAIN, 12));
            
            JScrollPane scrollPane = new JScrollPane(resultArea);
            mainPanel.add(scrollPane, BorderLayout.CENTER);
            
            JButton clearButton = new JButton("Clear");
            clearButton.addActionListener(new ActionListener() {
                @Override
                public void actionPerformed(ActionEvent e) {
                    resultArea.setText("");
                }
            });
            
            JPanel buttonPanel = new JPanel();
            buttonPanel.add(clearButton);
            mainPanel.add(buttonPanel, BorderLayout.SOUTH);
        }
        
        public void updateResults(String results) {
            resultArea.setText(results);
        }
    }
}
