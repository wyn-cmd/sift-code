package sift

// ghidraPostScript is run by Ghidra's analyzeHeadless as -postScript. It reads
// its action & target through getScriptArgs() and writes one JSON object to
// SIFT_GHIDRA_OUT. It never takes code from the target script arguments.
const ghidraPostScript = `# Sift Ghidra headless post-script.
import json
import os

args = getScriptArgs()
action = args[0] if len(args) > 0 else "overview"
target = args[1] if len(args) > 1 else ""
out_path = os.environ.get("SIFT_GHIDRA_OUT", "")

program = currentProgram
fm = program.getFunctionManager()
st = program.getSymbolTable()

def fn_dict(f):
    return {
        "name": str(f.getName()),
        "address": str(f.getEntryPoint()),
        "size": int(f.getBody().getNumAddresses()),
        "calling_convention": str(f.getCallingConventionName() or ""),
        "signature": str(f.getPrototypeString(False, False)),
    }

def find_function(target_name):
    if not target_name:
        return None
    for f in fm.getFunctions(True):
        if str(f.getName()) == target_name or str(f.getEntryPoint()) == target_name:
            return f
    try:
        addr = program.getAddressFactory().getAddress(target_name)
        if addr is not None:
            f = fm.getFunctionContaining(addr)
            if f is not None:
                return f
    except Exception:
        pass
    return None

result = {}
try:
    if action == "decompile":
        if not target:
            result = {"error": "decompile needs a function name or address"}
        else:
            func = find_function(target)
            if func is None:
                result = {"error": "function not found: " + target}
            else:
                from ghidra.app.decompiler import DecompInterface
                decomp = DecompInterface()
                decomp.openProgram(program)
                res = decomp.decompileFunction(func, 60, monitor)
                if res.decompileCompleted():
                    source = str(res.getDecompiledFunction().getC())
                else:
                    source = "decompile failed: " + str(res.getErrorMessage())
                result = {
                    "program_name": str(program.getName()),
                    "function_name": str(func.getName()),
                    "address": str(func.getEntryPoint()),
                    "return_type": str(func.getReturnType()),
                    "signature": str(func.getPrototypeString(False, False)),
                    "source": source,
                }
    elif action == "xrefs":
        if not target:
            result = {"error": "xrefs needs an address or function name"}
        else:
            addr = None
            func = find_function(target)
            if func is not None:
                addr = func.getEntryPoint()
                result["function_name"] = str(func.getName())
            else:
                try:
                    addr = program.getAddressFactory().getAddress(target)
                except Exception:
                    addr = None
            if addr is None:
                result = {"error": "address or function not found: " + target}
            else:
                refs = []
                for ref in program.getReferenceManager().getReferencesTo(addr):
                    from_addr = ref.getFromAddress()
                    from_func = fm.getFunctionContaining(from_addr)
                    refs.append({
                        "from_address": str(from_addr),
                        "from_function": str(from_func.getName()) if from_func is not None else "",
                        "to_address": str(addr),
                        "ref_type": str(ref.getReferenceType()),
                    })
                    if len(refs) >= 500:
                        break
                result.update({"program_name": str(program.getName()), "address": str(addr), "xrefs": refs})
    else:
        functions = []
        total = int(fm.getFunctionCount())
        for f in fm.getFunctions(True):
            functions.append(fn_dict(f))
            if len(functions) >= 2000:
                break
        imports = []
        for sym in st.getExternalSymbols():
            imports.append(str(sym.getName()))
            if len(imports) >= 500:
                break
        exports = []
        for sym in st.getAllSymbols(True):
            if sym.isExternalEntryPoint():
                exports.append(str(sym.getName()))
                if len(exports) >= 300:
                    break
        result = {
            "program_name": str(program.getName()),
            "language": str(program.getLanguageID()),
            "image_base": "0x%x" % program.getImageBase().getOffset(),
            "function_count": total,
            "functions": functions,
            "imports": imports,
            "exports": exports,
        }
except Exception as exc:
    result = {"error": str(exc)}

if out_path:
    with open(out_path, "w") as out:
        json.dump(result, out)
`
