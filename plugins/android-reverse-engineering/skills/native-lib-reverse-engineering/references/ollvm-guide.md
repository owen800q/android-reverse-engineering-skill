# OLLVM Deobfuscation Reference

Comprehensive reference for identifying and reversing OLLVM (Obfuscator-LLVM) protected Android native libraries. Covers control flow flattening, bogus control flow, instruction substitution, and string encryption — with both static and dynamic recovery techniques.

## OLLVM Protection Types

### 1. Control Flow Flattening (CFF / -fla)

Transforms normal control flow into a state machine with a single dispatcher switch.

**Original:**
```c
if (a > 0) {
    result = a + b;
} else {
    result = a - b;
}
return result;
```

**Flattened (pseudocode):**
```c
int state = INITIAL_STATE;
while (true) {
    switch (state) {
        case 0x1A3B: // entry
            if (a > 0) state = 0x4F2C;
            else state = 0x7D1E;
            break;
        case 0x4F2C: // true branch
            result = a + b;
            state = 0xA890;
            break;
        case 0x7D1E: // false branch
            result = a - b;
            state = 0xA890;
            break;
        case 0xA890: // exit
            return result;
    }
}
```

**Identification in IDA/Ghidra:**
- Single large function with one switch/dispatch variable
- Many small basic blocks connected to a central dispatcher
- State variable assigned at end of each block
- CFG looks like a "star" or "spoke" pattern

### 2. Bogus Control Flow (BCF / -bcf)

Inserts opaque predicates — conditions that always evaluate the same way but are hard to prove statically.

**Common opaque predicates:**
```c
// Always true:
if ((x * (x + 1)) % 2 == 0)     // product of consecutive ints always even
if ((y * y) >= 0)                 // square always non-negative
if (((x ^ y) | (x & y)) == (x | y))  // boolean identity

// Always false:
if ((x * (x + 1)) % 2 == 1)     // never true
```

**Identification:**
- Conditions involving `(x * (x + 1)) % 2`
- Unreachable basic blocks (dead code)
- Duplicate code blocks with identical functionality

### 3. Instruction Substitution (-sub)

Replaces simple operations with equivalent complex expressions.

| Original | Substituted |
|----------|-------------|
| `a + b` | `a - (-b)` or `(a ^ b) + 2 * (a & b)` |
| `a - b` | `a + (-b)` or `(a ^ b) - 2 * (~a & b)` |
| `a ^ b` | `(~a & b) \| (a & ~b)` |
| `a & b` | `(a ^ ~b) & a` |
| `a \| b` | `(a & b) \| (a ^ b)` |

**Identification:**
- Unnecessarily complex arithmetic for simple operations
- Many XOR, AND, NOT operations in sequence
- Temporary variables for intermediate results

### 4. String Encryption

Strings are encrypted in the binary and decrypted at runtime via `.init_array` or on-demand functions.

**Identification:**
- No readable strings in the `.rodata` section
- `.init_array` contains decryption stub functions
- XOR loops or AES calls during initialization
- String references point to arrays of seemingly random bytes

## Static Deobfuscation

### Ghidra Approach

#### D-810 Plugin (Automated)

```bash
# Install D-810 Ghidra plugin
# https://github.com/jmpoep/d810_ghidra
# Copy to Ghidra's Extensions directory

# In Ghidra:
# 1. Open the binary
# 2. Run auto-analysis
# 3. Script Manager → d810 → Run
# 4. Select deobfuscation rules to apply
```

#### Manual Pattern Matching in Ghidra

```python
# Ghidra script: find_dispatcher.py
# Identify CFF dispatcher variables
from ghidra.program.model.pcode import PcodeOp

func = getCurrentProgram().getFunctionManager().getFunctionAt(currentAddress)
blocks = func.getBody()

# Find the switch variable by looking for PHI nodes or repeated assignments
# to the same register/stack variable
high_func = getDecompilerResults(func).getHighFunction()
for op in high_func.getPcodeOps():
    if op.getOpcode() == PcodeOp.MULTIEQUAL:  # PHI node = dispatcher var
        print("Potential dispatcher variable:", op.getOutput())
```

### IDA Pro Approach

#### deflat.py (Automated CFF Recovery)

```bash
# Install: https://github.com/cq674350529/deflat
# Requires angr for symbolic execution
pip install angr

# Usage in IDA:
# 1. Navigate to flattened function
# 2. File → Script file → deflat.py
# 3. Enter function address and dispatcher variable address
# Script uses symbolic execution to recover original control flow
```

```python
# deflat.py usage example
# Run from IDA Python console:
import deflat
deflat.main(0x12340,  # function start address
            0x12344)  # address of dispatcher variable assignment
```

#### D-810 IDA Plugin

```bash
# Install: https://github.com/jmpoep/d810
pip install d810

# In IDA:
# 1. Edit → Plugins → D-810
# 2. Select rules: CFF, BCF, Instruction Substitution
# 3. Apply to selected function or all functions
```

#### Manual CFF Recovery in IDA

```python
# ida_script: recover_cff.py
# Manual approach when automated tools fail
import idaapi
import idautils

def find_dispatcher_blocks(func_addr):
    """Find the central dispatcher in a CFF function."""
    func = idaapi.get_func(func_addr)
    flowchart = idaapi.FlowChart(func)

    # The dispatcher block has the most incoming edges
    max_refs = 0
    dispatcher = None
    for block in flowchart:
        refs = len(list(idautils.CodeRefsTo(block.start_ea, False)))
        if refs > max_refs:
            max_refs = refs
            dispatcher = block
    return dispatcher

def find_state_values(dispatcher_addr):
    """Extract state constants from the dispatcher switch."""
    # Look for CMP instructions against constants
    states = []
    for head in idautils.Heads(dispatcher_addr, dispatcher_addr + 0x100):
        insn = idaapi.insn_t()
        if idaapi.decode_insn(insn, head):
            if insn.itype == idaapi.NN_cmp and insn.ops[1].type == idaapi.o_imm:
                states.append(insn.ops[1].value)
    return states
```

### angr Symbolic Execution

```python
# recover_cff_angr.py
# Use symbolic execution to explore all paths through flattened function
import angr
import claripy

def recover_control_flow(binary_path, func_addr, dispatcher_addr):
    proj = angr.Project(binary_path, auto_load_libs=False)

    # Create symbolic state at function entry
    state = proj.factory.call_state(func_addr)

    # Use exploration to find all reachable basic blocks
    simgr = proj.factory.simulation_manager(state)

    # Explore with timeout
    simgr.explore(find=[], avoid=[],
                  step_func=lambda sm: sm.step(num_inst=1))

    # Collect executed block addresses
    executed_blocks = set()
    for s in simgr.active + simgr.deadended:
        for addr in s.history.bbl_addrs:
            executed_blocks.add(addr)

    return executed_blocks

# Reconstruct control flow graph from executed blocks
def build_recovered_cfg(blocks, original_cfg):
    """Build new CFG from execution traces, removing dispatcher."""
    # Map state values to their target blocks
    # Remove dispatcher edges
    # Add direct edges between real blocks
    pass
```

### Miasm Framework

```python
# recover_cff_miasm.py
# Alternative to angr — uses Miasm's symbolic execution
from miasm.analysis.binary import Container
from miasm.analysis.machine import Machine
from miasm.ir.symbexec import SymbolicExecutionEngine

def analyze_with_miasm(binary_path, func_addr):
    container = Container.from_stream(open(binary_path, "rb"))
    machine = Machine(container.arch)

    # Lift to IR
    ir_arch = machine.ir(container.loc_db)
    asmcfg = machine.dis_engine(container.bin_stream, loc_db=container.loc_db)
    blocks = asmcfg.dis_multiblock(func_addr)

    # Symbolic execution through the dispatcher
    ir_cfg = ir_arch.new_ircfg_from_asmcfg(blocks)
    symbex = SymbolicExecutionEngine(ir_arch)

    # Track state variable values
    # Reconstruct original flow
```

## Dynamic Deobfuscation

### Frida Stalker Trace for CFF Recovery

```javascript
// trace_cff.js — Trace basic block execution to recover control flow
var targetModule = Process.findModuleByName("libtarget.so");
var funcStart = targetModule.base.add(0x12340);
var funcEnd = targetModule.base.add(0x15000);
var blockTrace = [];

Interceptor.attach(funcStart, {
    onEnter: function(args) {
        console.log("[CFF Trace] Function entered, starting Stalker");
        this.tid = Process.getCurrentThreadId();

        Stalker.follow(this.tid, {
            transform: function(iterator) {
                var instruction = iterator.next();
                var blockStart = instruction.address;

                // Only trace within our target function
                if (blockStart.compare(funcStart) >= 0 &&
                    blockStart.compare(funcEnd) < 0) {
                    iterator.putCallout(function(context) {
                        blockTrace.push({
                            pc: context.pc.toString(),
                            offset: context.pc.sub(targetModule.base).toString(16)
                        });
                    });
                }

                do {
                    iterator.keep();
                } while ((instruction = iterator.next()) !== null);
            }
        });
    },
    onLeave: function(retval) {
        Stalker.unfollow(this.tid);
        Stalker.flush();

        console.log("[CFF Trace] Block execution order:");
        blockTrace.forEach(function(b, i) {
            console.log("  " + i + ": 0x" + b.offset);
        });

        // Send trace to host for analysis
        send({ type: "cff_trace", blocks: blockTrace });
        blockTrace = [];
    }
});
```

### Unidbg Trace for Offline CFF Analysis

```java
// Use Unidbg to trace without a real device
public class OLLVMTracer extends AbstractJni {
    public void traceFunction(long funcAddr) {
        emulator.traceCode(funcAddr, funcAddr + 0x3000);
        // Call the function
        // Analyze the trace log to recover control flow
    }
}
```

### Trace-Based CRC Bypass

When apps verify code integrity via CRC checks on .text sections:

```javascript
// Find CRC check by tracing memory reads on .text section
var targetModule = Process.findModuleByName("libtarget.so");
var textSection = null;

// Find .text section bounds
Process.enumerateModules().forEach(function(mod) {
    if (mod.name === "libtarget.so") {
        // Approximate .text section (after ELF headers, before .rodata)
        textSection = { base: mod.base.add(0x1000), size: 0x10000 };
    }
});

// Hook CRC32 function
var crc32Func = Module.findExportByName(null, "crc32");
if (crc32Func) {
    Interceptor.attach(crc32Func, {
        onEnter: function(args) {
            var dataPtr = args[1];
            var len = args[2].toInt32();
            if (dataPtr.compare(targetModule.base) >= 0 &&
                dataPtr.compare(targetModule.base.add(targetModule.size)) < 0) {
                console.log("[CRC32] checking module memory at offset:",
                    dataPtr.sub(targetModule.base).toString(16), "len:", len);
                this.isSelfCheck = true;
            }
        },
        onLeave: function(retval) {
            if (this.isSelfCheck) {
                // Return the original CRC value (captured before patching)
                retval.replace(ptr(ORIGINAL_CRC));
                console.log("[CRC32] returned original value");
            }
        }
    });
}
```

## String Decryption Recovery

### Hook .init_array Decryption

```javascript
// Intercept string decryption during library initialization
hookWhenLoaded("libtarget.so", function(mod) {
    // .init_array functions run before JNI_OnLoad
    // They often decrypt strings into a global buffer

    // Find the string table by scanning for patterns
    var decryptedStrings = [];

    // Hook common decryption patterns
    // XOR-based:
    Interceptor.attach(mod.base.add(0x1234), {  // XOR decrypt function offset
        onLeave: function(retval) {
            if (!retval.isNull()) {
                try {
                    var str = retval.readUtf8String();
                    if (str && str.length > 0) {
                        decryptedStrings.push(str);
                        console.log("[decrypt]", str);
                    }
                } catch(e) {}
            }
        }
    });
});
```

### Batch String Decryption with Unidbg

```java
// Use Unidbg to call the decryption function for each encrypted string
public class StringDecryptor extends AbstractJni {
    private final AndroidEmulator emulator;
    private final Module module;

    public String decrypt(long encryptedAddr) {
        // Call the native decryption function
        Number result = module.callFunction(emulator,
            0x1234,  // decrypt function offset
            encryptedAddr);

        // Read the decrypted string from the returned pointer
        UnidbgPointer ptr = UnidbgPointer.pointer(emulator, result.longValue());
        return ptr != null ? ptr.getString(0) : null;
    }

    public void decryptAll() {
        // Iterate through all encrypted string references
        // found via static analysis
        long[] encryptedAddrs = {0x20000, 0x20010, 0x20020, /* ... */};
        for (long addr : encryptedAddrs) {
            String decrypted = decrypt(addr);
            System.out.printf("0x%x -> %s%n", addr, decrypted);
        }
    }
}
```

## OLLVM Variant: Custom VMP (Virtual Machine Protection)

Some apps implement custom VM interpreters (inspired by OLLVM concepts). Analysis approach:

1. **Identify the VM dispatcher**: look for a large switch/jump table in a loop
2. **Map opcodes to handlers**: each case in the switch is a VM instruction handler
3. **Trace execution**: use Stalker to log which opcodes are executed
4. **Reconstruct bytecode**: map the trace back to original operations

```javascript
// Trace VM opcode execution
var vmDispatcher = Module.findBaseAddress("libtarget.so").add(0xABCD);
var opcodeLog = [];

Interceptor.attach(vmDispatcher, {
    onEnter: function(args) {
        // Read the current opcode (register or memory location varies by VM)
        var opcode = this.context.x0.toInt32();  // Adjust register as needed
        opcodeLog.push(opcode);

        if (opcodeLog.length % 100 === 0) {
            console.log("[VM] " + opcodeLog.length + " opcodes traced");
        }
    }
});
```

## Tool Comparison

| Tool | Approach | Best For | Limitations |
|------|----------|----------|-------------|
| deflat.py | angr symbolic exec | CFF recovery | Slow on large functions |
| D-810 | Pattern matching | BCF, instruction sub | May miss custom patterns |
| Frida Stalker | Dynamic trace | Real execution paths | Only traces executed paths |
| Unidbg | Emulation trace | Offline analysis | Requires environment setup |
| angr standalone | Symbolic exec | All OLLVM types | Complex setup, may timeout |
| Binary Ninja | Built-in HLIL | Instruction sub | Commercial license |
| Ghidra + scripts | Pattern matching | All types (manual) | Requires scripting knowledge |
