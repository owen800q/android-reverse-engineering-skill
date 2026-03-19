---
description: Reverse engineer Android native libraries (.so files) using Frida, IDA Pro, Ghidra, and Unidbg. Bypass anti-debug protections, deobfuscate OLLVM-protected binaries, analyze Flutter apps, and emulate native functions. Use when the user wants to analyze native code, hook functions with Frida, bypass protections, reverse engineer Flutter/Unity apps, or emulate JNI calls.
trigger: native library|.so file|Frida|frida hook|anti-debug|anti-tamper|OLLVM|obfuscator-llvm|Flutter reverse|Flutter RE|Unidbg|unidbg|JNI|native hook|bypass detection|root detection|SSL pinning|integrity check|CRC check|ptrace|native analysis|ELF analysis|ARM assembly|libflutter|libapp.so|il2cpp
---

# Native Library Reverse Engineering

Reverse engineer Android native libraries (.so files) using dynamic instrumentation (Frida), static analysis (IDA Pro/Ghidra), emulation (Unidbg), and specialized techniques for OLLVM-protected, Flutter, and anti-debug hardened binaries.

## Prerequisites

This skill requires tools depending on the analysis approach. Run the dependency checker:

```bash
bash ${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/scripts/check-native-deps.sh
```

**Core tools:**
- **Frida** (frida + frida-tools) — dynamic instrumentation
- **Python 3.8+** — for Frida scripts and Unidbg automation
- **adb** — Android Debug Bridge for device communication

**Static analysis (at least one):**
- **Ghidra** — free NSA reverse engineering framework
- **IDA Pro** — commercial disassembler (optional)
- **radare2/rizin** — open-source RE framework

**Emulation:**
- **Java JDK 11+** — for Unidbg
- **Maven or Gradle** — for building Unidbg projects

## Workflow

### Phase 1: Reconnaissance and Setup

Before diving into native code, understand the target app's native library landscape.

**Actions:**

1. **Identify native libraries** in the APK:
   ```bash
   unzip -l target.apk | grep '\.so$'
   ```
   Look for:
   - `lib/arm64-v8a/` and `lib/armeabi-v7a/` — standard native libs
   - `libflutter.so` + `libapp.so` — Flutter application
   - `libil2cpp.so` — Unity IL2CPP game
   - `libsgmain.so`, `libsgsecuritybody.so` — security/signing libraries
   - Custom libs like `libtprt.so`, `libDexHelper.so` — app-specific protection

2. **Extract and inspect ELF headers**:
   ```bash
   readelf -h lib/arm64-v8a/libtarget.so    # ELF header
   readelf -d lib/arm64-v8a/libtarget.so    # Dynamic section (dependencies)
   readelf --dyn-syms lib/arm64-v8a/libtarget.so | head -50  # Exported symbols
   ```

3. **Check for JNI exports**:
   ```bash
   readelf --dyn-syms libtarget.so | grep -i 'Java_'
   ```
   JNI functions follow `Java_<package>_<class>_<method>` naming. If few/no JNI symbols are found, the library likely uses `RegisterNatives` for dynamic registration.

4. **Detect protection mechanisms**:
   - Stripped symbols → `file libtarget.so` shows "stripped"
   - OLLVM → look for dispatcher blocks, flattened control flow in Ghidra/IDA
   - Anti-debug → search for `ptrace`, `inotify`, `/proc/self/status`, `TracerPid`
   - Integrity checks → search for CRC32, MD5, SHA references
   - Packer/loader → `.init_array` or `JNI_OnLoad` does decryption

### Phase 2: Dynamic Analysis with Frida

Use Frida to hook, trace, and modify native functions at runtime.

**Actions:**

1. **Setup Frida server on device**:
   ```bash
   # Check device architecture
   adb shell getprop ro.product.cpu.abi
   # Push frida-server (download matching version from GitHub releases)
   adb push frida-server /data/local/tmp/
   adb shell "chmod 755 /data/local/tmp/frida-server"
   adb shell "/data/local/tmp/frida-server &"
   ```

2. **Verify connection**:
   ```bash
   frida-ps -U  # List processes on USB device
   ```

3. **Attach and hook native functions**:

   For JNI functions with known symbols:
   ```javascript
   // hook_jni.js
   Interceptor.attach(Module.findExportByName("libtarget.so", "Java_com_example_Native_encrypt"), {
       onEnter: function(args) {
           console.log("encrypt called");
           console.log("arg2 (jstring):", Java.vm.getEnv().getStringUtfChars(args[2], null).readUtf8String());
       },
       onLeave: function(retval) {
           console.log("encrypt returned:", Java.vm.getEnv().getStringUtfChars(retval, null).readUtf8String());
       }
   });
   ```

   For dynamically registered functions (find via RegisterNatives hook):
   ```javascript
   // hook_register_natives.js — intercept RegisterNatives to find function pointers
   var RegisterNatives = Module.findExportByName(null, "RegisterNatives");
   // See references/frida-guide.md for full RegisterNatives hook template
   ```

4. **Trace all function calls in a library**:
   ```bash
   frida-trace -U -i "Java_*" -i "sub_*" com.target.app
   ```

5. **Bypass common protections** (see Phase 3 for details):
   ```bash
   frida -U -f com.target.app -l bypass_all.js --no-pause
   ```

See `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/frida-guide.md` for complete Frida scripting reference.

### Phase 3: Bypass Anti-Debug and Anti-Tamper Protections

Most production apps implement detection mechanisms. Identify and bypass them systematically.

**Actions:**

1. **Identify protection type** from crash behavior:
   - App crashes immediately on attach → anti-Frida / anti-debug
   - App detects root and refuses to run → root detection
   - SSL errors when proxying → SSL pinning
   - App closes after a delay → background integrity check thread

2. **Bypass anti-debug (ptrace-based)**:
   ```javascript
   // Prevent ptrace-based anti-debug
   Interceptor.attach(Module.findExportByName(null, "ptrace"), {
       onEnter: function(args) { this.request = args[0].toInt32(); },
       onLeave: function(retval) {
           if (this.request === 0) retval.replace(ptr(0)); // PTRACE_TRACEME
       }
   });
   ```

3. **Bypass /proc/self/status TracerPid check**:
   ```javascript
   // Hook fopen/open to intercept /proc/self/status reads
   Interceptor.attach(Module.findExportByName(null, "fopen"), {
       onEnter: function(args) {
           var path = args[0].readUtf8String();
           if (path && path.indexOf("/proc/") !== -1 && path.indexOf("status") !== -1) {
               this.shouldPatch = true;
           }
       },
       onLeave: function(retval) { /* see references/anti-debug-guide.md */ }
   });
   ```

4. **Bypass Frida detection** (port scanning, module enumeration, string scanning):
   - Rename frida-server binary
   - Use frida-gadget instead of frida-server
   - Hook `opendir`/`readdir` to hide frida modules
   - Hook `connect` to block port scans on 27042

5. **Bypass integrity checks (CRC/hash verification)**:
   - Hook `CRC32`, `MD5`, `SHA` functions and return expected values
   - Hook file read operations on the APK to return original bytes
   - Trace-based bypass: use instruction tracing to find CRC check locations

6. **Bypass SSL pinning**:
   ```javascript
   // Universal SSL pinning bypass
   Java.perform(function() {
       // OkHttp CertificatePinner
       var CertificatePinner = Java.use("okhttp3.CertificatePinner");
       CertificatePinner.check.overload("java.lang.String", "java.util.List").implementation = function() {};
       // See references/anti-debug-guide.md for TrustManager, WebViewClient, etc.
   });
   ```

See `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/anti-debug-guide.md` for comprehensive bypass techniques.

### Phase 4: OLLVM Deobfuscation

OLLVM (Obfuscator-LLVM) adds control flow flattening, bogus control flow, and instruction substitution. Recover the original logic.

**Actions:**

1. **Identify OLLVM patterns** in the disassembly:
   - Control Flow Flattening (CFF): single switch-case dispatcher with state variable
   - Bogus Control Flow (BCF): opaque predicates like `(x * (x + 1)) % 2 == 0`
   - Instruction Substitution: `a + b` becomes `a - (-b)`, XOR chains for constants
   - String Encryption: strings decrypted at runtime via init functions

2. **Static deobfuscation approaches**:
   - Use **Ghidra** with D-810 plugin or custom scripts for pattern matching
   - Use **IDA Pro** with HexRays + OLLVM deobfuscation plugins (deflat.py, d810)
   - Use **angr** or **Miasm** for symbolic execution to resolve flattened control flow

3. **Dynamic deobfuscation with Frida**:
   ```javascript
   // Trace basic blocks to recover actual control flow
   Stalker.follow(targetThread, {
       transform: function(iterator) {
           var instruction;
           while ((instruction = iterator.next()) !== null) {
               if (instruction.groups.indexOf("branch") !== -1) {
                   iterator.putCallout(function(context) {
                       console.log("Branch at:", context.pc, "->", instruction.operands[0]);
                   });
               }
               iterator.keep();
           }
       }
   });
   ```

4. **Recover encrypted strings**:
   - Hook the decryption function and log all decrypted strings
   - Find `.init_array` functions that perform string decryption
   - Use Unidbg to emulate the decryption routine offline

5. **Symbolic execution** to recover flattened control flow:
   - Use angr to explore all paths through the dispatcher
   - Reconstruct original basic block ordering from execution traces
   - Patch the binary with recovered control flow

See `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/ollvm-guide.md` for detailed deobfuscation techniques and tool configurations.

### Phase 5: Flutter Application Reverse Engineering

Flutter apps compile Dart code to native ARM instructions in `libapp.so`. Standard Java decompilation produces no useful app logic.

**Actions:**

1. **Identify Flutter app structure**:
   ```
   lib/arm64-v8a/libflutter.so   — Flutter engine
   lib/arm64-v8a/libapp.so       — Compiled Dart application code
   assets/flutter_assets/         — Dart assets, fonts, kernel blob
   ```

2. **Determine Flutter version** (needed for snapshot analysis):
   ```bash
   strings libflutter.so | grep -i "flutter"
   # Or check the snapshot hash
   python3 reFlutter.py libapp.so  # reFlutter tool
   ```

3. **Extract Dart snapshot metadata** using `blutter` or `darter`:
   ```bash
   # blutter — recommended for newer Flutter versions
   python3 blutter.py libapp.so libflutter.so output/
   # Outputs: function names, class structures, string pools
   ```

4. **Network traffic interception for Flutter**:
   - Flutter ignores system proxy settings and certificate store
   - Use **reFlutter** to patch `libflutter.so` for proxy support:
     ```bash
     python3 reFlutter.py -p <proxy_ip> -P <proxy_port> target.apk
     ```
   - Or use Frida to hook `ssl_crypto_x509_session_verify_cert_chain`

5. **Hook Dart functions** with Frida:
   ```javascript
   // Find Dart function by searching for known strings
   var libapp = Process.findModuleByName("libapp.so");
   // Scan for string references to identify function boundaries
   Memory.scan(libapp.base, libapp.size, pattern, {
       onMatch: function(address, size) {
           console.log("Found pattern at:", address);
       }
   });
   ```

6. **Analyze Dart objects** at runtime:
   - Dump Dart heap objects
   - Trace method invocations via Dart VM service protocol
   - Use the Dart Observatory (if debug mode is enabled)

See `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/flutter-guide.md` for complete Flutter RE workflow.

### Phase 6: Native Function Emulation with Unidbg

Unidbg emulates native ARM code on x86/x64 without a physical device — ideal for signature generation, encryption analysis, and automated testing.

**Actions:**

1. **Set up Unidbg project**:
   ```bash
   git clone https://github.com/zhkl0228/unidbg.git
   cd unidbg
   mvn package -DskipTests
   ```

2. **Create emulation class** (Java):
   ```java
   public class TargetEmulator extends AbstractJni {
       private final AndroidEmulator emulator;
       private final VM vm;
       private final Module module;

       public TargetEmulator() {
           emulator = AndroidEmulatorBuilder.for64Bit().build();
           Memory memory = emulator.getMemory();
           memory.setLibraryResolver(new AndroidResolver(23));
           vm = emulator.createDalvikVM();
           vm.setJni(this);
           vm.setVerbose(true);
           DalvikModule dm = vm.loadLibrary(new File("libtarget.so"), false);
           module = dm.getModule();
           dm.callJNI_OnLoad(emulator);
       }
   }
   ```

3. **Patch environment** — override JNI calls that query device info:
   ```java
   @Override
   public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject,
                                          String signature, VaList vaList) {
       switch (signature) {
           case "android/content/Context->getPackageName()Ljava/lang/String;":
               return new StringObject(vm, "com.target.app");
           case "android/telephony/TelephonyManager->getDeviceId()Ljava/lang/String;":
               return new StringObject(vm, "fake_device_id");
       }
       return super.callObjectMethodV(vm, dvmObject, signature, vaList);
   }
   ```

4. **Call target functions** and capture results:
   ```java
   public String callEncrypt(String input) {
       DvmObject<?> result = vm.callJNI(emulator, module,
           "Java_com_example_Native_encrypt(Ljava/lang/String;)Ljava/lang/String;",
           vm.addLocalObject(new StringObject(vm, input)));
       return result.getValue().toString();
   }
   ```

5. **Debug emulation issues**:
   - Enable `vm.setVerbose(true)` for JNI call logging
   - Implement missing JNI methods one by one as Unidbg reports them
   - Use `emulator.traceCode()` for instruction-level tracing
   - Hook specific addresses with `emulator.attach().addBreakPoint(address)`

See `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/unidbg-guide.md` for environment patching patterns and common library emulation examples.

### Phase 7: Report and Document Findings

Consolidate all analysis results into actionable documentation.

**Actions:**

1. **Document discovered functions**:
   ```markdown
   ### `libtarget.so` — Function Map

   | Address    | Name / Purpose          | Args              | Return   | Notes              |
   |-----------|-------------------------|-------------------|----------|--------------------|
   | 0x12340   | sign_request            | (ctx, data, len)  | jstring  | HMAC-SHA256 signing |
   | 0x15680   | check_root              | (env, ctx)        | jboolean | Root detection      |
   | 0x18900   | decrypt_config          | (data, key)       | byte[]   | AES-128-CBC        |
   ```

2. **Document bypass scripts** with usage instructions
3. **Document Unidbg emulation** setup for reproducible signature generation
4. **Map protection mechanisms** and their bypass status

## Output

At the end of the workflow, deliver:

1. **Native library inventory** — all .so files, their purpose, and protection level
2. **Function map** — key native functions with addresses, signatures, and behavior
3. **Bypass scripts** — Frida scripts for anti-debug, root detection, SSL pinning
4. **Emulation code** — Unidbg project for offline function calling (if applicable)
5. **Flutter/Unity analysis** — extracted class structures and API calls (if applicable)

## References

- `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/frida-guide.md` — Frida scripting, hooking patterns, and Stalker tracing
- `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/anti-debug-guide.md` — Anti-debug, anti-root, anti-Frida, SSL pinning bypass
- `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/ollvm-guide.md` — OLLVM deobfuscation with static and dynamic approaches
- `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/flutter-guide.md` — Flutter app reverse engineering and traffic interception
- `${CLAUDE_PLUGIN_ROOT}/skills/native-lib-reverse-engineering/references/unidbg-guide.md` — Unidbg emulation, JNI patching, and environment simulation
