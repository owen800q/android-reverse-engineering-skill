# Flutter Application Reverse Engineering Reference

Complete guide to reverse engineering Flutter-based Android applications. Flutter compiles Dart code to native ARM instructions, making traditional Java decompilation useless for app logic analysis.

## Flutter App Identification

### Detect Flutter in APK

```bash
# Check for Flutter-specific files
unzip -l target.apk | grep -E "(libflutter|libapp|flutter_assets)"
```

**Flutter app signature:**
```
lib/arm64-v8a/libflutter.so      — Flutter engine (Dart VM + Skia renderer)
lib/arm64-v8a/libapp.so          — Compiled Dart application code (AOT snapshot)
assets/flutter_assets/            — Dart assets, fonts, AssetManifest
assets/flutter_assets/kernel_blob.bin  — (debug builds only) Dart kernel
```

### Determine Flutter/Dart Version

```bash
# Extract version from libflutter.so strings
strings lib/arm64-v8a/libflutter.so | grep -E "Flutter|Dart|engine"

# Check snapshot hash (identifies exact Dart SDK version)
python3 -c "
import struct
with open('lib/arm64-v8a/libapp.so', 'rb') as f:
    data = f.read()
    # Search for snapshot magic
    idx = data.find(b'_kDartVmSnapshotInstructions')
    if idx > 0: print(f'Snapshot marker at offset: {hex(idx)}')
"
```

The Flutter/Dart version is critical — analysis tools must match the exact snapshot format version.

## Static Analysis Tools

### blutter (Recommended for Modern Flutter)

blutter is the most capable tool for analyzing Flutter AOT snapshots. It recovers Dart class structures, function signatures, and string references.

```bash
# Install blutter
git clone https://github.com/aspect-apps/blutter.git
cd blutter
pip install -r requirements.txt

# Analyze Flutter app
python3 blutter.py \
    --libapp lib/arm64-v8a/libapp.so \
    --libflutter lib/arm64-v8a/libflutter.so \
    --output analysis/

# Output files:
# analysis/asm/           — Annotated disassembly with Dart type info
# analysis/pp.txt         — Object pool (strings, constants, class refs)
# analysis/objs.txt       — Dart object structure definitions
# analysis/blutter_frida.js — Auto-generated Frida hooks
```

**blutter output example:**
```
// Class: LoginService
//   Method: authenticate(String username, String password) -> Future<AuthResult>
//   Address: 0x1a2b3c
//   Pool refs: "https://api.example.com/auth", "Authorization"
```

### darter / Doldrums

For older Flutter versions (before Dart 2.15):

```bash
# darter — Dart snapshot parser
git clone https://github.com/aspect-apps/darter.git
python3 darter.py libapp.so > dart_classes.txt

# doldrums — alternative parser
git clone https://github.com/aspect-apps/doldrums.git
python3 doldrums.py libapp.so libflutter.so output/
```

### reFlutter (Patching and Analysis)

reFlutter patches `libflutter.so` to enable traffic interception and dumps snapshot info.

```bash
# Install
pip install reflutter

# Analyze and patch APK
reflutter target.apk
# Options:
# 1. Traffic monitoring/interception
# 2. Socket trace

# Output: patched APK with modified libflutter.so
# The patched engine uses your proxy for all HTTPS traffic
```

### Ghidra/IDA with Dart Snapshot Awareness

```python
# Ghidra script: annotate Dart functions from blutter output
# Load blutter's asm output and apply function names/comments

import re

# Parse blutter output
with open("analysis/asm/libapp_asm.txt") as f:
    for line in f:
        match = re.match(r'(\w+): // (.+)', line)
        if match:
            addr = int(match.group(1), 16)
            name = match.group(2)
            # Create function at address and rename
            createFunction(toAddr(addr), name)
            setComment(toAddr(addr), 0, name)
```

## Network Traffic Interception

Flutter apps are notoriously hard to proxy because they:
1. Use their own HTTP stack (not Android's)
2. Ignore system proxy settings
3. Bundle their own CA certificate store (BoringSSL)
4. May implement certificate pinning in Dart code

### Method 1: reFlutter Patching (Easiest)

```bash
# Patch libflutter.so to use your proxy
reflutter target.apk
# Enter your Burp/mitmproxy IP:PORT when prompted
# Install the patched APK
# Traffic now flows through your proxy

# Install Burp CA cert on device
adb push burp_ca.pem /data/local/tmp/
adb shell "su -c 'cp /data/local/tmp/burp_ca.pem /system/etc/security/cacerts/'"
```

### Method 2: Frida SSL Bypass for Flutter

```javascript
// flutter_ssl_bypass.js
// Bypass BoringSSL certificate verification in Flutter

function bypassFlutterSSL() {
    var libflutter = Process.findModuleByName("libflutter.so");
    if (!libflutter) {
        console.log("[-] libflutter.so not loaded yet");
        return false;
    }

    // Pattern for ssl_crypto_x509_session_verify_cert_chain
    // This varies by Flutter version — common patterns:

    // Method 1: Hook by symbol (if not stripped)
    var verify = Module.findExportByName("libflutter.so",
        "ssl_crypto_x509_session_verify_cert_chain");

    if (!verify) {
        // Method 2: Pattern scan for the verification function
        // Pattern for ARM64 (Flutter 3.x):
        var patterns = [
            "FF 83 01 D1 FE 07 01 A9 FD 7B 02 A9 FD 83 00 91 08 18 40 F9",
            "F4 4F BE A9 FD 7B 01 A9 FD 43 00 91 F3 03 01 AA 14 00 40 F9",
        ];

        for (var i = 0; i < patterns.length; i++) {
            var matches = Memory.scanSync(libflutter.base, libflutter.size,
                patterns[i].replace(/ /g, " "));
            if (matches.length > 0) {
                verify = matches[0].address;
                console.log("[+] Found verify function via pattern at:",
                    verify.sub(libflutter.base));
                break;
            }
        }
    }

    if (verify) {
        Interceptor.replace(verify, new NativeCallback(function() {
            return 1;  // Return success
        }, 'int', ['pointer', 'pointer']));
        console.log("[+] Flutter SSL verification bypassed");
        return true;
    }

    // Method 3: Hook SSL_CTX_set_custom_verify (BoringSSL)
    var setCustomVerify = Module.findExportByName("libflutter.so",
        "SSL_CTX_set_custom_verify");
    if (setCustomVerify) {
        Interceptor.attach(setCustomVerify, {
            onEnter: function(args) {
                // Set verify mode to SSL_VERIFY_NONE
                args[1] = ptr(0);
                // Replace callback with null (no verification)
                args[2] = ptr(0);
            }
        });
        console.log("[+] Flutter SSL custom verify bypassed");
        return true;
    }

    console.log("[-] Could not find SSL verification function");
    return false;
}

// Wait for libflutter.so to load, then bypass
function waitAndBypass() {
    if (!bypassFlutterSSL()) {
        var dlopen = Module.findExportByName(null, "android_dlopen_ext");
        var listener = Interceptor.attach(dlopen, {
            onEnter: function(args) {
                this.path = args[0] ? args[0].readCString() : null;
            },
            onLeave: function(retval) {
                if (this.path && this.path.indexOf("libflutter") !== -1) {
                    setTimeout(function() {
                        if (bypassFlutterSSL()) listener.detach();
                    }, 100);
                }
            }
        });
    }
}

waitAndBypass();
```

### Method 3: ProxyDroid / iptables (System-Level)

```bash
# Force all traffic through proxy at the network level
adb shell "su -c 'iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination <proxy_ip>:<proxy_port>'"
adb shell "su -c 'iptables -t nat -A OUTPUT -p tcp --dport 80 -j DNAT --to-destination <proxy_ip>:<proxy_port>'"
```

## Dynamic Analysis with Frida

### Hook Dart Functions

```javascript
// Hook a specific Dart function found via blutter analysis
var libapp = Process.findModuleByName("libapp.so");

// Example: Hook LoginService.authenticate at offset 0x1a2b3c
var authFunc = libapp.base.add(0x1a2b3c);

Interceptor.attach(authFunc, {
    onEnter: function(args) {
        // Dart calling convention (ARM64):
        // x0 = Dart thread pointer
        // x1-x7 = arguments (Dart objects, not raw values)
        console.log("[LoginService.authenticate] called");

        // Read Dart string argument
        // Dart strings have a specific object layout:
        // offset 0x00: class pointer
        // offset 0x08: hash
        // offset 0x0c: length
        // offset 0x10: string data
        try {
            var arg1 = args[1];
            if (!arg1.isNull()) {
                var length = arg1.add(0x0c).readS32();
                var strData = arg1.add(0x10).readUtf16String(length);
                console.log("  username:", strData);
            }
        } catch(e) {
            console.log("  (could not read arg)");
        }
    },
    onLeave: function(retval) {
        console.log("[LoginService.authenticate] returned:", retval);
    }
});
```

### Use blutter-Generated Frida Script

```javascript
// blutter generates a frida script with all discovered function names
// Load it directly:
// frida -U -f com.target.app -l analysis/blutter_frida.js --no-pause

// The generated script contains hooks like:
// Interceptor.attach(libapp_base.add(0x1a2b3c), {
//     onEnter: function(args) {
//         console.log("LoginService::authenticate");
//     }
// });
```

### Trace Dart HTTP Client Calls

```javascript
// Hook Dart's internal HTTP implementation
// Find _HttpClient class methods via blutter

var libapp = Process.findModuleByName("libapp.so");

// Common Dart HTTP-related class offsets (from blutter analysis):
// _HttpClient._openUrl
// _HttpClientRequest.close
// _HttpClientResponse

// Alternative: Hook at the socket level
var socketConnect = Module.findExportByName("libflutter.so", "Dart_Invoke");
// Or hook BoringSSL functions to see encrypted traffic:
var sslWrite = Module.findExportByName("libflutter.so", "SSL_write");
if (sslWrite) {
    Interceptor.attach(sslWrite, {
        onEnter: function(args) {
            var data = args[1].readByteArray(args[2].toInt32());
            console.log("[SSL_write]", hexdump(data));
        }
    });
}

var sslRead = Module.findExportByName("libflutter.so", "SSL_read");
if (sslRead) {
    Interceptor.attach(sslRead, {
        onEnter: function(args) {
            this.buf = args[1];
            this.len = args[2].toInt32();
        },
        onLeave: function(retval) {
            if (retval.toInt32() > 0) {
                var data = this.buf.readByteArray(retval.toInt32());
                console.log("[SSL_read]", hexdump(data));
            }
        }
    });
}
```

### Dump Dart Heap Objects

```javascript
// Scan libapp.so memory for Dart object patterns
var libapp = Process.findModuleByName("libapp.so");

// Search for URL strings in Dart heap
var urlPattern = "68 00 74 00 74 00 70 00 73 00 3a 00 2f 00 2f 00";  // "https://" in UTF-16
Memory.scan(libapp.base, libapp.size, urlPattern, {
    onMatch: function(address, size) {
        try {
            var str = address.readUtf16String(100);
            console.log("[URL found]", address, str);
        } catch(e) {}
    },
    onComplete: function() { console.log("[URL scan complete]"); }
});
```

## Flutter-Specific Protections

### Snapshot Obfuscation (`--obfuscate`)

Flutter supports `--obfuscate` flag that renames Dart symbols:
- Class names → random identifiers
- Method names → random identifiers
- String literals remain intact (useful as anchors)

**Recovery approach:**
1. Search for string references in blutter output
2. Trace from string usage back to calling function
3. Rename classes based on behavior analysis

### Code Stripping

Flutter may strip unused code with `--split-debug-info`:
- Debug symbols stored separately
- Stack traces become unreadable
- blutter still works (analyzes snapshot structure, not DWARF)

### Custom Certificate Pinning in Dart

```dart
// Apps may implement pinning in Dart code:
// SecurityContext.setTrustedCertificatesBytes(pinnedCert);
// HttpClient.badCertificateCallback = ...
```

**Bypass:** Hook the Dart `SecurityContext` class methods via their native implementation offsets found in blutter output.

## Analysis Workflow Summary

```
1. Extract APK → identify libflutter.so + libapp.so
         ↓
2. Determine Flutter/Dart version (strings/snapshot hash)
         ↓
3. Run blutter → get class structure, function map, strings
         ↓
4. Patch with reFlutter → enable traffic interception
         ↓
5. Install patched APK → capture API traffic in Burp/mitmproxy
         ↓
6. Hook specific Dart functions with Frida → trace logic
         ↓
7. Combine static (blutter) + dynamic (Frida) → full understanding
```

## Tool Compatibility Matrix

| Tool | Flutter 2.x | Flutter 3.x | Flutter 3.10+ | Requires Device |
|------|-------------|-------------|---------------|-----------------|
| blutter | Yes | Yes | Partial | No |
| darter | Yes | No | No | No |
| doldrums | Yes | Partial | No | No |
| reFlutter | Yes | Yes | Yes | Yes (for patched APK) |
| Frida hooks | Yes | Yes | Yes | Yes |
| Ghidra + blutter output | Yes | Yes | Yes | No |
