# Frida Native Hooking Reference

Complete reference for using Frida to instrument Android native libraries (.so files). Covers setup, hooking patterns, Stalker tracing, and advanced techniques.

## Setup

### Install Frida

```bash
pip install frida-tools frida
```

### Frida Server on Device

```bash
# Determine device architecture
adb shell getprop ro.product.cpu.abi
# Download matching frida-server from https://github.com/frida/frida/releases
# Example for arm64:
adb push frida-server-16.x.x-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c '/data/local/tmp/frida-server -D &'"
```

### Verify

```bash
frida-ps -U                          # List running processes
frida-ps -Uai                        # List installed apps
frida -U -f com.target.app --no-pause  # Spawn and attach
```

## Hooking Patterns

### Hook Exported Native Function

```javascript
// Hook a known JNI export
var targetFunc = Module.findExportByName("libtarget.so", "Java_com_example_Native_sign");
Interceptor.attach(targetFunc, {
    onEnter: function(args) {
        // args[0] = JNIEnv*, args[1] = jobject (this), args[2+] = method params
        console.log("[sign] called");
        var env = Java.vm.getEnv();
        var input = env.getStringUtfChars(args[2], null).readUtf8String();
        console.log("[sign] input:", input);
    },
    onLeave: function(retval) {
        var env = Java.vm.getEnv();
        var result = env.getStringUtfChars(retval, null).readUtf8String();
        console.log("[sign] result:", result);
    }
});
```

### Hook by Address (for stripped/obfuscated libraries)

```javascript
var base = Module.findBaseAddress("libtarget.so");
var targetAddr = base.add(0x12340);  // Offset from IDA/Ghidra

Interceptor.attach(targetAddr, {
    onEnter: function(args) {
        console.log("[sub_12340] arg0:", args[0]);
        console.log("[sub_12340] arg1:", args[1]);
        // Dump memory at arg1 (e.g., buffer)
        console.log(hexdump(args[1], { length: 64 }));
    },
    onLeave: function(retval) {
        console.log("[sub_12340] retval:", retval);
    }
});
```

### Hook RegisterNatives (Find Dynamically Registered JNI Methods)

Many apps use `RegisterNatives` instead of standard JNI naming. This hook intercepts registration to reveal the actual native function addresses.

```javascript
// Hook RegisterNatives to find dynamic JNI registrations
var artModule = Process.findModuleByName("libart.so");
var RegisterNatives = Module.findExportByName("libart.so", "_ZN3art3JNI15RegisterNativesEP7_JNIEnvP7_jclassPK15JNINativeMethodi");

// Fallback: search by symbol pattern
if (!RegisterNatives) {
    var symbols = artModule.enumerateSymbols();
    for (var i = 0; i < symbols.length; i++) {
        if (symbols[i].name.indexOf("RegisterNatives") !== -1 &&
            symbols[i].name.indexOf("CheckJNI") === -1) {
            RegisterNatives = symbols[i].address;
            break;
        }
    }
}

if (RegisterNatives) {
    Interceptor.attach(RegisterNatives, {
        onEnter: function(args) {
            var env = args[0];
            var jclass = args[1];
            var methods = args[2];
            var count = args[3].toInt32();

            console.log("[RegisterNatives] class:", Java.vm.getEnv().getClassName(jclass));
            console.log("[RegisterNatives] method count:", count);

            for (var i = 0; i < count; i++) {
                var namePtr = methods.add(i * Process.pointerSize * 3).readPointer();
                var sigPtr = methods.add(i * Process.pointerSize * 3 + Process.pointerSize).readPointer();
                var fnPtr = methods.add(i * Process.pointerSize * 3 + Process.pointerSize * 2).readPointer();

                var name = namePtr.readCString();
                var sig = sigPtr.readCString();
                var moduleName = Process.findModuleByAddress(fnPtr);

                console.log("  " + name + sig + " -> " + fnPtr +
                    (moduleName ? " (" + moduleName.name + "+" +
                    fnPtr.sub(moduleName.base).toString(16) + ")" : ""));
            }
        }
    });
}
```

### Hook libc Functions

```javascript
// Hook open() to monitor file access
Interceptor.attach(Module.findExportByName("libc.so", "open"), {
    onEnter: function(args) {
        this.path = args[0].readUtf8String();
    },
    onLeave: function(retval) {
        if (this.path && this.path.indexOf("proc") !== -1) {
            console.log("[open]", this.path, "-> fd:", retval);
        }
    }
});

// Hook __system_property_get to monitor property reads
Interceptor.attach(Module.findExportByName("libc.so", "__system_property_get"), {
    onEnter: function(args) {
        this.name = args[0].readUtf8String();
        this.valueBuf = args[1];
    },
    onLeave: function(retval) {
        var value = this.valueBuf.readCString();
        console.log("[property_get]", this.name, "=", value);
    }
});
```

### Replace Function Implementation

```javascript
// Completely replace a function
var checkRoot = Module.findExportByName("libtarget.so", "Java_com_example_Security_isRooted");
Interceptor.replace(checkRoot, new NativeCallback(function(env, obj) {
    console.log("[isRooted] called, returning false");
    return 0;  // JNI_FALSE
}, 'int', ['pointer', 'pointer']));
```

### Hook Constructor / .init_array

```javascript
// Monitor library loading to catch .init_array functions
var dlopen = Module.findExportByName(null, "android_dlopen_ext") ||
             Module.findExportByName(null, "dlopen");

Interceptor.attach(dlopen, {
    onEnter: function(args) {
        this.path = args[0].readUtf8String();
        console.log("[dlopen]", this.path);
    },
    onLeave: function(retval) {
        if (this.path && this.path.indexOf("libtarget") !== -1) {
            console.log("[dlopen] libtarget loaded at:", Module.findBaseAddress("libtarget.so"));
            // Now safe to hook functions in libtarget.so
        }
    }
});
```

## Stalker — Instruction-Level Tracing

Frida Stalker traces every instruction executed by a thread. Essential for OLLVM analysis and understanding obfuscated control flow.

### Basic Stalker Trace

```javascript
// Trace all instructions in a specific function
var base = Module.findBaseAddress("libtarget.so");
var funcStart = base.add(0x12340);
var funcEnd = base.add(0x12500);

Interceptor.attach(funcStart, {
    onEnter: function(args) {
        this.tid = Process.getCurrentThreadId();
        Stalker.follow(this.tid, {
            events: { call: true, ret: true, exec: false },
            onReceive: function(events) {
                var parsed = Stalker.parse(events);
                for (var i = 0; i < parsed.length; i++) {
                    console.log(JSON.stringify(parsed[i]));
                }
            }
        });
    },
    onLeave: function(retval) {
        Stalker.unfollow(this.tid);
    }
});
```

### Stalker with Block-Level Tracing (for OLLVM)

```javascript
// Trace basic blocks for control flow recovery
var targetModule = Process.findModuleByName("libtarget.so");
var blocks = [];

Stalker.follow(Process.getCurrentThreadId(), {
    transform: function(iterator) {
        var instruction = iterator.next();
        var startAddr = instruction.address;
        var isTargetModule = startAddr.compare(targetModule.base) >= 0 &&
                            startAddr.compare(targetModule.base.add(targetModule.size)) < 0;

        if (isTargetModule) {
            iterator.putCallout(function(context) {
                blocks.push(context.pc.toString());
            });
        }

        do {
            iterator.keep();
        } while ((instruction = iterator.next()) !== null);
    }
});
```

## Memory Operations

### Read and Write Memory

```javascript
// Read bytes from memory
var addr = ptr("0x7fff001000");
var data = addr.readByteArray(32);
console.log(hexdump(data));

// Read specific types
var intVal = addr.readS32();
var longVal = addr.readS64();
var strVal = addr.readUtf8String();
var cStr = addr.readCString();

// Write to memory
addr.writeS32(42);
addr.writeByteArray([0x90, 0x90, 0x90, 0x90]);  // NOP sled
addr.writeUtf8String("patched");
```

### Memory Scanning

```javascript
// Scan for byte patterns
var module = Process.findModuleByName("libtarget.so");
Memory.scan(module.base, module.size, "48 89 5C 24 ?? 48 89 6C", {
    onMatch: function(address, size) {
        console.log("Pattern found at:", address);
    },
    onComplete: function() {
        console.log("Scan complete");
    }
});

// Scan for string
Memory.scanSync(module.base, module.size, "68 74 74 70 73 3a 2f 2f").forEach(function(match) {
    console.log("URL at:", match.address, match.address.readUtf8String());
});
```

### Dump Memory Regions

```javascript
// Dump full .so file from memory
var module = Process.findModuleByName("libtarget.so");
var dump = module.base.readByteArray(module.size);
var file = new File("/data/local/tmp/libtarget_dump.so", "wb");
file.write(dump);
file.flush();
file.close();
console.log("Dumped", module.size, "bytes to /data/local/tmp/libtarget_dump.so");
```

## Java-Native Bridge

### Call Java from Native Hook

```javascript
Interceptor.attach(targetFunc, {
    onEnter: function(args) {
        Java.perform(function() {
            var Log = Java.use("android.util.Log");
            Log.d("FRIDA", "Native function called!");

            // Access Java objects from JNI context
            var context = Java.use("android.app.ActivityThread")
                .currentApplication()
                .getApplicationContext();
            var packageName = context.getPackageName();
            console.log("Package:", packageName);
        });
    }
});
```

### Intercept JNI Calls Made by Native Code

```javascript
// Hook GetStringUTFChars to see all strings passed through JNI
var GetStringUTFChars = Module.findExportByName("libart.so",
    "_ZN3art3JNI18GetStringUTFCharsEP7_JNIEnvP8_jstringPh");

if (GetStringUTFChars) {
    Interceptor.attach(GetStringUTFChars, {
        onLeave: function(retval) {
            if (retval.isNull()) return;
            var str = retval.readUtf8String();
            if (str && str.length > 0) {
                console.log("[GetStringUTFChars]", str);
            }
        }
    });
}
```

## Frida CLI One-Liners

```bash
# Spawn app and run script
frida -U -f com.target.app -l hook.js --no-pause

# Attach to running process
frida -U com.target.app -l hook.js

# Trace native exports
frida-trace -U -i "Java_*" com.target.app

# Trace specific library
frida-trace -U -I "libtarget.so" com.target.app

# Trace libc calls
frida-trace -U -i "open" -i "read" -i "write" -i "connect" com.target.app

# Compile TypeScript Frida agent
frida-compile agent.ts -o _agent.js
frida -U -f com.target.app -l _agent.js --no-pause
```

## Frida Gadget (No Root Required)

For non-rooted devices, inject Frida as a shared library:

```bash
# 1. Decompile APK
apktool d target.apk -o target_dir

# 2. Copy frida-gadget to lib directory
cp frida-gadget-16.x.x-android-arm64.so target_dir/lib/arm64-v8a/libfrida-gadget.so

# 3. Add System.loadLibrary("frida-gadget") to the main Activity's smali
# In the onCreate method, add before other loadLibrary calls:
#   const-string v0, "frida-gadget"
#   invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V

# 4. Rebuild and sign
apktool b target_dir -o target_patched.apk
zipalign -v 4 target_patched.apk target_aligned.apk
apksigner sign --ks my.keystore target_aligned.apk
```

## Common Patterns

### Wait for Library to Load Before Hooking

```javascript
function hookWhenLoaded(libName, callback) {
    var lib = Process.findModuleByName(libName);
    if (lib) {
        callback(lib);
        return;
    }

    var dlopen = Module.findExportByName(null, "android_dlopen_ext");
    var listener = Interceptor.attach(dlopen, {
        onEnter: function(args) {
            this.path = args[0] ? args[0].readCString() : null;
        },
        onLeave: function(retval) {
            if (this.path && this.path.indexOf(libName) !== -1) {
                var mod = Process.findModuleByName(libName);
                if (mod) {
                    callback(mod);
                    listener.detach();
                }
            }
        }
    });
}

// Usage
hookWhenLoaded("libtarget.so", function(mod) {
    console.log("libtarget.so loaded at", mod.base);
    // Now hook functions...
});
```

### Enumerate Exports and Imports

```javascript
var mod = Process.findModuleByName("libtarget.so");

// List all exports
mod.enumerateExports().forEach(function(exp) {
    if (exp.type === "function") {
        console.log("[export]", exp.name, exp.address);
    }
});

// List all imports
mod.enumerateImports().forEach(function(imp) {
    console.log("[import]", imp.module, imp.name, imp.address);
});

// List all symbols (if not stripped)
mod.enumerateSymbols().forEach(function(sym) {
    console.log("[symbol]", sym.name, sym.address);
});
```

### RPC Exports (Call Frida Functions from Python)

```javascript
// agent.js
rpc.exports = {
    encrypt: function(data) {
        var result = null;
        Java.perform(function() {
            var NativeClass = Java.use("com.example.Native");
            result = NativeClass.encrypt(data);
        });
        return result;
    },
    getBase: function() {
        return Module.findBaseAddress("libtarget.so").toString();
    }
};
```

```python
# controller.py
import frida

device = frida.get_usb_device()
session = device.attach("com.target.app")
script = session.create_script(open("agent.js").read())
script.load()

# Call exported functions
result = script.exports.encrypt("test_data")
print(f"Encrypted: {result}")

base = script.exports.get_base()
print(f"Library base: {base}")
```
