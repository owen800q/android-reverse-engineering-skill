# Anti-Debug, Anti-Root, Anti-Frida & SSL Pinning Bypass Reference

Comprehensive reference for identifying and bypassing Android app protection mechanisms using Frida and other tools. Based on common protection patterns found in banking apps, security SDKs (e.g., libsgmain, libmsaoaidsec, libDexHelper), and commercial protection solutions.

## Protection Detection Checklist

Before attempting bypasses, identify which protections are active:

| Symptom | Likely Protection | Detection Method |
|---------|------------------|------------------|
| App crashes on Frida attach | Anti-Frida | Check for port 27042 scan, `/proc/self/maps` reads |
| App exits when debugger attaches | Anti-debug (ptrace) | Check for `ptrace(PTRACE_TRACEME)` |
| App shows "rooted device" message | Root detection | Check for su, Magisk, SuperSU file checks |
| HTTPS requests fail with proxy | SSL pinning | Certificate pinning in OkHttp/network_security_config |
| App detects Xposed/LSPosed | Hook framework detection | ART memory feature scanning |
| App closes after ~5 seconds | Delayed integrity check | Background thread doing CRC/hash verification |
| Native crash in security .so | Obfuscated anti-tamper | Check .init_array and JNI_OnLoad |

## Anti-Debug Bypass

### ptrace-Based Anti-Debug

Apps call `ptrace(PTRACE_TRACEME, 0, 0, 0)` to prevent debugger attachment. Only one tracer can attach at a time.

```javascript
// Bypass ptrace anti-debug
(function() {
    var ptrace = Module.findExportByName(null, "ptrace");
    if (ptrace) {
        Interceptor.attach(ptrace, {
            onEnter: function(args) {
                this.request = args[0].toInt32();
                console.log("[ptrace] request:", this.request);
            },
            onLeave: function(retval) {
                if (this.request === 0) {  // PTRACE_TRACEME
                    retval.replace(ptr(0));
                    console.log("[ptrace] PTRACE_TRACEME bypassed");
                }
            }
        });
    }
})();
```

### /proc/self/status TracerPid Check

Apps read `/proc/self/status` and check `TracerPid` to detect attached debuggers.

```javascript
// Method 1: Hook fgets to patch TracerPid line
(function() {
    var fgetsPtr = Module.findExportByName("libc.so", "fgets");
    var fopenPtr = Module.findExportByName("libc.so", "fopen");
    var statusFd = {};

    Interceptor.attach(fopenPtr, {
        onEnter: function(args) {
            var path = args[0].readUtf8String();
            if (path && path.indexOf("/proc/") !== -1 &&
                (path.indexOf("status") !== -1 || path.indexOf("stat") !== -1)) {
                this.isStatus = true;
            }
        },
        onLeave: function(retval) {
            if (this.isStatus && !retval.isNull()) {
                statusFd[retval.toString()] = true;
            }
        }
    });

    Interceptor.attach(fgetsPtr, {
        onEnter: function(args) {
            this.buf = args[0];
            this.fp = args[2];
        },
        onLeave: function(retval) {
            if (!retval.isNull() && statusFd[this.fp.toString()]) {
                var line = this.buf.readUtf8String();
                if (line && line.indexOf("TracerPid") !== -1) {
                    this.buf.writeUtf8String("TracerPid:\t0\n");
                    console.log("[TracerPid] patched to 0");
                }
            }
        }
    });
})();
```

```javascript
// Method 2: Hook open/read directly for /proc/self/status
(function() {
    var openPtr = Module.findExportByName("libc.so", "open");
    var readPtr = Module.findExportByName("libc.so", "read");
    var trackedFds = {};

    Interceptor.attach(openPtr, {
        onEnter: function(args) {
            var path = args[0].readUtf8String();
            if (path && path.indexOf("/proc") !== -1 &&
                path.indexOf("status") !== -1) {
                this.isTarget = true;
            }
        },
        onLeave: function(retval) {
            if (this.isTarget) {
                trackedFds[retval.toInt32()] = true;
            }
        }
    });

    Interceptor.attach(readPtr, {
        onEnter: function(args) {
            this.fd = args[0].toInt32();
            this.buf = args[1];
            this.size = args[2].toInt32();
        },
        onLeave: function(retval) {
            if (trackedFds[this.fd]) {
                var content = this.buf.readUtf8String();
                if (content && content.indexOf("TracerPid") !== -1) {
                    var patched = content.replace(/TracerPid:\s*\d+/, "TracerPid:\t0");
                    this.buf.writeUtf8String(patched);
                    console.log("[read] TracerPid patched");
                }
            }
        }
    });
})();
```

### Timer-Based Anti-Debug

Apps measure execution time; debugger breakpoints cause time delays.

```javascript
// Bypass time-based checks
(function() {
    // Hook clock_gettime
    var clock_gettime = Module.findExportByName("libc.so", "clock_gettime");
    var baseTime = null;
    var fakeOffset = 0;

    Interceptor.attach(clock_gettime, {
        onEnter: function(args) {
            this.tp = args[1];
        },
        onLeave: function(retval) {
            // Keep time advancing slowly to avoid timeout detection
            // but not slow enough to trigger debug detection
        }
    });

    // Hook gettimeofday
    var gettimeofday = Module.findExportByName("libc.so", "gettimeofday");
    Interceptor.attach(gettimeofday, {
        onEnter: function(args) {
            this.tv = args[0];
        },
        onLeave: function(retval) {
            // Patch if needed
        }
    });
})();
```

### inotify-Based Monitoring

Apps use inotify to watch `/proc/self/maps` or `/proc/self/mem` for changes.

```javascript
// Bypass inotify monitoring
(function() {
    var inotify_add_watch = Module.findExportByName("libc.so", "inotify_add_watch");
    if (inotify_add_watch) {
        Interceptor.attach(inotify_add_watch, {
            onEnter: function(args) {
                var path = args[1].readUtf8String();
                if (path && (path.indexOf("/proc") !== -1 ||
                    path.indexOf("frida") !== -1 ||
                    path.indexOf("magisk") !== -1)) {
                    console.log("[inotify_add_watch] blocking:", path);
                    args[1].writeUtf8String("/dev/null");
                }
            }
        });
    }
})();
```

## Anti-Frida Bypass

### Port Scanning Detection (Port 27042)

Frida server listens on port 27042 by default. Apps scan for this port.

```javascript
// Method 1: Hook connect() to block port scan
(function() {
    var connectPtr = Module.findExportByName("libc.so", "connect");
    Interceptor.attach(connectPtr, {
        onEnter: function(args) {
            var sockAddr = args[1];
            var family = sockAddr.readU16();
            if (family === 2) {  // AF_INET
                var port = (sockAddr.add(2).readU8() << 8) | sockAddr.add(3).readU8();
                if (port === 27042 || port === 27043) {
                    console.log("[connect] blocking Frida port scan:", port);
                    // Replace with invalid address
                    sockAddr.add(2).writeU8(0);
                    sockAddr.add(3).writeU8(0);
                }
            }
        }
    });
})();
```

```bash
# Method 2: Start frida-server on non-default port
adb shell "su -c '/data/local/tmp/frida-server -l 0.0.0.0:12345 &'"
frida -H 127.0.0.1:12345 -f com.target.app -l hook.js
# Forward port if needed:
adb forward tcp:12345 tcp:12345
```

### /proc/self/maps Module Detection

Apps read `/proc/self/maps` looking for "frida" strings in loaded modules.

```javascript
// Hook open/read to hide frida modules from /proc/self/maps
(function() {
    var openPtr = Module.findExportByName("libc.so", "open");
    var readPtr = Module.findExportByName("libc.so", "read");
    var mapsFds = {};

    Interceptor.attach(openPtr, {
        onEnter: function(args) {
            var path = args[0].readUtf8String();
            if (path && path.indexOf("/proc") !== -1 && path.indexOf("maps") !== -1) {
                this.isMaps = true;
            }
        },
        onLeave: function(retval) {
            if (this.isMaps) {
                mapsFds[retval.toInt32()] = true;
            }
        }
    });

    Interceptor.attach(readPtr, {
        onEnter: function(args) {
            this.fd = args[0].toInt32();
            this.buf = args[1];
            this.count = args[2].toInt32();
        },
        onLeave: function(retval) {
            if (mapsFds[this.fd] && retval.toInt32() > 0) {
                var content = this.buf.readUtf8String(retval.toInt32());
                if (content) {
                    // Remove lines containing frida references
                    var filtered = content.split("\n").filter(function(line) {
                        return line.indexOf("frida") === -1 &&
                               line.indexOf("gadget") === -1 &&
                               line.indexOf("linjector") === -1;
                    }).join("\n");
                    this.buf.writeUtf8String(filtered);
                    retval.replace(ptr(filtered.length));
                }
            }
        }
    });
})();
```

### String-Based Frida Detection

Apps scan memory for "LIBFRIDA", "frida-agent", or Frida's D-Bus protocol.

```javascript
// Hook strstr/strcmp to hide frida strings
(function() {
    var strstr = Module.findExportByName("libc.so", "strstr");
    Interceptor.attach(strstr, {
        onEnter: function(args) {
            var haystack = args[0].readCString();
            var needle = args[1].readCString();
            if (needle && (needle.indexOf("frida") !== -1 ||
                needle.indexOf("LIBFRIDA") !== -1 ||
                needle.indexOf("gadget") !== -1 ||
                needle.indexOf("gum-js") !== -1)) {
                this.shouldBlock = true;
            }
        },
        onLeave: function(retval) {
            if (this.shouldBlock) {
                retval.replace(ptr(0));  // Return NULL (not found)
            }
        }
    });
})();
```

### libmsaoaidsec.so Detection Bypass (Common in Chinese Apps)

```javascript
// Comprehensive bypass for libmsaoaidsec security library
(function() {
    hookWhenLoaded("libmsaoaidsec.so", function(mod) {
        // 1. Hook pthread_create to intercept detection threads
        var pthread_create = Module.findExportByName("libc.so", "pthread_create");
        Interceptor.attach(pthread_create, {
            onEnter: function(args) {
                var funcAddr = args[2];
                var moduleName = Process.findModuleByAddress(funcAddr);
                if (moduleName && moduleName.name === "libmsaoaidsec.so") {
                    console.log("[pthread_create] blocking detection thread at:",
                        funcAddr.sub(moduleName.base));
                    // Replace thread function with no-op
                    args[2] = new NativeCallback(function() {
                        return ptr(0);
                    }, 'pointer', []);
                }
            }
        });

        // 2. Nullify the detection check functions
        var exports = mod.enumerateExports();
        exports.forEach(function(exp) {
            if (exp.type === "function" && exp.name.indexOf("check") !== -1) {
                Interceptor.replace(exp.address, new NativeCallback(function() {
                    return 0;
                }, 'int', []));
            }
        });
    });
})();

function hookWhenLoaded(libName, callback) {
    var lib = Process.findModuleByName(libName);
    if (lib) { callback(lib); return; }
    var dlopen = Module.findExportByName(null, "android_dlopen_ext");
    var listener = Interceptor.attach(dlopen, {
        onEnter: function(args) {
            this.path = args[0] ? args[0].readCString() : null;
        },
        onLeave: function(retval) {
            if (this.path && this.path.indexOf(libName) !== -1) {
                var mod = Process.findModuleByName(libName);
                if (mod) { callback(mod); listener.detach(); }
            }
        }
    });
}
```

## Root Detection Bypass

### Common Root Detection Methods

| Method | What It Checks |
|--------|---------------|
| File existence | `/system/app/Superuser.apk`, `/sbin/su`, `/system/bin/su`, `/data/adb/magisk` |
| Build tags | `ro.build.tags` contains "test-keys" |
| Package check | `com.topjohnwu.magisk`, `eu.chainfire.supersu` installed |
| Shell execution | `Runtime.exec("which su")` or `Runtime.exec("su")` |
| Mount check | `/proc/mounts` for `magisk` or `su` mount points |
| SELinux | `getenforce` returns "Permissive" |
| SafetyNet/Play Integrity | Google's attestation API |

### Comprehensive Root Detection Bypass

```javascript
Java.perform(function() {
    // 1. Bypass file existence checks
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        var blacklist = ["/su", "/sbin/su", "/system/bin/su", "/system/xbin/su",
            "/data/local/bin/su", "/data/local/xbin/su", "/data/adb/magisk",
            "Superuser.apk", "busybox", ".magisk"];
        for (var i = 0; i < blacklist.length; i++) {
            if (path.indexOf(blacklist[i]) !== -1) {
                console.log("[Root] blocking file check:", path);
                return false;
            }
        }
        return this.exists();
    };

    // 2. Bypass Runtime.exec for su checks
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload("[Ljava.lang.String;").implementation = function(cmdArray) {
        var cmd = cmdArray.join(" ");
        if (cmd.indexOf("su") !== -1 || cmd.indexOf("which") !== -1 && cmd.indexOf("su") !== -1) {
            console.log("[Root] blocking exec:", cmd);
            throw Java.use("java.io.IOException").$new("Permission denied");
        }
        return this.exec(cmdArray);
    };

    // 3. Bypass Build.TAGS check
    var Build = Java.use("android.os.Build");
    Build.TAGS.value = "release-keys";

    // 4. Bypass PackageManager check for root apps
    var PM = Java.use("android.app.ApplicationPackageManager");
    PM.getPackageInfo.overload("java.lang.String", "int").implementation = function(pkg, flags) {
        var rootPkgs = ["com.topjohnwu.magisk", "eu.chainfire.supersu",
            "com.koushikdutta.superuser", "com.noshufou.android.su"];
        if (rootPkgs.indexOf(pkg) !== -1) {
            console.log("[Root] blocking package check:", pkg);
            throw Java.use("android.content.pm.PackageManager$NameNotFoundException").$new(pkg);
        }
        return this.getPackageInfo(pkg, flags);
    };

    // 5. Bypass system property checks
    var SystemProperties = Java.use("android.os.SystemProperties");
    SystemProperties.get.overload("java.lang.String").implementation = function(key) {
        if (key === "ro.build.tags") return "release-keys";
        if (key === "ro.debuggable") return "0";
        if (key === "ro.secure") return "1";
        return this.get(key);
    };
});
```

### Native Root Detection Bypass

```javascript
// Hook native file access for root checks
(function() {
    var accessPtr = Module.findExportByName("libc.so", "access");
    var statPtr = Module.findExportByName("libc.so", "stat");

    var rootPaths = ["/sbin/su", "/system/bin/su", "/system/xbin/su",
        "/data/local/bin/su", "/data/adb/magisk", "/sbin/magisk"];

    Interceptor.attach(accessPtr, {
        onEnter: function(args) {
            var path = args[0].readUtf8String();
            if (path) {
                for (var i = 0; i < rootPaths.length; i++) {
                    if (path.indexOf(rootPaths[i]) !== -1) {
                        console.log("[access] blocking root check:", path);
                        this.shouldBlock = true;
                        break;
                    }
                }
            }
        },
        onLeave: function(retval) {
            if (this.shouldBlock) {
                retval.replace(ptr(-1));  // ENOENT
            }
        }
    });
})();
```

## SSL Pinning Bypass

### Universal SSL Pinning Bypass

```javascript
Java.perform(function() {
    // 1. OkHttp3 CertificatePinner
    try {
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        CertificatePinner.check.overload("java.lang.String", "java.util.List").implementation = function() {
            console.log("[SSL] OkHttp3 CertificatePinner bypassed");
        };
        CertificatePinner.check.overload("java.lang.String", "[Ljava.security.cert.Certificate;").implementation = function() {
            console.log("[SSL] OkHttp3 CertificatePinner (cert[]) bypassed");
        };
    } catch(e) {}

    // 2. TrustManagerImpl (Android system)
    try {
        var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
        TrustManagerImpl.verifyChain.implementation = function(untrustedChain) {
            console.log("[SSL] TrustManagerImpl bypassed");
            return untrustedChain;
        };
    } catch(e) {}

    // 3. Custom X509TrustManager
    try {
        var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
        var TrustManager = Java.registerClass({
            name: "com.frida.TrustManager",
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function() {},
                checkServerTrusted: function() {},
                getAcceptedIssuers: function() { return []; }
            }
        });

        var SSLContext = Java.use("javax.net.ssl.SSLContext");
        var sslCtx = SSLContext.getInstance("TLS");
        sslCtx.init(null, [TrustManager.$new()], null);
        SSLContext.getInstance.overload("java.lang.String").implementation = function(protocol) {
            return sslCtx;
        };
    } catch(e) {}

    // 4. WebViewClient SSL errors
    try {
        var WebViewClient = Java.use("android.webkit.WebViewClient");
        WebViewClient.onReceivedSslError.implementation = function(view, handler, error) {
            handler.proceed();
            console.log("[SSL] WebViewClient SSL error bypassed");
        };
    } catch(e) {}

    // 5. Network Security Config (Android 7+)
    try {
        var NetworkSecurityConfig = Java.use("android.security.net.config.NetworkSecurityConfig");
        // Pin set bypass
        var PinSet = Java.use("android.security.net.config.PinSet");
        PinSet.class.getDeclaredField("pins").setAccessible(true);
    } catch(e) {}

    console.log("[SSL] All pinning bypass hooks installed");
});
```

### Native SSL Pinning Bypass (for Flutter/Native Libraries)

```javascript
// Hook OpenSSL/BoringSSL certificate verification
(function() {
    // BoringSSL (used by Flutter, Chrome, etc.)
    var ssl_verify = Module.findExportByName(null, "SSL_CTX_set_custom_verify");
    if (ssl_verify) {
        Interceptor.replace(ssl_verify, new NativeCallback(function(ssl_ctx, mode, cb) {
            console.log("[SSL] BoringSSL custom verify bypassed");
        }, 'void', ['pointer', 'int', 'pointer']));
    }

    // OpenSSL X509_verify_cert
    var x509_verify = Module.findExportByName(null, "X509_verify_cert");
    if (x509_verify) {
        Interceptor.replace(x509_verify, new NativeCallback(function(ctx) {
            console.log("[SSL] X509_verify_cert bypassed");
            return 1;  // Always return success
        }, 'int', ['pointer']));
    }
})();
```

## Xposed/LSPosed Detection Bypass

Based on ART memory feature detection techniques:

```javascript
Java.perform(function() {
    // 1. Hide Xposed from stack traces
    var StackTraceElement = Java.use("java.lang.StackTraceElement");
    var Thread = Java.use("java.lang.Thread");
    Thread.getStackTrace.implementation = function() {
        var trace = this.getStackTrace();
        var filtered = [];
        for (var i = 0; i < trace.length; i++) {
            var className = trace[i].getClassName();
            if (className.indexOf("xposed") === -1 &&
                className.indexOf("lsposed") === -1 &&
                className.indexOf("de.robv.android") === -1) {
                filtered.push(trace[i]);
            }
        }
        return filtered;
    };

    // 2. Block ClassLoader checks for Xposed
    var ClassLoader = Java.use("java.lang.ClassLoader");
    ClassLoader.loadClass.overload("java.lang.String").implementation = function(name) {
        if (name.indexOf("xposed") !== -1 || name.indexOf("lsposed") !== -1) {
            throw Java.use("java.lang.ClassNotFoundException").$new(name);
        }
        return this.loadClass(name);
    };
});
```

## freeRASP / Commercial SDK Bypass

```javascript
// Generic approach for commercial security SDKs (freeRASP, Promon, etc.)
Java.perform(function() {
    // 1. Find and nullify the security callback
    Java.enumerateLoadedClasses({
        onMatch: function(className) {
            if (className.indexOf("rasp") !== -1 ||
                className.indexOf("ThreatDetect") !== -1 ||
                className.indexOf("SecurityCheck") !== -1) {
                console.log("[RASP] Found security class:", className);
                try {
                    var cls = Java.use(className);
                    cls.class.getDeclaredMethods().forEach(function(method) {
                        console.log("  method:", method.getName());
                    });
                } catch(e) {}
            }
        },
        onComplete: function() {}
    });
});
```

## Combined Bypass Script Template

```javascript
// bypass_all.js — comprehensive protection bypass
// Usage: frida -U -f com.target.app -l bypass_all.js --no-pause

console.log("[*] Loading comprehensive bypass...");

// Anti-debug
%include anti_ptrace.js
%include anti_tracerpid.js

// Anti-Frida
%include anti_frida_port.js
%include anti_frida_maps.js
%include anti_frida_strings.js

// Root detection
%include root_bypass.js

// SSL pinning
%include ssl_bypass.js

// Tip: combine individual bypass scripts into one file
// or use frida -U -f app -l script1.js -l script2.js -l script3.js
console.log("[*] All bypasses loaded");
```
