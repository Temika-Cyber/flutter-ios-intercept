/**
 * flutter-ios-intercept.js
 * 
 * A Frida script to intercept HTTPS traffic from Flutter iOS applications.
 * Combines TLS verification bypass with lightweight proxy redirection.
 * 
 * No need for OpenVPN or rogue access points.
 * 
 * Features:
 *   - Disables ssl_verify_peer_cert via NVISO pattern matching
 *   - Redirects HTTP/HTTPS traffic (port 80/443) to your proxy via connect() hook
 *   - Skips localhost and non-HTTP traffic to keep the app stable
 *   - Compatible with Frida 17.x (no Swift.available or deprecated APIs)
 * 
 * Tested on:
 *   - Frida 17.x
 *   - iOS arm64 (jailbroken)
 *   - Burp Suite with invisible proxy
 * 
 * Usage:
 *   1. Edit PROXY_IP and PROXY_PORT below
 *   2. Set up Burp Suite:
 *      - Proxy > Options > Add/Edit listener
 *      - Bind to: All interfaces, port 8080
 *      - Request handling > check "Support invisible proxying"
 *   3. Run:
 *      frida -Uf <bundle_id> -l flutter-ios-intercept.js
 * 
 * Credits:
 *   - TLS bypass patterns from NVISOsecurity/disable-flutter-tls-verification
 *   - Proxy redirect inspired by hackcatml/frida-flutterproxy
 */

/* ============================================= */
/*  CONFIGURATION - Edit these before running    */
/* ============================================= */
var PROXY_IP   = "YOUR_PC_IP";   // e.g. "192.168.1.100"
var PROXY_PORT = 8080;            // Burp listener port
/* ============================================= */

console.log("=============================================");
console.log("  flutter-ios-intercept.js");
console.log("  Proxy: " + PROXY_IP + ":" + PROXY_PORT);
console.log("=============================================");

if (PROXY_IP === "YOUR_PC_IP") {
    console.log("[!] ERROR: Edit PROXY_IP before running!");
    throw new Error("PROXY_IP not configured");
}

/* ========== PART 1: TLS Bypass ========== */
/*
 * Patches ssl_verify_peer_cert in Flutter's bundled BoringSSL
 * by scanning for known byte patterns and replacing the function
 * to always return ssl_verify_ok (0).
 */
var TLS_PATTERNS = [
    "FF 83 01 D1 FA 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 FD 7B 05 A9 FD 43 01 91 F4 03 00 AA 68 31 00 F0 08 01 40 F9 08 01 40 F9 E8 07 00 F9",
    "FF 83 01 D1 FA 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 FD 7B 05 A9 FD 43 01 91 F? 03 00 AA ?? 0? 40 F? ?8 ?? 40 F9 ?? ?? 4? F9 ?? 00 00",
    "FF 43 01 D1 F8 5F 01 A9 F6 57 02 A9 F4 4F 03 A9 FD 7B 04 A9 FD 03 01 91 F3 03 00 AA 14 00 40 F9 88 1A 40 F9 15 E9 40 F9 B5 00 00 B4 B6 46 40 F9"
];

var tlsPatched = false;
var tries = 0;
var maxTries = 5;

function patchTLS() {
    if (tlsPatched) return;
    tries++;
    console.log("[ ] Locating Flutter library (" + tries + "/" + maxTries + ")");

    var m = Process.findModuleByName("Flutter");
    if (m === null) {
        if (tries < maxTries) {
            setTimeout(patchTLS, 1000);
        } else {
            console.log("[!] Flutter module not found after " + maxTries + " attempts");
        }
        return;
    }

    console.log("[+] Flutter library found at: " + m.base + " (size: " + m.size + ")");

    var ranges = m.enumerateRanges('r-x');
    ranges.forEach(function(range) {
        TLS_PATTERNS.forEach(function(pattern) {
            var matches = Memory.scanSync(range.base, range.size, pattern);
            matches.forEach(function(match) {
                if (!tlsPatched) {
                    Interceptor.replace(match.address, new NativeCallback(function(pathPtr, flags) {
                        return 0;
                    }, 'int', ['pointer', 'int']));
                    tlsPatched = true;
                    console.log("[+] ssl_verify_peer_cert patched at: " + match.address);
                }
            });
        });
    });

    if (!tlsPatched) {
        if (tries < maxTries) {
            setTimeout(patchTLS, 1000);
        } else {
            console.log("[!] ssl_verify_peer_cert not found. Patterns may need updating for this Flutter version.");
        }
    }
}

patchTLS();

/* ========== PART 2: Proxy Redirect ========== */
/*
 * Hooks connect() in libSystem to rewrite sockaddr for outgoing
 * HTTP (80) and HTTPS (443) connections, redirecting them to
 * the configured proxy. Non-HTTP traffic is left untouched
 * to prevent app instability.
 */
function ipToBytes(ip) {
    return ip.split('.').map(function(o) { return parseInt(o, 10); });
}

function portToNetworkOrder(port) {
    return [(port >> 8) & 0xFF, port & 0xFF];
}

var proxyIpBytes = ipToBytes(PROXY_IP);
var proxyPortBytes = portToNetworkOrder(PROXY_PORT);

var connectPtr = Module.getGlobalExportByName("connect");

if (connectPtr !== null) {
    Interceptor.attach(connectPtr, {
        onEnter: function(args) {
            var sockaddr = args[1];

            // Darwin sockaddr: [sa_len, sa_family, port(2), ip(4)]
            var sa_family = sockaddr.add(1).readU8();

            // Only handle IPv4 (AF_INET = 2)
            if (sa_family !== 2) return;

            var origPort = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
            var origIp = sockaddr.add(4).readU8() + "." +
                         sockaddr.add(5).readU8() + "." +
                         sockaddr.add(6).readU8() + "." +
                         sockaddr.add(7).readU8();

            // Skip localhost (Frida communication, debugger, etc.)
            if (origIp === "127.0.0.1" || origIp === "0.0.0.0") return;

            // Skip if already pointing to our proxy
            if (origIp === PROXY_IP && origPort === PROXY_PORT) return;

            // Only redirect HTTP/HTTPS traffic
            if (origPort !== 80 && origPort !== 443) return;

            // Rewrite sockaddr to point to proxy
            sockaddr.add(2).writeU8(proxyPortBytes[0]);
            sockaddr.add(3).writeU8(proxyPortBytes[1]);
            sockaddr.add(4).writeU8(proxyIpBytes[0]);
            sockaddr.add(5).writeU8(proxyIpBytes[1]);
            sockaddr.add(6).writeU8(proxyIpBytes[2]);
            sockaddr.add(7).writeU8(proxyIpBytes[3]);

            console.log("[*] " + origIp + ":" + origPort + " -> " + PROXY_IP + ":" + PROXY_PORT);
        }
    });
    console.log("[+] connect() hook installed");
} else {
    console.log("[!] Could not find connect() export");
}