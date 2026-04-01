# flutter-ios-intercept

A single Frida script to intercept HTTPS traffic from Flutter iOS apps — no OpenVPN, no rogue access point needed.

## Why?

Intercepting Flutter traffic on iOS is painful. Flutter ignores system proxy settings and bundles its own BoringSSL, so standard tools like SSLKillSwitch and objection don't work. The usual approach requires setting up OpenVPN just to route traffic. This script eliminates all of that by handling both TLS bypass and proxy redirection in one shot.

## What it does

1. **TLS Bypass** — Patches `ssl_verify_peer_cert` in Flutter's BoringSSL via memory pattern matching
2. **Proxy Redirect** — Hooks `connect()` to redirect port 80/443 traffic to your proxy

## Requirements

- Jailbroken iOS device with Frida server
- Frida on host (tested on 17.x)
- Burp Suite or any interception proxy
- Device and host on the same network

## Usage

**1. Set your proxy IP and port** in `flutter-ios-intercept.js`:

```javascript
var PROXY_IP   = "192.168.1.100";
var PROXY_PORT = 8080;
```

**2. Configure Burp Suite:**

- Proxy → Proxy settings → Add listener
- Bind to **All interfaces**, port **8080**
- Request handling → enable **"Support invisible proxying"**

**3. Run:**

```bash
frida -Uf <bundle_id> -l flutter-ios-intercept.js
```

**Expected output:**

```
=============================================
  flutter-ios-intercept.js
  Proxy: 192.168.1.100:8080
=============================================
[ ] Locating Flutter library (1/5)
[+] Flutter library found at: 0x101b8c000 (size: 8978432)
[+] ssl_verify_peer_cert patched at: 0x1020d8828
[+] connect() hook installed
[*] 93.184.216.34:443 -> 192.168.1.100:8080
```

## How it works

**TLS Bypass** — Flutter bundles BoringSSL and doesn't use the iOS system certificate store. This script scans the Flutter binary in memory for known byte patterns of `ssl_verify_peer_cert` and replaces it with a function that always returns `ssl_verify_ok` (0).

**Proxy Redirect** — Flutter ignores iOS proxy settings. This script hooks `connect()` in libSystem and rewrites the destination address to your proxy. Only port 80 and 443 are redirected — other traffic (push notifications, APNS, etc.) is left untouched to keep the app stable.

## Tested on

- Frida 17.x

## Credits

Inspired by and built upon:

- [NVISOsecurity/disable-flutter-tls-verification](https://github.com/NVISOsecurity/disable-flutter-tls-verification) — TLS bypass patterns
- [hackcatml/frida-flutterproxy](https://github.com/hackcatml/frida-flutterproxy) — Proxy redirect concept

## License

MIT