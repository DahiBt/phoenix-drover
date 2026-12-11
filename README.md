# Phoenix Drover

Phoenix Drover forces Discord Phoenix's TCP connections through an HTTP or SOCKS5 proxy, and runs a small UDP decoy in front of Phoenix's voice IP-discovery packet. It is aimed at networks that block Discord voice (the case this was built for is a residential connection in the UAE) while still allowing a proxy out.

This is original code. The approach follows the public description of [discord-drover](https://github.com/hdrover/discord-drover) (no license in that repository): study the behavior, do not copy the source. The inline hooks use [MinHook 1.3.3](third_party/minhook/LICENSE.txt) (BSD-2-Clause).

## Install

On Windows, with Discord fully closed:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The script refuses to run while `DiscordDevelopment`, `Discord`, `DiscordCanary`, `DiscordPTB`, `discord_media`, `DiscordSystemHelper`, or `phoenix-drover` is running. It copies the launcher and DLL to `%LOCALAPPDATA%\PhoenixDrover\`, creates `drover.ini` from the example if you do not already have one, and adds a **Phoenix Drover** shortcut on the desktop and in the Start Menu.

Edit `%LOCALAPPDATA%\PhoenixDrover\drover.ini`, then start Discord from that shortcut. Do not start it from Discord's own shortcut: Phoenix will not load this DLL on its own. See below.

Uninstall, still with Discord closed:

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -Purge   # also deletes drover.ini, drover-packet.bin, and the log
```

## Config

`drover.ini` sits next to `phoenix-drover.dll`.

```ini
proxy = socks5://user:p%40ss@proxy.example:1080
udp_decoy = true
udp_delay_ms = 0
handshake_timeout_ms = 20000
log = info
```

| Key | Meaning |
| --- | --- |
| `proxy` | Empty or `direct` for no TCP proxy. `http://host:port` does HTTP CONNECT. `socks5://` and `socks5h://` do SOCKS5. The port is required. `https://` and SOCKS4 are rejected: the hop to the proxy is not TLS. |
| `udp_decoy` | `true` sends the voice decoy described below. |
| `udp_delay_ms` | Extra wait after the decoys, on the sending thread. Leave at `0`. Capped at 500. |
| `handshake_timeout_ms` | Budget for one proxied TCP setup. Clamped to 1000–120000. |
| `log` | `info` or `debug`. |

`@`, `:`, and `%` in a username or password must be percent-encoded (`p%40ss`).

Optional file, same folder: `drover-packet.bin`. If it exists and is 1–2048 bytes, those bytes are sent as a UDP datagram before the two 1-byte decoys. If it is missing, only the two 1-byte datagrams are sent. Keep it at or under 1200 bytes so it is less likely to be fragmented.

The log is `%LOCALAPPDATA%\PhoenixDrover\phoenix-drover.log`. Proxy passwords are not written. The first 80 proxy failures are logged, then every 50th.

## How it works

### Why this is not a sideloaded `version.dll`

Discord Drover drops `version.dll` next to the Electron `app-*` executable. That works there because the Electron process resolves `version.dll` from the application directory.

Phoenix development build **2.0.101081** (Windows x64) does not. `DiscordDevelopment.exe` has `IMAGE_LOAD_CONFIG_DIRECTORY64.DependentLoadFlags = 0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) at offset 78 of a 320-byte load-config directory. The loader then resolves the EXE's static imports, including `version.dll`, from System32 only. A `version.dll` placed beside the EXE is not the one that gets mapped. The same flag is `0x800` on `discord_media_core.dll`. `discord_media.exe` is `0xA00` (`APPLICATION_DIR | SYSTEM32`), which is why it can import `discord_media_core.dll` from its own folder, and it does not import `version.dll`.

The EXE also imports `SetDefaultDllDirectories`. That does not change the result for a planted DLL: static imports are already bound with the load-config flag, and later `LoadLibrary` calls are restricted as well. This matches the report from people who inject Phoenix rather than drop a DLL next to it.

So Phoenix Drover is a normal DLL, `phoenix-drover.dll`, started by `phoenix-drover.exe`:

1. The launcher finds the newest Phoenix install (see below), creates the process suspended, and queues `LoadLibraryW` of the DLL as an APC on the main thread.
2. On x64, `LoadLibraryW` takes one pointer argument, which is the APC calling convention. The APC runs during process startup, before Discord's own entry point.
3. The DLL reads `drover.ini`, then patches `ws2_32`, `kernel32`, `advapi32`, and `winhttp` with MinHook.
4. `CreateProcessW` and `CreateProcessWithTokenW` are hooked. If the child image is `DiscordDevelopment.exe`, `Discord.exe`, `DiscordCanary.exe`, `DiscordPTB.exe`, or `discord_media.exe`, the child is started suspended (when the caller did not already ask for that) and the same APC injection is queued. That is how the voice process gets the DLL. If the caller already passed `CREATE_SUSPENDED`, the APC stays queued and the caller resumes the thread.

The launcher looks under `%LOCALAPPDATA%` in `DiscordPhoenix`, `DiscordDevelopment`, `DiscordCanary`, `DiscordPTB`, `Discord`, and `Programs`, up to three directory levels. A directory counts when it has `discord-packaging.json` naming `runtime_executable`, or when it has `discord_media_core.dll` plus one of the known EXE names. Among matches, a `DiscordDevelopment.exe` wins over other channels. Otherwise the highest `phoenix-N` / `app-N` version wins, then the newest file time. `--drover-exe C:\path\DiscordDevelopment.exe` skips the search. Because the launcher searches again on every start, a new `phoenix-<version>` folder is picked up without copying files into it.

### TCP

The main EXE imports `connect`, `send`, `WSASend`, `WSASendMsg`, `recv`, `WSARecv`, and `WSAIoctl`. It does not import `WSAConnect`; that export is hooked anyway because other modules can resolve it. The EXE does **not** contain the `WSAID_CONNECTEX` GUID (`b907a225-ddf3-4660-8ee9-76e58c74063e`), so this build's TCP stack is `connect`, not `ConnectEx`. `WSAIoctl` is still hooked: if a build asks for `ConnectEx`, the returned pointer is wrapped.

The import table and the Rust panic strings say what sits on that socket:

- HTTP is reqwest `0.12.28` and `0.13.5` on hyper `1.12.0` and tokio `1.54.1`, with TLS from tokio-rustls `0.26.6` (`no process-wide rustls crypto provider was installed at startup` is in the binary). `secur32` (`InitializeSecurityContextW`, `EncryptMessage`, `DecryptMessage`) is also imported, so some TLS or SSPI use is Schannel. Both sit on a connected TCP socket.
- WinHTTP is not the HTTP client. The only WinHTTP imports are `WinHttpOpen`, `WinHttpCloseHandle`, `WinHttpSetTimeouts`, `WinHttpGetIEProxyConfigForCurrentUser`, and `WinHttpGetProxyForUrl`. Nearby strings name `discord_desktop_platform::proxy` (`proxy\windows.rs`, `proxy\mod.rs`) and `auto_detect`, `pac_script`, `manual_proxies`, plus `Internet Options` and a proxy-settings watcher. Command-line tokens `--proxy-server`, `--proxy-bypass-list`, `--proxy-pac-url`, and `--no-proxy-server` are in the binary, and so are `http_proxy` / `https_proxy` / `all_proxy` / `SOCKS_SERVER`.
- The updater client references `HTTPS_PROXY` (`Discord-Updater/1`).

When `proxy` is set, the DLL does three things so Discord opens a normal TCP connection to the real host and there is only one proxy handshake:

- `WinHttpGetIEProxyConfigForCurrentUser`, `WinHttpGetProxyForUrl`, and `WinHttpGetDefaultProxyConfiguration` report no proxy.
- `GetEnvironmentVariableA/W` hides `http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`, `socks_server`, `socks_version`, and `grpc_proxy`.
- `GetCommandLineA/W` is returned with those four Chromium proxy switches removed.

`connect` / `WSAConnect` on a TCP socket then connects to the proxy instead, unless the destination is loopback or is already the proxy address. The HTTP or SOCKS5 handshake runs inside that call, using the unhooked `send`/`recv` and `select`, with the socket's original `SO_RCVTIMEO` / `SO_SNDTIMEO` restored afterward. `getpeername` is hooked to report the original destination. `closesocket` drops the per-socket record; there is no timed garbage collection.

Loopback (`127.0.0.0/8`, `::1`, and v4-mapped loopback) is left alone so local RPC still works. UDP `connect` is left alone.

### Voice UDP

Voice does not live in the main EXE. `discord-packaging.json` describes `discord_media.exe` as "Discord Development Helper (Media Engine)". That stub imports one app-local DLL, `discord_media_core.dll` (`dme_get_interface`). The core DLL is where the discovery packet is.

Its `ws2_32` imports are `sendto`, `recvfrom`, `WSASendMsg`, `WSASocketW`, `socket`, `bind`, `closesocket`, `WSAIoctl`, and the usual name/option calls. It does not import `connect`, `send`, or `WSASend`. It does import `qwave` (`QOSAddSocketToFlow`), which is the Windows realtime-audio QoS path. Strings in the same DLL include `quinn-udp` `0.5.16` `windows.rs` (that crate sends with `WSASendMsg`), `socket2` `0.6.5`, BoringSSL, SRTP, and the log lines `IP discovery`, `IpDiscoveryFailed`, and `media transport: IP discovery external address`.

The packet check in `discord_media_core.dll` (file from package 2.0.101081) is at RVA `0x1450345`:

```text
cmp r14, 0x4a          ; length == 74
cmp byte ptr [r15], 0
cmp byte ptr [r15+2], 0
cmp byte ptr [r15+3], 0x46   ; big-endian length field 70
movzx eax, byte ptr [r15+1]
dec al
cmp al, 2              ; type byte is 1 or 2
```

Type 1 is the request the client sends. Type 2 is the answer. A second site builds a 74-byte buffer (`mov edx, 0x4a` / `mov r8d, 0x4a` around RVA `0x144bc2c` and `0x144bd61`). That is the same 74-byte Discord IP-discovery datagram (2-byte type, 2-byte length 70, 4-byte SSRC, 64-byte address, 2-byte port), not a STUN binding request.

On the first such request per socket and destination, `send`, `sendto`, `WSASend`, `WSASendTo`, and `WSASendMsg` send, in order:

1. `drover-packet.bin`, if it was loaded
2. one byte `0x00`
3. one byte `0x01`
4. then the real 74-byte datagram

There is no `Sleep` unless `udp_delay_ms` is non-zero. The decoys go out through the unhooked send, so they are not treated as another discovery packet. Later RTP on that socket is a different size and is ignored. Closing the socket clears the record, so the next voice socket gets the decoy again. Phoenix's own logs talk about a second discovery socket; that socket is a new handle and gets its own decoy.

Direct mode (`proxy` empty) still does this. It does not redirect TCP.

The decoy is not a SOCKS5 UDP associate. Voice UDP stays on the real network. The point of the extra datagrams is to change what a middlebox sees as the first packets of that flow, which is the trick the original Drover uses.

## Build

Linux, with `gcc` and `gcc-mingw-w64-x86-64`:

```bash
./build.sh
```

That runs the host unit tests, cross-compiles `dist/phoenix-drover.dll` and `dist/phoenix-drover.exe`, checks that neither imports `libgcc` or `libwinpthread`, and writes `dist/SHA256SUMS`.

`.github/workflows/build.yml` does the same on Ubuntu.

The DLL's import set is `KERNEL32.dll`, `msvcrt.dll`, and `WS2_32.dll`. WinHTTP and advapi32 are loaded when the hooks are installed, not as static imports. The launcher imports `KERNEL32.dll`, `msvcrt.dll`, `SHELL32.dll`, and `USER32.dll`.

## Tests

`tests/test_main.c` runs on the host compiler, not under Wine:

- `drover.ini` parsing, including percent-decoding, IPv6 proxy hosts, rejected schemes, and the delay/timeout caps
- removal of `--proxy-server`, `--proxy-bypass-list`, `--proxy-pac-url`, and `--no-proxy-server` from a command line
- the 74-byte discovery check, including rejection of a type-2 reply and of a STUN-shaped buffer
- HTTP CONNECT request bytes (including `Proxy-Authorization: Basic dXNlcjpwYXNz`), 200 / 407 / 403, and a one-byte-at-a-time response
- SOCKS5 with no auth, username/password, a refused connect, and an IPv6 address whose reply uses a domain bind address

## What was verified

Verified from the package, not from a running Discord client. This environment cannot execute the Windows GUI.

Downloaded `https://updates.discord.com/distributions/phoenix/manifests/latest?platform=win&arch=x64&channel=development` on 2026-12-10.

| Item | Value |
| --- | --- |
| `host_version` | 2.0.101081 |
| package URL | `https://development.dl2.discordapp.net/distro/phoenix/development/win/x64/2.0.101081/full.distro` |
| package SHA-256 | `d342f6cfee78d3d3738ad62a7fab8ab1e132c4b15d00adb9f7ed52ae179b0614` (matched the manifest) |
| container | brotli stream, then a ustar archive whose payload is under `files/` |
| `DiscordDevelopment.exe` SHA-256 | `cb279cc2913e748d4ea731c3fa8b5a9ce14cb3d5b765d532ae49ccd2cbcff9bb` (matches `delta_manifest.json` in the archive) |
| `runtime_executable` | `DiscordDevelopment.exe` |
| helpers | crash handler, and `discord_media.exe` ("Media Engine") |

Also checked on that EXE, `discord_media.exe`, and `discord_media_core.dll`: the load-config flag, the import tables, the embedded manifest (asInvoker, no DLL redirection), the absence of the ConnectEx GUID, and the discovery-packet compare above. Host unit tests pass. The mingw build of the DLL and launcher succeeds and does not depend on a MinGW runtime DLL.

`discord-packaging.json` in this package has no install path. The `%LOCALAPPDATA%\DiscordPhoenix\app` layout and the channel layout `%LOCALAPPDATA%\DiscordCanary\phoenix-<version>` (same pattern for `Discord`, `DiscordPTB`, and development) are taken from public notes on current Phoenix installers, not from this package. The launcher searches both shapes.

## What you must test on Windows

1. Install with Discord closed. Edit `drover.ini` to a proxy you control, or leave `proxy` empty to try the UDP decoy only.
2. Start Discord from the **Phoenix Drover** shortcut, not from Discord's shortcut.
3. In `phoenix-drover.log`, confirm a line `attached to ...DiscordDevelopment.exe` and `hooks enabled`. If the proxy line is set, confirm `resolved ...` and, once the UI is online, `tunnel up`.
4. On the proxy, confirm Discord's HTTPS is a single CONNECT or SOCKS5 connect to Discord's addresses, not a tunnel wrapped inside another tunnel.
5. Join a voice channel. Confirm a second attach line for `discord_media.exe`, then `sent voice discovery decoys`. Confirm voice actually connects on your network. The log line only means the 74-byte request was seen.
6. If voice fails, set `log = debug`, restart from the shortcut, and look at `udp len=` lines. A discovery request that is not 74 bytes starting `00010046` will not get a decoy. Try a small `udp_delay_ms` (for example 50) only after that, knowing it blocks the send thread.
7. Quit Discord, install or let Phoenix update into a new `phoenix-<version>` folder, start again from the shortcut, and confirm the launcher log names the new EXE.
8. If you use Discord's own Restart, confirm the new process logs another attach. If an update is applied by `Update.exe` while our launcher is not the parent, the new process will not have the DLL until you start it from the shortcut again.

## Limitations

- The official Discord shortcut does not load the DLL. `DependentLoadFlags` is why.
- Hooks are installed on a thread started from `DllMain`, after the loader lock is released. A connection in that short window is not proxied. Discord's network startup is much later than that; it is still untested.
- Antivirus products sometimes flag a program that queues `LoadLibrary` into another process. The DLL is unsigned.
- There is no SOCKS5 UDP associate and no HTTP proxy for voice media. Only the discovery decoy runs on UDP.
- Hiding WinHTTP, proxy environment variables, and proxy command-line flags is best-effort. If Phoenix has already cached a system proxy before the hooks are installed, the connect hook can still wrap that connection and you get a tunnel inside a tunnel. The log and the proxy's own log are how you see that.
- A failed handshake leaves the socket connected to the proxy and returns an error. The application is expected to close it. `closesocket` of an already-closed socket is not done here, so a handle is not reused out from under Discord.
- `udp_delay_ms` calls `Sleep` on whatever thread is sending the discovery packet.
- The launcher prefers `DiscordDevelopment.exe` whenever one is installed, even if a Canary or Stable `phoenix-*` folder has a higher version. Use `--drover-exe` to pin a different install.
- Child processes other than the Discord EXE names and `discord_media.exe` are not injected.
- This build's discovery match is the 74-byte type-1 request. A later Phoenix build can change that packet. `log = debug` is there so the new header is visible without a debugger.
