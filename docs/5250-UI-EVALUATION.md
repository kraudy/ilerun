# IBM i ACS-Style 5250 UI Stack Evaluation & Decoupled Protocol Architecture

## 1. Design Goals & Why Generic TUIs Are Rejected

Generic terminal UI toolkits (such as `ratatui` or raw ANSI ncurses boxes) inevitably look and feel like another console TUI inside a terminal emulator—losing crisp 5250 field underlines, non-display masking, clickable function-key ribbons, authentic IBM i **Operator Information Area (OIA)** chrome, and reliable `F1`–`F24` / `Shift+F1`–`F12` key handling across terminal multiplexers.

Our UI target is an **authentic IBM i / PUB400 5250 terminal experience** inspired by **IBM i Access Client Solutions (ACS)** and **[`DerKyberTakt/tn5250-terminal`](https://github.com/DerKyberTakt/tn5250-terminal)** (Classic green-screen fidelity + optional Enhanced/ACS Slate styling):

- **Dual Theme Toggle (Classic 5250 Default vs Modern ACS Slate)**:
  - **Classic 5250 (PUB400 Default)**: Pure CRT black canvas (`#000000`), classic phosphor 5250 Green (`#33FF66`), crisp White (`#FFFFFF`) titles/command arrows, Turquoise (`#38E8FF`) headers/prompts, Blue (`#5CA4FF`) function-key & option legends, Yellow (`#FFE14D`) messages, Red (`#FF5252`) errors, Reverse-Image highlights, and full-width underlined input fields.
  - **Modern ACS Slate**: Deep obsidian slate (`#070B11`/`#090E16`) with soft field wells, focus highlight glow, and live Omarchy accent integration on Linux.
- **Compact Collapsible ACS Quick-Launch Toolbar**: Host/port or WebSocket URL bar, Connect/Disconnect, Demo, Theme toggle, Snapshot, Wire Log, and a collapsible single-row quick-launch bar (`MAIN`, `WRKLIBPDM`, `WRKOBJPDM`, `WRKACTJOB`, `DSPJOBLOG`, `STRSQL`, `F4 Prompt`, `F9 Retrieve`, `F3 Exit`, `F12 Cancel`, dynamic screen keys, `PgUp`, `PgDn`, `Enter`) sending real `ibmi-5250-ndjson/1` commands/AIDs without cluttering the 24×80 grid.
- **Authentic 5250 Keyboard & Clickable Canvas UX**: Full `F1`–`F12` + `Shift+F1`–`F12` (`F13`–`F24`) without browser hijack, `Tab`/`Shift+Tab` field & subfile `Opt` cycling, arrow navigation, `Insert` (`INS` badge in OIA), `PageUp`/`PageDown`, `Escape`/`Ctrl+R` reset, `Ctrl+Enter`/`Right-Ctrl`/`Ctrl+E` Field Exit, **clickable on-screen `Fn=Label` links**, and **double-click subfile rows** (auto-filling `12` on `WRKLIBPDM` or `5` on `WRKOBJPDM`/`WRKACTJOB` and submitting).
- **Authentic 5250 OIA (Operator Information Area)**: In-canvas horizontal separator rule plus bottom OIA status bar (`4-001`, `oia.system`/`LINUXIBMI`, `READY`/`X SYSTEM` lock indicator, `INS` badge, active format/screen ID, `IN:...`, `RR/CC` cursor coordinates, and `24x80` geometry). Supports additive `line_attrs[]`, fine-grained `spans[]`, named/hex `field.attr`, `field.underline`, `field.reverse`, and `oia.system`/`oia.message` fields in `ibmi-5250-ndjson/1`.

---

## 2. Protocol-First Decoupling: Stateless Container + Headless AI Control

All UI frontends sit **strictly outside** the stateless `libibmi` / Docker / Kubernetes runtime container and communicate over the **`ibmi-5250-ndjson/1`** newline-delimited JSON protocol (`c/include/ibmi_term.h`) or legacy TN5250 (`2323`):

```text
+========================================================================================+
|                STATELESS `ibmi-runtime` CONTAINER (0 B GUI toolkit deps)               |
|                                                                                        |
|   PUB400 .obj/.savf (ppcrun)   OR   Step 3 Linux .pgm.so   OR   ibmitermd Shell        |
|                                         |                                              |
|                                         v                                              |
|                   CPU-Agnostic `libibmi.a` (`IbmiJob` + `IbmiDspSession`)              |
|                         |                                     |                        |
|           `IbmiStoreOps` vtable                     `IbmiTerminalOps` vtable           |
|                         |                    +----------------+-----------------+      |
|                         v                    v                v                 v      |
|                PostgreSQL 17          HTTP + /ws (:8080)  NDJSON (:5250)   TN5250(:2323)|
|           (lazy dlopen libpq.so.5)    serves acs5250.html (or stdio)       (RFC 1205)  |
+==============================================|================|=================|======+
                                               |                |                 |
                +------------------------------+       +--------+--------+        |
                v                                      v                 v        v
  +---------------------------+        +---------------------+  +--------+  +------------+
  | PRIMARY: Zero-Install Web |        | Native Desktop App  |  | AI /   |  | Legacy     |
  | http://<host>:8080        |        | ui/acs5250 (Qt6)    |  | CI /   |  | IBM ACS /  |
  | Windows/macOS/Linux/iPad  |        | Linux + ibmi-acs.exe|  | Tests  |  | tn5250-rs  |
  +---------------------------+        +---------------------+  +--------+  +------------+
```

### Exact `ibmi-5250-ndjson/1` Wire Contract (Matched to `c/include/ibmi_term.h`)

- **Server → Client** (one compact JSON object per `\n`):
  - **Screen frame** (`on_exfmt` / `on_write`):
    ```json
    {"schema":"ibmi-5250-ndjson/1","type":"screen","op":"exfmt","format":"CTL01","rows":24,"cols":80,"lines":["...80 chars..."],"fields":[{"name":"OPT01","row":8,"col":3,"len":1,"usage":"B","type":"A","value":"","hidden":false,"sfl_rrn":0}],"keys":[{"name":"F3","kind":"CF","aid":"0x33","active":true,"text":"Exit"}],"oia":{"format":"CTL01","status":"INPUT_READY","cursor_row":8,"cursor_col":3,"ind_on":[31,32]}}
    ```
  - **Recoverable input error**:
    ```json
    {"schema":"ibmi-5250-ndjson/1","type":"error","message":"..."}
    ```
  - **Program / session exit**:
    ```json
    {"schema":"ibmi-5250-ndjson/1","type":"exit","program":"DEPTS","status":0,"steps":123,"reason":"F3"}
    ```
- **Client → Server** (one compact JSON object per `\n`):
  - **Submit operator input + AID**:
    ```json
    {"type":"input","aid":"Enter","fields":{"POSDEPT":"B01"},"sfl":[{"rrn":1,"fields":{"OPT":"5"}}]}
    ```
  - **Re-emit current screen without advancing**: `{"type":"snapshot"}`
  - **Clean session cancel/exit**: `{"type":"quit"}`
  - **Direct `ibmitermd` command entry (optional)**: `{"type":"cmd","command":"WRKOBJ *ALL"}`

Because the wire protocol carries structured `fields[]`, `keys[]`, `oia`, and 24×80 `lines[]` directly, **AI models and automated CI tests** drive interactive RPG/DSPF applications with zero fragile ANSI/screen-scraping—and human operators get a rich native ACS GUI over the exact same endpoint.

---

## 3. Real Installed-Package Audit on This Machine

Inspected directly on the target workstation (`Omarchy 4.5.0`, Linux `7.2.15-1-omarchy`, `x86_64`):

| Category | Package / Tool | Installed Status & Version | Installed Size |
| :--- | :--- | :--- | ---: |
| **Compilers & Build** | `gcc` / `g++` | Installed (`16.2.1`) | Base |
| | `clang` / `clang++` | Installed (`23.1.3`) | Base |
| | `qmake6` / `make` / `pkg-config` | Installed (`QMake 3.1`, `Make 4.4.1`, `pkg-config 3.0.10`) | Base |
| | `cmake` | **MISSING** | — |
| **Stack 1 (C Immediate-Mode)** | **`raylib`** | **MISSING** (`/usr/include/raylib.h` & `raylib.pc` absent) | — |
| | `sdl2-compat` + `sdl2_ttf` | Installed (`2.32.74` + `2.24.0`) | `3.26 MiB` |
| | `sdl3` + `sdl3_ttf` | Installed (`3.4.18` + `3.2.2`) | `7.22 MiB` |
| | `glfw` + `mesa` (`GL`/`EGL`/`GLEW`) | Installed (`3.5.1` + `26.2.5`) | `57.30 MiB` |
| | `freetype2` + `fontconfig` | Installed (`2.15.0` + `2.18.3`) | `3.07 MiB` |
| **Stack 2 (Omarchy Native Qt6)** | `qt6-base` (`Core`/`Gui`/`Network`/`Test`) | **Installed (`6.12.0`)** | `67.56 MiB` |
| | `qt6-declarative` (`Qml`/`Quick`/`QuickControls2`) | **Installed (`6.12.0`)** | `135.14 MiB` |
| | `qt6-wayland` + `qt6-svg` | **Installed (`6.12.0`)** | `6.28 MiB` |
| **Monospace Fonts** | `JetBrainsMono Nerd Font`, `Adwaita Mono`, `Liberation Mono`, `Noto Sans Mono` | **All Installed** | Pre-installed |

Key finding: **Raylib is not installed on Omarchy**, whereas **the entire Qt 6.12.0 + Qt Quick + Wayland stack** (used by Omarchy's own apps: Omacut, Monologue, Hype, Signed) and **SDL2/SDL3 + GLFW + OpenGL** are already pre-installed out of the box.

---

## 4. Measured Footprint & Stack Comparison

Every build time, binary size, `ldd` closure, and offscreen peak RSS below was measured directly on this host (`AMD Ryzen 7 5700U`, `Omarchy 4.5.0`):

| Metric / Criterion | Stack 1: Single-Header C + Raylib / SDL2+GL | Stack 2: C++17 + Qt6 / Qt Quick (`ui/acs5250`) | Stack 3: Zero-Install HTML5/Canvas (`ui/web/acs5250.html`) |
| :--- | :--- | :--- | :--- |
| **Pre-installed on this host** | Raylib **NO**; SDL2+TTF & GLFW+GL **YES** | **YES — 100% pre-installed (`Qt 6.12.0`, `qmake6`)** | **YES — any modern browser** |
| **Measured artifact size** | `17.3 KB` (`14.7 KB` stripped) SDL2+TTF probe; `16.0 KB` GLFW+GL probe | **`300.4 KB`** single binary (`ibmi-acs`, includes embedded `Main.qml`) | **`48.6 KB`** single self-contained `.html` file (0 deps, 0 bundler) |
| **Cold compile time** | `0.14 s` (GLFW) – `0.92 s` (SDL2+TTF) | `10.2 s` (`qmake6` + `make -j16`, 0 warnings) | `0 ms` (no build step) |
| **Desktop `ldd` `.so` closure** | `15` `.so`s / `9.0 MB` (SDL2+TTF) or `11` `.so`s / `6.4 MB` (GLFW+GL) | `78` `.so`s / `109.3 MB` (shared system Qt6 libs) | Browser process (~120–250 MB tab) |
| **Measured offscreen Peak RSS** | **`11.7 MB`** (`11,984 kB`, `SDL_VIDEODRIVER=dummy`) | **`64.8 MB`** (`66,364 kB`, full QML + Material offscreen) | Browser-managed |
| **Container / K8s pod footprint** | **`0 B`** (runs on client workstation) | **`0 B`** (runs on client workstation) | **`48.6 KB`** single static `.html` served directly by `ibmitermd --http 8080` (0 sidecars!) |
| **ACS Chrome & Visual Fidelity** | High for 24×80 grid via custom SDF shaders; high manual effort for text fields, clipboard, popups, fractional HiDPI, IME | **Highest**: native `QQuickPaintedItem` 24×80 canvas + crisp Material Dark toolbar, live Omarchy theme & Hyprland rounding, fractional Wayland HiDPI, HarfBuzz/FreeType subpixel fonts | **High**: crisp DPR-scaled Canvas 24×80 grid + CSS dark-slate toolbar & OIA |
| **5250 Keyboard (`F1`–`F24`, `Tab`)** | Full control, manual Wayland/X11 keycode handling | **Full native control** (`F1`–`F12`, `Shift+F1`–`F12` -> `F13`–`F24`, `Tab`/`Backtab`, `Insert`, `PgUp`/`PgDn`, zero browser hijack) | Good via `preventDefault()`, plus clickable F-key ribbon for browser-reserved keys (`F11`/`F12`) |
| **Networking (`ibmi-5250-ndjson/1`)** | Manual POSIX sockets + non-blocking poll loop | **Built-in async `QTcpSocket` + `QProcess` stdio** (connects directly to `ppcrun --dspf-tcp`, `ibmitermd --tcp`, or spawns `--dspf-headless` locally) | **Direct in-process RFC 6455 `/ws`** inside `ibmitermd --http 8080` (auto-connects to `ws(s)://<host>/ws` on page load, zero bridge/sidecar!) |
| **Cross-OS & Zero-Install Reach** | Linux/macOS/Win native recompile | Linux (native Omarchy `.pkg.tar`), Windows (`ibmi-acs.exe`), macOS Qt builds | **Instant zero-install** via `http://<host>:8080` on Windows, macOS, Linux, iPad, locked-down corporate laptops |
| **Automated UI Testing** | Requires custom framebuffer harness | **Built-in Qt Test + `QT_QPA_PLATFORM=offscreen`** (`7/7` tests passing in `310 ms`) | Browser/Playwright or Node JS syntax check |

---

## 5. Recommendation & Implemented Prototypes

### Clear Architectural Recommendation: Container-Served Web First + Optional Native Clients

1. **Primary Cross-Platform Remote Path (`http://<host>:8080` — `ui/web/acs5250.html` + built-in `/ws` in `ibmitermd`)**:
   - **Zero client installation and zero extra sidecars** across Windows (Edge/Chrome/Firefox), macOS, Linux, and tablets: `ibmitermd --http 8080 --web-file /usr/local/share/ibmi/acs5250.html` serves the single 48.6 KB ACS Canvas page on `GET /` and upgrades `GET /ws` to RFC 6455 WebSocket in the same pure-C11 binary. Opening `http://<host>:8080` auto-fills `ws(s)://<host>/ws` and connects immediately.
2. **Optional Native Desktop Workstation (`ui/acs5250` — C++17 + Qt6 / Qt Quick)**:
   - Ideal for Linux (Omarchy/Wayland/Hyprland) and Windows (`ibmi-acs.exe`) power users who want a dedicated native desktop window with full `F1`–`F24` / `Shift+F1`–`F12` / `Tab` ergonomics free of browser shortcut interception, live Omarchy accent/rounding on Linux (clean dark ACS `#38BDF8` fallback on Windows), and direct `QTcpSocket` (`:5250`) + local `QProcess` (`ppcrun --dspf-headless`) integration.
3. **Optional Existing 5250 Clients (`:2323` TN5250) & Future Kiosk C Client**:
   - Workstations that already have IBM i ACS or `tn5250-rs` connect directly to TN5250 `:2323`; if an embedded non-Qt kiosk ever needs a `<15 MB` RSS native client, a pure-C11 SDL2+SDL2_ttf client drops onto the same `:5250` NDJSON socket with zero backend changes.

### Verified Prototypes Delivered in `ui/`

- **`ui/web/acs5250.html`**:
  - Self-contained `48.6 KB` (`49,812 B`) HTML5/Canvas 5250 client verified with `node --check` (`WEB_JS_SYNTAX=OK`). Supports Classic 5250 (PUB400 default) & ACS Slate theme toggle, additive `line_attrs[]`/`spans[]`/`field.attr`/`oia` metadata, clickable on-screen `Fn=` labels, double-click subfile rows, collapsible ACS quick-launch toolbar, and auto-connect to `ws(s)://<host>/ws` when served over HTTP/HTTPS.
- **`ui/acs5250/` (`ibmi-acs`)**:
  - Cross-platform C++17 + Qt6 / Qt Quick desktop client (`Q_OS_LINUX` guards around Omarchy `colors.toml` / `hyprctl` / `setDesktopFileName`; defaults cleanly to Classic 5250 / dark IBM i ACS palette and `Cascadia Mono` / `Consolas` fonts on `Q_OS_WIN`).
  - Built cleanly with `make -C ui` (`qmake6` + `make`, `-Wall -Wextra -O2`, 0 warnings).
  - Verified with `make -C ui test` (`QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORMTHEME=""`, `QT_FORCE_STDERR_LOGGING=1`, 0 QML warnings): **9/9 tests passed**, exercising CLI parsing (`--host`/`--ssh`/`--exec`), additive `line_attrs[]`/`spans[]`/theme painting, `ibmi-5250-ndjson/1` screen/error/exit parsing, regular + subfile (`sfl`) input emission, live loopback `QTcpServer` round-trip, Omarchy `Theme` parsing, and full `Main.qml` loading.

---

## 6. Cross-Platform & Windows Remote Client Paths (Zero Container Sidecars)

Because one stateless `ibmitermd` process serves **HTTP + `/ws` (`:8080`)**, **raw NDJSON TCP (`:5250`)**, and **TN5250 (`:2323`)** simultaneously in a single `poll()` loop, Windows (and macOS/Linux) operators have **three first-class remote client paths**:

| Path | Client on Windows / macOS / Linux | Endpoint / Port | Best For |
| :--- | :--- | :--- | :--- |
| **1. Zero-Install Browser (Primary)** | Open `http://<host>:8080` in Edge, Chrome, or Firefox (`ui/web/acs5250.html`, auto-connects to `ws(s)://<host>/ws`) | Built-in HTTP + RFC 6455 `/ws` on `:8080` (zero sidecar!) | Instant remote access from any corporate Windows/macOS/Linux machine with zero installs |
| **2. Native Qt6 Desktop Binary (Optional)** | `ibmi-acs.exe` (Windows) or `ibmi-acs` (Linux/Omarchy) built from `ui/acs5250/acs5250.pro` (`#ifdef Q_OS_LINUX` isolates Omarchy/Hyprland; `Q_OS_WIN` uses dark ACS `#38BDF8` + `Cascadia Mono`/`Consolas`) | Direct `QTcpSocket` → NDJSON TCP `:5250` | Daily power users needing full native `F1`–`F24` / `Shift+F1`–`F12` / `Tab` without browser key interception |
| **3. Existing IBM i ACS / TN5250 (Optional)** | Existing Windows IBM i Access Client Solutions (ACS), `tn5250-rs`, Mocha, or PCOMM | Direct TCP → TN5250 `:2323` (`RFC 1205` + 5250 WTD/AID) | Zero-friction drop-in migration for workstations already running IBM i ACS |
