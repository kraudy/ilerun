# IBM i ACS-Style 5250 UI Prototypes

Decoupled, modern IBM i Access Client Solutions (ACS) 5250 frontends speaking the stateless **`ibmi-5250-ndjson/1`** screen/input protocol defined in `c/include/ibmi_term.h`.

Zero GUI toolkits live inside the `libibmi` / Docker runtime container: `ibmitermd` serves the ~49 KB zero-install HTML5/Canvas 5250 client directly over HTTP (`:8080`) with built-in RFC 6455 WebSocket (`/ws`) in-process (zero sidecars!), while also exposing raw NDJSON TCP (`:5250`) and standard TN5250 (`:2323`) for native desktop clients and AI/CI automation.

See [`docs/5250-UI-EVALUATION.md`](../docs/5250-UI-EVALUATION.md) for the full stack evaluation, installed-package measurements, and architecture recommendation.

---

## 1. Primary Cross-Platform Path: Zero-Install Browser Client (`ui/web/acs5250.html`)

Works out of the box on **Windows (Edge/Chrome/Firefox), macOS, Linux, and iPad** with zero client installation and zero extra bridge/sidecar processes:

```sh
# From the repository root (uses root docker-compose.yml + Dockerfile):
docker compose up -d --build

# Or run locally without Docker:
#   c/build/ibmitermd --http 8080 --web-file ui/web/acs5250.html --tcp 5250 --tn5250 2323

# Then open in any browser:
http://<host>:8080
```

- When opened over `http://` or `https://`, `ui/web/acs5250.html` automatically prefills `ws(s)://<host>/ws` and connects on page load to `ibmitermd`'s built-in RFC 6455 WebSocket endpoint.
- The URL input and `Connect`/`Disconnect` + `Demo` buttons remain editable so opening `ui/web/acs5250.html` via `file://` or pointing at any custom WebSocket endpoint works cleanly too.
- Single self-contained file (~71 KB HTML5/Canvas + CSS + vanilla JS; zero npm, zero bundler, zero CDN, zero Python) with Classic 5250 (PUB400 default) vs Modern ACS Slate theme toggle, **Interactive 5250 Session Recorder** (`Rec`/`Stop`, step counter badge, one-click `.script` / `.ndjson` download + Copy-to-Clipboard preview modal), collapsible **PDM & Compile Quick-Launch Drawer**, clickable on-screen `Fn=` labels, and double-click subfile rows.

---

## 1a. Interactive 5250 Session Recorder (`.script` & NDJSON)

Both `ui/web/acs5250.html` and `ui/acs5250` (`ibmi-acs`) include an interactive 5250 Session Recorder in the top toolbar (`Rec` / `Stop`, step counter badge, and `Export ▾` menu):

- **What is captured**: Every operator submit (`Enter`, `F1`–`F24`, `PageUp`/`PageDown`, clickable `Fn=` links, double-click subfile rows, and PDM/Compile quick-launch commands) captures:
  - Modified regular and subfile fields (`row`, `col`, `name`, inferred screen `label`, typed `value`, `sfl_rrn`)
  - Submitted 5250 AID key (`Enter`, `F3`, `F4`, `F12`, etc.)
  - Resulting screen title & key screen/status line assertions
- **Export `.script` (`ppcrun --dspf-script`)**: Generates valid `ibmi_dsp_script_load()` test fixtures (`input SFL01 RRN=...`, `expect <FMT>`, `exfmt <FMT> AID=... FIELD="value"`, plus `# assert-result:` comments) with exact `dsp_split_tokens()` quoting.
- **Export NDJSON (`ibmi-5250-ndjson/1`)**: Generates compact newline-delimited JSON replay frames (`type: "input"`, `aid`, `fields`, `sfl`, plus `modified`, `screen`, and `result` summaries) ready for headless replay or CI assertions.
- **Web client**: One-click download (`session-YYYYMMDD-HHMMSS.script` / `.ndjson`) plus an in-page Preview / Copy-to-Clipboard modal.
- **Qt6 native client**: Native Save dialog (`FileDialog`), Preview / Copy-to-Clipboard modal, and automatic CLI recording via `--record-out <path>` (auto-selects `.script` or `.ndjson` by extension and flushes on every step and exit).

## 1b. Authentic IBM i PDM & Compile Quick-Launch Drawer

The collapsible ACS Quick-Launch Drawer (`Toolbar ▲/▼`) is grouped into two pure-5250 rows that work identically on the local/Docker `ibmitermd` runtime **and** on PUB400 (zero custom server endpoints):

- **PDM / Work With (`Enter`)**: `MAIN` (`GO MAIN`), `WRKMBRPDM`, `WRKLIBPDM`, `WRKOBJPDM`, `WRKACTJOB`, `DSPJOBLOG`, `STRSQL` — types the command into the current screen's `===>` command line field (`CMD`) and sends `Enter`.
- **Compile (`F4` Prompt)**: `CRTPF`, `CRTLF`, `CRTDSPF`, `CRTDTAARA`, `RUNSQLSTM`, `CRTBNDRPG`, `CRTSQLRPGI`, `CRTBNDCL`, `CRTBNDC`, `CRTPGM`, `CRTSRVPGM` — types the command into the current command line field and sends `F4` (`0x34`) to open the native IBM i command prompter.

---

## 2. Optional Native Desktop Client (`ui/acs5250` — C++17 + Qt6 / Qt Quick)

For Linux (Omarchy/Wayland/Hyprland) and Windows (`ibmi-acs.exe`) power users who want a dedicated native desktop window with full `F1`–`F24` / `Shift+F1`–`F12` / `Tab` ergonomics free of browser shortcut interception, plus direct `QTcpSocket` (`:5250`) and local `QProcess` (`ppcrun --dspf-headless`) support.

### Build & Offscreen Test (Linux / Omarchy)

```sh
make -C ui            # Builds ui/acs5250/build/ibmi-acs
make -C ui test       # Runs Qt Test suite offscreen (NDJSON codec, TCP loopback, QML/paint)
```

### Build on Windows (Native `ibmi-acs.exe`)

Linux/Omarchy theme & `hyprctl` code is `#ifdef Q_OS_LINUX`-guarded; on `Q_OS_WIN`, `ibmi-acs.exe` defaults cleanly to the dark IBM i ACS `#38BDF8` palette and `Cascadia Mono` / `Consolas` fonts:

```bat
qmake6 ui\acs5250\acs5250.pro
nmake   REM or mingw32-make
release\ibmi-acs.exe --host <linux-host> --port 5250
```

### Run (Single-Command Launch: TCP, SSH into VM, Local Stdio, or Demo)

```sh
# 1. Launch over plain SSH into a VM (zero open firewall ports!)
./ui/acs5250/build/ibmi-acs --ssh user@my-vm
./ui/acs5250/build/ibmi-acs --ssh user@my-vm --ssh-port 2222 --remote-cmd "ibmitermd --headless --curlib COMPANY"

# 2. Connect directly to a live local or Docker NDJSON TCP session
./ui/acs5250/build/ibmi-acs --host 127.0.0.1 --port 5250

# 3. Launch a local ibmitermd --headless or ppcrun --dspf-headless session over stdio pipes
./ui/acs5250/build/ibmi-acs --exec c/build/ibmitermd --headless
./ui/acs5250/build/ibmi-acs -- c/build/ppcrun --dspf-headless ...

# 4. Auto-record a live or demo session directly to .script or .ndjson
./ui/acs5250/build/ibmi-acs --host 127.0.0.1 --port 5250 --record-out session.script
./ui/acs5250/build/ibmi-acs --record-out session.ndjson

# 5. Interactive offline ACS demo (COMPANY_SYS DEPTS + NEWEMP screens)
./ui/acs5250/build/ibmi-acs
```

### Keyboard Shortcuts

| Key | Action |
| :--- | :--- |
| `Enter` | Submit screen (`AID: Enter`) |
| `F1`–`F12` | Send function keys `F1`–`F12` |
| `Shift+F1`–`Shift+F12` | Send function keys `F13`–`F24` |
| `Tab` / `Shift+Tab` | Next / previous editable 5250 field |
| `PageUp` / `PageDown` | Subfile Roll Down / Roll Up |
| `Insert` | Toggle Overtype / Insert (`INS`) mode |
| `Ctrl+E` | Field Exit (erase to end of field and advance) |
| `Ctrl+J` | Toggle live `ibmi-5250-ndjson/1` wire inspector |
| `Ctrl+R` | Reconnect / refresh session |
| `Ctrl+Shift+C` | Copy 24×80 screen buffer to clipboard |
| `Ctrl+Q` | Quit |

---

## 3. Optional Existing 5250 / TN5250 Clients (`:2323`)

Workstations on Windows, macOS, or Linux that already have **IBM i Access Client Solutions (ACS)**, **`tn5250-rs`**, Mocha, or PCOMM installed can connect directly over TCP to the container's TN5250 port `<host>:2323` (`ibmitermd --tn5250 2323`).
