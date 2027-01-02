# sheepdog

[日本語](README.ja.md) · [Home page](https://sheepdog.paps.jp/) · [Manual](https://sheepdog.paps.jp/manual?lang=en) · [Download for Windows](https://github.com/paps-jp/sheepdog/releases/latest/download/sheepdog-setup.exe)

sheepdog is a lightweight EDR (endpoint detection and response) for Windows, made by
PAPS, N.P.O. (特定非営利活動法人ぱっぷす), a non-profit organization in Japan.
It is meant for organizations and workplaces with no IT staff, and for schools and other public institutions.
It runs on Windows 11 (64-bit Intel or AMD).

This page is the overview. [README.ja.md](README.ja.md) has the full design notes, feature by
feature, and [docs/design-ideas.md](docs/design-ideas.md) tells the ideas behind it. The other documents under `docs/`
are in Japanese for now.

## What it does

sheepdog finds suspicious activity on a PC (PowerShell started with a hidden command, a shell started
from an Office document, attempts to take credentials, and so on), records it, and sends it to an
admin page that the organization's administrators look at.

- **What it looks at**: the start of apps and their command lines, the places they connect to,
  changes to important settings, and which apps are using the camera or the microphone or capturing the
  screen (never the picture or the sound).
- **What it does not collect**: the contents of documents and mail, the screen, what is typed.
- **What stays on the PC**: a journal of what was seen, 7 days and at most 200 MB. It is not sent to the
  server in normal use. When an administrator searches it, only the lines that match are sent.
- **What is sent while an administrator looks**: while the page of a PC is open on the admin page, that PC also sends
  its running apps, the devices on its network, the state of its protection and its latest activity. It stops when
  the page is closed.
- **Apps by their maker and name**: the apps that run or start by themselves are also compared with the detection
  definitions by who signed them and by what they call themselves, so a renamed file is recognized too. What such a
  definition finds is told on the admin page only, not on the PC.
- **AI analysis is optional**: it runs only when it is turned on in the admin page. The data of a suspicious activity
  then goes to Anthropic's AI, with names and mail addresses replaced first.
- **What the person at the PC sees**: one shield icon next to the clock, notifications, and one status page.
  The only thing to remember is "if the icon turns red, tell your administrator".
- **What administrators can do**: read the detections, fetch what happened before and after one, search the
  PCs for a file name or a SHA-256, end an app, quarantine a file (it can be put back), turn off things
  that start by themselves, block a device on the network, and disconnect a PC from the network.
- **What the person can do**: end an app they started and keep it from starting again, and quarantine a file
  they could delete themselves. Both stay within their own rights, and neither is sent to the server.

One person can also use it for a PC of their own, with or without registering. Without registering, what is
found stays on the PC. Only a random number made by the PC and the versions of the app and of the detection
definitions are sent, to receive updates.

The PC's page and the admin page are in English, Japanese and Korean.

sheepdog does not promise to find or stop every attack. Use it together with antivirus software,
Windows updates and backups.

## How it is built

```
src/        the agent (C and plain Win32; no outside libraries, the C runtime is linked statically)
ui/         the status page of each PC (HTML, CSS, JavaScript; embedded in the exe)
driver/     the kernel sensor, sheepdog-sensor.sys (a minifilter and notification callbacks)
server/     the management server and the admin page (FastAPI; keeps many organizations apart)
rules/      the detection definitions (a small format of our own)
tools/      checking and replaying rules, converting Sigma rules, previewing the status page
testdata/   sample Sysmon events
tests/      tests of the agent and of the status page
scripts/    icon, signing, packaging, end-to-end checks
docs/       guides and design documents (Japanese)
```

One set of sources makes two programs:

| exe | what it is |
|-----|------------|
| `sheepdog.exe` | the console program: the Windows service that does the watching, and the command line |
| `sheepdogw.exe` | the windowed program: the tray icon, the status page, the setup window |

- **The driver does as little as possible.** It collects events and hands them over when asked, and it ends a
  process when told to. Reading, matching and deciding all happen in the agent, in user mode.
- **Without the driver, the agent reads Sysmon's log.** With neither, the service keeps running, looks again
  every minute, and the tray says that the watching has stopped.
- **Cutting a PC off from the network is done by the service** with the Windows Filtering Platform. The
  management server, DNS and DHCP stay reachable, so the PC can be connected again from the admin page.
- **The agent is a small core and a list of modules.** A new feature is one new file and one line in
  `src/modules.c`; the core does not need to know its name.
- **Updates are taken only when they are signed** by the same organization as the running program, with a
  signature Windows accepts, and are newer than what is installed.

## Build

You need Visual Studio 2022 with "Desktop development with C++" (MSVC and the Windows SDK).
From PowerShell:

```powershell
cmd /c "$PWD\build.bat"
```

This makes `build\sheepdog.exe` and `build\sheepdogw.exe`. The message
`'vswhere.exe' is not recognized` is harmless.

The list of network devices can also show who made each one. The table for that is not in the public repository, as the
data is IEEE's. To have it, download "MA-L Assignments (CSV)" from the
[IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/), then run this before the build.
Without it, everything else works the same.

```powershell
python tools\oui_build.py oui.csv        # writes rules\oui.bin
```

The address of the management server is not built into the exe. It comes from `--server`, or from the first
line of `server.txt` next to the exe.

[driver/README.md](driver/README.md) tells how to build the kernel sensor.
**Load a driver you are working on only in a virtual machine made for testing.** A mistake in it can stop
Windows. A driver you build yourself also needs a signature of your own before Windows loads it normally.

## Try it without installing

```powershell
# Run a sample event through the rules (needs neither Sysmon nor the driver; --offline sends nothing)
build\sheepdog.exe test testdata\proc_create_powershell.xml --offline --rules rules\sheepdog.rules --out "$env:TEMP\alerts.jsonl"

# Watch, reading Sysmon's log (Sysmon must be installed; Ctrl+C stops it)
build\sheepdog.exe console --rules rules\sheepdog.rules --offline

# The status page with sample data, at http://127.0.0.1:27614/ (needs only Python)
python tools\ui_preview.py
```

The management server on your own PC, with SQLite:

```powershell
cd server
python -m pip install -r requirements.txt
python dev_server.py        # http://127.0.0.1:8099
```

Make an organization at `http://127.0.0.1:8099/signup`, then issue a registration code on the page of the PCs.
[server/README.md](server/README.md) has the details.

## Install and remove

**To use it on a PC of your own**, download the newest
[sheepdog-setup.exe](https://github.com/paps-jp/sheepdog/releases/latest/download/sheepdog-setup.exe) and open it (Windows 11, 64-bit Intel or AMD). Choose to use it as an individual, and
"Use it without registering". No name, no mail address and no registration code is needed. Windows may say that it
protected your PC, because few people have downloaded the file yet: choose "More info", check that the publisher is
**PAPS, N.P.O.**, then "Run anyway". New versions come by themselves. You can register later from the status page.

**From a release folder you built**: the installer is part of the exe. There, double-click `setup.cmd`. The window asks how sheepdog
will be used, shows the licence agreement, asks for consent to each kind of data that is sent, registers the PC
if you choose to, and installs.

Without a window, in a terminal run as administrator:

```powershell
.\sheepdog.exe setup --quiet --server https://console.example.org --token XXXX-XXXX-XXXX
```

`--server` can be left out when there is a `server.txt`. Leave out `--token` to install a new version over a
registered one. Exit code 0 means success; [README.ja.md](README.ja.md) lists the others.

Remove it from Windows Settings > Apps > Installed apps, or:

```powershell
& "C:\Program Files\sheepdog\sheepdog.exe" uninstall --quiet
```

By hand, in a terminal run as administrator:

```powershell
& "C:\Program Files\sheepdog\sheepdog.exe" isolate on     # cut this PC off from the network
& "C:\Program Files\sheepdog\sheepdog.exe" isolate off    # connect it again
& "C:\Program Files\sheepdog\sheepdog.exe" kill <pid>     # end a process (needs the driver)
```

`isolate on` really does cut the network, and it lasts across a restart. Do not try it on a PC you are
working on remotely.

## Tests

```powershell
python tools\rules_test.py                      # the rules: their form, and sample events replayed through the agent
cmd /c "$PWD\tests\run-ui-tests.bat"            # the status page (needs only node)
cmd /c "$PWD\tests\run-agent-tests.bat"         # the agent (no administrator rights; touches no service, driver or HKLM)
cd server; python tools\smoke_test.py           # the management server
```

On a PC that has sheepdog installed, do not run the agent's tests next to the running service. Build them there
(`tests\run-agent-tests.bat build`) and run them in a virtual machine with `scripts\vm-agent-tests.ps1`.

## Rules

```
[rule]
title    = PowerShell EncodedCommand
id       = proc_powershell_encoded
level    = high
category = process_creation
match    = Image|endswith \powershell.exe
match    = CommandLine|contains " -enc "
or       = " -encodedcommand "
```

- The `match` lines of a rule must all be true. `or` adds another value to the condition above it, `and` adds a value
  that must match too, and `matchnot` is true when the field is absent or does not match.
- The operators are `contains`, `startswith` and `endswith`; without one, the whole value must be equal.
  Upper and lower case are the same.
- `high` and `critical` are shown to the person and mailed to the administrators, `medium` gives one notification,
  `low` is only recorded.
- The two sensors write paths differently (`\Device\HarddiskVolumeN\...` and `C:\...`), so match the end of a
  path or a part of it.

The full description is at the top of [rules/sheepdog.rules](rules/sheepdog.rules). The file holds 75 rules of
sheepdog's own and 1,024 made from 589 [Sigma](https://github.com/SigmaHQ/sigma) rules by
`tools/sigma2sheepdog.py`. The Sigma ones are all at `low`. After changing a rule, run `tools\rules_test.py`.
PCs that are registered with PAPS's server get a few more that are not in this repository. The installer and PCs
used without registering have the ones that are here.

## Status

The agent, the admin page and the x64 driver work and are used with signed releases. The ARM64 driver comes
later. [README.ja.md](README.ja.md) has the history of the development and the steps for making a release.

## License

The source code is under the [MIT License](LICENSE): you may use, change, distribute and sell it as long as you
keep the copyright notice and the permission notice. The MIT License does not cover the following
([NOTICE](NOTICE) has the details).

- **Detection definitions made from Sigma rules** (a part of `rules/sheepdog.rules` and others): Detection Rule
  License 1.1. Keep the author, the link and the licence with them.
- **The table of device makers** (`rules/oui.bin`): the data comes from IEEE, so the public repository does not hold it.
- **Names and logo**: if you distribute a changed version, give it a name and an icon that cannot be mistaken for
  "sheepdog" or "PAPS".
- **The signed apps and driver that PAPS distributes**: the licence agreement shown at setup (`src/terms/`).

## Special thanks

- **[Claude](https://claude.com) (Anthropic)**: sheepdog was made together with Claude, Anthropic's AI. Claude helped with
  the design, the code, the tests and the documents.
- **The people at Anthropic who develop Claude**: we are a small organization, and it was Claude that let us give
  sheepdog its shape. We are truly grateful. Thank you from the bottom of our hearts.
- **Kyungsuk Cho ([Dotori Labs](https://www.dotorilabs.kr/))**: shared valuable insights on protecting the safety and privacy of the people who use
  sheepdog. Thank you very much.
- **The authors of [Sigma](https://github.com/SigmaHQ/sigma)**: their published rules are the basis of many of sheepdog's
  detection definitions. The name of each author is in the `author` lines of `rules/sheepdog.rules`. Thank you.

Being named here does not mean that they recommend or guarantee sheepdog.
