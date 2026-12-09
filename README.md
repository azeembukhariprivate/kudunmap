<p align="center">
  <img src="docs/logo-512.png" alt="KUDUNMAP logo" width="128">
</p>

<h1 align="center">KUDUNMAP</h1>

<p align="center">A visual front-end for Nmap on Windows. Scan your network without typing or remembering commands.</p>

<p align="center">
  <a href="https://github.com/azeembukhariprivate/kudunmap/releases/latest/download/KUDUNMAP-setup.exe"><img src="https://img.shields.io/badge/Download-KUDUNMAP%20for%20Windows-2ea44f?style=for-the-badge" alt="Download KUDUNMAP for Windows"></a>
  <br>
  <sub>The installer for Windows 10 and 11, always the latest version · <a href="https://github.com/azeembukhariprivate/kudunmap/releases/latest">portable zip and what's new</a></sub>
</p>

<p align="center">
  <img src="docs/screenshot-1.png" alt="KUDUNMAP's start page: pick a kind of scan and its options" width="820">
  <br><br>
  <img src="docs/screenshot-2.png" alt="KUDUNMAP showing the known problems a scan found, most serious first" width="820">
</p>

---

## Features

- **Is my router safe?** One click checks only your router (found by itself), for the doors routers usually have: its settings page, old remote logins like Telnet, FTP and file sharing, UPnP, your provider's remote management and others known to be abused. It needs no administrator rights, and says in plain words what was found, how much it matters and what to do, with good habits for any router. Kept in History like any scan.
- **Nine ready-made scans**, each with a plain-English description: Quick scan, Ping sweep, Common ports, All ports, Services & versions, OS detection, Intense, UDP scan and Vulnerability check.
- **Options as buttons and tick-boxes**: what to scan (TCP, UDP or hosts only), speed (Paranoid to Insane), ports, skip ping, name lookup, version and OS detection, traceroute, and Nmap script categories.
- **Live command preview**: the real `nmap` command updates as you click, with each part explained. Copy it to run it yourself.
- **Live progress**: progress bar, the step Nmap is on, time left, and open ports as they're found.
- **Clear results**: hosts with their name, operating system guess and MAC vendor; ports with service and version; script output; route.
- **Vulnerability check**: runs Nmap's `vuln` scripts and shows findings by severity with CVE links. Optionally looks up known CVEs for the detected versions (vulners, off by default).
- **What each open port means**: every open port gets a short note in plain words (for example "Remote Desktop: lets someone control this PC from elsewhere"), marked Fine, Worth a look or Risky. The **Worth a look** tab lists the ones to check, riskiest first.
- **Network map**: a drawing of the devices found around your router, with a guess of what each one is (PC, phone, printer, TV, camera, NAS…) and red or orange marks on devices with risky ports. Save it as a picture.
- **Scheduled scans**: let a scan run by itself every few hours, every day or every week, even when KUDUNMAP is closed. Each run is kept in History, and a Windows notification tells you when a new device or open port appears or something goes away.
- **History and Compare**: every scan is saved on your computer. Compare two scans to see new hosts, hosts that disappeared, ports that opened or closed, and changed versions.
- **My presets**: save your own options and target, and repeat a scan with one click.
- **Export**: HTML report, CSV (hosts and ports, or vulnerabilities), Nmap XML and text output.
- **Right-click actions**: copy, open in a browser, ping, or scan just that host.
- **For scripts**: `kudunmap --run-scan 192.168.1.0/24 --preset quick` scans without a window, lists each device and its open ports with the same plain notes, and says by its exit code whether something risky (or, with `--changes`, something new) was found; `--check-router` too (see [Command line](#command-line)).
- **Windows notification** when a long scan finishes.
- **Light and dark mode**, following your Windows setting.
- **In your language**: English, Malayalam (മലയാളം), Hindi (हिन्दी), Tamil (தமிழ்), Spanish, French, German and Arabic (with the windows mirrored for right-to-left). KUDUNMAP starts in the same language as Windows when it has it; choose another in Settings. Nmap's own output and the saved reports stay in English.

## You need Nmap

KUDUNMAP is the window, Nmap does the scanning. **Nmap is not included.** Install it for free from the Nmap Project:

1. Go to [nmap.org/download.html](https://nmap.org/download.html#windows) and download the *Latest stable release self-installer* for Windows.
2. Run it and keep the **Npcap** option ticked.
3. Start KUDUNMAP. It finds Nmap automatically (or choose `nmap.exe` in Settings).

## Download

**[Download the installer](https://github.com/azeembukhariprivate/kudunmap/releases/latest/download/KUDUNMAP-setup.exe)** (`KUDUNMAP-setup.exe`, always the latest version), or get any of these from the [Releases page](https://github.com/azeembukhariprivate/kudunmap/releases/latest):

- `KUDUNMAP-x.y.z-setup.exe`: adds a Start menu entry. It asks whether to install for all users (in Program Files: Windows asks for administrator rights once, and scheduled scans can use every scan type) or just for you (no administrator rights needed).
- `KUDUNMAP-x.y.z-portable.zip` runs without installing: unzip it anywhere (a USB stick, say) and open `KUDUNMAP.exe`. It keeps its settings and everything it saves in a `Data` folder next to it, so nothing is left on the PC. The first time, it brings along the settings and files KUDUNMAP already has on that PC. (Delete `KUDUNMAP.portable` to have it use Windows' usual places instead.)

Requires Windows 10 or 11. The .NET Framework 4.8 it uses is already part of Windows.

Windows SmartScreen may warn about a new app from an unknown publisher. Choose **More info → Run anyway**.

## Only scan what you're allowed to

**Only scan networks and devices you own or have permission to scan.** Scanning other people's systems without permission may be illegal where you live, and can be noticed as an attack. KUDUNMAP shows this notice the first time it starts.

## Administrator rights

KUDUNMAP starts as a normal user. Most scans work that way. A few need administrator rights on Windows:

- **OS detection**, **UDP scans** and **traceroute**.

Those are marked with a 🛡️ shield. When you start one, KUDUNMAP offers to restart itself as administrator and carry on with the same options. As administrator, TCP scans also use Nmap's faster SYN scan instead of a connect scan.

Scheduled scans run with administrator rights only when KUDUNMAP is installed for all users, so they can use every scan type. Windows asks once, when you schedule a scan, and not again each time it runs. Installed just for you, scheduled scans run without administrator rights (a connect scan; UDP scans, operating system detection and traceroute can't be scheduled): KUDUNMAP's files are then in your own folder, where any program could change them, so nothing runs them with those rights without Windows asking first. Scans made by an earlier version are set up again that way when you open KUDUNMAP. Uninstalling KUDUNMAP removes its scheduled scans from Windows.

Every scan tells Nmap to use only its own folder for its scripts and lists, and only Nmap's own script groups are ever passed on, so a scan with administrator rights never picks up a script from anywhere else.

## About the vulnerability check

The Vulnerability check runs Nmap's `vuln` scripts, which test for well-known problems such as MS17-010 ("EternalBlue") and weak TLS settings.

- It's a quick check for **known** problems, not a full vulnerability scanner. A clean result doesn't guarantee a system is safe.
- "**Matched by version**" (from the optional vulners lookup) means the software version is listed as affected. The fix may already be applied.
- Some checks send unusual traffic that can occasionally upset old or fragile devices.
- The optional **CVE lookup** sends the names and versions of the services found to vulners.com. It's off by default and says so next to the switch.

Aggressive script groups (brute, exploit, dos, fuzzer, intrusive and others) are hidden behind an **Advanced** switch and ask before running.

## Privacy

- Scans, history and presets stay on your computer, in `%LOCALAPPDATA%\KUDUNMAP`. Settings are in `HKEY_CURRENT_USER\Software\KUDUNMAP`.
- KUDUNMAP only goes online to check GitHub for a newer version (can be turned off in Settings), and, if you switch it on, for the vulners CVE lookup.

## Command line

```
KUDUNMAP.exe 192.168.1.0/24                     open with this target filled in
KUDUNMAP.exe --preset quick 192.168.1.10        choose a scan type
KUDUNMAP.exe --scan --preset ping 192.168.1.0/24  start scanning straight away
KUDUNMAP.exe --history                          open with the History window
```

Scan types: `quick`, `ping`, `common`, `all`, `services`, `os`, `intense`, `udp`, `vuln`.

These open KUDUNMAP's window. For scripts, `KUDUNMAP.com` (next to `KUDUNMAP.exe`) runs without a window, prints
what it found and ends with an exit code, so it works in batch files, PowerShell scripts and Task Scheduler. In a
console, typing `kudunmap` in its folder finds it first (installed for you: `"%LOCALAPPDATA%\Programs\KUDUNMAP\kudunmap"`).

```
kudunmap --run-scan 192.168.1.0/24 --preset quick           scan and list devices, open ports and notes
kudunmap --run-scan 192.168.1.10 --ports 22,80,443          only these ports
kudunmap --run-scan 192.168.1.0/24 --changes                also say what changed since the last such scan
kudunmap --run-scan 192.168.1.0/24 --save report.html       and save a report (.html or .csv)
kudunmap --check-router                                     "Is my router safe?"
kudunmap --presets                                          the scan types, and which need administrator rights
kudunmap --help                                             every option
```

Every scan is kept in History. Scans that need administrator rights only run from a console opened as administrator.
The exit code is 0 when nothing risky was found, 1 when a risky port is open (with `--changes`, also when something
changed; for `--check-router`, when anything is worth a look), 2 when the command line was wrong and 3 when the scan
couldn't be done (Nmap not installed, for example). What it prints is in English, whatever language KUDUNMAP is in, so
scripts can read it.

## Build from source

You need the [.NET SDK](https://dotnet.microsoft.com/download) (8 or later). The app builds on Windows; the core tests run anywhere.

```
git clone https://github.com/azeembukhariprivate/kudunmap.git
cd kudunmap
dotnet run --project tests/KUDUNMAP.Tests
dotnet build src/KUDUNMAP/KUDUNMAP.csproj -c Release -o out/KUDUNMAP
out\KUDUNMAP\KUDUNMAP.exe --self-test
```

The app is in `out/KUDUNMAP`. `--self-test` opens every window with sample results in both themes, writes `self-test.log` and exits. To build the installer, install [Inno Setup 6](https://jrsoftware.org/isinfo.php) and compile `installer/KUDUNMAP.iss`.


### Shared code

Some files (the look, dialogs, the update check, administrator helpers) are shared by the KUDU apps and come from
[kudu-common](https://github.com/azeembukhariprivate/kudu-common); each starts with a comment saying so, and `.kudu-common`
lists them. You don't need kudu-common to build this app, but change those files there, not here: the build checks that
they match.

## Publishing a new version

1. Change `<Version>` in `src/KUDUNMAP/KUDUNMAP.csproj` (and `MyAppVersion` in `installer/KUDUNMAP.iss`).
2. Commit and push to `main`.
3. GitHub Actions tests and builds the app. When no release exists yet for that version, it creates the `v` tag and publishes the installer and portable zip on the Releases page. Pushes that keep the same version only build.

## License

KUDUNMAP is free and open source software by Azeem Bukhari, released under the [Nmap Public Source License (NPSL) 0.95](LICENSE).

Nmap is a separate program by the Nmap Project ([nmap.org](https://nmap.org)), installed by you and not included with KUDUNMAP. KUDUNMAP is not affiliated with, sponsored or endorsed by the Nmap Project or Nmap Software LLC. "Nmap" is their trademark. See [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

The names and logos aren't part of the licence: a changed copy needs a name and logo of its own. See [TRADEMARKS.md](TRADEMARKS.md).
