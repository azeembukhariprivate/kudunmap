# KUDUNMAP

A visual front-end for Nmap on Windows: scan a network without typing commands.
Part of the KUDU family of free, open-source Windows apps by Azeem Bukhari.
KUDUNMAP itself is released under the Nmap Public Source License (see LICENSE), not MIT like the other apps.

## Working with Azeem (the owner)

- **Branches:** work on `main` and push to `main`. Ask before creating any other branch.
- **New features:** first say what you understood, and ask your doubts and suggestions, one question at a time.
  Only start building when Azeem says "build".
- **Look:** keep the app's current look. No redesigns unless asked.
- **About window credit:** "Made by Azeem, with Claude and ♥" (the heart in the accent colour). Keep it.
- **Commits:** author `Azeem Bukhari <12558389+azeembukhariprivate@users.noreply.github.com>`. Clear messages that say
  what changed and why. Don't put AI model names or versions in commits, code or docs.
- **Words:** the app's text, README and release notes use plain everyday words, not technical jargon.
- **Before pushing:** build and run the tests locally, and re-read the diff. After pushing, watch the GitHub Actions
  build until it's green; fix failures, never skip or disable a test to get green.

## How the app is built

- .NET Framework 4.8 WPF app. The screens are built in C# (no XAML compiler); the themes (`Themes/Light.xaml`,
  `Dark.xaml`, `Styles.xaml`) are XAML loaded at startup as embedded resources, using resource keys such as `Accent`,
  `Text`, `SurfaceBg`. Use the helpers in `Controls/Ui.cs` and existing keys rather than hard-coded colours.
- It builds with the plain .NET SDK on any OS (Microsoft.NETFramework.ReferenceAssemblies); it runs on Windows 10/11.
- Logic that doesn't need Windows lives in `Core/` and is tested by `tests/KUDUNMAP.Tests` (a .NET 8 console program).
- `KUDUNMAP.exe --self-test` drives the real app on Windows (GitHub Actions runs it, keeping screenshots of every window as
  a build download). Add a self-test step for new screens and features.
- Settings live in `HKEY_CURRENT_USER\Software\KUDUNMAP`; a portable copy (1.6: `KUDUNMAP.portable` next to the exe, put
  in the portable zip by the workflow) keeps them in `Data\settings.txt` and its files in `Data\` (shared
  `Core/Portable.cs`: `SettingsStore`, `Portable.Place`; its first start brings this PC's settings and files, leaving
  out `AppInfo.PortableLeaveOut`: the folder of a scan running at the time). The Inno Setup installer
  (`installer/KUDUNMAP.iss`) installs per user, without administrator rights.

```
dotnet run --project tests/KUDUNMAP.Tests -c Release
dotnet build src/KUDUNMAP/KUDUNMAP.csproj -c Release -o out/KUDUNMAP
out\KUDUNMAP\KUDUNMAP.exe --self-test        (Windows only)
```

## Notes

- 1.1: `Core/PortNotes.cs` (a plain-words note and level, Fine / Worth a look / Risky, per open port; shown under ports, in
  the "Worth a look" tab and the HTML report), `Core/NetworkMap.cs` (guesses each device's kind; rings around the router;
  drawn by `Views/ResultsExtras.cs`, saved as PNG), `Core/ScheduledScans.cs` (JSON in `Schedules\`, a Task Scheduler task
  "KUDUNMAP - name (id)" made from XML; RunLevel HighestAvailable only when installed for all users (`InstallPlace.IsProtected`: in
  Program Files), so Windows asks once at setup; otherwise LeastPrivilege, and scans needing admin can't be scheduled,
  `ScheduledScans.CantSchedule`). The task runs
  `KUDUNMAP.exe --scheduled <id>` (`Views/ScheduledRun.cs`: no window, History with `ScheduleId`, compares with the run
  before and notifies when something changed). The uninstaller runs `--remove-schedules`.

- Is my router safe? (1.4): `Core/RouterCheck.cs` (`PickGateway`: a private default gateway first; `Options`: only the
  router, `Ports` (routers' usual doors), -sV -Pn, no admin; `Check`: router-specific findings (Telnet, FTP, NetUSB,
  remote control, TR-069, UPnP once for all its ports, SSH, file sharing, Winbox, a settings page with no https), other
  ports through `PortNotes`, a verdict, headline and tips). The New scan screen's first button runs `MainWindow.CheckRouter`
  (gateway from `ResultsView.LocalAddresses`); results whose `PresetId` is "router" get `ResultsView.RouterCard`.

- Rights (1.2.1): the installer offers all users / just me. Tasks made with admin rights by an earlier version on a
  just-for-me install are made again without (`SchedulesWindow.LimitRights`: at start, and `--limit-schedules` from the
  installer, which never asks). `ScheduledRun` refuses to run with admin rights from a just-for-me install or into a data
  folder that is a link (`InstallPlace.HasRedirect`). Every Nmap run gets `--datadir` (Nmap's own folder, so nothing is
  loaded from the user's folders) and no NMAPDIR; only Nmap's own script categories reach `--script`.

- Other languages (1.2): the shared `Lang`/`LangUi` (kudu-common) put each window into the chosen language as it's shown.
  Texts built in code (summaries, counts, notifications, the admin and scripts warnings) call `Lang.T` or `Format.Count`
  on whole sentences. Nmap's output, the command and the HTML/CSV reports stay in English. Texts are in
  `src/KUDUNMAP/Lang/<code>.txt`, made and checked with kudu-common's `tools/lang.py`; when adding or changing a text,
  add it to every language file (`tools/lang.py check ../kudunmap`).

- Command line for scripts (1.5): `Core/Commands.cs` (`--run-scan <addresses>` with `--preset`, `--ports`, `--changes`
  (`ScanComparer` with the latest History entry of the same targets and preset), `--save` .html/.csv; `--check-router`
  (`RouterCheck` on `Gateways()`); `--presets`; `--data`). `Scan` runs `NmapRunner` and waits, keeps the scan in History,
  refuses scans that need admin when not admin, and with admin rights uses the same rules as scheduled runs (a custom
  Nmap only in Program Files, no data folder that is a link). Exit 0 nothing risky, 1 risky / changed / router worth a
  look, 2 wrong command line, 3 couldn't. The window's `--scan` is untouched. Built on the shared
  `ScriptArgs`/`ScriptOutput` (kudu-common's `Core/Scripting.cs`); `Program.Main` runs it before the app. `cli/` is
  kudu-common's console helper, built in the workflow as `KUDUNMAP.com` and tried from PowerShell and a batch file.
  Output stays in English.

## Shared code (kudu-common)

The files listed in `.kudu-common` (the look and controls in `Controls/`, `Core/Admin.cs`, `AppInfo.cs`, `Args.cs`,
`ThemeManager.cs`, `Unelevated.cs`, `UpdateChecker.cs`, `Views/Dialogs.cs`, `Views/Screenshots.cs`, ...) are copied from
[kudu-common](https://github.com/azeembukhariprivate/kudu-common) and start with a comment saying so.
**Don't edit them here**: change them in kudu-common, then run `python sync.py ../kudunmap` there and commit both repos.
The build fails when a copy differs from kudu-common. App-specific details go in `Core/AppDetails.cs`.

## Releasing

1. Raise `<Version>` in `src/KUDUNMAP/KUDUNMAP.csproj` (and `MyAppVersion` in `installer/KUDUNMAP.iss`).
2. Commit and push to `main`.
3. GitHub Actions (`.github/workflows/build.yml`, Windows) tests and builds the app. When no release exists yet for that
   version it creates the `v` tag and publishes the installer and portable zip on the Releases page, plus a copy named
   `KUDUNMAP-setup.exe` that the README's download button links to (`releases/latest/download/KUDUNMAP-setup.exe`).
   Pushes that keep the same version only build.
