// KUDUNMAP's commands for scripts (no window): run a scan and list what it found with plain-words notes, check the
// router, and say what changed since the last scan of the same addresses. What this writes stays in English.
// lang.py: only Lang.T texts
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;

namespace Kudunmap.Core
{
    public static class Commands
    {
        /// <summary>What --help shows.</summary>
        public const string HelpText =
@"Commands for scripts (they open no window):

  kudunmap --run-scan <addresses> [--preset <name>] [--ports <list>] [--changes] [--save <report.html|.csv>]
      Scans the addresses (like 192.168.1.0/24, 192.168.1.10-20 or a name) and lists each device that answered,
      its open ports and a note on each: Fine, Worth a look or Risky. The scan is kept in KUDUNMAP's History.
      --preset <name>        the kind of scan (--presets lists them; services unless given)
      --ports <list>         only these ports, like 22,80,443 or 1-1024
      --changes              also say what changed since the last scan of the same addresses with the same preset
      --save <file>          save a report (.html or .csv)
      Exit code 0 when nothing risky was found, 1 when a risky port is open (or, with --changes, something changed),
      3 when the scan couldn't be done.

  kudunmap --check-router [--save <report.html|.csv>]
      Checks the router this PC uses, as ""Is my router safe?"" does. Exit code 0 when it looks fine, 1 when
      something is worth a look or risky.

  kudunmap --presets
      The kinds of scan, with the ones that need administrator rights.

  kudunmap --help | --version

Add --data <folder> to use History kept in another place. Scans that need administrator rights only run from a
console opened as administrator. KUDUNMAP --scan (without ""run-"") opens the window and starts the scan there.";

        /// <summary>True when the command line asks for a script command rather than a window.</summary>
        public static bool IsScript(string[] args)
        {
            var first = (args ?? new string[0]).FirstOrDefault(a => a.StartsWith("--", StringComparison.Ordinal) && !string.Equals(a, "--data", StringComparison.OrdinalIgnoreCase))?.ToLowerInvariant();
            return first == "--run-scan" || first == "--check-router" || first == "--presets" || first == "--help" || first == "--version" ||
                   (args ?? new string[0]).Any(a => a == "-h" || a == "/?");
        }

        /// <summary>Runs a script command and returns its exit code.</summary>
        public static int Run(string[] args) => ScriptOutput.Run(() =>
        {
            if (args.Any(a => a == "-h" || a == "/?")) return ScriptOutput.Help(HelpText);
            var cmd = ScriptArgs.Parse(args, "changes");
            var data = cmd.Value("data");
            if (data != null)
            {
                if (!Path.IsPathRooted(data) || !Directory.Exists(data)) throw new ScriptUsageException("--data needs a full path to a folder that's there.");
                AppPaths.Root = Path.GetFullPath(data);
            }
            Exporter.AppVersion = AppInfo.VersionText;
            switch (cmd.Command)
            {
                case "help": return ScriptOutput.Help(HelpText);
                case "version":
                    ScriptOutput.Line($"{AppInfo.Name} {AppInfo.VersionText}");
                    return ScriptExit.Done;
                case "presets": return ListPresets(cmd);
                case "run-scan": return RunScan(cmd);
                case "check-router": return CheckRouter(cmd);
                default: throw new ScriptUsageException($"Unknown command --{cmd.Command}.");
            }
        });

        /// <summary>--presets: each kind of scan.</summary>
        private static int ListPresets(ScriptArgs cmd)
        {
            if (cmd.Plain.Count > 0) throw new ScriptUsageException("--presets takes nothing after it.");
            cmd.NothingElse();
            foreach (var p in Presets.All)
                ScriptOutput.Line($"{p.Id,-10} {p.Title}: {p.Description}" + (p.NeedsAdmin ? " (needs administrator rights)" : string.Empty));
            return ScriptExit.Done;
        }

        /// <summary>The scan a --run-scan command line asks for.</summary>
        public static ScanOptions Options(ScriptArgs cmd, out string report, out bool changes)
        {
            var targets = string.Join(" ", cmd.AtLeastOne("the addresses to scan"));
            var invalid = CommandBuilder.ValidateTargets(targets);
            if (invalid != null) throw new ScriptUsageException(invalid);
            var presetId = cmd.Value("preset", "services");
            var preset = Presets.Find(presetId) ?? throw new ScriptUsageException($"There's no preset called \"{presetId}\". --presets lists them.");
            var o = Presets.CreateOptions(preset);
            o.Targets = targets;
            var ports = cmd.Value("ports");
            if (ports != null)
            {
                if (o.Kind == ScanKind.Ping) throw new ScriptUsageException("The ping preset doesn't look at ports, so --ports doesn't apply.");
                ports = CommandBuilder.NormalizePorts(ports);
                var bad = CommandBuilder.ValidatePorts(ports);
                if (bad != null) throw new ScriptUsageException(bad);
                o.Ports = PortMode.Custom;
                o.CustomPorts = ports;
            }
            report = Report(cmd);
            changes = cmd.Has("changes");
            cmd.NothingElse();
            return o;
        }

        /// <summary>The --save file, checked: .html or .csv.</summary>
        private static string Report(ScriptArgs cmd)
        {
            var report = cmd.Value("save");
            if (report == null) return null;
            var ext = Path.GetExtension(report).ToLowerInvariant();
            if (ext != ".html" && ext != ".htm" && ext != ".csv") throw new ScriptUsageException("--save makes an .html or .csv report.");
            return Path.GetFullPath(report);
        }

        /// <summary>--run-scan: the scan, what it found, and what changed.</summary>
        private static int RunScan(ScriptArgs cmd)
        {
            var o = Options(cmd, out var report, out var changes);
            ScriptOutput.Line($"Scanning {o.Targets} ({o.Title})...");
            var (result, entry) = Scan(o);
            ScriptOutput.Line($"{result.HostsUp} of {result.HostsTotal} addresses answered in {Exporter.Duration(result.ElapsedSeconds)}.");
            var risky = 0;
            foreach (var host in result.UpHosts)
            {
                ScriptOutput.Line();
                ScriptOutput.Line(host.Address + (host.Name.Length > 0 ? "  " + host.Name : string.Empty) +
                                  (!string.IsNullOrEmpty(host.Vendor) ? "  (" + host.Vendor + ")" : string.Empty) +
                                  (!string.IsNullOrEmpty(host.OsGuess) ? "  " + host.OsGuess : string.Empty));
                foreach (var p in host.OpenPorts)
                {
                    var note = PortNotes.For(p);
                    if (note.Level == PortLevel.Risky) risky++;
                    ScriptOutput.Line($"  {p.Key,-10} {Cut(p.ServiceText, 14),-14} {note.LevelText,-12} {note.What}" +
                                      (string.IsNullOrWhiteSpace(p.VersionText) ? string.Empty : "  [" + p.VersionText.Trim() + "]"));
                }
                if (!host.OpenPorts.Any() && o.Kind != ScanKind.Ping) ScriptOutput.Line("  no open ports found");
            }
            ScriptOutput.Line();
            ScriptOutput.Line($"In all: {result.HostsUp} devices, {result.OpenPortCount} open ports, {risky} risky.");

            var changed = false;
            if (changes)
            {
                var before = History.List()
                    .Where(h => h.Folder != entry.Folder && h.Started <= entry.Started &&
                                string.Equals(h.Targets, entry.Targets, StringComparison.OrdinalIgnoreCase) && h.PresetId == entry.PresetId)
                    .OrderByDescending(h => h.Started).FirstOrDefault();
                if (before == null) ScriptOutput.Line("There's no earlier scan of these addresses with this preset to compare with.");
                else
                {
                    var list = ScanComparer.Compare(History.Load(before), result);
                    changed = list.Count > 0;
                    ScriptOutput.Line(changed
                        ? $"Changes since {before.Started:yyyy-MM-dd HH:mm}:"
                        : $"Nothing changed since {before.Started:yyyy-MM-dd HH:mm}.");
                    foreach (var c in list) ScriptOutput.Line($"  {c.KindText,-16} {c.Address}{(c.Name.Length > 0 ? " (" + c.Name + ")" : "")}{(c.Details.Length > 0 ? ": " + c.Details : "")}");
                }
            }
            Save(result, o.Title + " · " + o.Targets, report);
            ScriptOutput.Line("History: " + entry.Folder);
            return risky > 0 || changed ? ScriptExit.Found : ScriptExit.Done;
        }

        /// <summary>--check-router: the router's ports in plain words.</summary>
        private static int CheckRouter(ScriptArgs cmd)
        {
            if (cmd.Plain.Count > 0) throw new ScriptUsageException("--check-router finds the router by itself: give no address.");
            var report = Report(cmd);
            cmd.NothingElse();
            var gateway = RouterCheck.PickGateway(Gateways());
            if (gateway == null) throw new InvalidOperationException("Your router couldn't be found: this PC doesn't seem to be connected to a network with a router.");
            ScriptOutput.Line($"Checking the router at {gateway}...");
            var (result, entry) = Scan(RouterCheck.Options(gateway));
            var check = RouterCheck.Check(result, gateway);
            ScriptOutput.Line($"{LevelWord(check.Verdict)}: {check.Headline}");
            foreach (var f in check.Findings)
            {
                ScriptOutput.Line();
                ScriptOutput.Line($"  {LevelWord(f.Level)}: {f.Title}" + (f.Ports.Count > 0 ? " (port " + string.Join(", ", f.Ports) + ")" : string.Empty));
                ScriptOutput.Line("    " + f.Advice);
            }
            if (!string.IsNullOrEmpty(check.SettingsPage)) ScriptOutput.Line("Its settings page: " + check.SettingsPage);
            ScriptOutput.Line();
            foreach (var tip in check.Tips) ScriptOutput.Line("Tip: " + tip);
            Save(result, "Is my router safe? · " + gateway, report);
            ScriptOutput.Line("History: " + entry.Folder);
            return check.Answered && check.Verdict == PortLevel.Fine ? ScriptExit.Done : ScriptExit.Found;
        }

        /// <summary>Runs Nmap with the options, waits, and keeps the scan in History.</summary>
        private static (ScanResult Result, HistoryEntry Entry) Scan(ScanOptions o)
        {
            if (o.NeedsAdmin && !Admin.IsAdmin)
                throw new InvalidOperationException($"This scan needs administrator rights for {string.Join(", ", o.AdminReasons())}. Run the command from a console opened as administrator, or choose another --preset.");
            var custom = Settings.NmapPath;
            if (Admin.IsAdmin)
            {
                // With administrator rights, as for scheduled scans: only an Nmap chosen by hand that's in Program Files,
                // and never into a data folder that leads somewhere else.
                if (!string.IsNullOrEmpty(custom) && !InstallPlace.IsUnder(custom, InstallPlace.ProtectedRoots())) custom = null;
                if (InstallPlace.HasRedirect(new[] { AppPaths.Root, AppPaths.History, AppPaths.Running }))
                    throw new InvalidOperationException("KUDUNMAP's data folder leads somewhere else, so nothing is written there with administrator rights.");
            }
            var nmap = NmapLocator.Find(custom) ?? throw new InvalidOperationException("Nmap wasn't found. Open KUDUNMAP once: it helps you install it.");

            var xml = Path.Combine(AppPaths.Running, "scan-" + Guid.NewGuid().ToString("N") + ".xml");
            using (var done = new ManualResetEventSlim())
            using (var runner = new NmapRunner())
            {
                var code = 0;
                runner.Exited += c =>
                {
                    code = c;
                    done.Set();
                };
                runner.Start(nmap.Path, CommandBuilder.BuildArguments(o, Admin.IsAdmin, xml), AppPaths.Running);
                done.Wait();
                try
                {
                    ScanResult result;
                    try
                    {
                        result = NmapXml.Load(xml);
                    }
                    catch (Exception ex)
                    {
                        throw new InvalidOperationException(NmapRunner.Explain(runner.Output) ?? $"Nmap stopped without results (exit code {code}). " + ex.Message);
                    }
                    if (!result.Completed) throw new InvalidOperationException(string.IsNullOrEmpty(result.ErrorMessage) ? "Nmap reported an error." : result.ErrorMessage);
                    return (result, History.Save(o, result, xml, runner.Output));
                }
                finally
                {
                    try { File.Delete(xml); }
                    catch { /* ignore */ }
                }
            }
        }

        /// <summary>Saves the report asked for with --save.</summary>
        private static void Save(ScanResult result, string title, string report)
        {
            if (report == null) return;
            if (report.EndsWith(".csv", StringComparison.OrdinalIgnoreCase)) Exporter.SaveCsv(result, report);
            else Exporter.SaveHtml(result, title, report);
            ScriptOutput.Line("Report: " + report);
        }

        /// <summary>The routers this PC's network connections use.</summary>
        public static List<string> Gateways()
        {
            var gateways = new List<string>();
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
                    foreach (var g in nic.GetIPProperties().GatewayAddresses.Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(System.Net.IPAddress.Any)))
                        if (!gateways.Contains(g.Address.ToString())) gateways.Add(g.Address.ToString());
            }
            catch (NetworkInformationException)
            {
                // none found
            }
            return gateways;
        }

        public static string LevelWord(PortLevel level) =>
            level == PortLevel.Risky ? "Risky" : level == PortLevel.WorthALook ? "Worth a look" : "Fine";

        private static string Cut(string text, int most) =>
            string.IsNullOrEmpty(text) ? "?" : text.Length <= most ? text : text.Substring(0, most - 1) + "…";
    }
}
