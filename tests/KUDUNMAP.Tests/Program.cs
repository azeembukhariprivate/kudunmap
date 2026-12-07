// The tests for the parts that don't need Windows: reading results, problems found, commands, checks, progress,
// comparing, saving, port notes, the map and schedules. Run with "dotnet run".
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Kudunmap.Core;

namespace Kudunmap.Tests
{
    /// <summary>A tiny test runner: each check prints PASS or FAIL, and the exit code is the number of failures.</summary>
    internal static partial class Program
    {
        /// <summary>How many checks failed.</summary>
        private static int _failures;
        /// <summary>How many checks passed.</summary>
        private static int _passes;

        /// <summary>Runs every test and returns 1 when any check failed.</summary>
        private static int Main()
        {
            Run("Parses hosts and ports", ParsesHostsAndPorts);
            Run("In other languages", LangTests.Run);
            Run("Portable mode: settings and files next to the app", PortableTests.Run);
            Run("Finds vulnerabilities", FindsVulnerabilities);
            Run("Reads text-only vuln output", ReadsTextOnlyVulnOutput);
            Run("Builds commands for presets", BuildsCommands);
            Run("Validates targets and ports", ValidatesInput);
            Run("Quotes arguments like Windows", QuotesArguments);
            Run("Tracks progress", TracksProgress);
            Run("Compares scans", ComparesScans);
            Run("Escapes exports", EscapesExports);
            Run("Saves history and presets", SavesHistoryAndPresets);
            Run("Explains common Nmap errors", ExplainsErrors);
            Run("Port notes: what each open port is and what it could risk", PortNotesInPlainWords);
            Run("Network map: what each device is, and where it's drawn", NetworkMapGuessesAndPlaces);
            Run("Scheduled scans: kept, made into a Windows task, and alerts in plain words", ScheduledScansWork);
            Run("Administrator rights: only for files only administrators can change", AdminRightsOnlyWhenSafe);
            Run("Is my router safe? Only the router, its usual doors, and plain advice", RouterCheckInPlainWords);
            Run("Commands for scripts", ScriptCommands);

            Console.WriteLine();
            Console.WriteLine($"{_passes} passed, {_failures} failed");
            return _failures;
        }

        /// <summary>Runs one test, writing whether it passed.</summary>
        private static void Run(string name, Action test)
        {
            try
            {
                test();
                _passes++;
                Console.WriteLine("PASS  " + name);
            }
            catch (Exception ex)
            {
                _failures++;
                Console.WriteLine("FAIL  " + name + "\n      " + ex.Message);
            }
        }

        /// <summary>The router check: which router, which doors, and what's said about each.</summary>
        private static void RouterCheckInPlainWords()
        {
            Equal("192.168.1.1", RouterCheck.PickGateway(new[] { "0.0.0.0", "fe80::1", "100.64.0.1", "192.168.1.1" }), "a home router is picked before a provider's address");
            Equal("100.64.0.1", RouterCheck.PickGateway(new[] { "100.64.0.1" }), "else the only one there is");
            Equal(null, RouterCheck.PickGateway(new string[0]), "no network, no router");
            Check(RouterCheck.IsPrivate("10.0.0.1") && RouterCheck.IsPrivate("172.20.1.1") && !RouterCheck.IsPrivate("172.32.0.1") && !RouterCheck.IsPrivate("8.8.8.8"), "home and office addresses");

            var o = RouterCheck.Options("192.168.1.1");
            Check(!o.NeedsAdmin, "no administrator rights needed");
            Equal("192.168.1.1", o.Targets, "only the router");
            Equal(null, CommandBuilder.ValidatePorts(o.CustomPorts), "the ports are valid");
            Check(o.CustomPorts.Split(',').Contains("23") && o.CustomPorts.Split(',').Contains("7547") && o.CustomPorts.Split(',').Contains("1900"), "Telnet, remote management and UPnP are looked at");
            var args = string.Join(" ", CommandBuilder.BuildArguments(o, false, "out.xml"));
            Check(args.Contains("192.168.1.1") && args.Contains("-sV") && args.Contains("-Pn"), "versions, no ping first: " + args);

            ScanResult Router(params (int Port, string Service, string Tunnel)[] ports)
            {
                var r = new ScanResult { Completed = true };
                var h = new HostInfo { State = "up", Ipv4 = "192.168.1.1" };
                foreach (var (port, service, tunnel) in ports) h.Ports.Add(new PortInfo { Number = port, State = "open", Service = service, Tunnel = tunnel ?? string.Empty });
                r.Hosts.Add(h);
                return r;
            }

            var fine = RouterCheck.Check(Router((53, "domain", null), (443, "https", "ssl")), "192.168.1.1");
            Equal(PortLevel.Fine, fine.Verdict, "a router with only name lookup and a secure settings page");
            Equal(0, fine.Findings.Count, "nothing to worry about");
            Equal("https://192.168.1.1", fine.SettingsPage, "its settings page");
            Check(fine.Tips.Count == 3, "good habits for any router");

            var plain = RouterCheck.Check(Router((53, "domain", null), (80, "http", null)), "192.168.1.1");
            Equal(PortLevel.WorthALook, plain.Verdict, "a settings page without a secure connection is worth a look");
            Check(plain.Findings.Single().Title.Contains("no secure connection") && plain.Findings.Single().Ports.SequenceEqual(new[] { 80 }), "said once, for port 80");
            Equal("http://192.168.1.1", plain.SettingsPage, "where it is");

            var bad = RouterCheck.Check(Router((23, "telnet", null), (80, "http", null), (443, "https", "ssl"), (1900, "upnp", null), (49152, "upnp", null), (7547, "cwmp", null), (21, "ftp", null)), "192.168.1.1");
            Equal(PortLevel.Risky, bad.Verdict, "Telnet and FTP are risky");
            Check(bad.Findings[0].Level == PortLevel.Risky && bad.Findings[1].Level == PortLevel.Risky, "the risky ones first");
            var titles = string.Join(" | ", bad.Findings.Select(f => f.Title));
            Check(titles.Contains("Telnet") && titles.Contains("FTP") && titles.Contains("UPnP") && titles.Contains("remote management"), "each one said: " + titles);
            Equal(1, bad.Findings.Count(f => f.Title.Contains("UPnP")), "UPnP once, for both of its doors");
            Check(bad.Findings.Single(f => f.Title.Contains("UPnP")).Ports.SequenceEqual(new[] { 1900, 49152 }), "with both doors");
            Check(!titles.Contains("no secure connection"), "a settings page with a secure one too isn't a problem");
            Equal("https://192.168.1.1", bad.SettingsPage, "the secure settings page is the one given");
            Check(bad.Headline.Contains("risky"), "the headline says so");

            var other = RouterCheck.Check(Router((53, "domain", null), (8888, "sun-answerbook", null), (3306, "mysql", null)), "192.168.1.1");
            Check(other.Findings.Any(f => f.Title.Contains("3306") && f.Level == PortLevel.Risky), "anything else gets the usual note: " + string.Join(" | ", other.Findings.Select(f => f.Title)));

            var none = RouterCheck.Check(new ScanResult { Completed = true }, "192.168.1.1");
            Check(!none.Answered && none.Headline.Contains("didn't answer"), "a router that didn't answer is said so");
        }

        /// <summary>Counts a check, writing what failed.</summary>
        private static void Check(bool condition, string what)
        {
            if (!condition) throw new Exception(what);
        }

        /// <summary>Checks two values are equal, writing both when they aren't.</summary>
        private static void Equal<T>(T expected, T actual, string what)
        {
            if (!EqualityComparer<T>.Default.Equals(expected, actual))
                throw new Exception($"{what}: expected <{expected}> but got <{actual}>");
        }

        /// <summary>The path of a test file.</summary>
        private static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

        /// <summary>The sample results with problems found.</summary>
        private static ScanResult Sample() => NmapXml.Load(Fixture("vuln-scan.xml"));

        // ---------------------------------------------------------------------------------------

        /// <summary>Hosts, ports, services and systems are read from the results.</summary>
        private static void ParsesHostsAndPorts()
        {
            var r = Sample();
            Equal("7.95", r.NmapVersion, "Nmap version");
            Equal(4, r.HostsUp, "hosts up");
            Equal(256, r.HostsTotal, "hosts total");
            Equal(5, r.Hosts.Count, "host elements");
            Equal(4, r.UpHosts.Count(), "up hosts");
            Check(r.Completed, "scan should be complete");
            Equal(106, (int)r.ElapsedSeconds, "elapsed");

            var nas = r.UpHosts.Single(h => h.Address == "192.168.1.20");
            Equal("nas.lan", nas.Name, "name");
            Equal("00:11:32:AB:CD:EF", nas.Mac, "MAC");
            Equal("Synology Incorporated", nas.Vendor, "vendor");
            Equal("Linux", nas.OsGuess, "OS guess from services");
            Equal(5, nas.OpenPorts.Count(), "nas open ports");
            Equal("0.4 ms", nas.LatencyText, "latency");

            var ssh = nas.Ports.Single(p => p.Number == 22);
            Equal("OpenSSH 8.4p1 Debian 5+deb11u1 (protocol 2.0)", ssh.VersionText, "version text");

            var https = r.UpHosts.Single(h => h.Address == "192.168.1.1").Ports.Single(p => p.Number == 443);
            Equal("ssl/http", https.ServiceText, "ssl service");
            Check(https.LooksLikeWeb && https.IsHttps, "443 should open as https");
            Equal(11, r.OpenPortCount, "open ports"); // router 3 + nas 5 + old-server 3 + phone 0
        }

        /// <summary>Problems are found with their CVE numbers and levels.</summary>
        private static void FindsVulnerabilities()
        {
            var v = Sample().Vulnerabilities;
            foreach (var x in v) Console.WriteLine($"      {x.Severity,-8} {x.Score?.ToString() ?? "-",-4} {x.HostAddress,-13} {x.Where,-8} {x.FirstCve,-15} {x.Title}");

            Equal(6, v.Count, "number of findings (PACKETSTORM and non-vulnerable results ignored)");
            Equal(Severity.Critical, v[0].Severity, "first is critical");
            Equal("CVE-2023-38408", v[0].FirstCve, "critical CVE");
            Check(v[0].MatchedByVersion, "vulners finding is matched by version");
            Equal("22/tcp", v[0].Port, "port");

            var ms17 = v.Single(x => x.ScriptId == "smb-vuln-ms17-010");
            Equal(Severity.High, ms17.Severity, "ms17-010 uses the script's risk factor");
            Equal("CVE-2017-0143", ms17.FirstCve, "ms17-010 CVE");
            Equal("", ms17.Port, "host script has no port");
            Check(!ms17.MatchedByVersion, "ms17-010 was reported by the script");
            Equal("Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)", ms17.Title, "title");

            var dh = v.Single(x => x.ScriptId == "ssl-dh-params");
            Equal(Severity.Unrated, dh.Severity, "no score or risk factor");
            Equal(0, dh.Cves.Count, "no CVE");

            Equal(Severity.High, v.Single(x => x.FirstCve == "CVE-2021-23017").Severity, "7.7 is high");
            Equal(Severity.Medium, v.Single(x => x.FirstCve == "CVE-2023-51385").Severity, "6.5 is medium");
            Check(v.Select(x => x.Severity).SequenceEqual(v.Select(x => x.Severity).OrderBy(s => s)), "sorted by severity");
        }

        /// <summary>Problems are found in scripts that only give text.</summary>
        private static void ReadsTextOnlyVulnOutput()
        {
            const string xml = @"<?xml version=""1.0""?><nmaprun version=""7.80"" args=""nmap"" start=""1"">
<host><status state=""up""/><address addr=""10.0.0.5"" addrtype=""ipv4""/><ports>
<port protocol=""tcp"" portid=""443""><state state=""open""/><service name=""https""/>
<script id=""ssl-poodle"" output=""&#xa;  VULNERABLE:&#xa;  SSL POODLE information leak&#xa;    State: LIKELY VULNERABLE&#xa;    IDs:  CVE:CVE-2014-3566  BID:70574&#xa;    Risk factor: Medium&#xa;""/>
<script id=""http-vuln-x"" output=""&#xa;  NOT VULNERABLE:&#xa;  Something&#xa;    State: NOT VULNERABLE&#xa;""/>
<script id=""vulners"" output=""&#xa;  cpe:/a:x:y:1.0: &#xa;    &#x9;CVE-2020-1111&#x9;5.0&#x9;https://vulners.com/cve/CVE-2020-1111&#xa;""/>
</port></ports></host><runstats><finished time=""2"" elapsed=""1"" exit=""success""/><hosts up=""1"" down=""0"" total=""1""/></runstats></nmaprun>";
            var v = NmapXml.Parse(xml).Vulnerabilities;
            Equal(2, v.Count, "findings");
            var poodle = v.Single(x => x.ScriptId == "ssl-poodle");
            Equal(Severity.Medium, poodle.Severity, "risk factor");
            Equal("CVE-2014-3566", poodle.FirstCve, "CVE from text");
            Check(poodle.Note.StartsWith("Likely"), "likely vulnerable note");
            Equal("CVE-2020-1111", v.Single(x => x.ScriptId == "vulners").FirstCve, "vulners text fallback");
        }

        /// <summary>The command a ready-made scan makes (with or without administrator rights).</summary>
        private static string Cmd(string presetId, bool admin, Action<ScanOptions> change = null)
        {
            var o = Presets.CreateOptions(Presets.Find(presetId));
            o.Targets = "192.168.1.0/24";
            change?.Invoke(o);
            return CommandBuilder.CopyableCommand(o, admin);
        }

        /// <summary>The commands are right for each scan and option.</summary>
        private static void BuildsCommands()
        {
            Equal("nmap -sT -sV --open -T4 192.168.1.0/24", Cmd("services", false), "services, standard user");
            Equal("nmap -sS -sV --open -T4 192.168.1.0/24", Cmd("services", true), "services, admin");
            Equal("nmap -sT -F --open -T4 192.168.1.0/24", Cmd("quick", false), "quick");
            Equal("nmap -sn -T4 192.168.1.0/24", Cmd("ping", false), "ping sweep has no port options");
            Equal("nmap -sT -p- --open -T4 192.168.1.0/24", Cmd("all", false), "all ports");
            Equal("nmap -sS -sV -O -sC --traceroute --open -T4 192.168.1.0/24", Cmd("intense", true), "intense");
            Equal("nmap -sU -F -T4 192.168.1.0/24", Cmd("udp", true), "udp");
            Equal("nmap -sT -sV --script vuln,vulners --open -T4 192.168.1.0/24", Cmd("vuln", false, o => o.Vulners = true), "vuln + vulners");
            Equal("nmap -sT -p 22,80,443 -sV -Pn -n -T2 192.168.1.0/24",
                Cmd("services", false, o => { o.Ports = PortMode.Custom; o.CustomPorts = "22, 80, 443"; o.SkipPing = true; o.ResolveNames = false; o.OnlyOpen = false; o.Timing = 2; }),
                "custom options");
            Equal("nmap -sT -sV --open -T4 -iL \"C:\\My targets\\list.txt\"",
                Cmd("services", false, o => o.TargetFile = @"C:\My targets\list.txt"), "target file");

            Check(Presets.Find("os").NeedsAdmin && Presets.Find("udp").NeedsAdmin && Presets.Find("intense").NeedsAdmin, "admin presets");
            Check(!Presets.Find("quick").NeedsAdmin && !Presets.Find("vuln").NeedsAdmin, "non-admin presets");

            var o2 = Presets.CreateOptions(Presets.Find("services"));
            o2.Targets = "10.0.0.1 10.0.0.2";
            var args = CommandBuilder.BuildArguments(o2, false, @"C:\Temp\x y\scan.xml");
            Check(args.Contains("-v") && args.Contains("--stats-every") && args.Contains("-oX"), "internal arguments added");
            Equal("10.0.0.2", args.Last(), "targets last");
            Equal(@"C:\Temp\x y\scan.xml", args[args.IndexOf("-oX") + 1], "xml path");
        }

        /// <summary>Bad addresses and ports are refused.</summary>
        private static void ValidatesInput()
        {
            foreach (var ok in new[] { "192.168.1.1", "192.168.1.0/24", "10.0.0-2.1-254", "router.lan", "scanme.nmap.org", "fe80::1%eth0", "10.0.0.1 10.0.0.2", "192.168.1.1,2,3" })
                Equal(null, CommandBuilder.ValidateTargets(ok), "valid target " + ok);
            foreach (var bad in new[] { "", "   ", "-oN out.txt", "192.168.1.1 --script=x", "a\"b", "$(x)", "host&calc", "x|y" })
                Check(CommandBuilder.ValidateTargets(bad) != null, "invalid target accepted: " + bad);

            Equal(256L, CommandBuilder.CountAddresses("192.168.1.0/24"), "CIDR count");
            Equal(50L + 1, CommandBuilder.CountAddresses("192.168.1.1-50 router.lan"), "range + name");
            Equal(3L * 254, CommandBuilder.CountAddresses("10.0.0-2.1-254"), "two ranges");
            Equal(3L, CommandBuilder.CountAddresses("192.168.1.1,2,3"), "comma list");
            Equal(-1L, CommandBuilder.CountAddresses("fe80::/64"), "IPv6 network unknown");

            Equal(null, CommandBuilder.ValidatePorts("22,80,443"), "ports list");
            Equal(null, CommandBuilder.ValidatePorts("1-1024, U:53"), "ports with spaces and protocol");
            Equal(null, CommandBuilder.ValidatePorts("-"), "all ports");
            Check(CommandBuilder.ValidatePorts("-oN x") != null, "ports option injection");
            Check(CommandBuilder.ValidatePorts("abc") != null, "letters rejected");
        }

        /// <summary>Arguments are quoted the way Windows programs read them.</summary>
        private static void QuotesArguments()
        {
            Equal("abc", CommandBuilder.QuoteArgument("abc"), "plain");
            Equal("\"a b\"", CommandBuilder.QuoteArgument("a b"), "space");
            Equal("\"C:\\x y\\\\\"", CommandBuilder.QuoteArgument("C:\\x y\\"), "trailing backslash doubled");
            Equal("\"a\\\"b c\"", CommandBuilder.QuoteArgument("a\"b c"), "embedded quote");
            Equal("\"\"", CommandBuilder.QuoteArgument(""), "empty");
        }

        /// <summary>Progress is followed from Nmap's output.</summary>
        private static void TracksProgress()
        {
            var t = new ProgressTracker();
            t.Feed("Starting Nmap 7.95 ( https://nmap.org ) at 2026-10-20 19:41 W. Europe Daylight Time");
            t.Feed("Initiating Ping Scan at 19:41");
            Equal(Phase.FindHosts, t.Phase, "ping phase");
            t.Feed("Initiating Connect Scan at 19:41");
            Equal(Phase.ScanPorts, t.Phase, "port phase");
            t.Feed("Discovered open port 445/tcp on 192.168.1.50");
            t.Feed("Discovered open port 80/tcp on 192.168.1.20");
            t.Feed("Discovered open port 22/tcp on 192.168.1.20");
            t.Feed("Discovered open port 53/tcp on 192.168.1.1");
            Equal("192.168.1.1|192.168.1.20|192.168.1.50", string.Join("|", t.Found.Keys), "hosts sorted numerically");
            Equal("80/tcp,22/tcp", string.Join(",", t.Found["192.168.1.20"]), "ports in order found");
            t.Feed("Service scan Timing: About 45.00% done; ETC: 19:43 (0:00:41 remaining)");
            Equal(Phase.Versions, t.Phase, "service phase");
            Equal(45.0, t.Percent, "percent");
            Equal(TimeSpan.FromSeconds(41), t.Remaining, "remaining");
            t.Feed("NSE Timing: About 12.50% done; ETC: 19:44 (0:01:10 remaining)");
            Equal(Phase.Scripts, t.Phase, "script phase");
            t.Feed("Nmap done: 256 IP addresses (7 hosts up) scanned in 106.21 seconds");
            Equal(Phase.Finishing, t.Phase, "done");

            var steps = ProgressTracker.StepsFor(Presets.CreateOptions(Presets.Find("vuln")));
            Equal("Find hosts,Scan ports,Detect versions,Vulnerability scripts", string.Join(",", steps.Select(s => s.Name)), "steps");
        }

        /// <summary>Changes between two scans are found.</summary>
        private static void ComparesScans()
        {
            var newer = Sample();
            var older = Sample();
            // Older scan: phone.lan wasn't there, nas.lan had no port 5000 and an older OpenSSH, router had port 8080 open.
            older.Hosts.RemoveAll(h => h.Address == "192.168.1.42");
            var oldNas = older.Hosts.Single(h => h.Address == "192.168.1.20");
            oldNas.Ports.RemoveAll(p => p.Number == 5000);
            oldNas.Ports.Single(p => p.Number == 22).Version = "8.2p1";
            older.Hosts.Single(h => h.Address == "192.168.1.1").Ports.Add(new PortInfo { Number = 8080, State = "open", Service = "http-proxy" });
            older.Hosts.Add(new HostInfo { State = "up", Ipv4 = "192.168.1.61" });

            var changes = ScanComparer.Compare(older, newer);
            foreach (var c in changes) Console.WriteLine($"      {c.KindText,-16} {c.Address,-13} {c.Details}");
            Equal(5, changes.Count, "changes");
            Check(changes.Any(c => c.Kind == ChangeKind.NewHost && c.Address == "192.168.1.42"), "new host");
            Check(changes.Any(c => c.Kind == ChangeKind.HostGone && c.Address == "192.168.1.61"), "host gone");
            Check(changes.Any(c => c.Kind == ChangeKind.PortOpened && c.Details.StartsWith("5000/tcp")), "port opened");
            Check(changes.Any(c => c.Kind == ChangeKind.PortClosed && c.Details.StartsWith("8080/tcp")), "port closed");
            Check(changes.Any(c => c.Kind == ChangeKind.VersionChanged && c.Details.Contains("8.2p1") && c.Details.Contains("8.4p1")), "version changed");
            Equal("192.168.1.1", changes[0].Address, "sorted by address");

            var withSame = ScanComparer.Compare(older, newer, includeUnchanged: true);
            Check(withSame.Any(c => c.Kind == ChangeKind.Unchanged && c.Address == "192.168.1.50"), "unchanged host listed on request");
        }

        /// <summary>Saved CSV and web pages are safe (no formulas run, no markup).</summary>
        private static void EscapesExports()
        {
            var r = Sample();
            var evil = r.UpHosts.First();
            evil.Hostnames.Insert(0, "<script>alert(1)</script>");
            evil.Ports[0].Product = "=HYPERLINK(\"http://x\")";

            var html = Exporter.Html(r, "Report <b>test</b>");
            Check(!html.Contains("<script>alert"), "HTML escaped");
            Check(html.Contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "escaped text kept");
            Check(html.Contains("Report &lt;b&gt;test&lt;/b&gt;"), "title escaped");
            Check(html.Contains("https://www.cve.org/CVERecord?id=CVE-2017-0143"), "CVE link");

            var csv = Exporter.Csv(r);
            Check(csv.Contains("\"'=HYPERLINK(\"\"http://x\"\")"), "formula neutralised and quotes doubled");
            Equal("\"'-1\"", Exporter.CsvCell("-1"), "minus prefixed");
            Equal("\"a,b\"", Exporter.CsvCell("a,b"), "comma quoted");
            Equal("1 min 46 s", Exporter.Duration(106.21), "duration");
        }

        /// <summary>History and saved scans are kept and read back.</summary>
        private static void SavesHistoryAndPresets()
        {
            var root = Path.Combine(Path.GetTempPath(), "kudunmap-tests-" + Guid.NewGuid().ToString("N"));
            AppPaths.Root = root;
            try
            {
                var o = Presets.CreateOptions(Presets.Find("vuln"));
                o.Targets = "192.168.1.0/24";
                o.Vulners = true;
                var r = Sample();
                var entry = History.Save(o, r, Fixture("vuln-scan.xml"), "raw output");

                var list = History.List();
                Equal(1, list.Count, "history count");
                var e = list[0];
                Equal("Vulnerability check", e.Title, "title");
                Equal(4, e.HostsUp, "hosts up");
                Equal(6, e.Findings, "findings");
                Check(e.Options != null && e.Options.Vulners && e.Options.HasScript("vuln"), "options saved");
                Equal("raw output", History.LoadOutput(e), "output saved");
                Equal(4, History.Load(e).HostsUp, "results reload");

                History.Delete(e);
                Equal(0, History.List().Count, "deleted");

                var p = CustomPresets.Save("Home network weekly", o);
                CustomPresets.Save("Home network weekly", o); // same name replaces
                Equal(1, CustomPresets.List().Count, "one preset");
                Equal("Home network weekly", CustomPresets.List()[0].Name, "preset name");
                Equal("Vulnerability check · 192.168.1.0/24", CustomPresets.List()[0].Description, "preset description");
                CustomPresets.Delete(CustomPresets.List()[0]);
                Equal(0, CustomPresets.List().Count, "preset deleted");

                Equal("a_b_c", AppPaths.SafeFileName("a/b\\c"), "safe file name");
            }
            finally
            {
                try { Directory.Delete(root, true); } catch { }
            }
        }

        /// <summary>Nmap's errors are explained in plain words.</summary>
        private static void ExplainsErrors()
        {
            Check(NmapRunner.Explain("You requested a scan type which requires root privileges.\nQUITTING!")?.Contains("administrator") == true, "root");
            Check(NmapRunner.Explain("Failed to resolve \"nosuchhost\".")?.Contains("look up") == true, "resolve");
            Equal(null, NmapRunner.Explain("Nmap done: 1 IP address (1 host up) scanned in 0.5 seconds"), "no hint");
        }

        // ---------------------------------------------------------------------------------------

        /// <summary>A made-up host for the tests.</summary>
        private static HostInfo Host(string ip, string name = null, string vendor = null, string os = null, params (int Port, string Service)[] ports)
        {
            var h = new HostInfo { State = "up", Ipv4 = ip, Vendor = vendor };
            if (name != null) h.Hostnames.Add(name);
            if (os != null) h.OsMatches.Add(new OsMatch { Name = os, Accuracy = 95 });
            foreach (var (port, service) in ports) h.Ports.Add(new PortInfo { Number = port, State = "open", Service = service ?? string.Empty });
            return h;
        }

        /// <summary>Open ports get the right plain-words notes and levels.</summary>
        private static void PortNotesInPlainWords()
        {
            PortNote Note(int port, string service = "", string tunnel = "") => PortNotes.For(new PortInfo { Number = port, State = "open", Service = service, Tunnel = tunnel });
            Equal(PortLevel.Risky, Note(3389, "ms-wbt-server").Level, "Remote Desktop is risky");
            Check(Note(3389).What == "Remote Desktop" && Note(3389).Text.Contains("internet"), "and says why, in plain words");
            Equal(PortLevel.Risky, Note(23, "telnet").Level, "Telnet");
            Equal(PortLevel.Risky, Note(5900, "vnc").Level, "VNC");
            Equal(PortLevel.Fine, Note(443, "https").Level, "a secure web page is fine");
            Equal(PortLevel.WorthALook, Note(445, "microsoft-ds").Level, "Windows file sharing is worth a look");
            Equal(PortLevel.Fine, Note(53, "domain").Level, "DNS on a router is fine");
            var moved = Note(2222, "ssh");
            Check(moved.What.Contains("SSH") && moved.What.Contains("2222") && moved.Level == PortLevel.WorthALook, "a service on another number is known by its name: " + moved.What);
            var rdpMoved = Note(13389, "ms-wbt-server");
            Equal(PortLevel.Risky, rdpMoved.Level, "Remote Desktop moved elsewhere is still risky");
            Equal(PortLevel.WorthALook, Note(8888, "http").Level, "an unknown web page is worth a look");
            Equal(PortLevel.Fine, Note(9443, "https", "ssl").Level, "an unknown secure web page is fine");
            Check(Note(41234, "").What == "Unknown service" && Note(41234).Level == PortLevel.WorthALook, "anything else gets a general note");
            Equal(PortLevel.Fine, Note(49668, "msrpc").Level, "Windows' changing numbers are fine");

            var r = new ScanResult();
            r.Hosts.Add(Host("192.168.1.10", ports: new[] { (443, "https"), (3389, "ms-wbt-server"), (445, "microsoft-ds") }));
            r.Hosts.Add(Host("192.168.1.2", ports: new[] { (23, "telnet") }));
            var look = PortNotes.WorthALook(r);
            Equal(3, look.Count, "the risky and worth-a-look ones, not the fine one");
            Check(look[0].Note.Level == PortLevel.Risky && look[1].Note.Level == PortLevel.Risky && look[2].Port.Number == 445, "riskiest first");
            Equal("192.168.1.10", look[0].Host.Address, "with their device");
        }

        /// <summary>The map guesses devices' kinds and places them.</summary>
        private static void NetworkMapGuessesAndPlaces()
        {
            var own = new[] { "192.168.1.20" };
            var gw = new[] { "192.168.1.1" };
            DeviceKind G(HostInfo h) => NetworkMap.Guess(h, own, gw);
            Equal(DeviceKind.Router, G(Host("192.168.1.1", ports: new[] { (53, "domain"), (80, "http") })), "the gateway is the router");
            Equal(DeviceKind.ThisPc, G(Host("192.168.1.20")), "this PC");
            Equal(DeviceKind.Printer, G(Host("192.168.1.30", ports: new[] { (9100, "jetdirect") })), "a printer by its printing port");
            Equal(DeviceKind.Printer, G(Host("192.168.1.31", vendor: "Brother Industries")), "a printer by its maker");
            Equal(DeviceKind.Camera, G(Host("192.168.1.40", vendor: "Hangzhou Hikvision Digital Technology")), "a camera");
            Equal(DeviceKind.Phone, G(Host("192.168.1.50", name: "Galaxy-S24.lan")), "a phone by its name");
            Equal(DeviceKind.Tv, G(Host("192.168.1.60", ports: new[] { (8009, "ajp13") })), "a Chromecast-like TV");
            Equal(DeviceKind.Storage, G(Host("192.168.1.70", vendor: "Synology Incorporated")), "a NAS");
            Equal(DeviceKind.Computer, G(Host("192.168.1.80", os: "Microsoft Windows 11", ports: new[] { (445, "microsoft-ds") })), "a Windows PC");
            Equal(DeviceKind.Server, G(Host("192.168.1.90", ports: new[] { (3306, "mysql") })), "a database server");
            Equal(DeviceKind.Unknown, G(Host("192.168.1.99")), "nothing to go on");

            var r = new ScanResult();
            r.Hosts.Add(Host("192.168.1.1", ports: new[] { (53, "domain") }));
            r.Hosts.Add(Host("192.168.1.20"));
            for (var i = 0; i < 18; i++) r.Hosts.Add(Host("192.168.1." + (100 + i), ports: new[] { (3389, "ms-wbt-server") }));
            r.Hosts.Add(new HostInfo { State = "down", Ipv4 = "192.168.1.250" });
            var map = NetworkMap.Build(r, own, gw, 1000);
            Equal(20, map.Count, "every device that's up");
            var router = map.Single(d => d.Kind == DeviceKind.Router);
            Check(router.X == 500 && router.Y == 500, "the router in the middle");
            Check(map.Where(d => d != router).All(d => Math.Sqrt((d.X - 500) * (d.X - 500) + (d.Y - 500) * (d.Y - 500)) > 50), "the rest around it");
            Check(map.All(d => d.X >= 0 && d.X <= 1000 && d.Y >= 0 && d.Y <= 1000), "inside the drawing");
            var spots = map.Select(d => Math.Round(d.X) + "," + Math.Round(d.Y)).ToList();
            Equal(spots.Count, spots.Distinct().Count(), "no two devices on the same spot");
            Equal(2, NetworkMap.Rings(19), "19 devices take two rings");
            Check(map.First(d => d.Host.Address == "192.168.1.100").Risky == 1, "each device knows its risky ports");
            Equal("Router", router.KindText, "named in plain words");
        }

        /// <summary>Administrator rights are used only when safe (installed for all users).</summary>
        private static void AdminRightsOnlyWhenSafe()
        {
            var roots = new[] { @"C:\Program Files", @"C:\Program Files (x86)" };
            Check(InstallPlace.IsUnder(@"C:\Program Files\KUDUNMAP\KUDUNMAP.exe", roots), "installed for all users");
            Check(InstallPlace.IsUnder(@"c:\program files (x86)\KUDUNMAP\KUDUNMAP.exe", roots), "upper and lower case alike");
            Check(!InstallPlace.IsUnder(@"C:\Users\a\AppData\Local\Programs\KUDUNMAP\KUDUNMAP.exe", roots), "installed just for you");
            Check(!InstallPlace.IsUnder(@"C:\Program Files Evil\KUDUNMAP.exe", roots), "a folder that only starts the same");
            Check(!InstallPlace.IsUnder(@"C:\Program Files\..\Users\a\KUDUNMAP.exe", roots), "a way out with ..");
            Check(!InstallPlace.IsUnder(null, roots) && !InstallPlace.IsUnder(@"C:\Program Files", roots), "nothing, or the folder itself");

            // Scripts: only Nmap's own categories reach the command, whatever saved options say.
            var o = new ScanOptions { Targets = "10.0.0.1", Scripts = new List<string> { "default", "C:\\Users\\a\\evil.nse", "VULN", "default,../x", "brute" } };
            var args = CommandBuilder.BuildArguments(o, true, @"C:\x.xml");
            var i = args.IndexOf("--script");
            Check(i >= 0 && args[i + 1] == "default,vuln,brute", "only known categories: " + string.Join(" ", args));
            o.Scripts = new List<string> { "../../evil" };
            Check(!CommandBuilder.BuildArguments(o, true, @"C:\x.xml").Any(a => a.Contains("evil")), "a script file never passed on");

            // Nmap's own folder for its files, so it doesn't look in folders any program could put a script in.
            var withFiles = NmapRunner.WithOwnFiles(@"C:\Program Files (x86)\Nmap\nmap.exe", new[] { "-sT", "10.0.0.1" }, f => f.EndsWith("nse_main.lua"));
            Equal(@"--datadir|C:\Program Files (x86)\Nmap|-sT|10.0.0.1", string.Join("|", withFiles), "its own folder first");
            Equal("-sT", NmapRunner.WithOwnFiles(@"C:\x\nmap.exe", new[] { "-sT" }, f => false).Single(), "left as it is when the folder has no Nmap files");

            // Installed just for you: a scan that needs administrator rights can't be scheduled.
            var exe = @"C:\Users\a\AppData\Local\Programs\KUDUNMAP\KUDUNMAP.exe";
            Check(ScheduledScans.CantSchedule(new ScanOptions { DetectOs = true }, exe)?.Contains("operating system detection") == true, "said in plain words");
            Equal(null, ScheduledScans.CantSchedule(new ScanOptions(), exe), "an ordinary scan can");
            Check(!ScheduledScans.AdminAllowed(exe), "no administrator rights for tasks then");
        }

        /// <summary>Scheduled scans' tasks are made right.</summary>
        private static void ScheduledScansWork()
        {
            var saved = AppPaths.Root;
            AppPaths.Root = Path.Combine(Path.GetTempPath(), "kudunmap-test-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                var s = new ScheduledScan { Name = "Home network", Options = new ScanOptions { Targets = "192.168.1.0/24", Title = "Quick scan" }, Every = ScanEvery.Weekly, Day = 3, Minutes = 2 * 60 + 30 };
                Equal("Every Wednesday at 02:30", s.When, "said in plain words");
                ScheduledScans.Save(s);
                var back = ScheduledScans.Find(s.Id);
                Check(back != null && back.Options.Targets == "192.168.1.0/24" && back.Every == ScanEvery.Weekly, "kept and read back");
                Equal("Every 3 hours", new ScheduledScan { Every = ScanEvery.Hourly, Hours = 3 }.When, "hourly");
                Equal("Every day at 02:00", new ScheduledScan().When, "daily at 2 at night to start with");

                var xml = ScheduledScans.TaskXml(s, @"C:\Program Files\KUDUNMAP\KUDUNMAP.exe", @"PC\Azeem & co", new DateTime(2026, 11, 3), @"C:\data", withAdmin: true);
                var doc = System.Xml.Linq.XDocument.Parse(xml);
                var ns = (System.Xml.Linq.XNamespace)"http://schemas.microsoft.com/windows/2004/02/mit/task";
                Equal("HighestAvailable", doc.Descendants(ns + "RunLevel").Single().Value, "installed for all users: runs with administrator rights");
                var limited = System.Xml.Linq.XDocument.Parse(ScheduledScans.TaskXml(s, @"C:\Users\a\AppData\Local\Programs\KUDUNMAP\KUDUNMAP.exe", "PC\\a", new DateTime(2026, 11, 3)));
                Equal("LeastPrivilege", limited.Descendants(ns + "RunLevel").Single().Value, "otherwise without them");
                Equal("InteractiveToken", doc.Descendants(ns + "LogonType").Single().Value, "as you, when you're signed in (so the notification shows)");
                Equal(@"PC\Azeem & co", doc.Descendants(ns + "UserId").Single().Value, "escaped properly");
                Equal("2026-11-03T02:30:00", doc.Descendants(ns + "StartBoundary").Single().Value, "at the time chosen");
                Check(doc.Descendants(ns + "Wednesday").Any(), "on the day chosen");
                Equal("--scheduled " + s.Id + @" --data C:\data", doc.Descendants(ns + "Arguments").Single().Value, "the command it runs");
                Check(ScheduledScans.TaskName(s).StartsWith("KUDUNMAP - Home network ("), "a task name people can recognise");

                var changes = new List<Change>
                {
                    new Change { Kind = ChangeKind.NewHost }, new Change { Kind = ChangeKind.NewHost },
                    new Change { Kind = ChangeKind.PortOpened }, new Change { Kind = ChangeKind.Unchanged }
                };
                Equal("2 new devices, a port opened.", ScheduledScans.Alert(changes), "an alert in plain words");
                Equal(null, ScheduledScans.Alert(new List<Change> { new Change { Kind = ChangeKind.Unchanged } }), "nothing changed: no alert");

                var a = new HistoryEntry { ScheduleId = s.Id, Started = new DateTime(2026, 11, 1), Folder = "a" };
                var b = new HistoryEntry { ScheduleId = "other", Started = new DateTime(2026, 11, 2), Folder = "b" };
                var c = new HistoryEntry { ScheduleId = s.Id, Started = new DateTime(2026, 11, 3), Folder = "c" };
                Equal("a", ScheduledScans.PreviousRun(new[] { a, b, c }, s.Id, c)?.Folder, "the same schedule's run before");
                Equal(null, ScheduledScans.PreviousRun(new[] { a, b, c }, s.Id, a), "the first run has none");

                ScheduledScans.Delete(s);
                Equal(null, ScheduledScans.Find(s.Id), "removed");
            }
            finally
            {
                try { Directory.Delete(AppPaths.Root, true); } catch { }
                AppPaths.Root = saved;
            }
        }
    }
}
