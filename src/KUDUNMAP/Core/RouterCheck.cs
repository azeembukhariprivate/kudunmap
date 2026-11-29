// "Is my router safe?": a one-click check of the router (this PC's default gateway) and nothing else. It looks only at
// the doors routers usually have (settings pages, old remote logins, file sharing, UPnP, the provider's remote
// management...), without administrator rights, then says in plain words what was found and what to do about it.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Kudunmap.Core
{
    /// <summary>One thing found on the router, with what to do about it.</summary>
    public sealed class RouterFinding
    {
        /// <summary>How much it matters.</summary>
        public PortLevel Level { get; set; }
        /// <summary>What it is, in a few words ("Telnet is switched on").</summary>
        public string Title { get; set; }
        /// <summary>What it means and what to do.</summary>
        public string Advice { get; set; }
        /// <summary>The ports it's about.</summary>
        public List<int> Ports { get; } = new List<int>();
    }

    /// <summary>What the check found on the router.</summary>
    public sealed class RouterReport
    {
        /// <summary>The router's address.</summary>
        public string Address { get; set; }
        /// <summary>False when the router didn't answer at all.</summary>
        public bool Answered { get; set; }
        /// <summary>The worst level found (Fine when nothing was).</summary>
        public PortLevel Verdict { get; set; }
        /// <summary>One sentence about it all.</summary>
        public string Headline { get; set; }
        /// <summary>The findings, riskiest first.</summary>
        public List<RouterFinding> Findings { get; } = new List<RouterFinding>();
        /// <summary>Where its settings page is, when one was found.</summary>
        public string SettingsPage { get; set; }
        /// <summary>Good habits for any router.</summary>
        public List<string> Tips { get; } = new List<string>();
    }

    public static class RouterCheck
    {
        /// <summary>The short name of this check, kept with the scan in History.</summary>
        public const string PresetId = "router";

        /// <summary>The doors routers usually have, and ones known to be abused on routers.</summary>
        public static readonly int[] Ports =
        {
            21, 22, 23, 53, 80, 139, 443, 445, 1900, 2000, 3389, 5000, 5431, 5555, 7547, 8080, 8081, 8291, 8443, 8888, 9000, 10000,
            20005, 49152, 49153, 52869
        };

        /// <summary>The ports UPnP answers on (device discovery that lets programs open doors in the router).</summary>
        private static readonly int[] Upnp = { 1900, 5000, 5431, 49152, 49153, 52869 };

        /// <summary>
        /// The router to check: the first of this PC's default gateways on a home or office network (a private address),
        /// else the first one; null when there's none (no network).
        /// </summary>
        public static string PickGateway(IEnumerable<string> gateways)
        {
            var list = (gateways ?? Enumerable.Empty<string>())
                .Where(g => IPAddress.TryParse(g, out var a) && a.AddressFamily == AddressFamily.InterNetwork && !g.StartsWith("0.", StringComparison.Ordinal))
                .ToList();
            return list.FirstOrDefault(IsPrivate) ?? list.FirstOrDefault();
        }

        /// <summary>True for an address only used inside home and office networks.</summary>
        public static bool IsPrivate(string address)
        {
            if (!IPAddress.TryParse(address, out var a) || a.AddressFamily != AddressFamily.InterNetwork) return false;
            var b = a.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
        }

        /// <summary>The scan for the router: only its usual doors, what answers on each, and no administrator rights.</summary>
        public static ScanOptions Options(string gateway) => new ScanOptions
        {
            PresetId = PresetId,
            Title = "Is my router safe?",
            Targets = gateway,
            Kind = ScanKind.Tcp,
            Ports = PortMode.Custom,
            CustomPorts = string.Join(",", Ports.Select(p => p.ToString(CultureInfo.InvariantCulture))),
            DetectVersions = true,
            SkipPing = true, // some routers don't answer pings; the router is there by definition
            Timing = 4,
            OnlyOpen = true,
            ResolveNames = false
        };

        /// <summary>What the scan found on the router, in plain words.</summary>
        public static RouterReport Check(ScanResult result, string gateway)
        {
            var report = new RouterReport { Address = gateway };
            report.Tips.Add(Lang.T("Give the router a strong password of its own, not the one printed on it."));
            report.Tips.Add(Lang.T("Keep the router's software up to date: look for \"Firmware\" or \"Update\" in its settings."));
            report.Tips.Add(Lang.T("This check looks at the router from inside your home. What the internet can reach is only seen from outside."));
            var host = result?.Hosts?.FirstOrDefault(h => h.Address == gateway) ?? result?.UpHosts?.FirstOrDefault();
            var open = host == null ? new List<PortInfo>() : host.OpenPorts.Where(p => p.Protocol == "tcp").ToList();
            report.Answered = host != null && (host.State == "up" || open.Count > 0);
            if (!report.Answered)
            {
                report.Verdict = PortLevel.WorthALook;
                report.Headline = Lang.T("The router didn't answer. It may block every check, or this PC may be on another network (a VPN, for example).");
                return report;
            }
            var numbers = new HashSet<int>(open.Select(p => p.Number));
            var used = new HashSet<int>();
            void Add(PortLevel level, string title, string advice, params int[] ports)
            {
                var f = new RouterFinding { Level = level, Title = Lang.T(title), Advice = Lang.T(advice) };
                foreach (var p in ports.Where(numbers.Contains))
                {
                    f.Ports.Add(p);
                    used.Add(p);
                }
                report.Findings.Add(f);
            }
            bool Has(params int[] ports) => ports.Any(numbers.Contains);

            if (Has(23))
                Add(PortLevel.Risky, "Telnet is switched on",
                    "It's an old way to control the router that has no protection: anyone on your network can try to sign in, and what's typed can be read. Turn Telnet off in the router's settings (often under Administration); if you can't, update the router or ask your provider.", 23);
            if (Has(21))
                Add(PortLevel.Risky, "FTP file sharing is switched on",
                    "A USB drive plugged into the router is shared the old way, sending names, passwords and files without protection. Turn FTP off, or use the router's other file sharing with a password.", 21);
            if (Has(20005))
                Add(PortLevel.Risky, "USB sharing (NetUSB) answers",
                    "This USB sharing service has had serious weaknesses on many routers. Update the router's software, or turn USB sharing off if you don't use it.", 20005);
            if (Has(3389, 5555))
                Add(PortLevel.Risky, "A remote control door is open",
                    "Something on the router answers like a remote screen or a debugging connection. Routers don't normally have this: check the router's settings, update it, and if you didn't set this up, ask your provider.", 3389, 5555);
            if (Has(7547))
                Add(PortLevel.WorthALook, "Your provider's remote management answers on your home network",
                    "TR-069 lets your internet provider manage the router. Weak versions have been used to take routers over. Keep the router updated, and ask your provider if you're unsure it should be open.", 7547);
            if (Has(Upnp))
                Add(PortLevel.WorthALook, "UPnP is switched on",
                    "UPnP lets games and apps open doors in the router to the internet by themselves. It's handy, but harmful programs use it too. Turn it off in the router's settings unless something you use needs it.", Upnp);
            if (Has(22))
                Add(PortLevel.WorthALook, "Remote sign-in (SSH) is switched on",
                    "Fine if you use it to manage the router; otherwise turn it off. Either way, use a strong password.", 22);
            if (Has(139, 445))
                Add(PortLevel.WorthALook, "File sharing is switched on",
                    "A drive plugged into the router, or its own storage, is shared with your network. Make sure it needs a password, and turn it off if you don't use it.", 139, 445);
            if (Has(8291))
                Add(PortLevel.WorthALook, "MikroTik's management door (Winbox) is open",
                    "It's the router's own management tool. Keep the router updated and allow it only from the computers that manage it.", 8291);

            // The settings page: secure or not.
            var web = open.Where(p => p.LooksLikeWeb || p.Number == 80 || p.Number == 443 || p.Number == 8080 || p.Number == 8443).ToList();
            var secure = web.FirstOrDefault(p => p.IsHttps || p.Number == 443 || p.Number == 8443);
            var plain = web.FirstOrDefault(p => !(p.IsHttps || p.Number == 443 || p.Number == 8443));
            if (secure != null) report.SettingsPage = "https://" + gateway + (secure.Number == 443 ? string.Empty : ":" + secure.Number);
            else if (plain != null) report.SettingsPage = "http://" + gateway + (plain.Number == 80 ? string.Empty : ":" + plain.Number);
            if (plain != null && secure == null)
                Add(PortLevel.WorthALook, "The settings page has no secure connection",
                    "The router's settings page is sent without protection, so someone on your Wi-Fi could read its password as you type it. Change settings only when you trust everyone on your network, and make sure the router's password isn't the one it came with.",
                    web.Select(p => p.Number).ToArray());
            foreach (var p in web) used.Add(p.Number);
            used.Add(53); // name lookup: normal on routers

            // Anything else that answers: the usual notes.
            foreach (var p in open.Where(p => !used.Contains(p.Number)))
            {
                var note = PortNotes.For(p);
                if (note == null || note.Level == PortLevel.Fine) continue;
                var f = new RouterFinding { Level = note.Level, Title = Lang.T("{0} answers on port {1}", Lang.T(note.What), p.Number), Advice = Lang.T(note.Text) };
                f.Ports.Add(p.Number);
                report.Findings.Add(f);
            }

            var sorted = report.Findings.OrderByDescending(f => f.Level).ToList();
            report.Findings.Clear();
            report.Findings.AddRange(sorted);
            report.Verdict = report.Findings.Count == 0 ? PortLevel.Fine : report.Findings.Max(f => f.Level);
            var worth = report.Findings.Count;
            report.Headline = report.Verdict == PortLevel.Risky
                ? Lang.T("Your router has something risky switched on. See what to do below.")
                : report.Verdict == PortLevel.WorthALook
                    ? (worth == 1 ? Lang.T("Your router looks mostly fine; 1 thing is worth a look.") : Lang.T("Your router looks mostly fine; {0} things are worth a look.", worth))
                    : Lang.T("Nothing worrying was found on your router.");
            return report;
        }
    }
}
