// The commands for scripts: what --run-scan asks Nmap for, the presets list, and mistakes in the command line. The
// scans themselves need Nmap on Windows.
using System;
using System.IO;
using Kudunmap.Core;

namespace Kudunmap.Tests
{
    internal static partial class Program
    {
        /// <summary>Runs a command as a script would: its exit code and what it wrote.</summary>
        private static (int Code, string Output) Script(params string[] args)
        {
            var output = new StringWriter();
            ScriptOutput.Capture = output;
            try
            {
                return (Commands.Run(args), output.ToString().Replace("\r\n", "\n"));
            }
            finally
            {
                ScriptOutput.Capture = null;
            }
        }

        private static ScanOptions OptionsOf(params string[] args) => Commands.Options(ScriptArgs.Parse(args, "changes"), out _, out _);

        private static void ScriptCommands()
        {
            var o = OptionsOf("--run-scan", "192.168.1.0/24");
            Equal("services", o.PresetId, "services unless asked");
            Equal("192.168.1.0/24", o.Targets, "the addresses");
            Equal("192.168.1.10 192.168.1.20", OptionsOf("--run-scan", "192.168.1.10", "192.168.1.20", "--preset", "QUICK").Targets, "several addresses");
            Equal("quick", OptionsOf("--run-scan", "10.0.0.1", "--preset", "QUICK").PresetId, "a preset in any case");
            var ports = OptionsOf("--run-scan", "10.0.0.1", "--ports", "22, 80,443");
            Check(ports.Ports == PortMode.Custom && ports.CustomPorts == "22,80,443", "only these ports: " + ports.CustomPorts);
            Commands.Options(ScriptArgs.Parse(new[] { "--run-scan", "10.0.0.1", "--changes", "--save", "r.html" }, "changes"), out var report, out var changes);
            Check(changes && report == Path.GetFullPath("r.html"), "--changes and --save");

            Equal(ScriptExit.WrongUse, Script("--run-scan").Code, "no addresses");
            Equal(ScriptExit.WrongUse, Script("--run-scan", "not an address!").Code, "a wrong address");
            Equal(ScriptExit.WrongUse, Script("--run-scan", "10.0.0.1", "--preset", "everything").Code, "a preset that isn't there");
            Equal(ScriptExit.WrongUse, Script("--run-scan", "10.0.0.1", "--preset", "ping", "--ports", "80").Code, "ports for a ping");
            Equal(ScriptExit.WrongUse, Script("--run-scan", "10.0.0.1", "--ports", "web").Code, "wrong ports");
            Equal(ScriptExit.WrongUse, Script("--run-scan", "10.0.0.1", "--save", "report.pdf").Code, "a report kind it can't make");
            Equal(ScriptExit.WrongUse, Script("--run-scan", "10.0.0.1", "--loud").Code, "an unknown option");
            Equal(ScriptExit.WrongUse, Script("--check-router", "192.168.1.1").Code, "the router check finds the router itself");
            Equal(ScriptExit.WrongUse, Script("--presets", "--data", "relative/folder").Code, "--data needs a full path");

            var presets = Script("--presets");
            Equal(ScriptExit.Done, presets.Code, "presets: 0");
            Check(presets.Output.Contains("quick      Quick scan: Top 100 ports, fast\n"), "each preset: " + presets.Output);
            Check(presets.Output.Contains("os         OS detection: Guess the operating system (needs administrator rights)"), "the ones needing administrator rights");

            var help = Script("--help");
            Check(help.Code == 0 && help.Output.Contains("kudunmap --run-scan <addresses>") && help.Output.Contains("Exit codes:"), "help");
            Check(Commands.IsScript(new[] { "--run-scan", "10.0.0.1" }) && Commands.IsScript(new[] { "--data", "C:\\x", "--presets" }) &&
                  Commands.IsScript(new[] { "--check-router" }), "script command lines");
            Check(!Commands.IsScript(new[] { "--scan", "--preset", "quick", "10.0.0.1" }) && !Commands.IsScript(new[] { "--scheduled", "0123" }) &&
                  !Commands.IsScript(new[] { "192.168.1.1" }) && !Commands.IsScript(new string[0]), "the window's command lines still open it");
            Equal("Worth a look", Commands.LevelWord(PortLevel.WorthALook), "level words");
        }
    }
}
