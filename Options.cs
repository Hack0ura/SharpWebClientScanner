using System;
using System.IO;
using System.Runtime.InteropServices;
using CommandLine;

namespace WebClientScanner
{
    public class Options
    {
        public Options() { }

        [Option('r', "ranges", Required = true,
            HelpText = "One or several IP address range CIDR (Format : --targets 192.168.56.1/24 192.168.1.1/32 [...]")]
        public IEnumerable<string> Ranges { get; set; }


        [Option('d', "domain", Required = false, Default = null, 
            HelpText = "The domain name to connect with. If not provided, use current session.")]
        public string Domain { get; set; }

        [Option('u', "user", Required = false, Default = null,
            HelpText = "The username to connect with. If not provided, use current session.")]
        public string Username { get; set; }

        [Option('p', "password", Required = false, Default = null,
            HelpText = "The password of the user to connect with. If not provided, use current session.")]
        public string Password { get; set; }

        [Option('t', "threads", Required = false, Default = 200,
            HelpText = "Number of parallel threads (default: 200)")]
        public int Threads { get; set; }

        [Option('v', "verbose", Required = false, Default = false,
            HelpText = "Enable verbose mode")]
        public bool verbose { get; set; }


        public static Options ParseArgs(string[] args)
        {
            Options opts = Parser.Default.ParseArguments<Options>(args).Value;
            if (opts == null) return null;
            
            if(opts.Username != null && (opts.Password == null || opts.Domain == null)) {
                Utils.Error("[-] Error in parameters. Password or domain missing.");
                return null;
            }
            if(opts.Password != null && (opts.Username == null || opts.Domain == null)) {
                Utils.Error("[-] Error in parameters. Username or domain missing.");
                return null;
            }
            if(opts.Domain != null && (opts.Password == null || opts.Username == null)) {
                Utils.Error("[-] Error in parameters. Password or username missing.");
                return null;
            }
            if (opts.Username != null)
                Utils.Warning($"[*] Using provided credentials: {opts.Domain}\\{opts.Username}");
            else
                Utils.Warning("[*] Using current session");
            return opts;
        }
    }
}
