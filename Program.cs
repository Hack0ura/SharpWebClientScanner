using System.Net;
using System.Runtime.InteropServices;
using RemoteWebClientPwn;

namespace WebClientScanner
{
    class Program
    {
        static int Main(string[] args)
        {
            showProgramBanner();

            Options parsedArgs = Options.ParseArgs(args);

            if (parsedArgs == null) return 1;

            IEnumerable<string> Ranges = parsedArgs.Ranges;

            var parallelOpts = new ParallelOptions { MaxDegreeOfParallelism = parsedArgs.Threads };

            foreach (string Range in Ranges)
            {
                Console.WriteLine($"[*] Scanning {Range} range ({parsedArgs.Threads} threads)");
                List<IPAddress> iPAddresses = ScanMultipleTargets.ExpandRange(Range).ToList();

                Parallel.ForEach(iPAddresses, parallelOpts, iPAddress =>
                {
                    string targetIp = iPAddress.ToString();

                    if (!WebClientChecker.IsWebClientRunning(
                            targetIp,
                            parsedArgs.Username,
                            parsedArgs.Password,
                            parsedArgs.Domain))
                        return;

                    string fqdn   = null;
                    string domain = null;
                    try
                    {
                        IPHostEntry entry = Dns.GetHostEntry(iPAddress);
                        fqdn = entry.HostName?.TrimEnd('.');
                        if (!string.IsNullOrEmpty(fqdn))
                        {
                            int dot = fqdn.IndexOf('.');
                            if (dot > 0 && dot < fqdn.Length - 1)
                                domain = fqdn.Substring(dot + 1);
                        }
                    }
                    catch { }

                    string msg = $"[+] WebClient is running on {targetIp}";
                    if (!string.IsNullOrEmpty(fqdn))   msg += $" | FQDN: {fqdn}";
                    if (!string.IsNullOrEmpty(domain))  msg += $" | Domain: {domain}";
                    Utils.Success(msg);
                });
            }
            return 0;
        }

        static void showProgramBanner(){
            Console.WriteLine(@"
╔═══════════════════════════════════════════════════════════════╗
║                      WebClientScanner                         ║
║                       By @Hack0ura                            ║
╚═══════════════════════════════════════════════════════════════╝
");

        }
    }
}