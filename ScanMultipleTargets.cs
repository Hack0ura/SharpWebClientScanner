using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace WebClientScanner
{
    /// <summary>
    /// Résultat du scan d'un hôte. Classe de premier niveau (non imbriquée) afin
    /// d'être référençable directement sous la forme "ScanResult" dans le Main.
    /// </summary>
    public sealed class ScanResult
    {
        public IPAddress Address;
        public bool PortOpen;
        public bool SmbConfirmed;
        public string Dialect;
        public string HostName;
        public string Domain;
    }

    internal class ScanMultipleTargets
    {
        /// <summary>
        /// Scanne en parallèle une liste d'adresses et renvoie les hôtes SMB
        /// détectés, triés par adresse. (Alternative rapide à une boucle séquentielle.)
        /// </summary>
        public static List<ScanResult> ScanRange(
            IEnumerable<IPAddress> targets, int timeoutMs = 500, int maxParallelism = 100)
        {
            var results = new ConcurrentBag<ScanResult>();
            var options = new ParallelOptions { MaxDegreeOfParallelism = maxParallelism };

            Parallel.ForEach(targets, options, ip =>
            {
                results.Add(ProbeHost(ip, timeoutMs));
            });

            return results
                .Where(r => r.PortOpen)
                .OrderBy(r => IpToUint(r.Address))
                .ToList();
        }

        public static ScanResult ProbeHost(IPAddress ip, int timeoutMs = 500)
        {
            var result = new ScanResult { Address = ip };

            using (var client = new TcpClient())
            {
                try
                {
                    var connectTask = client.ConnectAsync(ip, 445);
                    if (!connectTask.Wait(timeoutMs))
                        return result;                 // pas de réponse dans le délai imparti
                    if (!client.Connected) return result;

                    result.PortOpen = true;

                    TrySmbNegotiate(client, timeoutMs, result);
                }
                catch
                {
                    // Port fermé / RST / injoignable : on conserve ce qui a été déterminé.
                }
            }

            if (result.PortOpen)
            {
                result.HostName = ResolveHost(ip);
                result.Domain = ExtractDomain(result.HostName);
            }

            return result;
        }


        public static void ShowBannerScan()
        {
            Console.WriteLine("");
            Console.WriteLine("");
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine(" ******************************************  ");
            Console.WriteLine(" ************** SCAN HOSTS ****************  ");
            Console.WriteLine(" ******************************************  ");
            Console.ResetColor();
            Console.WriteLine("");
        }
        private static void TrySmbNegotiate(TcpClient client, int timeoutMs, ScanResult result)
        {
            try
            {
                var stream = client.GetStream();
                // Évite un blocage si l'hôte accepte la connexion mais ne répond pas en SMB.
                stream.ReadTimeout = timeoutMs;

                byte[] negotiate = BuildSmb2Negotiate();
                stream.Write(negotiate, 0, negotiate.Length);

                byte[] buffer = new byte[1024];
                int n = stream.Read(buffer, 0, buffer.Length);

                result.SmbConfirmed = LooksLikeSmb(buffer, n);
                result.Dialect = ParseDialect(buffer, n);
            }
            catch
            {
                // Le port est ouvert mais le service n'a pas répondu en SMB (ou timeout de lecture).
            }
        }

        private static string ResolveHost(IPAddress ip)
        {
            try
            {
                IPHostEntry entry = Dns.GetHostEntry(ip);
                return entry.HostName;
            }
            catch
            {
                return null;
            }
        }

        private static string ExtractDomain(string fqdn)
        {
            if (string.IsNullOrEmpty(fqdn)) return null;

            string trimmed = fqdn.TrimEnd('.');           // FQDN parfois terminé par un point
            int dot = trimmed.IndexOf('.');
            if (dot < 0 || dot == trimmed.Length - 1) return null;
            return trimmed.Substring(dot + 1);
        }

        private static byte[] BuildSmb2Negotiate()
        {
            // Dialectes annoncés : 2.0.2, 2.1, 3.0, 3.0.2 (pas de 3.1.1 pour éviter
            // d'avoir à fournir des "negotiate contexts").
            ushort[] dialects = { 0x0202, 0x0210, 0x0300, 0x0302 };

            var msg = new List<byte>();

            // --- En-tête SMB2 (64 octets) ---
            msg.AddRange(new byte[] { 0xFE, 0x53, 0x4D, 0x42 }); // ProtocolId : \xFE S M B
            msg.AddRange(BitConverter.GetBytes((ushort)64));     // StructureSize
            msg.AddRange(BitConverter.GetBytes((ushort)0));      // CreditCharge
            msg.AddRange(BitConverter.GetBytes((uint)0));        // Status
            msg.AddRange(BitConverter.GetBytes((ushort)0));      // Command = NEGOTIATE (0)
            msg.AddRange(BitConverter.GetBytes((ushort)0));      // CreditRequest
            msg.AddRange(BitConverter.GetBytes((uint)0));        // Flags
            msg.AddRange(BitConverter.GetBytes((uint)0));        // NextCommand
            msg.AddRange(BitConverter.GetBytes((ulong)0));       // MessageId
            msg.AddRange(BitConverter.GetBytes((uint)0));        // Reserved
            msg.AddRange(BitConverter.GetBytes((uint)0));        // TreeId
            msg.AddRange(BitConverter.GetBytes((ulong)0));       // SessionId
            msg.AddRange(new byte[16]);                          // Signature

            // --- Corps NEGOTIATE Request ---
            msg.AddRange(BitConverter.GetBytes((ushort)36));              // StructureSize (fixe)
            msg.AddRange(BitConverter.GetBytes((ushort)dialects.Length)); // DialectCount
            msg.AddRange(BitConverter.GetBytes((ushort)0x01));            // SecurityMode (signing enabled)
            msg.AddRange(BitConverter.GetBytes((ushort)0));               // Reserved
            msg.AddRange(BitConverter.GetBytes((uint)0));                 // Capabilities
            msg.AddRange(Guid.NewGuid().ToByteArray());                   // ClientGuid (16 octets)
            msg.AddRange(BitConverter.GetBytes((ulong)0));                // ClientStartTime
            foreach (ushort d in dialects)
                msg.AddRange(BitConverter.GetBytes(d));                   // Dialects[]

            // --- En-tête de transport SMB direct sur TCP (4 octets) ---
            // Octet 0 = 0 ; octets 1..3 = longueur du message SMB2 (big-endian).
            byte[] smb = msg.ToArray();
            byte[] packet = new byte[4 + smb.Length];
            packet[0] = 0x00;
            packet[1] = (byte)((smb.Length >> 16) & 0xFF);
            packet[2] = (byte)((smb.Length >> 8) & 0xFF);
            packet[3] = (byte)(smb.Length & 0xFF);
            Array.Copy(smb, 0, packet, 4, smb.Length);
            return packet;
        }

        private static bool LooksLikeSmb(byte[] buf, int n)
        {
            // Après l'en-tête de transport (4 octets) : \xFE S M B (SMB2) ou \xFF S M B (SMB1).
            if (n < 8) return false;
            return (buf[4] == 0xFE || buf[4] == 0xFF)
                && buf[5] == 0x53 && buf[6] == 0x4D && buf[7] == 0x42;
        }

        private static string ParseDialect(byte[] buf, int n)
        {
            // DialectRevision : 4 (transport) + 64 (en-tête) + 4 (StructureSize+SecurityMode) = 72.
            const int off = 4 + 64 + 4;
            if (n < off + 2 || buf[4] != 0xFE) return null;

            ushort d = BitConverter.ToUInt16(buf, off);
            return d switch
            {
                0x0202 => "SMB 2.0.2",
                0x0210 => "SMB 2.1",
                0x0300 => "SMB 3.0",
                0x0302 => "SMB 3.0.2",
                0x0311 => "SMB 3.1.1",
                0x02FF => "SMB 2.x*",
                _ => $"0x{d:X4}"
            };
        }

        public static IEnumerable<IPAddress> ExpandRange(string range)
        {
            range = range.Trim();

            if (range.Contains('/'))
            {
                string[] parts = range.Split('/');
                uint baseVal = IpToUint(IPAddress.Parse(parts[0].Trim()));
                int prefix = int.Parse(parts[1].Trim());
                if (prefix < 0 || prefix > 32)
                    throw new ArgumentException("Préfixe CIDR invalide.");

                uint mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
                uint network = baseVal & mask;
                uint broadcast = network | ~mask;

                if (prefix >= 31)
                {
                    // /31 et /32 : on parcourt toutes les adresses du bloc.
                    for (uint v = network; v <= broadcast; v++)
                    {
                        yield return UintToIp(v);
                        if (v == uint.MaxValue) break;
                    }
                }
                else
                {
                    // On exclut l'adresse réseau et l'adresse de diffusion.
                    for (uint v = network + 1; v < broadcast; v++)
                        yield return UintToIp(v);
                }
            }
            else if (range.Contains('-'))
            {
                string[] parts = range.Split('-');
                uint start = IpToUint(IPAddress.Parse(parts[0].Trim()));
                uint end = IpToUint(IPAddress.Parse(parts[1].Trim()));
                if (end < start)
                    throw new ArgumentException("Fin d'intervalle inférieure au début.");

                for (uint v = start; v <= end; v++)
                {
                    yield return UintToIp(v);
                    if (v == uint.MaxValue) break;
                }
            }
            else
            {
                yield return IPAddress.Parse(range);
            }
        }

        private static uint IpToUint(IPAddress ip)
        {
            byte[] bytes = ip.GetAddressBytes();
            if (bytes.Length != 4)
                throw new ArgumentException("Seul l'IPv4 est pris en charge.");
            if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
            return BitConverter.ToUInt32(bytes, 0);
        }

        private static IPAddress UintToIp(uint value)
        {
            byte[] bytes = BitConverter.GetBytes(value);
            if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
            return new IPAddress(bytes);
        }
    }
}