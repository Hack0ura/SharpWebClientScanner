using System.Runtime.InteropServices;

namespace RemoteWebClientPwn
{
    internal static class WebClientChecker
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateFile(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct NETRESOURCE
        {
            public int    dwScope;
            public int    dwType;
            public int    dwDisplayType;
            public int    dwUsage;
            public string lpLocalName;
            public string lpRemoteName;
            public string lpComment;
            public string lpProvider;
        }

        [DllImport("mpr.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int WNetAddConnection2(
            ref NETRESOURCE lpNetResource,
            string lpPassword,
            string lpUserName,
            uint dwFlags);

        [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
        private static extern int WNetCancelConnection2(
            string lpName,
            uint dwFlags,
            bool fForce);

        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
        private const uint GENERIC_READ      = 0x80000000;
        private const uint FILE_SHARE_READ   = 0x00000001;
        private const uint FILE_SHARE_WRITE  = 0x00000002;
        private const uint OPEN_EXISTING     = 3;
        private const int  ERROR_ACCESS_DENIED          = 5;
        private const int  ERROR_SESSION_CREDENTIAL_CONFLICT = 1219;

        /// <summary>
        /// Vérifie si le service WebClient est actif sur l'hôte distant en tentant
        /// d'ouvrir le named pipe DAV RPC SERVICE.
        /// Si username/password/domain sont fournis, établit d'abord une connexion
        /// IPC$ avec ces identifiants via WNetAddConnection2.
        /// Retourne true si le service tourne, false sinon (ou si l'hôte est injoignable).
        /// </summary>
        public static bool IsWebClientRunning(
            string targetIp,
            string username = null,
            string password = null,
            string domain   = null)
        {
            bool useCredentials = username != null && password != null && domain != null;
            string ipcPath = $@"\\{targetIp}\IPC$";

            if (useCredentials)
            {
                var netRes = new NETRESOURCE
                {
                    dwType     = 0, // RESOURCETYPE_ANY
                    lpRemoteName = ipcPath,
                };

                int ret = WNetAddConnection2(ref netRes, password, $@"{domain}\{username}", 0);
                // 1219 = session déjà ouverte avec ces identifiants → on peut continuer
                if (ret != 0 && ret != ERROR_SESSION_CREDENTIAL_CONFLICT)
                    return false;
            }

            try
            {
                string pipePath = $@"\\{targetIp}\pipe\DAV RPC SERVICE";

                IntPtr handle = CreateFile(
                    pipePath,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    0,
                    IntPtr.Zero);

                if (handle != INVALID_HANDLE_VALUE)
                {
                    CloseHandle(handle);
                    return true;
                }

                // ERROR_ACCESS_DENIED (5) : le pipe existe mais on n'a pas les droits
                // → le service est quand même actif
                return Marshal.GetLastWin32Error() == ERROR_ACCESS_DENIED;
            }
            finally
            {
                if (useCredentials)
                    WNetCancelConnection2(ipcPath, 0, true);
            }
        }
    }
}
