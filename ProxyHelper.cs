using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace QuickIPSwitch
{
    internal sealed class AcceleratorChannel
    {
        public string AcceleratorName;
        public string WorkerProcess;
        public int Pid;
        public int Port;
    }
    internal sealed class ProxyStatusInfo
    {
        public List<string> ActiveProxyClients = new List<string>();
        public List<string> IdleProxyClients = new List<string>();
        public List<string> ActiveAccelerators = new List<string>();
        public List<string> IdleAccelerators = new List<string>();
        public List<string> ActiveTunAdapters = new List<string>();
        public List<string> ActiveAcceleratorAdapters = new List<string>();
        public bool SystemProxyEnabled;
        public string SystemProxyServer;

        // Only TRUE when a proxy TUN is actually Up OR System Proxy is enabled!
        public bool HasActiveProxy
        {
            get { return ActiveTunAdapters.Count > 0 || SystemProxyEnabled; }
        }

        // Only TRUE when an accelerator is actively accelerating (virtual adapter Up OR tunnel worker process active)!
        public bool HasActiveAccelerator
        {
            get { return ActiveAccelerators.Count > 0 || ActiveAcceleratorAdapters.Count > 0; }
        }

        public string ProxyLineText
        {
            get
            {
                if (HasActiveProxy)
                {
                    string name = ActiveProxyClients.Count > 0
                        ? string.Join(" / ", ActiveProxyClients.ToArray())
                        : (ActiveTunAdapters.Count > 0 ? string.Join(" / ", ActiveTunAdapters.ToArray()) : "系统代理");
                    List<string> modes = new List<string>();
                    if (ActiveTunAdapters.Count > 0) modes.Add("TUN代理中");
                    if (SystemProxyEnabled) modes.Add("系统代理 " + SystemProxyServer);
                    return name + " (" + string.Join(" + ", modes.ToArray()) + ")";
                }
                if (IdleProxyClients.Count > 0)
                {
                    return string.Join(" / ", IdleProxyClients.ToArray()) + " (已启动，未开启代理)";
                }
                return "未开启代理";
            }
        }

        public string AcceleratorLineText
        {
            get
            {
                if (HasActiveAccelerator)
                {
                    string name = ActiveAccelerators.Count > 0
                        ? string.Join(" / ", ActiveAccelerators.ToArray())
                        : string.Join(" / ", ActiveAcceleratorAdapters.ToArray());
                    string mode = ActiveAcceleratorAdapters.Count > 0 ? "虚拟网卡加速中" : "加速通道运行中";
                    return name + " (" + mode + ")";
                }
                if (IdleAccelerators.Count > 0)
                {
                    return string.Join(" / ", IdleAccelerators.ToArray()) + " (已打开，未开启加速)";
                }
                return "未检测到加速";
            }
        }
    }

    internal static class ProxyHelper
    {
        private const string InetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const int INTERNET_OPTION_REFRESH = 37;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_LISTENER = 3;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public uint localPort;
            public uint remoteAddr;
            public uint remotePort;
            public int owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCP6ROW_OWNER_PID
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] localAddr;
            public uint localScopeId;
            public uint localPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] remoteAddr;
            public uint remoteScopeId;
            public uint remotePort;
            public uint state;
            public int owningPid;
        }

        private static List<int> GetListeningPortsForPid(int pid)
        {
            List<int> ports = new List<int>();
            CollectListeningPorts(AF_INET, pid, ports);
            CollectListeningPorts(AF_INET6, pid, ports);
            return ports;
        }

        private static void CollectListeningPorts(int af, int pid, List<int> ports)
        {
            int buffSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref buffSize, false, af, TCP_TABLE_OWNER_PID_LISTENER, 0);
            if (buffSize <= 0) return;

            IntPtr buffPtr = Marshal.AllocHGlobal(buffSize);
            try
            {
                uint ret = GetExtendedTcpTable(buffPtr, ref buffSize, false, af, TCP_TABLE_OWNER_PID_LISTENER, 0);
                if (ret != 0) return;

                int count = Marshal.ReadInt32(buffPtr);
                IntPtr rowPtr = new IntPtr(buffPtr.ToInt64() + 4);
                int rowSize = (af == AF_INET) ? Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID)) : Marshal.SizeOf(typeof(MIB_TCP6ROW_OWNER_PID));

                for (int i = 0; i < count; i++)
                {
                    int ownerPid;
                    uint rawPort;
                    if (af == AF_INET)
                    {
                        MIB_TCPROW_OWNER_PID row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                        ownerPid = row.owningPid;
                        rawPort = row.localPort;
                    }
                    else
                    {
                        MIB_TCP6ROW_OWNER_PID row = (MIB_TCP6ROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCP6ROW_OWNER_PID));
                        ownerPid = row.owningPid;
                        rawPort = row.localPort;
                    }
                    rowPtr = new IntPtr(rowPtr.ToInt64() + rowSize);

                    if (ownerPid == pid)
                    {
                        int port = ((int)(rawPort & 0xFF) << 8) | (int)((rawPort >> 8) & 0xFF);
                        if (port > 1024 && !ports.Contains(port))
                            ports.Add(port);
                    }
                }
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(buffPtr);
            }
        }

        private static bool IsPortHttpProxy(int port)
        {
            try
            {
                using (TcpClient tc = new TcpClient())
                {
                    IAsyncResult ar = tc.BeginConnect("127.0.0.1", port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(800, false) || !tc.Connected) return false;
                    tc.EndConnect(ar);
                    NetworkStream ns = tc.GetStream();
                    ns.ReadTimeout = 2500;
                    ns.WriteTimeout = 1500;
                    byte[] req = System.Text.Encoding.ASCII.GetBytes("GET http://ip-api.com/json/?fields=query HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n");
                    ns.Write(req, 0, req.Length);
                    byte[] buf = new byte[128];
                    int n = ns.Read(buf, 0, buf.Length);
                    if (n > 8)
                    {
                        string head = System.Text.Encoding.ASCII.GetString(buf, 0, n);
                        return head.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase) &&
                               (head.Contains(" 200 ") || head.Contains(" 301 ") || head.Contains(" 302 "));
                    }
                }
            }
            catch { }
            return false;
        }

        private static readonly Dictionary<string, int> _verifiedPortCache = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        public static List<AcceleratorChannel> DiscoverAcceleratorChannels()
        {
            List<AcceleratorChannel> channels = new List<AcceleratorChannel>();
            HashSet<string> seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                Process[] procs = Process.GetProcesses();
                foreach (Process p in procs)
                {
                    try
                    {
                        string pname = p.ProcessName;
                        foreach (var kv in KnownAcceleratorWorkers)
                        {
                            if (!string.Equals(pname, kv.Key, StringComparison.OrdinalIgnoreCase)) continue;
                            if (!seenNames.Add(kv.Value)) continue;

                            string cacheKey = kv.Value + "_" + p.Id;
                            int verifiedPort = 0;
                            if (!_verifiedPortCache.TryGetValue(cacheKey, out verifiedPort) || verifiedPort <= 0)
                            {
                                List<int> ports = GetListeningPortsForPid(p.Id);
                                foreach (int port in ports)
                                {
                                    if (IsPortHttpProxy(port))
                                    {
                                        verifiedPort = port;
                                        break;
                                    }
                                }
                                // Only cache positive verified ports so warming-up proxies get retried
                                if (verifiedPort > 0)
                                    _verifiedPortCache[cacheKey] = verifiedPort;
                            }

                            channels.Add(new AcceleratorChannel
                            {
                                AcceleratorName = kv.Value,
                                WorkerProcess = pname,
                                Pid = p.Id,
                                Port = verifiedPort
                            });
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }

            return channels;
        }

        // UI / Core proxy processes (excluding FlClashHelperService which stays alive as a background Windows service!)
        private static readonly KeyValuePair<string, string>[] KnownProxyClients = new[]
        {
            new KeyValuePair<string, string>("FlClash", "FlClash"),
            new KeyValuePair<string, string>("FlClashCore", "FlClash"),
            new KeyValuePair<string, string>("clash-verge", "Clash Verge"),
            new KeyValuePair<string, string>("Clash Verge", "Clash Verge"),
            new KeyValuePair<string, string>("clash-nyanpasu", "Clash Nyanpasu"),
            new KeyValuePair<string, string>("mihomo-party", "Mihomo Party"),
            new KeyValuePair<string, string>("Sparkle", "Sparkle"),
            new KeyValuePair<string, string>("com.sakuracat.app", "SakuraCat"),
            new KeyValuePair<string, string>("v2rayN", "v2rayN"),
            new KeyValuePair<string, string>("nekoray", "NekoRay"),
            new KeyValuePair<string, string>("nekobox", "NekoBox"),
            new KeyValuePair<string, string>("Hiddify", "Hiddify"),
            new KeyValuePair<string, string>("sing-box", "sing-box")
        };

        // Accelerator main UI processes (client open, may or may not be actively accelerating)
        private static readonly KeyValuePair<string, string>[] KnownAcceleratorUIs = new[]
        {
            // AK 加速器
            new KeyValuePair<string, string>("AK", "AK加速器"),
            new KeyValuePair<string, string>("akaccelerator", "AK加速器"),
            new KeyValuePair<string, string>("ak_accelerator", "AK加速器"),
            new KeyValuePair<string, string>("akclient", "AK加速器"),
            // VeryKuai VK 加速器
            new KeyValuePair<string, string>("VeryKuai", "VK加速器"),
            new KeyValuePair<string, string>("vkaccelerator", "VK加速器"),
            new KeyValuePair<string, string>("vk_accelerator", "VK加速器"),
            new KeyValuePair<string, string>("vkclient", "VK加速器"),
            // 网易 UU 加速器
            new KeyValuePair<string, string>("uu", "网易UU加速器"),
            new KeyValuePair<string, string>("uu_launcher", "网易UU加速器"),
            new KeyValuePair<string, string>("NeteaseUU", "网易UU加速器"),
            // 雷神加速器
            new KeyValuePair<string, string>("leigod", "雷神加速器"),
            new KeyValuePair<string, string>("leigod_launcher", "雷神加速器"),
            new KeyValuePair<string, string>("nn_client", "雷神加速器"),
            // 奇游 / 迅游 / 小黑盒 / 古怪 / 暴喵 / Biubiu / 薄荷 / 鲜牛 / 奇妙 / 泡泡 / 腾讯
            new KeyValuePair<string, string>("qiyou", "奇游加速器"),
            new KeyValuePair<string, string>("qeeyou", "奇游加速器"),
            new KeyValuePair<string, string>("xunyou", "迅游加速器"),
            new KeyValuePair<string, string>("xunyouclient", "迅游加速器"),
            new KeyValuePair<string, string>("heyboxacc", "小黑盒加速器"),
            new KeyValuePair<string, string>("guguai", "古怪加速器"),
            new KeyValuePair<string, string>("baomiao", "暴喵加速器"),
            new KeyValuePair<string, string>("biubiu", "Biubiu加速器"),
            new KeyValuePair<string, string>("bohe", "薄荷加速器"),
            new KeyValuePair<string, string>("xianniu", "鲜牛加速器"),
            new KeyValuePair<string, string>("qimiao", "奇妙加速器"),
            new KeyValuePair<string, string>("paopao", "泡泡加速器"),
            new KeyValuePair<string, string>("golink", "GoLink加速器"),
            new KeyValuePair<string, string>("qqaccelerator", "腾讯网游加速器"),
            new KeyValuePair<string, string>("txaccelerator", "腾讯网游加速器")
        };

        // Accelerator active tunnel/proxy worker processes (these run when acceleration is ACTUALLY turned ON!)
        private static readonly KeyValuePair<string, string>[] KnownAcceleratorWorkers = new[]
        {
            new KeyValuePair<string, string>("WintunSocks", "AK加速器"),
            new KeyValuePair<string, string>("ConsoleProxy", "AK加速器"),
            new KeyValuePair<string, string>("HttpProxy", "AK加速器"),
            new KeyValuePair<string, string>("vkproxy", "VK加速器"),
            new KeyValuePair<string, string>("vkconacc", "VK加速器"),
            new KeyValuePair<string, string>("vkdualconnect", "VK加速器"),
            new KeyValuePair<string, string>("vkhostproxy", "VK加速器"),
            new KeyValuePair<string, string>("uu_route", "网易UU加速器"),
            new KeyValuePair<string, string>("uu_engine", "网易UU加速器"),
            new KeyValuePair<string, string>("uu_core", "网易UU加速器"),
            new KeyValuePair<string, string>("leigod_acc", "雷神加速器"),
            new KeyValuePair<string, string>("nn_accelerator", "雷神加速器"),
            new KeyValuePair<string, string>("leishenSdk", "雷神加速器"),
            new KeyValuePair<string, string>("qiyou_core", "奇游加速器"),
            new KeyValuePair<string, string>("xunyou_core", "迅游加速器")
        };

        public static bool IsAkWintunActive()
        {
            try
            {
                if (Process.GetProcessesByName("WintunSocks").Length > 0) return true;
                if (Process.GetProcessesByName("AK").Length > 0) return true;
            }
            catch { }
            return false;
        }

        public static ProxyStatusInfo Detect()
        {
            ProxyStatusInfo info = new ProxyStatusInfo();
            HashSet<string> runningProxies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> runningAccUIs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> runningAccWorkers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                Process[] procs = Process.GetProcesses();
                foreach (Process p in procs)
                {
                    try
                    {
                        string pname = p.ProcessName;
                        foreach (var kv in KnownProxyClients)
                        {
                            if (string.Equals(pname, kv.Key, StringComparison.OrdinalIgnoreCase))
                                runningProxies.Add(kv.Value);
                        }
                        foreach (var kv in KnownAcceleratorUIs)
                        {
                            if (string.Equals(pname, kv.Key, StringComparison.OrdinalIgnoreCase) ||
                                (kv.Key.Length >= 5 && pname.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase)))
                                runningAccUIs.Add(kv.Value);
                        }
                        foreach (var kv in KnownAcceleratorWorkers)
                        {
                            if (string.Equals(pname, kv.Key, StringComparison.OrdinalIgnoreCase))
                                runningAccWorkers.Add(kv.Value);
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }

            bool akWintun = runningAccWorkers.Contains("AK加速器") || runningAccUIs.Contains("AK加速器");

            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    string friendly;
                    AdapterKind kind = NetSwitchHelper.ClassifyAdapter(nic.Name, nic.Description, akWintun, out friendly);
                    if (kind == AdapterKind.ProxyTun)
                        info.ActiveTunAdapters.Add(friendly);
                    else if (kind == AdapterKind.Accelerator)
                        info.ActiveAcceleratorAdapters.Add(friendly);
                }
            }
            catch { }

            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(InetSettingsKey, false))
                {
                    if (key != null)
                    {
                        object en = key.GetValue("ProxyEnable");
                        info.SystemProxyEnabled = (en != null && Convert.ToInt32(en) != 0);
                        object srv = key.GetValue("ProxyServer");
                        info.SystemProxyServer = srv != null ? srv.ToString() : "";
                    }
                }
            }
            catch { }

            // Separate ACTIVE vs IDLE proxy clients!
            if (info.HasActiveProxy)
            {
                foreach (string c in runningProxies) info.ActiveProxyClients.Add(c);
            }
            else
            {
                foreach (string c in runningProxies) info.IdleProxyClients.Add(c);
            }

            // Separate ACTIVE vs IDLE accelerators!
            foreach (string w in runningAccWorkers)
            {
                info.ActiveAccelerators.Add(w);
            }
            foreach (string ui in runningAccUIs)
            {
                if (runningAccWorkers.Contains(ui)) continue;
                // If an accelerator virtual adapter is Up while this UI is running, treat it as active
                if (info.ActiveAcceleratorAdapters.Count > 0)
                    info.ActiveAccelerators.Add(ui);
                else
                    info.IdleAccelerators.Add(ui);
            }

            return info;
        }

        public static bool ToggleSystemProxy(out bool newState, out string message)
        {
            newState = false;
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(InetSettingsKey, true))
                {
                    if (key == null)
                    {
                        message = "无法访问系统代理设置";
                        return false;
                    }
                    object en = key.GetValue("ProxyEnable");
                    bool cur = (en != null && Convert.ToInt32(en) != 0);
                    object srv = key.GetValue("ProxyServer");
                    string server = srv != null ? srv.ToString() : "";

                    if (!cur && string.IsNullOrWhiteSpace(server))
                    {
                        server = "127.0.0.1:7890";
                        key.SetValue("ProxyServer", server, RegistryValueKind.String);
                    }

                    newState = !cur;
                    key.SetValue("ProxyEnable", newState ? 1 : 0, RegistryValueKind.DWord);
                    InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                    InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
                    message = newState ? ("已开启系统代理 (" + server + ")") : "已关闭系统代理";
                    return true;
                }
            }
            catch (Exception ex)
            {
                message = "切换系统代理失败：" + ex.Message;
                return false;
            }
        }
    }
}
