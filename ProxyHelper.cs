using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace QuickIPSwitch
{
    internal sealed class ProxyStatusInfo
    {
        public List<string> DetectedClients = new List<string>();
        public List<string> DetectedAccelerators = new List<string>();
        public List<string> ActiveTunAdapters = new List<string>();
        public List<string> ActiveAcceleratorAdapters = new List<string>();
        public bool SystemProxyEnabled;
        public string SystemProxyServer;

        public bool HasActiveProxy
        {
            get { return ActiveTunAdapters.Count > 0 || SystemProxyEnabled; }
        }

        public bool HasActiveAccelerator
        {
            get { return DetectedAccelerators.Count > 0 || ActiveAcceleratorAdapters.Count > 0; }
        }

        public string SummaryText
        {
            get
            {
                List<string> parts = new List<string>();

                if (DetectedClients.Count > 0)
                {
                    string c = string.Join("/", DetectedClients.ToArray());
                    List<string> modes = new List<string>();
                    if (ActiveTunAdapters.Count > 0) modes.Add("TUN");
                    if (SystemProxyEnabled) modes.Add("系统代理");
                    parts.Add("代理: " + c + (modes.Count > 0 ? " (" + string.Join("+", modes.ToArray()) + ")" : ""));
                }
                else if (SystemProxyEnabled && !string.IsNullOrEmpty(SystemProxyServer))
                {
                    parts.Add("系统代理: " + SystemProxyServer);
                }

                if (DetectedAccelerators.Count > 0)
                {
                    string acc = string.Join("/", DetectedAccelerators.ToArray());
                    parts.Add("加速器: " + acc + (ActiveAcceleratorAdapters.Count > 0 ? " (虚拟网卡)" : " (运行中)"));
                }
                else if (ActiveAcceleratorAdapters.Count > 0)
                {
                    parts.Add("加速器网卡: " + string.Join("/", ActiveAcceleratorAdapters.ToArray()));
                }

                if (parts.Count == 0)
                    return "未检测到代理软件或加速器（直连）";
                return string.Join("   |   ", parts.ToArray());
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

        private static readonly KeyValuePair<string, string>[] KnownProxyClients = new[]
        {
            new KeyValuePair<string, string>("FlClash", "FlClash"),
            new KeyValuePair<string, string>("FlClashCore", "FlClash"),
            new KeyValuePair<string, string>("clash-verge", "Clash Verge"),
            new KeyValuePair<string, string>("Clash Verge", "Clash Verge"),
            new KeyValuePair<string, string>("clash-nyanpasu", "Clash Nyanpasu"),
            new KeyValuePair<string, string>("mihomo-party", "Mihomo Party"),
            new KeyValuePair<string, string>("Sparkle", "Sparkle"),
            new KeyValuePair<string, string>("v2rayN", "v2rayN"),
            new KeyValuePair<string, string>("nekoray", "NekoRay"),
            new KeyValuePair<string, string>("nekobox", "NekoBox"),
            new KeyValuePair<string, string>("Hiddify", "Hiddify"),
            new KeyValuePair<string, string>("sing-box", "sing-box")
        };

        // Mainstream Chinese game accelerators (exact or prefix match)
        private static readonly KeyValuePair<string, string>[] KnownAccelerators = new[]
        {
            // 网易 UU 加速器
            new KeyValuePair<string, string>("uu", "网易UU加速器"),
            new KeyValuePair<string, string>("uu_launcher", "网易UU加速器"),
            new KeyValuePair<string, string>("uu_core", "网易UU加速器"),
            new KeyValuePair<string, string>("uu_engine", "网易UU加速器"),
            new KeyValuePair<string, string>("uu_route", "网易UU加速器"),
            new KeyValuePair<string, string>("uu_daemon", "网易UU加速器"),
            new KeyValuePair<string, string>("NeteaseUU", "网易UU加速器"),
            // 雷神加速器
            new KeyValuePair<string, string>("leigod", "雷神加速器"),
            new KeyValuePair<string, string>("leigod_launcher", "雷神加速器"),
            new KeyValuePair<string, string>("leigod_acc", "雷神加速器"),
            new KeyValuePair<string, string>("nn_accelerator", "雷神加速器"),
            new KeyValuePair<string, string>("nn_client", "雷神加速器"),
            // VK 加速器
            new KeyValuePair<string, string>("vkaccelerator", "VK加速器"),
            new KeyValuePair<string, string>("vk_accelerator", "VK加速器"),
            new KeyValuePair<string, string>("vkgame", "VK加速器"),
            new KeyValuePair<string, string>("vkclient", "VK加速器"),
            new KeyValuePair<string, string>("vk_core", "VK加速器"),
            new KeyValuePair<string, string>("vk_launcher", "VK加速器"),
            new KeyValuePair<string, string>("vkacc", "VK加速器"),
            // AK 加速器
            new KeyValuePair<string, string>("akaccelerator", "AK加速器"),
            new KeyValuePair<string, string>("ak_accelerator", "AK加速器"),
            new KeyValuePair<string, string>("akgame", "AK加速器"),
            new KeyValuePair<string, string>("akclient", "AK加速器"),
            new KeyValuePair<string, string>("ak_core", "AK加速器"),
            new KeyValuePair<string, string>("ak_launcher", "AK加速器"),
            new KeyValuePair<string, string>("akacc", "AK加速器"),
            // 奇游 / 迅游 / 小黑盒 / 古怪 / 暴喵 / Biubiu / 薄荷 / 鲜牛 / 奇妙 / 腾讯
            new KeyValuePair<string, string>("qiyou", "奇游加速器"),
            new KeyValuePair<string, string>("qeeyou", "奇游加速器"),
            new KeyValuePair<string, string>("xunyou", "迅游加速器"),
            new KeyValuePair<string, string>("xunyouclient", "迅游加速器"),
            new KeyValuePair<string, string>("heyboxacc", "小黑盒加速器"),
            new KeyValuePair<string, string>("heybox_acc", "小黑盒加速器"),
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

        public static ProxyStatusInfo Detect()
        {
            ProxyStatusInfo info = new ProxyStatusInfo();
            HashSet<string> foundProxies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> foundAccs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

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
                            {
                                if (foundProxies.Add(kv.Value))
                                    info.DetectedClients.Add(kv.Value);
                            }
                        }
                        foreach (var kv in KnownAccelerators)
                        {
                            if (string.Equals(pname, kv.Key, StringComparison.OrdinalIgnoreCase) ||
                                (kv.Key.Length >= 5 && pname.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase)))
                            {
                                if (foundAccs.Add(kv.Value))
                                    info.DetectedAccelerators.Add(kv.Value);
                            }
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }

            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    AdapterKind kind = NetSwitchHelper.ClassifyAdapter(nic.Name, nic.Description);
                    if (kind == AdapterKind.ProxyTun)
                        info.ActiveTunAdapters.Add(nic.Name);
                    else if (kind == AdapterKind.Accelerator)
                        info.ActiveAcceleratorAdapters.Add(nic.Name);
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
