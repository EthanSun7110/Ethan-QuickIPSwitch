using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace QuickIPSwitch
{
    internal enum AdapterKind
    {
        Physical,
        ProxyTun,
        Accelerator
    }

    internal class AdapterItem
    {
        public string Name;
        public string DisplayLabel;
        public string Guid;
        public string Description;
        public OperationalStatus Status;
        public AdapterKind Kind;
        public bool IsProxyTun { get { return Kind == AdapterKind.ProxyTun; } }
        public bool IsAccelerator { get { return Kind == AdapterKind.Accelerator; } }
        public bool IsVirtualProxyEntry; // True for process-level accelerator HTTP proxy (e.g. AK HttpProxy.exe)
        public int LocalProxyPort;       // e.g. 10727 for AK加速器 HttpProxy.exe
        public int IPv4InterfaceIndex;
        public int IPv6InterfaceIndex;
        public string LocalIPv4;
        public string LocalIPv6Global;

        public override string ToString()
        {
            string kindTag = Kind == AdapterKind.ProxyTun ? "[代理TUN]"
                : (Kind == AdapterKind.Accelerator ? "[加速器]" : "[物理]");
            string label = !string.IsNullOrEmpty(DisplayLabel) ? DisplayLabel : Name;
            if (IsVirtualProxyEntry)
            {
                return string.Format("{0} {1} (加速中)", kindTag, label);
            }
            string tag = Status == OperationalStatus.Up ? "已连接" : "未连接";
            return string.Format("{0} {1} ({2})", kindTag, label, tag);
        }
    }

    internal struct BindingState
    {
        public bool QuerySuccess;
        public bool IPv4Enabled;
        public bool IPv6Enabled;
        public string IPv4Address;
        public string IPv6Address;
        public string Error;
    }

    internal static class NetSwitchHelper
    {
        private static readonly string[] ProxyTunKeywords = new[]
        {
            "flclash", "clash", "mihomo", "sing-tun", "singbox",
            "v2ray", "nekoray", "nekobox", "hiddify", "wireguard", "tailscale",
            "zerotier", "meta", "sakuracat"
        };

        private static readonly string[] AcceleratorAdapterKeywords = new[]
        {
            "verykuai", "vk_tun", "vk_tap", "vk加速器", "vkgame", "vkacc",
            "ak_tun", "ak_tap", "ak加速器", "akgame", "akacc", "akplatform",
            "netease", "uu_tap", "uu-tun", "uu_tun", "uu加速器", "uu network",
            "leigod", "雷神", "nn_tun", "nn_tap",
            "qiyou", "qeeyou", "奇游",
            "xunyou", "迅游",
            "heybox", "小黑盒",
            "guguai", "古怪",
            "baomiao", "暴喵",
            "biubiu", "bohe", "薄荷", "xianniu", "鲜牛", "golink", "qimiao", "奇妙", "paopao", "泡泡"
        };

        public static AdapterKind ClassifyAdapter(string name, string description, bool akWintunActive, out string friendlyLabel)
        {
            friendlyLabel = name;
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            string lowerName = (name ?? "").ToLowerInvariant().Trim();

            if (combined.Contains("verykuai"))
            {
                friendlyLabel = "VK加速器 · " + name;
                return AdapterKind.Accelerator;
            }
            if (combined.Contains("netease") || combined.Contains("uu_tap") || combined.Contains("uu-tun") || combined.Contains("uu_tun") || combined.Contains("uu加速器") || lowerName == "uu")
            {
                friendlyLabel = "网易UU · " + name;
                return AdapterKind.Accelerator;
            }
            if (combined.Contains("leigod") || combined.Contains("雷神") || combined.Contains("nn_tun") || combined.Contains("nn_tap"))
            {
                friendlyLabel = "雷神加速器 · " + name;
                return AdapterKind.Accelerator;
            }
            if (combined.Contains("ak_tun") || combined.Contains("ak_tap") || combined.Contains("ak加速器") || combined.Contains("akplatform") || lowerName == "ak")
            {
                friendlyLabel = "AK加速器 · " + name;
                return AdapterKind.Accelerator;
            }

            foreach (string kw in AcceleratorAdapterKeywords)
            {
                if (combined.Contains(kw)) return AdapterKind.Accelerator;
            }
            if (lowerName == "vk") return AdapterKind.Accelerator;

            foreach (string kw in ProxyTunKeywords)
            {
                if (combined.Contains(kw)) return AdapterKind.ProxyTun;
            }

            // Generic Wintun / TAP adapter: if AK加速器 (WintunSocks/AK) is running and no clash keyword matched, classify as AK加速器!
            if (combined.Contains("wintun") || combined.Contains("tap-windows") || combined.Contains("tun"))
            {
                if (akWintunActive)
                {
                    friendlyLabel = "AK加速器 · " + name;
                    return AdapterKind.Accelerator;
                }
                return AdapterKind.ProxyTun;
            }
            return AdapterKind.Physical;
        }

        public static AdapterKind ClassifyAdapter(string name, string description)
        {
            string dummy;
            return ClassifyAdapter(name, description, ProxyHelper.IsAkWintunActive(), out dummy);
        }

        public static string RunPowerShell(string script, out int exitCode, out string stderr)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + script.Replace("\"", "\\\"") + "\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            using (var proc = Process.Start(psi))
            {
                string stdout = proc.StandardOutput.ReadToEnd();
                stderr = proc.StandardError.ReadToEnd();
                proc.WaitForExit(15000);
                exitCode = proc.HasExited ? proc.ExitCode : -1;
                return stdout;
            }
        }

        public static bool FlushDns(out string message)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "ipconfig.exe",
                    Arguments = "/flushdns",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    CreateNoWindow = true
                };
                using (var p = Process.Start(psi))
                {
                    p.WaitForExit(5000);
                    bool ok = p.ExitCode == 0;
                    message = ok ? "DNS 缓存已刷新" : "刷新 DNS 失败";
                    return ok;
                }
            }
            catch (Exception ex)
            {
                message = "刷新 DNS 出错：" + ex.Message;
                return false;
            }
        }

        public static List<AdapterItem> GetAdapters()
        {
            var list = new List<AdapterItem>();
            bool akActive = ProxyHelper.IsAkWintunActive();
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                int v4Idx = -1;
                int v6Idx = -1;
                string locV4 = null;
                string locV6Global = null;
                try
                {
                    var ipProps = nic.GetIPProperties();
                    try { v4Idx = ipProps.GetIPv4Properties().Index; } catch { }
                    try { v6Idx = ipProps.GetIPv6Properties().Index; } catch { }
                    foreach (UnicastIPAddressInformation ua in ipProps.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork && locV4 == null)
                            locV4 = ua.Address.ToString();
                        else if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6 && !ua.Address.IsIPv6LinkLocal && locV6Global == null)
                            locV6Global = ua.Address.ToString();
                    }
                }
                catch { }

                string friendly;
                AdapterKind kind = ClassifyAdapter(nic.Name, nic.Description, akActive, out friendly);

                list.Add(new AdapterItem
                {
                    Name = nic.Name,
                    DisplayLabel = friendly,
                    Guid = nic.Id,
                    Description = nic.Description,
                    Status = nic.OperationalStatus,
                    Kind = kind,
                    IPv4InterfaceIndex = v4Idx,
                    IPv6InterfaceIndex = v6Idx,
                    LocalIPv4 = locV4,
                    LocalIPv6Global = locV6Global
                });
            }

            // Inject active process-level accelerator channels (e.g. AK加速器 HttpProxy.exe :10727) directly into dropdown!
            try
            {
                List<AcceleratorChannel> accChannels = ProxyHelper.DiscoverAcceleratorChannels();
                foreach (AcceleratorChannel ch in accChannels)
                {
                    list.Add(new AdapterItem
                    {
                        Name = ch.AcceleratorName,
                        DisplayLabel = ch.Port > 0
                            ? string.Format("{0} · 端口 {1}", ch.AcceleratorName, ch.Port)
                            : ch.AcceleratorName,
                        Guid = "ACC_CHANNEL_" + ch.AcceleratorName + "_" + ch.Port,
                        Description = ch.WorkerProcess + (ch.Port > 0 ? " (HTTP Proxy :" + ch.Port + ")" : ""),
                        Status = OperationalStatus.Up,
                        Kind = AdapterKind.Accelerator,
                        IsVirtualProxyEntry = true,
                        LocalProxyPort = ch.Port
                    });
                }
            }
            catch { }

            // Sort priority: Connected Physical > Connected ProxyTun > Connected Accelerator > Disconnected
            list.Sort((a, b) =>
            {
                int aUp = a.Status == OperationalStatus.Up ? 0 : 1;
                int bUp = b.Status == OperationalStatus.Up ? 0 : 1;
                if (aUp != bUp) return aUp.CompareTo(bUp);

                int aKind = (int)a.Kind;
                int bKind = (int)b.Kind;
                if (aKind != bKind) return aKind.CompareTo(bKind);

                return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });

            return list;
        }

        public static BindingState QueryBindingState(string interfaceGuid)
        {
            var state = new BindingState
            {
                IPv4Address = "无",
                IPv6Address = "无"
            };

            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (string.Equals(nic.Id, interfaceGuid, StringComparison.OrdinalIgnoreCase))
                {
                    var ipProps = nic.GetIPProperties();
                    string linkLocalV6 = null;
                    foreach (UnicastIPAddressInformation ua in ipProps.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            state.IPv4Address = ua.Address.ToString();
                        }
                        else if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6)
                        {
                            if (ua.Address.IsIPv6LinkLocal)
                            {
                                if (linkLocalV6 == null) linkLocalV6 = ua.Address.ToString();
                            }
                            else
                            {
                                state.IPv6Address = ua.Address.ToString();
                            }
                        }
                    }
                    if (state.IPv6Address == "无" && linkLocalV6 != null)
                    {
                        state.IPv6Address = linkLocalV6;
                    }
                    break;
                }
            }

            string cmd = string.Format(
                "$a = Get-NetAdapter | Where-Object {{ $_.InterfaceGuid -eq '{0}' }}; " +
                "if ($a) {{ $a | Get-NetAdapterBinding -ComponentID ms_tcpip,ms_tcpip6 | ForEach-Object {{ $_.ComponentID + '=' + $_.Enabled }} }}",
                interfaceGuid);

            int code;
            string err;
            string output = RunPowerShell(cmd, out code, out err);
            if (code != 0)
            {
                state.QuerySuccess = false;
                state.Error = string.IsNullOrWhiteSpace(err) ? "查询失败" : err.Trim();
                return state;
            }

            string[] lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                string trimmed = line.Trim();
                if (trimmed.StartsWith("ms_tcpip=", StringComparison.OrdinalIgnoreCase))
                {
                    state.IPv4Enabled = trimmed.EndsWith("True", StringComparison.OrdinalIgnoreCase);
                    state.QuerySuccess = true;
                }
                else if (trimmed.StartsWith("ms_tcpip6=", StringComparison.OrdinalIgnoreCase))
                {
                    state.IPv6Enabled = trimmed.EndsWith("True", StringComparison.OrdinalIgnoreCase);
                    state.QuerySuccess = true;
                }
            }

            return state;
        }

        public static bool SetProtocolMode(string interfaceGuid, bool enableIPv4, bool enableIPv6, out string error)
        {
            string v4Action = enableIPv4 ? "Enable-NetAdapterBinding" : "Disable-NetAdapterBinding";
            string v6Action = enableIPv6 ? "Enable-NetAdapterBinding" : "Disable-NetAdapterBinding";

            string cmd = string.Format(
                "$ErrorActionPreference='Stop'; " +
                "$a = Get-NetAdapter | Where-Object {{ $_.InterfaceGuid -eq '{0}' }}; " +
                "if (-not $a) {{ throw '未找到对应网卡' }}; " +
                "{1} -Name $a.Name -ComponentID ms_tcpip; " +
                "{2} -Name $a.Name -ComponentID ms_tcpip6",
                interfaceGuid, v4Action, v6Action);

            int code;
            string stderr;
            RunPowerShell(cmd, out code, out stderr);
            error = code == 0 ? null : (string.IsNullOrWhiteSpace(stderr) ? "切换失败" : stderr.Trim());
            return code == 0;
        }
    }
}
