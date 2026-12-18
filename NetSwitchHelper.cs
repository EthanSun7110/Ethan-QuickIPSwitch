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
        public string Guid;
        public string Description;
        public OperationalStatus Status;
        public AdapterKind Kind;
        public bool IsProxyTun { get { return Kind == AdapterKind.ProxyTun; } }
        public bool IsAccelerator { get { return Kind == AdapterKind.Accelerator; } }
        public int IPv4InterfaceIndex;
        public int IPv6InterfaceIndex;
        public string LocalIPv4;
        public string LocalIPv6Global;

        public override string ToString()
        {
            string kindTag = Kind == AdapterKind.ProxyTun ? "[代理TUN]"
                : (Kind == AdapterKind.Accelerator ? "[加速器]" : "[物理]");
            string tag = Status == OperationalStatus.Up ? "已连接" : "未连接";
            return string.Format("{0} {1} ({2})", kindTag, Name, tag);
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
            "zerotier", "meta"
        };

        private static readonly string[] AcceleratorAdapterKeywords = new[]
        {
            "netease", "uu_tap", "uu-tun", "uu_tun", "uu加速器", "uu network",
            "leigod", "雷神", "nn_tun", "nn_tap",
            "vk_tun", "vk_tap", "vk加速器", "vkgame", "vkacc",
            "ak_tun", "ak_tap", "ak加速器", "akgame", "akacc",
            "qiyou", "qeeyou", "奇游",
            "xunyou", "迅游",
            "heybox", "小黑盒",
            "guguai", "古怪",
            "baomiao", "暴喵",
            "biubiu", "bohe", "薄荷", "xianniu", "鲜牛", "golink", "qimiao", "奇妙", "paopao", "泡泡"
        };

        public static AdapterKind ClassifyAdapter(string name, string description)
        {
            string combined = ((name ?? "") + " " + (description ?? "")).ToLowerInvariant();
            string lowerName = (name ?? "").ToLowerInvariant().Trim();

            foreach (string kw in AcceleratorAdapterKeywords)
            {
                if (combined.Contains(kw)) return AdapterKind.Accelerator;
            }
            if (lowerName == "uu" || lowerName == "vk" || lowerName == "ak")
                return AdapterKind.Accelerator;

            foreach (string kw in ProxyTunKeywords)
            {
                if (combined.Contains(kw)) return AdapterKind.ProxyTun;
            }
            if (combined.Contains("wintun") || combined.Contains("tap-windows") || combined.Contains("tun"))
            {
                // Generic virtual TUN/TAP defaults to ProxyTun unless named after an accelerator
                return AdapterKind.ProxyTun;
            }
            return AdapterKind.Physical;
        }

        public static bool IsProxyTunAdapter(string name, string description)
        {
            return ClassifyAdapter(name, description) == AdapterKind.ProxyTun;
        }

        public static bool IsAcceleratorAdapter(string name, string description)
        {
            return ClassifyAdapter(name, description) == AdapterKind.Accelerator;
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

                list.Add(new AdapterItem
                {
                    Name = nic.Name,
                    Guid = nic.Id,
                    Description = nic.Description,
                    Status = nic.OperationalStatus,
                    Kind = ClassifyAdapter(nic.Name, nic.Description),
                    IPv4InterfaceIndex = v4Idx,
                    IPv6InterfaceIndex = v6Idx,
                    LocalIPv4 = locV4,
                    LocalIPv6Global = locV6Global
                });
            }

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
