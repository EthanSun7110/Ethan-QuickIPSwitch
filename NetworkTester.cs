using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace QuickIPSwitch
{
    internal sealed class LiveEgressInfo
    {
        public string ActiveProtocol; // "IPv6", "IPv4", "离线"
        public string ActiveIp;
        public string PublicIPv4;
        public string PublicIPv6;
        public string Location;
        public string Isp;
        public bool IsDirectBypass; // True when probed directly via physical NIC bypassing proxy TUN
    }

    internal sealed class SpeedTestResult
    {
        public bool Success;
        public int LatencyMs;
        public double DownloadMbps;
        public double DownloadMBps;
        public string TargetNode;
        public string Error;
    }

    internal enum PurityTier
    {
        Good,   // 优质
        Normal, // 普通
        Risk    // 风险
    }

    internal sealed class PurityResult
    {
        public bool Success;
        public PurityTier Tier;
        public string TierLabel; // 优质 / 普通 / 风险
        public int RiskScore;    // 0 (最干净) ~ 100 (高污染)
        public string TestedIp;
        public string Geo;
        public string Isp;
        public bool IsProxyFlagged;
        public bool IsHosting;
        public int BlacklistHits;
        public int BlacklistTotal;
        public string Summary;
        public string Error;
    }

    internal static class NetworkTester
    {
        private const int IP_UNICAST_IF = 31;
        private const int IPV6_UNICAST_IF = 31;

        private static readonly string[] DatacenterKeywords = new[]
        {
            "amazon", "aws", "google cloud", "google llc", "microsoft", "azure",
            "cloudflare", "digitalocean", "vultr", "linode", "akamai", "ovh",
            "hetzner", "oracle", "alibaba", "aliyun", "tencent", "choopa",
            "datacamp", "m247", "leaseweb", "contabo", "racknerd", "bandwagon",
            "host", "server", "cloud", "vps", "datacenter"
        };

        private static readonly string[] DnsblZones = new[]
        {
            "zen.spamhaus.org",
            "bl.spamcop.net",
            "b.barracudacentral.org"
        };

        static NetworkTester()
        {
            try
            {
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls12;
                ServicePointManager.DefaultConnectionLimit = 64;
                ServicePointManager.Expect100Continue = false;
                ServicePointManager.UseNagleAlgorithm = false;
            }
            catch { }
        }

        // --- Low-level Direct NIC Bypass (IP_UNICAST_IF) so physical Ethernet tests bypass FlClash TUN & Fake-IP ---

        private static bool CanBindAdapterV4(AdapterItem adapter)
        {
            return adapter != null && adapter.IPv4InterfaceIndex > 0 && !string.IsNullOrEmpty(adapter.LocalIPv4);
        }

        private static bool CanBindPhysicalV4(AdapterItem adapter)
        {
            return adapter != null && adapter.Kind == AdapterKind.Physical && adapter.IPv4InterfaceIndex > 0 && !string.IsNullOrEmpty(adapter.LocalIPv4);
        }

        private static bool CanBindPhysicalV6(AdapterItem adapter)
        {
            return adapter != null && adapter.Kind == AdapterKind.Physical && adapter.IPv6InterfaceIndex > 0 && !string.IsNullOrEmpty(adapter.LocalIPv6Global);
        }

        private static IPAddress ResolveDirectDns(string domain, AdapterItem adapter, bool queryAAAA, string dnsServer)
        {
            try
            {
                using (Socket udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    udp.ReceiveTimeout = 2500;
                    udp.SendTimeout = 2500;
                    byte[] idxBytes = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(adapter.IPv4InterfaceIndex));
                    udp.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IP_UNICAST_IF, idxBytes);
                    udp.Bind(new IPEndPoint(IPAddress.Parse(adapter.LocalIPv4), 0));

                    MemoryStream ms = new MemoryStream();
                    ms.Write(new byte[] { 0x12, 0x35, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, 0, 12);
                    foreach (string label in domain.Split('.'))
                    {
                        byte[] lb = Encoding.ASCII.GetBytes(label);
                        ms.WriteByte((byte)lb.Length);
                        ms.Write(lb, 0, lb.Length);
                    }
                    ushort qtype = queryAAAA ? (ushort)28 : (ushort)1;
                    ms.Write(new byte[] { 0x00, (byte)(qtype >> 8), (byte)(qtype & 0xFF), 0x00, 0x01 }, 0, 5);
                    byte[] query = ms.ToArray();

                    udp.SendTo(query, new IPEndPoint(IPAddress.Parse(dnsServer), 53));
                    byte[] buf = new byte[512];
                    EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                    int n = udp.ReceiveFrom(buf, ref ep);

                    int pos = query.Length;
                    while (pos < n - 10)
                    {
                        if ((buf[pos] & 0xC0) == 0xC0) pos += 2;
                        else
                        {
                            while (pos < n && buf[pos] != 0) pos += buf[pos] + 1;
                            pos++;
                        }
                        if (pos + 10 > n) break;
                        int type = (buf[pos] << 8) | buf[pos + 1];
                        int rdlen = (buf[pos + 8] << 8) | buf[pos + 9];
                        pos += 10;
                        if (pos + rdlen > n) break;
                        if (!queryAAAA && type == 1 && rdlen == 4)
                        {
                            byte[] ipb = new byte[4];
                            Array.Copy(buf, pos, ipb, 0, 4);
                            return new IPAddress(ipb);
                        }
                        if (queryAAAA && type == 28 && rdlen == 16)
                        {
                            byte[] ipb = new byte[16];
                            Array.Copy(buf, pos, ipb, 0, 16);
                            return new IPAddress(ipb);
                        }
                        pos += rdlen;
                    }
                }
            }
            catch { }
            return null;
        }

        private static string DirectHttpGetV4(AdapterItem adapter, string host, string path, bool useHttps, int timeoutMs, IPAddress presetIp)
        {
            IPAddress targetIp = presetIp ?? ResolveDirectDns(host, adapter, false, "223.5.5.5");
            if (targetIp == null) targetIp = ResolveDirectDns(host, adapter, false, "114.114.114.114");
            if (targetIp == null) throw new Exception("直连 DNS 解析失败: " + host);

            using (Socket sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                sock.ReceiveTimeout = timeoutMs;
                sock.SendTimeout = timeoutMs;
                byte[] idxBytes = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(adapter.IPv4InterfaceIndex));
                sock.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IP_UNICAST_IF, idxBytes);
                sock.Bind(new IPEndPoint(IPAddress.Parse(adapter.LocalIPv4), 0));

                IAsyncResult ar = sock.BeginConnect(targetIp, useHttps ? 443 : 80, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false) || !sock.Connected)
                    throw new TimeoutException("直连超时");
                sock.EndConnect(ar);

                Stream stream = new NetworkStream(sock, false);
                if (useHttps)
                {
                    SslStream ssl = new SslStream(stream, false);
                    ssl.AuthenticateAsClient(host);
                    stream = ssl;
                }

                string reqText = string.Format(
                    "GET {0} HTTP/1.1\r\nHost: {1}\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                    path, host);
                byte[] reqBytes = Encoding.ASCII.GetBytes(reqText);
                stream.Write(reqBytes, 0, reqBytes.Length);
                stream.Flush();

                MemoryStream respMs = new MemoryStream();
                byte[] buf = new byte[8192];
                int read;
                while ((read = stream.Read(buf, 0, buf.Length)) > 0)
                {
                    respMs.Write(buf, 0, read);
                }
                if (useHttps) stream.Dispose();

                string raw = Encoding.UTF8.GetString(respMs.ToArray());
                int split = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                return split >= 0 ? raw.Substring(split + 4).Trim() : raw.Trim();
            }
        }

        private static string DirectHttpGetV6(AdapterItem adapter, string host, string path, int timeoutMs)
        {
            IPAddress targetIp = ResolveDirectDns(host, adapter, true, "223.5.5.5");
            if (targetIp == null) throw new Exception("IPv6 DNS 解析失败");

            using (Socket sock = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp))
            {
                sock.ReceiveTimeout = timeoutMs;
                sock.SendTimeout = timeoutMs;
                // Note: IPV6_UNICAST_IF takes host byte order on Windows
                byte[] idxBytes = BitConverter.GetBytes(adapter.IPv6InterfaceIndex);
                sock.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)IPV6_UNICAST_IF, idxBytes);
                sock.Bind(new IPEndPoint(IPAddress.Parse(adapter.LocalIPv6Global), 0));

                IAsyncResult ar = sock.BeginConnect(targetIp, 80, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs, false) || !sock.Connected)
                    throw new TimeoutException("IPv6 直连超时");
                sock.EndConnect(ar);

                using (NetworkStream stream = new NetworkStream(sock, false))
                {
                    string reqText = string.Format(
                        "GET {0} HTTP/1.1\r\nHost: {1}\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n",
                        path, host);
                    byte[] reqBytes = Encoding.ASCII.GetBytes(reqText);
                    stream.Write(reqBytes, 0, reqBytes.Length);

                    MemoryStream respMs = new MemoryStream();
                    byte[] buf = new byte[4096];
                    int read;
                    while ((read = stream.Read(buf, 0, buf.Length)) > 0)
                        respMs.Write(buf, 0, read);

                    string raw = Encoding.UTF8.GetString(respMs.ToArray());
                    int split = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    return split >= 0 ? raw.Substring(split + 4).Trim() : raw.Trim();
                }
            }
        }

        private static string SystemHttpGet(string url, int timeoutMs, IWebProxy proxy)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET";
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) QuickIPSwitch/2.3";
            req.KeepAlive = false;
            if (proxy != null) req.Proxy = proxy;
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (Stream s = resp.GetResponseStream())
            using (StreamReader sr = new StreamReader(s, Encoding.UTF8))
            {
                return sr.ReadToEnd();
            }
        }

        private static string SystemHttpGet(string url, int timeoutMs)
        {
            return SystemHttpGet(url, timeoutMs, null);
        }

        private static string ExtractJsonString(string json, string key)
        {
            if (string.IsNullOrEmpty(json)) return "";
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\"([^\"]*)\"", RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Value : "";
        }

        private static bool ExtractJsonBool(string json, string key)
        {
            if (string.IsNullOrEmpty(json)) return false;
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*(true|false)", RegexOptions.IgnoreCase);
            return m.Success && string.Equals(m.Groups[1].Value, "true", StringComparison.OrdinalIgnoreCase);
        }

        // --- Public APIs: Per-Adapter Aware ---

        public static LiveEgressInfo ProbeLiveEgress(AdapterItem adapter, bool isProxied)
        {
            // 0. Process-level accelerator HTTP proxy (e.g. AK加速器 HttpProxy.exe :10727)
            if (adapter != null && adapter.IsVirtualProxyEntry && adapter.LocalProxyPort > 0)
            {
                return ProbeViaHttpProxy(new WebProxy("http://127.0.0.1:" + adapter.LocalProxyPort));
            }
            // 1. Physical adapter while proxied/accelerated -> bypass directly via IP_UNICAST_IF
            if (adapter != null && adapter.Kind == AdapterKind.Physical && isProxied && (CanBindPhysicalV4(adapter) || CanBindPhysicalV6(adapter)))
            {
                return ProbeDirectPhysicalEgress(adapter);
            }
            // 2. Accelerator virtual adapter -> try binding directly to the accelerator NIC first, fallback to system egress
            if (adapter != null && adapter.Kind == AdapterKind.Accelerator && CanBindAdapterV4(adapter))
            {
                LiveEgressInfo accInfo = ProbeDirectPhysicalEgress(adapter);
                accInfo.IsDirectBypass = false;
                if (accInfo.ActiveProtocol != "离线") return accInfo;
            }
            return ProbeSystemEgress(null);
        }

        private static LiveEgressInfo ProbeViaHttpProxy(IWebProxy proxy)
        {
            LiveEgressInfo info = new LiveEgressInfo
            {
                ActiveProtocol = "离线",
                ActiveIp = "未连接",
                PublicIPv4 = "无",
                PublicIPv6 = "无",
                Location = "",
                Isp = "",
                IsDirectBypass = false
            };

            // Try plain HTTP ip-api.com FIRST (fast and works on game accelerator HTTP proxies like AK HttpProxy.exe)
            try
            {
                string json = SystemHttpGet("http://ip-api.com/json/?fields=country,city,isp,org,query", 4000, proxy);
                string ip = ExtractJsonString(json, "query");
                if (!string.IsNullOrEmpty(ip))
                {
                    info.ActiveIp = ip;
                    info.ActiveProtocol = ip.Contains(":") ? "IPv6" : "IPv4";
                    if (ip.Contains(":")) info.PublicIPv6 = ip;
                    else info.PublicIPv4 = ip;
                    info.Location = (ExtractJsonString(json, "country") + " " + ExtractJsonString(json, "city")).Trim();
                    info.Isp = ExtractJsonString(json, "isp");
                    return info;
                }
            }
            catch { }

            return ProbeSystemEgress(proxy);
        }

        private static LiveEgressInfo ProbeDirectPhysicalEgress(AdapterItem adapter)
        {
            LiveEgressInfo info = new LiveEgressInfo
            {
                ActiveProtocol = "离线",
                ActiveIp = "未连接",
                PublicIPv4 = "无",
                PublicIPv6 = "无",
                Location = "",
                Isp = "",
                IsDirectBypass = true
            };

            if (CanBindPhysicalV4(adapter))
            {
                try
                {
                    string body = DirectHttpGetV4(adapter, "myip.ipip.net", "/", false, 3500, null);
                    // Format: 当前 IP：120.230.4.105  来自于：中国 广东 汕头  移动
                    Match mIp = Regex.Match(body, @"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})");
                    if (mIp.Success)
                    {
                        info.PublicIPv4 = mIp.Groups[1].Value;
                        info.ActiveIp = info.PublicIPv4;
                        info.ActiveProtocol = "IPv4";
                    }
                    Match mLoc = Regex.Match(body, @"来自于：(.+)");
                    if (mLoc.Success)
                    {
                        info.Location = Regex.Replace(mLoc.Groups[1].Value.Trim(), @"\s+", " ");
                    }
                }
                catch
                {
                    // Fallback to ip-api.com direct
                    try
                    {
                        string json = DirectHttpGetV4(adapter, "ip-api.com", "/json/?fields=country,city,isp,query", false, 3500, null);
                        string ip = ExtractJsonString(json, "query");
                        if (!string.IsNullOrEmpty(ip))
                        {
                            info.PublicIPv4 = ip;
                            info.ActiveIp = ip;
                            info.ActiveProtocol = "IPv4";
                            info.Location = (ExtractJsonString(json, "country") + " " + ExtractJsonString(json, "city")).Trim();
                            info.Isp = ExtractJsonString(json, "isp");
                        }
                    }
                    catch { }
                }
            }

            if (CanBindPhysicalV6(adapter))
            {
                try
                {
                    string body = DirectHttpGetV6(adapter, "6.ipw.cn", "/", 2500);
                    string v6 = body.Trim();
                    if (v6.Contains(":") && v6.Length <= 64)
                    {
                        info.PublicIPv6 = v6;
                        info.ActiveProtocol = "IPv6";
                        info.ActiveIp = v6;
                    }
                }
                catch
                {
                    // Physical NIC has a global IPv6 address even if 6.ipw.cn timed out
                    info.PublicIPv6 = adapter.LocalIPv6Global;
                }
            }

            return info;
        }

        private static LiveEgressInfo ProbeSystemEgress(IWebProxy proxy)
        {
            LiveEgressInfo info = new LiveEgressInfo
            {
                ActiveProtocol = "离线",
                ActiveIp = "未连接",
                PublicIPv4 = "无",
                PublicIPv6 = "无",
                Location = "",
                Isp = "",
                IsDirectBypass = false
            };

            try
            {
                string json = SystemHttpGet("https://api64.ipify.org?format=json", 3500, proxy);
                string ip = ExtractJsonString(json, "ip");
                if (!string.IsNullOrEmpty(ip))
                {
                    info.ActiveIp = ip;
                    if (ip.Contains(":"))
                    {
                        info.ActiveProtocol = "IPv6";
                        info.PublicIPv6 = ip;
                    }
                    else
                    {
                        info.ActiveProtocol = "IPv4";
                        info.PublicIPv4 = ip;
                    }
                }
            }
            catch
            {
                try
                {
                    string json = SystemHttpGet("https://ipwho.is/", 3500, proxy);
                    string ip = ExtractJsonString(json, "ip");
                    if (!string.IsNullOrEmpty(ip))
                    {
                        info.ActiveIp = ip;
                        info.ActiveProtocol = ip.Contains(":") ? "IPv6" : "IPv4";
                        if (ip.Contains(":")) info.PublicIPv6 = ip;
                        else info.PublicIPv4 = ip;
                    }
                }
                catch { }
            }

            if (info.PublicIPv4 == "无")
            {
                try
                {
                    string json = SystemHttpGet("https://api.ipify.org?format=json", 3000, proxy);
                    string v4 = ExtractJsonString(json, "ip");
                    if (!string.IsNullOrEmpty(v4) && !v4.Contains(":"))
                    {
                        info.PublicIPv4 = v4;
                        if (info.ActiveProtocol == "离线")
                        {
                            info.ActiveProtocol = "IPv4";
                            info.ActiveIp = v4;
                        }
                    }
                }
                catch { }
            }

            if (info.ActiveProtocol != "离线")
            {
                try
                {
                    string geoJson = SystemHttpGet("https://api.ip.sb/geoip", 3000, proxy);
                    string country = ExtractJsonString(geoJson, "country");
                    string city = ExtractJsonString(geoJson, "city");
                    string org = ExtractJsonString(geoJson, "isp");
                    if (string.IsNullOrEmpty(org)) org = ExtractJsonString(geoJson, "organization");
                    info.Location = (country + " " + city).Trim();
                    info.Isp = org;
                }
                catch { }
            }

            return info;
        }

        public static SpeedTestResult RunSpeedTest(AdapterItem adapter, bool isProxied, Action<string> onProgress)
        {
            if (adapter != null && adapter.IsVirtualProxyEntry && adapter.LocalProxyPort > 0)
            {
                IWebProxy accProxy = new WebProxy("http://127.0.0.1:" + adapter.LocalProxyPort);
                SpeedTestResult pRes = RunSystemSpeedTest(onProgress, accProxy);
                if (pRes.Success)
                {
                    pRes.TargetNode = adapter.Name;
                    return pRes;
                }
                // Game accelerator HTTP relays (e.g. AK加速器) often block bulk file downloads (403/405).
                // Measure real HTTP RTT latency across 4 probes through the accelerator node instead!
                return RunAcceleratorLatencyFallback(adapter.Name, accProxy, onProgress);
            }
            if (adapter != null && adapter.Kind == AdapterKind.Physical && isProxied && CanBindPhysicalV4(adapter))
            {
                return RunDirectPhysicalSpeedTest(adapter, onProgress);
            }
            if (adapter != null && adapter.Kind == AdapterKind.Accelerator && CanBindAdapterV4(adapter))
            {
                SpeedTestResult accRes = RunDirectPhysicalSpeedTest(adapter, onProgress);
                if (accRes.Success)
                {
                    accRes.TargetNode = adapter.Name + "加速";
                    return accRes;
                }
            }
            SpeedTestResult sysRes = RunSystemSpeedTest(onProgress, null);
            if (adapter != null && (adapter.IsProxyTun || adapter.IsAccelerator))
                sysRes.TargetNode = adapter.Name;
            return sysRes;
        }

        private static SpeedTestResult RunAcceleratorLatencyFallback(string name, IWebProxy proxy, Action<string> onProgress)
        {
            SpeedTestResult res = new SpeedTestResult { TargetNode = name + "·延迟" };
            try
            {
                if (onProgress != null) onProgress("该加速器限制大文件下载，正在测试节点延迟...");
                int sum = 0, ok = 0;
                for (int i = 0; i < 4; i++)
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    try
                    {
                        SystemHttpGet("http://ip-api.com/json/?fields=query", 3500, proxy);
                        sw.Stop();
                        sum += (int)sw.ElapsedMilliseconds;
                        ok++;
                    }
                    catch { }
                }
                if (ok > 0)
                {
                    res.LatencyMs = sum / ok;
                    res.DownloadMbps = -1; // Marker: latency-only mode
                    res.Success = true;
                }
                else
                {
                    res.Success = false;
                    res.Error = "加速器节点响应超时";
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Error = ex.Message;
            }
            return res;
        }

        private static SpeedTestResult RunDirectPhysicalSpeedTest(AdapterItem adapter, Action<string> onProgress)
        {
            SpeedTestResult res = new SpeedTestResult { TargetNode = adapter.Name + "直连" };
            try
            {
                if (onProgress != null) onProgress("正在通过 [" + adapter.Name + "] 直连解析测速节点...");
                string host = "mirrors.aliyun.com";
                string path = "/ubuntu/ls-lR.gz";
                IPAddress targetIp = ResolveDirectDns(host, adapter, false, "223.5.5.5");
                if (targetIp == null)
                {
                    host = "speed.cloudflare.com";
                    path = "/__down?bytes=50000000";
                    targetIp = ResolveDirectDns(host, adapter, false, "223.5.5.5");
                }
                if (targetIp == null) throw new Exception("直连 DNS 解析失败");

                if (onProgress != null) onProgress("正在测试 [" + adapter.Name + "] 直连延迟...");
                byte[] idxBytes = BitConverter.GetBytes(IPAddress.HostToNetworkOrder(adapter.IPv4InterfaceIndex));
                IPAddress localBindIp = IPAddress.Parse(adapter.LocalIPv4);

                // Measure TCP RTT (average of 2 probes)
                int rttSum = 0, rttOk = 0;
                for (int i = 0; i < 2; i++)
                {
                    Stopwatch rttSw = Stopwatch.StartNew();
                    using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                    {
                        s.ReceiveTimeout = 4000;
                        s.SendTimeout = 4000;
                        s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IP_UNICAST_IF, idxBytes);
                        s.Bind(new IPEndPoint(localBindIp, 0));
                        IAsyncResult ar = s.BeginConnect(targetIp, 80, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(4000, false) && s.Connected)
                        {
                            s.EndConnect(ar);
                            rttSw.Stop();
                            rttSum += (int)rttSw.ElapsedMilliseconds;
                            rttOk++;
                        }
                    }
                }
                if (rttOk == 0) throw new TimeoutException("直连测速节点超时");
                res.LatencyMs = rttSum / rttOk;

                if (onProgress != null) onProgress(string.Format("直连延迟 {0} ms，8 线程满速测速中...", res.LatencyMs));

                // 8-thread parallel download: 0.8s TCP slow-start warmup + 4.0s steady measurement
                const int threadCount = 8;
                const int warmupMs = 800;
                const int totalMs = 4800;
                long measuredBytes = 0;
                int stopFlag = 0;
                Stopwatch masterSw = Stopwatch.StartNew();

                byte[] reqBytes = Encoding.ASCII.GetBytes(string.Format(
                    "GET {0} HTTP/1.1\r\nHost: {1}\r\nUser-Agent: QuickIPSwitch/2.2\r\nConnection: close\r\n\r\n",
                    path, host));

                System.Threading.Thread[] workers = new System.Threading.Thread[threadCount];
                for (int t = 0; t < threadCount; t++)
                {
                    workers[t] = new System.Threading.Thread(() =>
                    {
                        byte[] buf = new byte[131072];
                        while (System.Threading.Thread.VolatileRead(ref stopFlag) == 0 && masterSw.ElapsedMilliseconds < totalMs)
                        {
                            try
                            {
                                using (Socket sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                                {
                                    sock.ReceiveBufferSize = 512 * 1024;
                                    sock.ReceiveTimeout = 4000;
                                    sock.SendTimeout = 4000;
                                    sock.NoDelay = true;
                                    sock.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IP_UNICAST_IF, idxBytes);
                                    sock.Bind(new IPEndPoint(localBindIp, 0));
                                    IAsyncResult ar = sock.BeginConnect(targetIp, 80, null, null);
                                    if (!ar.AsyncWaitHandle.WaitOne(3500, false) || !sock.Connected) break;
                                    sock.EndConnect(ar);
                                    sock.Send(reqBytes);

                                    int read;
                                    while (System.Threading.Thread.VolatileRead(ref stopFlag) == 0 &&
                                           masterSw.ElapsedMilliseconds < totalMs &&
                                           (read = sock.Receive(buf)) > 0)
                                    {
                                        if (masterSw.ElapsedMilliseconds >= warmupMs)
                                            System.Threading.Interlocked.Add(ref measuredBytes, read);
                                    }
                                }
                            }
                            catch { break; }
                        }
                    });
                    workers[t].IsBackground = true;
                    workers[t].Start();
                }

                // Live progress updates while measuring
                while (masterSw.ElapsedMilliseconds < totalMs)
                {
                    System.Threading.Thread.Sleep(350);
                    long elapsedMeasure = masterSw.ElapsedMilliseconds - warmupMs;
                    if (elapsedMeasure > 300 && onProgress != null)
                    {
                        long curBytes = System.Threading.Interlocked.Read(ref measuredBytes);
                        double curMbps = (curBytes * 8.0 / 1000000.0) / (elapsedMeasure / 1000.0);
                        onProgress(string.Format("直连延迟 {0} ms · 测速中: {1:F1} Mbps...", res.LatencyMs, curMbps));
                    }
                }
                System.Threading.Interlocked.Exchange(ref stopFlag, 1);
                foreach (var w in workers) { try { w.Join(600); } catch { } }

                double measureSec = Math.Max(0.2, (totalMs - warmupMs) / 1000.0);
                long finalBytes = System.Threading.Interlocked.Read(ref measuredBytes);
                res.DownloadMBps = (finalBytes / (1024.0 * 1024.0)) / measureSec;
                res.DownloadMbps = (finalBytes * 8.0 / 1000000.0) / measureSec;
                res.Success = finalBytes > 0;
                if (!res.Success) res.Error = "未收到测速数据";
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Error = ex.Message;
            }
            return res;
        }

        private static SpeedTestResult RunSystemSpeedTest(Action<string> onProgress, IWebProxy proxy)
        {
            SpeedTestResult res = new SpeedTestResult { TargetNode = "代理/默认通道" };
            try
            {
                if (onProgress != null) onProgress("正在测试延迟...");
                int rttTotal = 0;
                int rttCount = 0;
                for (int i = 0; i < 2; i++)
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    HttpWebRequest pingReq = (HttpWebRequest)WebRequest.Create("https://speed.cloudflare.com/__down?bytes=1024");
                    pingReq.Timeout = 5000;
                    pingReq.ReadWriteTimeout = 5000;
                    pingReq.KeepAlive = false;
                    if (proxy != null) pingReq.Proxy = proxy;
                    using (HttpWebResponse resp = (HttpWebResponse)pingReq.GetResponse())
                    using (Stream st = resp.GetResponseStream())
                    {
                        byte[] buf = new byte[2048];
                        while (st.Read(buf, 0, buf.Length) > 0) { }
                    }
                    sw.Stop();
                    rttTotal += (int)sw.ElapsedMilliseconds;
                    rttCount++;
                }
                res.LatencyMs = rttCount > 0 ? (rttTotal / rttCount) : 0;

                if (onProgress != null) onProgress(string.Format("延迟 {0} ms，8 线程满速测速中...", res.LatencyMs));

                // 8-thread parallel Cloudflare download: 0.8s warmup + 4.0s steady measurement
                const int threadCount = 8;
                const int warmupMs = 800;
                const int totalMs = 4800;
                long measuredBytes = 0;
                int stopFlag = 0;
                Stopwatch masterSw = Stopwatch.StartNew();

                System.Threading.Thread[] workers = new System.Threading.Thread[threadCount];
                for (int t = 0; t < threadCount; t++)
                {
                    workers[t] = new System.Threading.Thread(() =>
                    {
                        byte[] buf = new byte[131072];
                        while (System.Threading.Thread.VolatileRead(ref stopFlag) == 0 && masterSw.ElapsedMilliseconds < totalMs)
                        {
                            HttpWebRequest dlReq = null;
                            try
                            {
                                dlReq = (HttpWebRequest)WebRequest.Create("https://speed.cloudflare.com/__down?bytes=50000000");
                                dlReq.Timeout = 6000;
                                dlReq.ReadWriteTimeout = 6000;
                                dlReq.KeepAlive = false;
                                if (proxy != null) dlReq.Proxy = proxy;
                                using (HttpWebResponse resp = (HttpWebResponse)dlReq.GetResponse())
                                using (Stream st = resp.GetResponseStream())
                                {
                                    int read;
                                    while (System.Threading.Thread.VolatileRead(ref stopFlag) == 0 &&
                                           masterSw.ElapsedMilliseconds < totalMs &&
                                           (read = st.Read(buf, 0, buf.Length)) > 0)
                                    {
                                        if (masterSw.ElapsedMilliseconds >= warmupMs)
                                            System.Threading.Interlocked.Add(ref measuredBytes, read);
                                    }
                                }
                            }
                            catch { break; }
                        }
                    });
                    workers[t].IsBackground = true;
                    workers[t].Start();
                }

                while (masterSw.ElapsedMilliseconds < totalMs)
                {
                    System.Threading.Thread.Sleep(350);
                    long elapsedMeasure = masterSw.ElapsedMilliseconds - warmupMs;
                    if (elapsedMeasure > 300 && onProgress != null)
                    {
                        long curBytes = System.Threading.Interlocked.Read(ref measuredBytes);
                        double curMbps = (curBytes * 8.0 / 1000000.0) / (elapsedMeasure / 1000.0);
                        onProgress(string.Format("延迟 {0} ms · 测速中: {1:F1} Mbps...", res.LatencyMs, curMbps));
                    }
                }
                System.Threading.Interlocked.Exchange(ref stopFlag, 1);
                foreach (var w in workers) { try { w.Join(600); } catch { } }

                double measureSec = Math.Max(0.2, (totalMs - warmupMs) / 1000.0);
                long finalBytes = System.Threading.Interlocked.Read(ref measuredBytes);
                res.DownloadMBps = (finalBytes / (1024.0 * 1024.0)) / measureSec;
                res.DownloadMbps = (finalBytes * 8.0 / 1000000.0) / measureSec;
                res.Success = finalBytes > 0;
                if (!res.Success) res.Error = "未收到测速数据";
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Error = ex.Message;
            }
            return res;
        }

        public static PurityResult RunPurityTest(AdapterItem adapter, bool isProxied, string knownIPv4)
        {
            PurityResult res = new PurityResult { BlacklistTotal = DnsblZones.Length };
            try
            {
                bool virtualProxy = (adapter != null && adapter.IsVirtualProxyEntry && adapter.LocalProxyPort > 0);
                IWebProxy customProxy = virtualProxy ? new WebProxy("http://127.0.0.1:" + adapter.LocalProxyPort) : null;
                bool directPhysical = (!virtualProxy && adapter != null && adapter.Kind == AdapterKind.Physical && isProxied && CanBindPhysicalV4(adapter));
                bool directAccelerator = (!virtualProxy && adapter != null && adapter.Kind == AdapterKind.Accelerator && CanBindAdapterV4(adapter));

                string ipApiJson = "";
                string freeIpJson = "";

                if (directPhysical || directAccelerator)
                {
                    try
                    {
                        string queryPath = (!string.IsNullOrEmpty(knownIPv4) && knownIPv4 != "无")
                            ? ("/json/" + knownIPv4 + "?fields=status,country,regionName,city,isp,org,as,proxy,hosting,mobile,query")
                            : "/json/?fields=status,country,regionName,city,isp,org,as,proxy,hosting,mobile,query";
                        ipApiJson = DirectHttpGetV4(adapter, "ip-api.com", queryPath, false, 5000, null);
                    }
                    catch { }
                }

                if (string.IsNullOrEmpty(ipApiJson) && !directPhysical)
                {
                    try
                    {
                        ipApiJson = SystemHttpGet("http://ip-api.com/json/?fields=status,country,regionName,city,isp,org,as,proxy,hosting,mobile,query", 5000, customProxy);
                    }
                    catch { }
                    try
                    {
                        freeIpJson = SystemHttpGet("https://freeipapi.com/api/json", 5000, customProxy);
                    }
                    catch { }
                }

                if (string.IsNullOrEmpty(ipApiJson) && string.IsNullOrEmpty(freeIpJson))
                {
                    res.Success = false;
                    res.Error = "无法连接到纯净度检测接口";
                    return res;
                }

                string ip = ExtractJsonString(ipApiJson, "query");
                if (string.IsNullOrEmpty(ip)) ip = ExtractJsonString(freeIpJson, "ipAddress");
                if (string.IsNullOrEmpty(ip)) ip = knownIPv4 ?? "";
                res.TestedIp = ip;

                string country = ExtractJsonString(ipApiJson, "country");
                string city = ExtractJsonString(ipApiJson, "city");
                if (string.IsNullOrEmpty(country)) country = ExtractJsonString(freeIpJson, "countryName");
                if (string.IsNullOrEmpty(city)) city = ExtractJsonString(freeIpJson, "cityName");
                res.Geo = (country + " " + city).Trim();

                string isp = ExtractJsonString(ipApiJson, "isp");
                string org = ExtractJsonString(ipApiJson, "org");
                string asStr = ExtractJsonString(ipApiJson, "as");
                res.Isp = !string.IsNullOrEmpty(isp) ? isp : org;

                bool proxy1 = ExtractJsonBool(ipApiJson, "proxy");
                bool proxy2 = ExtractJsonBool(freeIpJson, "isProxy");
                bool hosting = ExtractJsonBool(ipApiJson, "hosting");
                bool mobile = ExtractJsonBool(ipApiJson, "mobile");

                string combinedOrg = (isp + " " + org + " " + asStr).ToLowerInvariant();
                bool dcKeyword = false;
                foreach (string kw in DatacenterKeywords)
                {
                    if (combinedOrg.Contains(kw)) { dcKeyword = true; break; }
                }

                res.IsProxyFlagged = proxy1 || proxy2;
                res.IsHosting = hosting || dcKeyword;

                string v4ToCheck = (!string.IsNullOrEmpty(ip) && !ip.Contains(":")) ? ip : knownIPv4;
                int hits = 0;
                if (!string.IsNullOrEmpty(v4ToCheck) && !v4ToCheck.Contains(":") && v4ToCheck != "无")
                {
                    string[] parts = v4ToCheck.Split('.');
                    if (parts.Length == 4)
                    {
                        string reversed = string.Format("{0}.{1}.{2}.{3}", parts[3], parts[2], parts[1], parts[0]);
                        foreach (string zone in DnsblZones)
                        {
                            try
                            {
                                IPAddress[] addrs = Dns.GetHostAddresses(reversed + "." + zone);
                                if (addrs != null && addrs.Length > 0)
                                {
                                    bool validHit = false;
                                    foreach (IPAddress a in addrs)
                                    {
                                        string s = a.ToString();
                                        if (s.StartsWith("127.0.0.") && s != "127.0.0.1") validHit = true;
                                    }
                                    if (validHit) hits++;
                                }
                            }
                            catch { }
                        }
                    }
                }
                res.BlacklistHits = hits;

                int score = 0;
                if (res.IsProxyFlagged) score += 45;
                if (res.IsHosting) score += 25;
                if (hits == 1) score += 25;
                else if (hits >= 2) score += 50;
                if (mobile && score > 10) score -= 10;
                if (score > 100) score = 100;
                res.RiskScore = score;

                if (score <= 20)
                {
                    res.Tier = PurityTier.Good;
                    res.TierLabel = "优质";
                }
                else if (score <= 50)
                {
                    res.Tier = PurityTier.Normal;
                    res.TierLabel = "普通";
                }
                else
                {
                    res.Tier = PurityTier.Risk;
                    res.TierLabel = "风险";
                }

                string scopeTag = directPhysical ? "[" + adapter.Name + "直连] "
                    : (adapter != null && (adapter.IsProxyTun || adapter.IsAccelerator) ? "[" + adapter.Name + "] " : "");
                res.Summary = string.Format(
                    "{0}代理标记:{1} · 机房IP:{2} · 黑名单:{3}/{4} · {5}",
                    scopeTag,
                    res.IsProxyFlagged ? "有" : "无",
                    res.IsHosting ? "是" : "否",
                    res.BlacklistHits,
                    res.BlacklistTotal,
                    string.IsNullOrEmpty(res.Geo) ? res.Isp : (res.Geo + (string.IsNullOrEmpty(res.Isp) ? "" : " (" + res.Isp + ")")));
                res.Success = true;
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Error = ex.Message;
            }
            return res;
        }
    }
}
