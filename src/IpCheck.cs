// IP 与归属地检测（同步探测代理出口 + 直连出口）以及本地 IP 历史库持久化。
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace DirectApp
{
    class IpInfo
    {
        public string Mode;     // "proxy" | "direct"
        public string Ip;
        public string Location; // 例如：台湾 · 台中市 / 中国 · 浙江 义乌
        public string Isp;
        public string Asn;
        public string IpType;   // "家宽 / 原生" | "机房 / 托管" | "代理节点" | "未知"
        public string TypeKind; // "home" | "dc" | "unknown"
        public string CheckedAt;
        public string Error;
    }

    class IpRecord
    {
        public string Mode { get; set; }      // "proxy" | "direct"
        public string ModeTag { get { return Mode == "proxy" ? "代理" : "直连"; } }
        public string Ip { get; set; }
        public string Location { get; set; }
        public string Isp { get; set; }
        public string Asn { get; set; }
        public string IpType { get; set; }
        public string TypeKind { get; set; }  // "home" | "dc" | "unknown"
        public string FirstTime { get; set; }
        public string LastTime { get; set; }
        public int Count { get; set; }

        public string Summary
        {
            get
            {
                string s = string.IsNullOrEmpty(Location) ? "未知地区" : Location;
                if (!string.IsNullOrEmpty(Isp)) s += "  ·  " + Isp;
                if (!string.IsNullOrEmpty(Asn)) s += " (" + Asn + ")";
                return s;
            }
        }

        public string TimeInfo
        {
            get
            {
                if (Count <= 1 || FirstTime == LastTime) return LastTime;
                return "最近 " + LastTime + "  ·  首次 " + ShortTime(FirstTime);
            }
        }

        public string CountText { get { return Count > 1 ? "共 " + Count + " 次" : "1 次"; } }

        static string ShortTime(string t)
        {
            if (string.IsNullOrEmpty(t) || t.Length < 16) return t;
            return t.Substring(5, 11); // MM-dd HH:mm
        }
    }

    static class IpService
    {
        static IpService()
        {
            try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)768 | SecurityProtocolType.Tls; }
            catch { }
        }

        // 探测代理出口（经本程序默认放行到 TUN）
        public static IpInfo CheckProxy(bool hasTun)
        {
            string now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            if (!hasTun) return new IpInfo { Mode = "proxy", CheckedAt = now, Error = "未检测到 TUN 代理" };
            try
            {
                // 优先用 claude.ai/cdn-cgi/trace 拿真实 Claude 出口 IP，失败回退到 ip-api 直接检测
                string ip = FetchTraceIp("https://claude.ai/cdn-cgi/trace") ?? FetchTraceIp("https://1.1.1.1/cdn-cgi/trace");
                string url = string.IsNullOrEmpty(ip)
                    ? "http://ip-api.com/json/?lang=zh-CN&fields=status,query,country,regionName,city,isp,org,as,hosting,proxy"
                    : "http://ip-api.com/json/" + ip + "?lang=zh-CN&fields=status,query,country,regionName,city,isp,org,as,hosting,proxy";
                string json = HttpGet(url, 6000);
                IpInfo info = ParseIpApi(json, "proxy", now, ip);
                if (info != null) return info;
                if (!string.IsNullOrEmpty(ip))
                    return new IpInfo { Mode = "proxy", Ip = ip, Location = "归属地查询超时", IpType = "未知", TypeKind = "unknown", CheckedAt = now };
                return new IpInfo { Mode = "proxy", CheckedAt = now, Error = "无法获取代理出口 IP" };
            }
            catch (Exception ex)
            {
                return new IpInfo { Mode = "proxy", CheckedAt = now, Error = "检测失败：" + ex.Message };
            }
        }

        // 探测直连出口（绑定物理网卡 IP_UNICAST_IF，绕过 TUN）
        public static IpInfo CheckDirect(Net phys)
        {
            string now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            if (phys == null || phys.PhysIdx == 0)
                return new IpInfo { Mode = "direct", CheckedAt = now, Error = "未找到可用物理网卡" };
            try
            {
                uint ipNum = Engine.ResolveViaPhys(phys, "ip-api.com");
                if (ipNum == 0) return new IpInfo { Mode = "direct", CheckedAt = now, Error = "物理网卡 DNS 解析失败" };
                string json = HttpGetDirect(phys.PhysIdx, new IPAddress(IPAddress.HostToNetworkOrder((int)ipNum)), "ip-api.com",
                    "/json/?lang=zh-CN&fields=status,query,country,regionName,city,isp,org,as,hosting,proxy", 6000);
                IpInfo info = ParseIpApi(json, "direct", now, null);
                if (info != null) return info;
                return new IpInfo { Mode = "direct", CheckedAt = now, Error = "直连出口响应异常" };
            }
            catch (Exception ex)
            {
                return new IpInfo { Mode = "direct", CheckedAt = now, Error = "检测失败：" + ex.Message };
            }
        }

        static string FetchTraceIp(string url)
        {
            try
            {
                string body = HttpGet(url, 4500);
                if (string.IsNullOrEmpty(body)) return null;
                Match m = Regex.Match(body, @"(?m)^ip=([0-9a-fA-F.:]+)\s*$");
                return m.Success ? m.Groups[1].Value.Trim() : null;
            }
            catch { return null; }
        }

        static string HttpGet(string url, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Proxy = null; // 绕过系统代理，直接走网络栈（TUN）
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.UserAgent = "ProxySelector/2.0";
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }

        static string HttpGetDirect(int physIdx, IPAddress remoteIp, string host, string path, int timeoutMs)
        {
            using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(physIdx)); // IP_UNICAST_IF
                s.ReceiveTimeout = timeoutMs;
                s.SendTimeout = timeoutMs;
                IAsyncResult ar = s.BeginConnect(new IPEndPoint(remoteIp, 80), null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) throw new TimeoutException("连接超时");
                s.EndConnect(ar);
                string req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: ProxySelector/2.0\r\nConnection: close\r\n\r\n";
                byte[] send = Encoding.ASCII.GetBytes(req);
                s.Send(send);
                using (MemoryStream ms = new MemoryStream())
                {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = s.Receive(buf)) > 0) ms.Write(buf, 0, n);
                    string raw = Encoding.UTF8.GetString(ms.ToArray());
                    int sep = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    return sep >= 0 ? raw.Substring(sep + 4).Trim() : raw.Trim();
                }
            }
        }

        static IpInfo ParseIpApi(string json, string mode, string now, string fallbackIp)
        {
            if (string.IsNullOrEmpty(json) || json.IndexOf("\"success\"", StringComparison.OrdinalIgnoreCase) < 0) return null;
            string ip = JsonStr(json, "query");
            if (string.IsNullOrEmpty(ip)) ip = fallbackIp;
            if (string.IsNullOrEmpty(ip)) return null;

            string country = JsonStr(json, "country");
            string region = JsonStr(json, "regionName");
            string city = JsonStr(json, "city");
            string isp = JsonStr(json, "isp");
            string org = JsonStr(json, "org");
            string asnRaw = JsonStr(json, "as");
            bool hosting = JsonBool(json, "hosting");
            bool proxy = JsonBool(json, "proxy");

            List<string> locParts = new List<string>();
            if (!string.IsNullOrEmpty(country)) locParts.Add(country);
            if (!string.IsNullOrEmpty(region) && !string.Equals(region, country, StringComparison.OrdinalIgnoreCase)) locParts.Add(region);
            if (!string.IsNullOrEmpty(city) && !string.Equals(city, region, StringComparison.OrdinalIgnoreCase) && !string.Equals(city, country, StringComparison.OrdinalIgnoreCase)) locParts.Add(city);
            string loc = locParts.Count > 0 ? string.Join(" · ", locParts.ToArray()) : "未知地区";

            string asn = "";
            if (!string.IsNullOrEmpty(asnRaw))
            {
                int sp = asnRaw.IndexOf(' ');
                asn = sp > 0 ? asnRaw.Substring(0, sp) : asnRaw;
            }
            if (string.IsNullOrEmpty(isp)) isp = org;

            string ipType = hosting ? "机房 / 托管" : proxy ? "代理节点" : "家宽 / 原生";
            string typeKind = (hosting || proxy) ? "dc" : "home";

            return new IpInfo
            {
                Mode = mode,
                Ip = ip,
                Location = loc,
                Isp = isp ?? "",
                Asn = asn,
                IpType = ipType,
                TypeKind = typeKind,
                CheckedAt = now
            };
        }

        static string JsonStr(string json, string key)
        {
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
            if (!m.Success) return "";
            string v = m.Groups[1].Value;
            v = Regex.Replace(v, @"\\u([0-9a-fA-F]{4})", delegate(Match u)
            {
                return ((char)Convert.ToInt32(u.Groups[1].Value, 16)).ToString();
            });
            return v.Replace("\\\"", "\"").Replace("\\\\", "\\").Replace("\\/", "/");
        }

        static bool JsonBool(string json, string key)
        {
            Match m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*(true|false)", RegexOptions.IgnoreCase);
            return m.Success && string.Equals(m.Groups[1].Value, "true", StringComparison.OrdinalIgnoreCase);
        }
    }

    static class IpStore
    {
        static string FilePath { get { return Path.Combine(Program.Dir, "ip_history.tsv"); } }

        static string Clean(string s) { return (s ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ').Trim(); }

        public static List<IpRecord> Load()
        {
            List<IpRecord> list = new List<IpRecord>();
            if (!File.Exists(FilePath)) return list;
            try
            {
                foreach (string line in File.ReadAllLines(FilePath, Encoding.UTF8))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    string[] p = line.Split('\t');
                    if (p.Length < 9) continue;
                    int cnt;
                    if (!int.TryParse(p[8], out cnt) || cnt < 1) cnt = 1;
                    list.Add(new IpRecord
                    {
                        Mode = p[0],
                        Ip = p[1],
                        Location = p[2],
                        Isp = p[3],
                        Asn = p[4],
                        IpType = p[5],
                        TypeKind = p[6],
                        FirstTime = p[7],
                        LastTime = p.Length > 9 ? p[9] : p[7],
                        Count = cnt
                    });
                }
            }
            catch { }
            return list;
        }

        public static void Save(IEnumerable<IpRecord> list)
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                foreach (IpRecord r in list)
                {
                    sb.Append(Clean(r.Mode)).Append('\t')
                      .Append(Clean(r.Ip)).Append('\t')
                      .Append(Clean(r.Location)).Append('\t')
                      .Append(Clean(r.Isp)).Append('\t')
                      .Append(Clean(r.Asn)).Append('\t')
                      .Append(Clean(r.IpType)).Append('\t')
                      .Append(Clean(r.TypeKind)).Append('\t')
                      .Append(Clean(r.FirstTime)).Append('\t')
                      .Append(r.Count).Append('\t')
                      .AppendLine(Clean(r.LastTime));
                }
                File.WriteAllText(FilePath, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        public static void ExportCsv(string path, IEnumerable<IpRecord> list)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("类型,IP地址,归属地,运营商,ASN,性质,首次连接时间,最近连接时间,记录次数");
            foreach (IpRecord r in list)
            {
                sb.Append(Csv(r.ModeTag)).Append(',')
                  .Append(Csv(r.Ip)).Append(',')
                  .Append(Csv(r.Location)).Append(',')
                  .Append(Csv(r.Isp)).Append(',')
                  .Append(Csv(r.Asn)).Append(',')
                  .Append(Csv(r.IpType)).Append(',')
                  .Append(Csv(r.FirstTime)).Append(',')
                  .Append(Csv(r.LastTime)).Append(',')
                  .AppendLine(r.Count.ToString());
            }
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true)); // UTF-8 BOM 方便 Excel 直接打开
        }

        static string Csv(string s)
        {
            s = s ?? "";
            if (s.IndexOfAny(new char[] { ',', '"', '\r', '\n' }) >= 0) return "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }
    }
}
