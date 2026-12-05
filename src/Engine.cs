// 分流核心：仅选中软件走代理（TUN 网卡），其余软件默认改道到物理网卡直连。
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace DirectApp
{
    static class Native
    {
        [DllImport("WinDivert.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);
        [DllImport("WinDivert.dll", SetLastError = true)]
        public static extern bool WinDivertRecv(IntPtr h, byte[] pkt, uint len, out uint recvLen, byte[] addr);
        [DllImport("WinDivert.dll", SetLastError = true)]
        public static extern bool WinDivertSend(IntPtr h, byte[] pkt, uint len, out uint sendLen, byte[] addr);
        [DllImport("WinDivert.dll")]
        public static extern bool WinDivertHelperCalcChecksums(byte[] pkt, uint len, byte[] addr, ulong flags);
        [DllImport("WinDivert.dll")]
        public static extern bool WinDivertShutdown(IntPtr h, int how);
        [DllImport("WinDivert.dll")]
        public static extern bool WinDivertClose(IntPtr h);
        [DllImport("WinDivert.dll")]
        public static extern bool WinDivertSetParam(IntPtr h, int param, ulong value);
        [DllImport("iphlpapi.dll")]
        public static extern uint GetExtendedTcpTable(IntPtr buf, ref int size, bool order, int af, int cls, int reserved);
        [DllImport("iphlpapi.dll")]
        public static extern uint GetExtendedUdpTable(IntPtr buf, ref int size, bool order, int af, int cls, int reserved);
        [StructLayout(LayoutKind.Sequential)]
        public struct MibTcpRow
        {
            public uint State;
            public uint LocalAddr;
            public uint LocalPort;
            public uint RemoteAddr;
            public uint RemotePort;
        }
        [DllImport("iphlpapi.dll")]
        public static extern uint SetTcpEntry(ref MibTcpRow row);
        [DllImport("iphlpapi.dll")]
        public static extern int GetBestInterface(uint dest, out int idx);
        [StructLayout(LayoutKind.Sequential)]
        public struct ProcessBasicInfo
        {
            public IntPtr ExitStatus;
            public IntPtr PebBaseAddress;
            public IntPtr AffinityMask;
            public IntPtr BasePriority;
            public IntPtr UniqueProcessId;
            public IntPtr InheritedFromUniqueProcessId;
        }
        [DllImport("ntdll.dll")]
        public static extern int NtQueryInformationProcess(IntPtr h, int cls, out ProcessBasicInfo pbi, int len, out int retLen);
        [DllImport("kernel32.dll")]
        public static extern bool GetProcessTimes(IntPtr h, out long create, out long exit, out long kernel, out long user);
        [DllImport("kernel32.dll")]
        public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder sb, ref int size);
        [DllImport("dnsapi.dll")]
        public static extern bool DnsFlushResolverCache();
    }

    class Rule
    {
        public string Path;      // exe 全路径
        public bool WholeFolder; // 软件目录（含子文件夹）里的程序一起走代理
        public string Root;      // 软件目录
        string path, root, extra; // 比较用，去掉了商店应用的版本号

        static readonly System.Text.RegularExpressions.Regex Store = new System.Text.RegularExpressions.Regex(
            @"\\WindowsApps\\([^_\\]+)_[^\\]*__([^_\\]+)(?=\\|$)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

        // 商店应用路径带版本号，更新后会变，比较时忽略
        static string Norm(string p)
        {
            return p.IndexOf("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase) < 0 ? p : Store.Replace(p, @"\WindowsApps\$1__$2");
        }

        public bool Match(string exe)
        {
            if (path == null)
            {
                if (WholeFolder && !string.IsNullOrEmpty(Root)) root = Norm(Root).TrimEnd('\\') + "\\";
                // 微信的小程序和内置浏览器装在另一个目录
                if (root != null && root.EndsWith("\\Tencent\\Weixin\\", StringComparison.OrdinalIgnoreCase))
                    extra = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData) + "\\Tencent\\xwechat\\";
                path = Norm(Path);
            }
            exe = Norm(exe);
            if (string.Equals(exe, path, StringComparison.OrdinalIgnoreCase)) return true;
            if (extra != null && exe.StartsWith(extra, StringComparison.OrdinalIgnoreCase)) return true;
            return root != null && root.Length > 3 && exe.StartsWith(root, StringComparison.OrdinalIgnoreCase);
        }
    }

    static class Procs
    {
        public class ProcInfo { public int Pid, ParentPid, Tick; public long CreateTime; public string Path; }
        static readonly Dictionary<int, ProcInfo> cache = new Dictionary<int, ProcInfo>();
        static readonly HashSet<string> StopRoots = new HashSet<string>(new string[] {
            "explorer.exe", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe",
            "csrss.exe", "lsass.exe", "smss.exe", "runtimebroker.exe", "sihost.exe", "taskhostw.exe"
        }, StringComparer.OrdinalIgnoreCase);

        public static ProcInfo InfoOf(int pid)
        {
            if (pid <= 4) return null;
            lock (cache)
            {
                ProcInfo it;
                int now = Environment.TickCount;
                if (cache.TryGetValue(pid, out it) && unchecked(now - it.Tick) < 2000) return it;
                string path = null;
                int ppid = 0;
                long ctime = 0;
                IntPtr h = Native.OpenProcess(0x1000, false, pid);
                if (h != IntPtr.Zero)
                {
                    StringBuilder sb = new StringBuilder(1024);
                    int n = sb.Capacity;
                    if (Native.QueryFullProcessImageNameW(h, 0, sb, ref n)) path = sb.ToString(0, n);
                    Native.ProcessBasicInfo pbi;
                    int retLen;
                    if (Native.NtQueryInformationProcess(h, 0, out pbi, Marshal.SizeOf(typeof(Native.ProcessBasicInfo)), out retLen) == 0)
                        ppid = pbi.InheritedFromUniqueProcessId.ToInt32();
                    long ex, ke, us;
                    Native.GetProcessTimes(h, out ctime, out ex, out ke, out us);
                    Native.CloseHandle(h);
                }
                if (cache.Count > 2000) cache.Clear();
                it = new ProcInfo { Pid = pid, ParentPid = ppid, CreateTime = ctime, Path = path, Tick = now };
                cache[pid] = it;
                return it;
            }
        }

        public static string PathOf(int pid)
        {
            ProcInfo it = InfoOf(pid);
            return it == null ? null : it.Path;
        }

        // 沿进程树向上追溯（最多 8 层）：只要自身或祖先命中代理规则即继承代理，遇到 explorer/svchost 自动止步
        public static bool MatchTree(int pid, List<Rule> rules, out string matchedPath)
        {
            matchedPath = null;
            if (pid <= 4 || rules == null || rules.Count == 0) return false;
            ProcInfo cur = InfoOf(pid);
            for (int depth = 0; depth < 8 && cur != null && !string.IsNullOrEmpty(cur.Path); depth++)
            {
                if (depth > 0 && StopRoots.Contains(Path.GetFileName(cur.Path))) return false;
                foreach (Rule r in rules)
                    if (r.Match(cur.Path)) { matchedPath = cur.Path; return true; }
                int ppid = cur.ParentPid;
                if (ppid <= 4 || ppid == cur.Pid) break;
                ProcInfo parent = InfoOf(ppid);
                if (parent == null || string.IsNullOrEmpty(parent.Path)) break;
                // 防止 PID 复用误判：父进程创建时间不能晚于子进程
                if (cur.CreateTime != 0 && parent.CreateTime != 0 && parent.CreateTime > cur.CreateTime) break;
                cur = parent;
            }
            return false;
        }

        static int Swap(int p) { return ((p & 0xFF) << 8) | ((p >> 8) & 0xFF); }

        public delegate void Row(uint localIp, int localPort, int pid);
        public delegate void TcpFullRow(int state, uint localIp, int localPort, uint remoteIp, int remotePort, int pid);

        public static void WalkTcpFull(TcpFullRow cb)
        {
            int size = 1 << 16;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint r = Native.GetExtendedTcpTable(buf, ref size, false, 2, 5, 0);
                    if (r == 122) { size += 8192; continue; }
                    if (r != 0) return;
                    int n = Marshal.ReadInt32(buf);
                    int off = 4;
                    for (int i = 0; i < n; i++, off += 24)
                    {
                        int st = Marshal.ReadInt32(buf, off);
                        uint lip = (uint)IPAddress.NetworkToHostOrder(Marshal.ReadInt32(buf, off + 4));
                        int lport = Swap(Marshal.ReadInt32(buf, off + 8));
                        uint rip = (uint)IPAddress.NetworkToHostOrder(Marshal.ReadInt32(buf, off + 12));
                        int rport = Swap(Marshal.ReadInt32(buf, off + 16));
                        int pid = Marshal.ReadInt32(buf, off + 20);
                        cb(st, lip, lport, rip, rport, pid);
                    }
                    return;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
        }

        public static void Walk(bool tcp, Row cb)
        {
            int size = 1 << 16;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint r = tcp ? Native.GetExtendedTcpTable(buf, ref size, false, 2, 5, 0)
                                 : Native.GetExtendedUdpTable(buf, ref size, false, 2, 1, 0);
                    if (r == 122) { size += 8192; continue; }
                    if (r != 0) return;
                    int n = Marshal.ReadInt32(buf);
                    int row = tcp ? 24 : 12, off = 4;
                    for (int i = 0; i < n; i++, off += row)
                    {
                        uint ip = (uint)IPAddress.NetworkToHostOrder(Marshal.ReadInt32(buf, off + (tcp ? 4 : 0)));
                        int port = Swap(Marshal.ReadInt32(buf, off + (tcp ? 8 : 4)));
                        int pid = Marshal.ReadInt32(buf, off + (tcp ? 20 : 8));
                        cb(ip, port, pid);
                    }
                    return;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
        }

        public static int Owner(bool tcp, uint localIp, int port)
        {
            int exact = 0, any = 0;
            Walk(tcp, delegate(uint ip, int p, int pid)
            {
                if (p != port || pid == 0) return;
                if (ip == localIp) exact = pid; else if (ip == 0) any = pid;
            });
            return exact != 0 ? exact : any;
        }

        // IPv6 套接字归属查询（AF_INET6 = 23）
        public static int Owner6(bool tcp, byte[] localAddr16, int port)
        {
            int size = 1 << 16, exact = 0, any = 0;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint r = tcp ? Native.GetExtendedTcpTable(buf, ref size, false, 23, 5, 0)
                                 : Native.GetExtendedUdpTable(buf, ref size, false, 23, 1, 0);
                    if (r == 122) { size += 8192; continue; }
                    if (r != 0) return 0;
                    int n = Marshal.ReadInt32(buf);
                    int row = tcp ? 56 : 28, off = 4;
                    int portOff = 20, pidOff = tcp ? 52 : 24;
                    for (int i = 0; i < n; i++, off += row)
                    {
                        int p = Swap(Marshal.ReadInt32(buf, off + portOff));
                        if (p != port) continue;
                        int pid = Marshal.ReadInt32(buf, off + pidOff);
                        if (pid == 0) continue;
                        bool same = true, zero = true;
                        for (int k = 0; k < 16; k++)
                        {
                            byte b = Marshal.ReadByte(buf, off + k);
                            if (b != 0) zero = false;
                            if (b != localAddr16[k]) same = false;
                        }
                        if (same) exact = pid; else if (zero) any = pid;
                    }
                    return exact != 0 ? exact : any;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return 0;
        }
    }

    class Net
    {
        public int TunIdx, PhysIdx, PhysMtu;
        public uint TunIp, PhysIp;
        public string TunName, PhysName;
        public List<IPAddress> Dns = new List<IPAddress>();
        public string Key { get { return TunIdx + "/" + PhysIdx + "/" + PhysIp; } }

        public static uint U(IPAddress a)
        {
            byte[] b = a.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }
        public static string S(uint ip)
        {
            return (ip >> 24) + "." + ((ip >> 16) & 255) + "." + ((ip >> 8) & 255) + "." + (ip & 255);
        }

        // 返回 null 时 why 说明原因
        public static Net Detect(out string why)
        {
            why = null;
            int best;
            if (Native.GetBestInterface(0x08080808, out best) != 0) { why = "当前没有网络"; return null; }
            Net n = new Net();
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                IPInterfaceProperties pr = ni.GetIPProperties();
                IPv4InterfaceProperties v4;
                try { v4 = pr.GetIPv4Properties(); } catch (NetworkInformationException) { continue; }
                if (v4 == null) continue;
                bool virt = IsVirtual(ni);
                if (v4.Index == best && virt)
                {
                    n.TunIdx = best; n.TunName = ni.Name;
                    foreach (UnicastIPAddressInformation u in pr.UnicastAddresses)
                        if (u.Address.AddressFamily == AddressFamily.InterNetwork) { n.TunIp = U(u.Address); break; }
                    continue;
                }
                if (virt || n.PhysIdx != 0) continue;
                bool gw = false;
                foreach (GatewayIPAddressInformation g in pr.GatewayAddresses)
                    if (g.Address.AddressFamily == AddressFamily.InterNetwork && U(g.Address) != 0) gw = true;
                if (!gw) continue;
                foreach (UnicastIPAddressInformation u in pr.UnicastAddresses)
                    if (u.Address.AddressFamily == AddressFamily.InterNetwork) { n.PhysIp = U(u.Address); break; }
                if (n.PhysIp == 0) continue;
                n.PhysIdx = v4.Index; n.PhysName = ni.Name; n.PhysMtu = v4.Mtu;
                foreach (IPAddress d in pr.DnsAddresses)
                    if (d.AddressFamily == AddressFamily.InterNetwork) n.Dns.Add(d);
            }
            if (n.PhysIdx == 0) { why = "没有找到可用的物理网卡"; return null; }
            if (n.TunIdx == 0) { why = "没有检测到 TUN 代理，所有软件本来就是直连"; return null; }
            foreach (string s in new string[] { "223.5.5.5", "119.29.29.29" })
            {
                IPAddress a = IPAddress.Parse(s);
                if (!n.Dns.Contains(a)) n.Dns.Add(a);
            }
            return n;
        }

        // 仅检测物理网卡（用于 TUN 代理断开时仍保持防直连泄漏守护）
        public static Net DetectPhys()
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || IsVirtual(ni)) continue;
                IPInterfaceProperties pr = ni.GetIPProperties();
                IPv4InterfaceProperties v4;
                try { v4 = pr.GetIPv4Properties(); } catch (NetworkInformationException) { continue; }
                if (v4 == null) continue;
                bool gw = false;
                foreach (GatewayIPAddressInformation g in pr.GatewayAddresses)
                    if (g.Address.AddressFamily == AddressFamily.InterNetwork && U(g.Address) != 0) gw = true;
                if (!gw) continue;
                uint ip = 0;
                foreach (UnicastIPAddressInformation u in pr.UnicastAddresses)
                    if (u.Address.AddressFamily == AddressFamily.InterNetwork) { ip = U(u.Address); break; }
                if (ip == 0) continue;
                return new Net { PhysIdx = v4.Index, PhysIp = ip, PhysName = ni.Name, PhysMtu = v4.Mtu };
            }
            return null;
        }

        static bool IsVirtual(NetworkInterface ni)
        {
            if (ni.NetworkInterfaceType != NetworkInterfaceType.Ethernet &&
                ni.NetworkInterfaceType != NetworkInterfaceType.GigabitEthernet &&
                ni.NetworkInterfaceType != NetworkInterfaceType.FastEthernetT &&
                ni.NetworkInterfaceType != NetworkInterfaceType.Wireless80211) return true;
            string d = ni.Description.ToLowerInvariant();
            foreach (string k in new string[] { "wintun", "tunnel", "tap-", "wireguard", "hyper-v", "vmware", "virtualbox", "virtual", "loopback" })
                if (d.Contains(k)) return true;
            return false;
        }
    }

    class Stat { public long Up, Down; public int Conns; }

    class Entry
    {
        public Stat Stat;
        public bool Tcp;
        public uint Src, OrigDst, RealDst;
        public int SPort, DPort, NatPort, Last;
        public bool Closing;
        public string Exe;
    }

    class Engine
    {
        const int PortMin = 25000, PortMax = 44999; // 避开常见端口与系统临时端口 49152-65535
        const int AddrLen = 80;

        class Table
        {
            public readonly Dictionary<ulong, Entry> Fwd = new Dictionary<ulong, Entry>();
            public readonly Dictionary<int, Entry> Back = new Dictionary<int, Entry>();
            public readonly HashSet<ulong> Pending = new HashSet<ulong>();
            public int Next = PortMin;
        }
        class ProxyEntry { public string Exe; public uint Src, Dst; public int SPort, DPort, Last; public bool Closing; }
        class Real { public uint Ip; public int Tick; }
        class UdpOwner { public int Pid; public string Exe; public int Tick; }

        readonly object sync = new object();
        readonly Table tcpT = new Table(), udpT = new Table();
        readonly Dictionary<ulong, ProxyEntry> proxyTcp = new Dictionary<ulong, ProxyEntry>();
        readonly Dictionary<ulong, ProxyEntry> proxyUdp = new Dictionary<ulong, ProxyEntry>();
        readonly Dictionary<uint, string> fake = new Dictionary<uint, string>(); // fake-ip -> 域名
        readonly Dictionary<string, Real> real = new Dictionary<string, Real>();
        readonly Dictionary<string, Stat> stats = new Dictionary<string, Stat>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<int, UdpOwner> udpOwner = new Dictionary<int, UdpOwner>();

        readonly string selfPath = System.Reflection.Assembly.GetExecutingAssembly().Location;
        volatile List<Rule> rules = new List<Rule>();
        Net net;
        IntPtr hOut = IntPtr.Zero, hIn = IntPtr.Zero, hDns = IntPtr.Zero, hTunIn = IntPtr.Zero;
        readonly List<Thread> threads = new List<Thread>();
        volatile bool running;
        volatile uint tunSubIf;
        long totalDirectUp, totalDirectDown, totalProxyUp, totalProxyDown;
        public event Action<string> Log;

        public bool Running { get { return running; } }
        public Net Current { get { return net; } }

        public TrafficTotals Totals()
        {
            return new TrafficTotals
            {
                ProxyUp = Interlocked.Read(ref totalProxyUp),
                ProxyDown = Interlocked.Read(ref totalProxyDown),
                DirectUp = Interlocked.Read(ref totalDirectUp),
                DirectDown = Interlocked.Read(ref totalDirectDown)
            };
        }
        public static void KillTcp(uint localIp, int localPort, uint remoteIp, int remotePort)
        {
            Native.MibTcpRow row = new Native.MibTcpRow
            {
                State = 12, // MIB_TCP_STATE_DELETE_TCB
                LocalAddr = (uint)IPAddress.HostToNetworkOrder((int)localIp),
                LocalPort = (uint)(((localPort & 0xFF) << 8) | ((localPort >> 8) & 0xFF)),
                RemoteAddr = (uint)IPAddress.HostToNetworkOrder((int)remoteIp),
                RemotePort = (uint)(((remotePort & 0xFF) << 8) | ((remotePort >> 8) & 0xFF))
            };
            Native.SetTcpEntry(ref row);
        }

        struct TcpQuad { public uint Src, Dst; public int SPort, DPort; }

        void ResetStaleTunTcp()
        {
            Net n = net;
            if (!running || n == null || n.TunIp == 0) return;
            List<TcpQuad> kills = new List<TcpQuad>();
            Procs.WalkTcpFull(delegate(int st, uint lip, int lport, uint rip, int rport, int pid)
            {
                if (st != 5 || lip != n.TunIp || rport == 53 || IsLocal(rip)) return;
                string exe = Procs.PathOf(pid);
                string by;
                if (string.IsNullOrEmpty(exe) || IsProxyCore(exe) || string.Equals(exe, selfPath, StringComparison.OrdinalIgnoreCase) || ShouldProxyPid(pid, exe, out by)) return;
                ulong key = Key(lport, rip, rport);
                lock (sync) if (tcpT.Fwd.ContainsKey(key)) return;
                kills.Add(new TcpQuad { Src = lip, SPort = lport, Dst = rip, DPort = rport });
            });
            foreach (TcpQuad q in kills) KillTcp(q.Src, q.SPort, q.Dst, q.DPort);
        }

        public void SetRules(List<Rule> r)
        {
            rules = r;
            List<TcpQuad> kills = new List<TcpQuad>();
            lock (sync)
            {
                udpOwner.Clear();
                foreach (Table t in new Table[] { tcpT, udpT })
                {
                    List<ulong> drop = new List<ulong>();
                    foreach (KeyValuePair<ulong, Entry> kv in t.Fwd)
                        if (ShouldProxy(kv.Value.Exe))
                        {
                            drop.Add(kv.Key);
                            if (t == tcpT) kills.Add(new TcpQuad { Src = kv.Value.Src, SPort = kv.Value.SPort, Dst = kv.Value.OrigDst, DPort = kv.Value.DPort });
                        }
                    foreach (ulong k in drop) { t.Back.Remove(t.Fwd[k].NatPort); t.Fwd.Remove(k); }
                }
                List<ulong> dropPTcp = new List<ulong>();
                foreach (KeyValuePair<ulong, ProxyEntry> kv in proxyTcp)
                    if (!ShouldProxy(kv.Value.Exe))
                    {
                        dropPTcp.Add(kv.Key);
                        kills.Add(new TcpQuad { Src = kv.Value.Src, SPort = kv.Value.SPort, Dst = kv.Value.Dst, DPort = kv.Value.DPort });
                    }
                foreach (ulong k in dropPTcp) proxyTcp.Remove(k);
                List<ulong> dropPUdp = new List<ulong>();
                foreach (KeyValuePair<ulong, ProxyEntry> kv in proxyUdp)
                    if (!ShouldProxy(kv.Value.Exe)) dropPUdp.Add(kv.Key);
                foreach (ulong k in dropPUdp) proxyUdp.Remove(k);
            }
            if (running)
            {
                foreach (TcpQuad q in kills) KillTcp(q.Src, q.SPort, q.Dst, q.DPort);
                ResetStaleTunTcp();
                Native.DnsFlushResolverCache();
            }
        }

        void Say(string s) { Action<string> l = Log; if (l != null) l(s); }

        public void Start(Net n)
        {
            if (running) Stop();
            net = n;
            lock (sync)
            {
                foreach (Table t in new Table[] { tcpT, udpT }) { t.Fwd.Clear(); t.Back.Clear(); t.Pending.Clear(); lock (rnd) t.Next = rnd.Next(PortMin, PortMax); } // 随机起点，避免重启后撞上服务器端未释放的旧连接
                proxyTcp.Clear(); proxyUdp.Clear();
                fake.Clear(); real.Clear(); udpOwner.Clear();
            }
            try
            {
                hDns = Open("inbound and ifIdx == " + n.TunIdx + " and udp.SrcPort == 53", 0, 1 | 4); // 只旁听
                // priority = 50 高于 hIn(0)：只统计真实经 TUN 代理返回的入站流量，不会重复统计 hIn 注入的直连回包
                hTunIn = Open("inbound and ip and ifIdx == " + n.TunIdx + " and (tcp or (udp and udp.SrcPort != 53))", 50, 1 | 4);
                string range = ".DstPort >= " + PortMin + " and {0}.DstPort <= " + PortMax + ")";
                hIn = Open("inbound and ip and ifIdx == " + n.PhysIdx + " and ((tcp" + string.Format(range, "tcp") +
                           " or (udp" + string.Format(range, "udp") + ")", 0, 0);
                hOut = Open("outbound and ip and ifIdx == " + n.TunIdx + " and (tcp or udp)", 0, 0);
            }
            catch { CloseAll(); throw; }
            running = true;
            Native.DnsFlushResolverCache();
            Spawn(DnsLoop); Spawn(TunInLoop); Spawn(InLoop); Spawn(OutLoop);
            ResetStaleTunTcp();
            Say("已启用：默认经 " + n.PhysName + " (" + Net.S(n.PhysIp) + ") 直连，选中软件走 " + n.TunName);
        }

        IntPtr Open(string filter, short priority, ulong flags)
        {
            IntPtr h = Native.WinDivertOpen(filter, 0, priority, flags);
            if (h == new IntPtr(-1))
            {
                int e = Marshal.GetLastWin32Error();
                string m = e == 5 ? "需要管理员权限" : e == 2 ? "缺少 WinDivert64.sys" :
                           e == 577 ? "驱动签名未通过" : e == 1275 ? "驱动被系统或安全软件拦截" : "错误码 " + e;
                throw new Exception("打开 WinDivert 失败：" + m);
            }
            Native.WinDivertSetParam(h, 0, 16384);
            Native.WinDivertSetParam(h, 1, 4000);
            Native.WinDivertSetParam(h, 2, 33554432);
            return h;
        }

        void Spawn(ThreadStart f)
        {
            Thread t = new Thread(f);
            t.IsBackground = true; t.Priority = ThreadPriority.AboveNormal;
            threads.Add(t); t.Start();
        }

        public void Stop()
        {
            if (!running) return;
            running = false;
            foreach (IntPtr h in new IntPtr[] { hOut, hIn, hDns, hTunIn }) if (h != IntPtr.Zero) Native.WinDivertShutdown(h, 3);
            foreach (Thread t in threads) t.Join(2000);
            threads.Clear();
            CloseAll();
            Say("已停用");
        }

        void CloseAll()
        {
            foreach (IntPtr h in new IntPtr[] { hOut, hIn, hDns, hTunIn })
                if (h != IntPtr.Zero && h != new IntPtr(-1)) Native.WinDivertClose(h);
            hOut = hIn = hDns = hTunIn = IntPtr.Zero;
        }

        // 退出时卸载本程序加载的驱动；若是别的软件加载的则不动
        public static void UnloadDriver()
        {
            try
            {
                string img = Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WinDivert", "ImagePath", null) as string;
                if (img == null || img.IndexOf(AppDomain.CurrentDomain.BaseDirectory, StringComparison.OrdinalIgnoreCase) < 0) return;
                System.Diagnostics.ProcessStartInfo si = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"), "stop WinDivert");
                si.UseShellExecute = false; si.CreateNoWindow = true;
                using (System.Diagnostics.Process p = System.Diagnostics.Process.Start(si)) p.WaitForExit(3000);
            }
            catch (System.Security.SecurityException) { }
            catch (System.ComponentModel.Win32Exception) { }
        }

        // 每个软件的直连数与累计流量
        public Dictionary<string, Stat> Stats()
        {
            Dictionary<string, Stat> r = new Dictionary<string, Stat>(StringComparer.OrdinalIgnoreCase);
            int now = Environment.TickCount;
            lock (sync)
            {
                foreach (KeyValuePair<string, Stat> kv in stats)
                    r[kv.Key] = new Stat { Up = Interlocked.Read(ref kv.Value.Up), Down = Interlocked.Read(ref kv.Value.Down) };
                if (running)
                    foreach (Table t in new Table[] { tcpT, udpT })
                        foreach (Entry e in t.Back.Values)
                            if (!e.Closing && unchecked(now - e.Last) < 120000) r[e.Exe].Conns++;
            }
            return r;
        }

        // 每个走代理软件的活跃连接数
        public Dictionary<string, int> ProxyStats()
        {
            Dictionary<string, int> r = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            int now = Environment.TickCount;
            lock (sync)
            {
                if (!running) return r;
                foreach (Dictionary<ulong, ProxyEntry> map in new Dictionary<ulong, ProxyEntry>[] { proxyTcp, proxyUdp })
                {
                    foreach (ProxyEntry pe in map.Values)
                    {
                        if (pe.Closing || unchecked(now - pe.Last) >= 120000) continue;
                        int c;
                        r.TryGetValue(pe.Exe, out c);
                        r[pe.Exe] = c + 1;
                    }
                }
            }
            return r;
        }

        static uint R32(byte[] b, int o) { return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3]; }
        static void W32(byte[] b, int o, uint v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }
        static int R16(byte[] b, int o) { return (b[o] << 8) | b[o + 1]; }
        static void W16(byte[] b, int o, int v) { b[o] = (byte)(v >> 8); b[o + 1] = (byte)v; }
        static bool IsFake(uint ip) { return (ip & 0xFFFE0000) == 0xC6120000; } // 198.18.0.0/15
        bool IsLocal(uint ip)
        {
            return (ip & 0xFF000000) == 0x7F000000 || (ip & 0xF0000000) == 0xE0000000 || ip == 0xFFFFFFFF ||
                   (ip & 0xFFFFFFFC) == 0xC6120000 || // 198.18.0.0/30：常见 TUN 自己和它的 DNS
                   (net != null && net.TunIp != 0 && (ip & 0xFFFFFFFC) == (net.TunIp & 0xFFFFFFFC)); // 当前 TUN 所在 /30 网段
        }
        static ulong Key(int sport, uint dst, int dport) { return ((ulong)dst << 32) | ((ulong)(uint)sport << 16) | (uint)dport; }

        bool ShouldProxy(string exe)
        {
            if (string.IsNullOrEmpty(exe)) return false;
            foreach (Rule r in rules) if (r.Match(exe)) return true;
            return false;
        }

        bool ShouldProxyPid(int pid, string exe, out string matchedPath)
        {
            if (ShouldProxy(exe)) { matchedPath = exe; return true; }
            return Procs.MatchTree(pid, rules, out matchedPath);
        }

        public static bool IsProxyCore(string path)
        {
            string f = Path.GetFileName(path).ToLowerInvariant();
            foreach (string k in new string[] { "mihomo", "clash", "tagtunnel", "tag-helper", "sing-box", "xray", "v2ray" })
                if (f.Contains(k)) return true;
            return string.Equals(f, "tag.exe");
        }

        void TrackProxy(bool tcp, ulong key, string exe, string matchedBy, uint src, int sport, uint dst, int dport, int now)
        {
            Dictionary<ulong, ProxyEntry> map = tcp ? proxyTcp : proxyUdp;
            string statExe = string.IsNullOrEmpty(matchedBy) ? exe : matchedBy;
            bool isNew = false;
            string host = null;
            lock (sync)
            {
                if (map.Count > 4000) SweepProxy(map, tcp, now);
                ProxyEntry pe;
                if (!map.TryGetValue(key, out pe) || pe.Closing || unchecked(now - pe.Last) > 60000 || !string.Equals(pe.Exe, statExe, StringComparison.OrdinalIgnoreCase))
                {
                    map[key] = new ProxyEntry { Exe = statExe, Src = src, SPort = sport, Dst = dst, DPort = dport, Last = now };
                    isNew = true;
                    if (IsFake(dst)) fake.TryGetValue(dst, out host);
                }
                else
                {
                    pe.Last = now;
                }
            }
            if (isNew)
            {
                string who = Path.GetFileName(exe);
                if (!string.IsNullOrEmpty(matchedBy) && !string.Equals(exe, matchedBy, StringComparison.OrdinalIgnoreCase))
                    who += " (随 " + Path.GetFileName(matchedBy) + ")";
                Say("代理 " + who + " → " + (host ?? Net.S(dst)) + ":" + dport + (tcp ? "" : " (UDP)"));
            }
        }

        static void SweepProxy(Dictionary<ulong, ProxyEntry> map, bool tcp, int now)
        {
            List<ulong> dead = new List<ulong>();
            foreach (KeyValuePair<ulong, ProxyEntry> kv in map)
            {
                int max = kv.Value.Closing ? 60000 : tcp ? 7200000 : 120000;
                if (unchecked(now - kv.Value.Last) > max) dead.Add(kv.Key);
            }
            foreach (ulong k in dead) map.Remove(k);
        }

        void OutLoop()
        {
            byte[] p = new byte[65575]; byte[] a = new byte[AddrLen];
            IntPtr h = hOut;
            while (running)
            {
                uint n, s;
                if (!Native.WinDivertRecv(h, p, (uint)p.Length, out n, a)) { if (!running) return; Thread.Sleep(1); continue; }
                bool hold = false;
                try { hold = HandleOut(h, p, (int)n, a); }
                catch (Exception ex) { Say("处理出错：" + ex.Message); }
                if (!hold) Native.WinDivertSend(h, p, n, out s, a);
            }
        }

        // 返回 true 表示包已暂存或丢弃；false 表示照当前内容（可能已改写）发出
        bool HandleOut(IntPtr h, byte[] p, int len, byte[] a)
        {
            if (len < 28 || (p[0] >> 4) != 4) return false;
            tunSubIf = BitConverter.ToUInt32(a, 20);
            if ((R16(p, 6) & 0x3FFF) != 0) return false; // 分片包
            int ihl = (p[0] & 15) * 4;
            bool tcp = p[9] == 6;
            uint src = R32(p, 12), dst = R32(p, 16);
            int sport = R16(p, ihl), dport = R16(p, ihl + 2);
            if (IsLocal(dst) || dport == 53) return false; // 本地/TUN 自身及 DNS 放行给代理，避免污染
            bool syn = tcp && (p[ihl + 13] & 0x12) == 0x02;
            ulong key = Key(sport, dst, dport);
            int now = Environment.TickCount;
            Table t = tcp ? tcpT : udpT;

            Entry e;
            lock (sync) t.Fwd.TryGetValue(key, out e);
            // 已建立的直连 TCP 连接沿用原路；新的 SYN 复用了旧端口时重新判断归属
            if (tcp && e != null && !(syn && (e.Closing || unchecked(now - e.Last) > 30000))) { Rewrite(p, len, a, ihl, e, now); return false; }
            if (tcp && !syn)
            {
                bool tracked = false;
                lock (sync)
                {
                    ProxyEntry pe;
                    if (proxyTcp.TryGetValue(key, out pe))
                    {
                        tracked = true;
                        pe.Last = now;
                        if ((p[ihl + 13] & 0x05) != 0) pe.Closing = true;
                    }
                }
                if (tracked) { Interlocked.Add(ref totalProxyUp, len); return false; }
                if ((p[ihl + 13] & 0x05) != 0) return false;
                int ppid = Procs.Owner(true, src, sport);
                string pexe = Procs.PathOf(ppid);
                if (string.IsNullOrEmpty(pexe) || IsProxyCore(pexe) || string.Equals(pexe, selfPath, StringComparison.OrdinalIgnoreCase)) return false;
                string pby;
                if (ShouldProxyPid(ppid, pexe, out pby))
                {
                    Interlocked.Add(ref totalProxyUp, len);
                    TrackProxy(true, key, pexe, pby, src, sport, dst, dport, now);
                    return false;
                }
                // 未勾选软件仍在复用旧的代理长连接：立刻断开，迫使其重建直连
                KillTcp(src, sport, dst, dport);
                return true;
            }

            int ownerPid;
            string exe;
            if (tcp) { ownerPid = Procs.Owner(true, src, sport); exe = Procs.PathOf(ownerPid); }
            else exe = UdpExe(src, sport, now, out ownerPid);
            if (string.IsNullOrEmpty(exe) || IsProxyCore(exe) || string.Equals(exe, selfPath, StringComparison.OrdinalIgnoreCase)) return false;

            // 命中代理规则（含子进程继承）：放行继续走 TUN（代理）
            string matchedBy;
            if (ShouldProxyPid(ownerPid, exe, out matchedBy))
            {
                if (!tcp && e != null) lock (sync) { t.Fwd.Remove(key); t.Back.Remove(e.NatPort); }
                Interlocked.Add(ref totalProxyUp, len);
                TrackProxy(tcp, key, exe, matchedBy, src, sport, dst, dport, now);
                return false;
            }

            // 未命中代理规则：默认改道到物理网卡直连
            if (!tcp && e != null && string.Equals(e.Exe, exe, StringComparison.OrdinalIgnoreCase)) { Rewrite(p, len, a, ihl, e, now); return false; }

            string host = Net.S(dst);
            uint target = dst;
            if (IsFake(dst))
            {
                Real r;
                lock (sync)
                {
                    if (!fake.TryGetValue(dst, out host)) { Say("未知域名，暂走代理：" + Path.GetFileName(exe) + " → " + Net.S(dst)); return false; }
                    if (!real.TryGetValue(host, out r) || unchecked(now - r.Tick) > 120000)
                    {
                        if (t.Pending.Add(key)) ResolveThenSend(h, p, len, a, ihl, t, key, tcp, src, sport, dst, dport, exe, host);
                        return true; // 解析期间的重传包直接丢弃
                    }
                }
                target = r.Ip;
            }
            e = Create(t, key, tcp, src, sport, dst, target, dport, exe, host, now);
            Rewrite(p, len, a, ihl, e, now);
            return false;
        }

        void ResolveThenSend(IntPtr h, byte[] p, int len, byte[] a, int ihl, Table t, ulong key, bool tcp,
                             uint src, int sport, uint dst, int dport, string exe, string host)
        {
            byte[] cp = new byte[len]; Buffer.BlockCopy(p, 0, cp, 0, len);
            byte[] ca = (byte[])a.Clone();
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    uint ip = Resolve(host), s;
                    int now = Environment.TickCount;
                    if (ip != 0)
                    {
                        lock (sync) real[host] = new Real { Ip = ip, Tick = now };
                        Entry e = Create(t, key, tcp, src, sport, dst, ip, dport, exe, host, now);
                        Rewrite(cp, len, ca, ihl, e, now);
                    }
                    else Say("解析失败，暂走代理：" + host);
                    if (running) Native.WinDivertSend(h, cp, (uint)len, out s, ca);
                }
                catch (Exception ex) { Say("处理出错：" + ex.Message); }
                finally { lock (sync) t.Pending.Remove(key); }
            });
        }

        string UdpExe(uint src, int port, int now, out int pid)
        {
            UdpOwner o;
            lock (sync) if (udpOwner.TryGetValue(port, out o) && unchecked(now - o.Tick) < 3000) { pid = o.Pid; return o.Exe; }
            pid = Procs.Owner(false, src, port);
            string exe = Procs.PathOf(pid);
            lock (sync)
            {
                if (udpOwner.Count > 5000) udpOwner.Clear();
                udpOwner[port] = new UdpOwner { Pid = pid, Exe = exe, Tick = now };
            }
            return exe;
        }

        Entry Create(Table t, ulong key, bool tcp, uint src, int sport, uint dst, uint realDst, int dport, string exe, string host, int now)
        {
            Entry e;
            lock (sync)
            {
                Entry old;
                if (t.Fwd.TryGetValue(key, out old)) { t.Fwd.Remove(key); t.Back.Remove(old.NatPort); }
                if (t.Back.Count >= 10000 || t.Back.Count % 256 == 255) Sweep(t, now);
                int port = 0;
                for (int i = PortMin; i <= PortMax && port == 0; i++)
                {
                    if (!t.Back.ContainsKey(t.Next)) port = t.Next;
                    t.Next = t.Next >= PortMax ? PortMin : t.Next + 1;
                }
                if (port == 0) throw new Exception("直连端口已用尽");
                Stat st;
                if (!stats.TryGetValue(exe, out st)) stats[exe] = st = new Stat();
                e = new Entry { Stat = st, Tcp = tcp, Src = src, SPort = sport, OrigDst = dst, RealDst = realDst, DPort = dport, NatPort = port, Exe = exe, Last = now };
                t.Fwd[key] = e; t.Back[port] = e;
            }
            Say("直连 " + Path.GetFileName(exe) + " → " + host + ":" + dport + (tcp ? "" : " (UDP)"));
            return e;
        }

        static void Sweep(Table t, int now)
        {
            List<ulong> dead = new List<ulong>();
            foreach (KeyValuePair<ulong, Entry> kv in t.Fwd)
            {
                int max = kv.Value.Closing ? 60000 : kv.Value.Tcp ? 7200000 : 120000;
                if (unchecked(now - kv.Value.Last) > max) dead.Add(kv.Key);
            }
            foreach (ulong k in dead) { t.Back.Remove(t.Fwd[k].NatPort); t.Fwd.Remove(k); }
        }

        void Rewrite(byte[] p, int len, byte[] a, int ihl, Entry e, int now)
        {
            e.Last = now;
            Interlocked.Add(ref e.Stat.Up, len);
            Interlocked.Add(ref totalDirectUp, len);
            W32(p, 12, net.PhysIp); W32(p, 16, e.RealDst);
            W16(p, ihl, e.NatPort);
            if (e.Tcp) TcpFix(p, len, ihl, e);
            WriteIf(a, (uint)net.PhysIdx, 0);
            Native.WinDivertHelperCalcChecksums(p, (uint)len, a, 0);
        }

        static void WriteIf(byte[] a, uint idx, uint sub)
        {
            Buffer.BlockCopy(BitConverter.GetBytes(idx), 0, a, 16, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(sub), 0, a, 20, 4);
        }

        // TUN 的 MTU 比物理网卡大，握手时把 MSS 压到物理网卡能承受的值
        void TcpFix(byte[] p, int len, int ihl, Entry e)
        {
            int f = p[ihl + 13];
            if ((f & 0x05) != 0) e.Closing = true; // FIN / RST
            if ((f & 0x02) == 0) return;
            int max = Math.Min(net.PhysMtu, 1500) - 40;
            int end = Math.Min(len, ihl + (p[ihl + 12] >> 4) * 4);
            for (int i = ihl + 20; i < end; )
            {
                int k = p[i];
                if (k == 0) break;
                if (k == 1) { i++; continue; }
                if (i + 1 >= end) break;
                int l = p[i + 1];
                if (l < 2) break;
                if (k == 2 && l == 4 && i + 3 < end && R16(p, i + 2) > max) W16(p, i + 2, max);
                i += l;
            }
        }

        void InLoop()
        {
            byte[] p = new byte[65575]; byte[] a = new byte[AddrLen];
            IntPtr h = hIn;
            while (running)
            {
                uint n, s;
                if (!Native.WinDivertRecv(h, p, (uint)p.Length, out n, a)) { if (!running) return; Thread.Sleep(1); continue; }
                int len = (int)n;
                if (len >= 28 && (p[0] >> 4) == 4)
                {
                    int ihl = (p[0] & 15) * 4; bool tcp = p[9] == 6;
                    uint src = R32(p, 12); int sport = R16(p, ihl), dport = R16(p, ihl + 2);
                    Entry e;
                    lock (sync) (tcp ? tcpT : udpT).Back.TryGetValue(dport, out e);
                    if (e != null && e.RealDst == src && e.DPort == sport)
                    {
                        e.Last = Environment.TickCount;
                        Interlocked.Add(ref e.Stat.Down, len);
                        Interlocked.Add(ref totalDirectDown, len);
                        W32(p, 12, e.OrigDst); W32(p, 16, e.Src); W16(p, ihl + 2, e.SPort);
                        if (tcp) TcpFix(p, len, ihl, e);
                        WriteIf(a, (uint)net.TunIdx, tunSubIf);
                        Native.WinDivertHelperCalcChecksums(p, n, a, 0);
                    }
                }
                Native.WinDivertSend(h, p, n, out s, a);
            }
        }

        void TunInLoop()
        {
            byte[] p = new byte[65575]; byte[] a = new byte[AddrLen];
            IntPtr h = hTunIn;
            while (running)
            {
                uint n;
                if (!Native.WinDivertRecv(h, p, (uint)p.Length, out n, a)) { if (!running) return; Thread.Sleep(1); continue; }
                if (n >= 28 && (p[0] >> 4) == 4 && !IsLocal(R32(p, 12)))
                    Interlocked.Add(ref totalProxyDown, (long)n);
            }
        }

        void DnsLoop()
        {
            byte[] p = new byte[65575]; byte[] a = new byte[AddrLen];
            IntPtr h = hDns;
            while (running)
            {
                uint n;
                if (!Native.WinDivertRecv(h, p, (uint)p.Length, out n, a)) { if (!running) return; Thread.Sleep(1); continue; }
                if ((p[0] >> 4) != 4) continue;
                int off = (p[0] & 15) * 4 + 8;
                if (n <= off) continue;
                byte[] d = new byte[(int)n - off]; Buffer.BlockCopy(p, off, d, 0, d.Length);
                string name;
                foreach (uint ip in Parse(d, out name))
                    if (IsFake(ip)) lock (sync) { if (fake.Count > 60000) fake.Clear(); fake[ip] = name; }
            }
        }

        static List<uint> Parse(byte[] d, out string name)
        {
            List<uint> r = new List<uint>();
            name = "";
            try
            {
                if (d.Length < 12 || (d[2] & 0x80) == 0 || R16(d, 4) != 1) return r;
                int an = R16(d, 6), i = 12;
                StringBuilder sb = new StringBuilder();
                while (d[i] != 0)
                {
                    if (sb.Length > 0) sb.Append('.');
                    sb.Append(Encoding.ASCII.GetString(d, i + 1, d[i])); i += d[i] + 1;
                }
                name = sb.ToString().ToLowerInvariant();
                i += 5;
                for (int k = 0; k < an; k++)
                {
                    while (d[i] != 0 && d[i] < 0xC0) i += d[i] + 1;
                    i += d[i] == 0 ? 1 : 2;
                    int type = R16(d, i), l = R16(d, i + 8);
                    i += 10;
                    if (type == 1 && l == 4) r.Add(R32(d, i));
                    i += l;
                }
            }
            catch (IndexOutOfRangeException) { }   // 残缺的 DNS 包
            catch (ArgumentException) { }
            return r;
        }

        // 走物理网卡向真实 DNS 查询
        uint Resolve(string host) { return ResolveViaPhys(net, host); }

        public static uint ResolveViaPhys(Net n, string host)
        {
            if (n == null || n.PhysIdx == 0) return 0;
            byte[] q = Query(host);
            List<IPAddress> srvs = n.Dns != null && n.Dns.Count > 0 ? n.Dns : new List<IPAddress> { IPAddress.Parse("223.5.5.5"), IPAddress.Parse("119.29.29.29") };
            foreach (IPAddress srv in srvs)
            {
                try
                {
                    using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                    {
                        s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(n.PhysIdx)); // IP_UNICAST_IF
                        s.ReceiveTimeout = 1500;
                        s.Connect(new IPEndPoint(srv, 53));
                        s.Send(q);
                        byte[] b = new byte[2048];
                        int r = s.Receive(b);
                        if (r < 12 || b[0] != q[0] || b[1] != q[1]) continue;
                        byte[] d = new byte[r]; Buffer.BlockCopy(b, 0, d, 0, r);
                        string name;
                        foreach (uint ip in Parse(d, out name)) if (!IsFake(ip) && ip != 0) return ip;
                    }
                }
                catch (SocketException) { }
            }
            return 0;
        }

        static readonly Random rnd = new Random();
        static byte[] Query(string host)
        {
            int id; lock (rnd) id = rnd.Next(65536);
            MemoryStream m = new MemoryStream();
            m.Write(new byte[] { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 12);
            foreach (string s in host.Split('.'))
            {
                byte[] b = Encoding.ASCII.GetBytes(s);
                m.WriteByte((byte)b.Length); m.Write(b, 0, b.Length);
            }
            m.Write(new byte[] { 0, 0, 1, 0, 1 }, 0, 5);
            return m.ToArray();
        }
    }

    // 防直连泄漏守护（Kill Switch）：高优先级监听物理网卡 IPv4 + IPv6 出站流量，
    // 只要命中「已设代理」规则且发往公网，一律直接丢弃，即使 TUN 代理断线也不允许裸连。
    class Guard
    {
        const int AddrLen = 80;
        class UdpCache { public bool Blocked; public string Exe; public int Tick; }

        readonly object sync = new object();
        readonly Dictionary<ulong, int> allowV4Tcp = new Dictionary<ulong, int>();
        readonly Dictionary<int, UdpCache> udpCache = new Dictionary<int, UdpCache>();
        readonly Dictionary<string, int> logThrottle = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        readonly string selfPath = System.Reflection.Assembly.GetExecutingAssembly().Location;

        volatile List<Rule> rules = new List<Rule>();
        IntPtr hGuard = IntPtr.Zero;
        Thread thread;
        volatile bool running;
        int physIdx;
        uint physIp;
        long blockedCount;

        public event Action<string> Log;
        public bool Running { get { return running; } }
        public int PhysIdx { get { return physIdx; } }
        public long BlockedCount { get { return Interlocked.Read(ref blockedCount); } }

        void Say(string s) { Action<string> l = Log; if (l != null) l(s); }

        bool ShouldBlock(int pid, string exe)
        {
            if (string.IsNullOrEmpty(exe)) return false;
            if (string.Equals(exe, selfPath, StringComparison.OrdinalIgnoreCase) || Engine.IsProxyCore(exe)) return false;
            foreach (Rule r in rules) if (r.Match(exe)) return true;
            string by;
            return Procs.MatchTree(pid, rules, out by);
        }

        public void SetRules(List<Rule> r)
        {
            rules = r;
            lock (sync) { allowV4Tcp.Clear(); udpCache.Clear(); }
            if (running) KillSelectedPhysTcp();
        }

        public void Start(Net n)
        {
            if (running && physIdx == n.PhysIdx && physIp == n.PhysIp) return;
            Stop();
            physIdx = n.PhysIdx;
            physIp = n.PhysIp;
            lock (sync) { allowV4Tcp.Clear(); udpCache.Clear(); logThrottle.Clear(); }
            // priority = 100 高于 Engine 的 0：只拦截真实从系统发往物理网卡的包，不拦截 Engine 改道注入的直连包
            string filter = "outbound and (ip or ipv6) and ifIdx == " + n.PhysIdx + " and (tcp or udp)";
            IntPtr h = Native.WinDivertOpen(filter, 0, 100, 0);
            if (h == new IntPtr(-1))
            {
                int e = Marshal.GetLastWin32Error();
                throw new Exception("启动防泄漏守护失败：错误码 " + e);
            }
            Native.WinDivertSetParam(h, 0, 16384);
            Native.WinDivertSetParam(h, 1, 4000);
            Native.WinDivertSetParam(h, 2, 33554432);
            hGuard = h;
            running = true;
            thread = new Thread(Loop);
            thread.IsBackground = true;
            thread.Priority = ThreadPriority.AboveNormal;
            thread.Start();
            KillSelectedPhysTcp();
            Say("防直连泄漏已开启：守护物理网卡 " + n.PhysName + " (IPv4/IPv6)");
        }

        public void Stop()
        {
            if (!running) return;
            running = false;
            if (hGuard != IntPtr.Zero) Native.WinDivertShutdown(hGuard, 3);
            if (thread != null) thread.Join(2000);
            thread = null;
            if (hGuard != IntPtr.Zero && hGuard != new IntPtr(-1)) Native.WinDivertClose(hGuard);
            hGuard = IntPtr.Zero;
            physIdx = 0; physIp = 0;
        }

        void KillSelectedPhysTcp()
        {
            uint lipTarget = physIp;
            if (!running || lipTarget == 0) return;
            Procs.WalkTcpFull(delegate(int st, uint lip, int lport, uint rip, int rport, int pid)
            {
                if (st != 5 || lip != lipTarget || IsPrivateV4(rip)) return;
                string exe = Procs.PathOf(pid);
                if (ShouldBlock(pid, exe)) Engine.KillTcp(lip, lport, rip, rport);
            });
        }

        static uint R32(byte[] b, int o) { return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3]; }
        static int R16(byte[] b, int o) { return (b[o] << 8) | b[o + 1]; }
        static ulong Key(int sport, uint dst, int dport) { return ((ulong)dst << 32) | ((ulong)(uint)sport << 16) | (uint)dport; }

        static bool IsPrivateV4(uint ip)
        {
            return (ip & 0xFF000000) == 0x7F000000 || // 127.0.0.0/8
                   (ip & 0xFF000000) == 0x0A000000 || // 10.0.0.0/8
                   (ip & 0xFFF00000) == 0xAC100000 || // 172.16.0.0/12
                   (ip & 0xFFFF0000) == 0xC0A80000 || // 192.168.0.0/16
                   (ip & 0xFFFF0000) == 0xA9FE0000 || // 169.254.0.0/16
                   (ip & 0xF0000000) == 0xE0000000 || // 224.0.0.0/4 multicast
                   ip == 0xFFFFFFFF;
        }

        static bool IsPrivateV6(byte[] p, int off)
        {
            byte b0 = p[off], b1 = p[off + 1];
            if (b0 == 0xFF) return true;                     // ff00::/8 multicast
            if (b0 == 0xFE && (b1 & 0xC0) == 0x80) return true; // fe80::/10 link-local
            if ((b0 & 0xFE) == 0xFC) return true;            // fc00::/7 ULA
            bool zero15 = true;
            for (int i = 0; i < 15; i++) if (p[off + i] != 0) { zero15 = false; break; }
            return zero15 && (p[off + 15] == 0 || p[off + 15] == 1); // :: or ::1
        }

        void NoteBlock(string exe, string target, int dport, bool tcp)
        {
            Interlocked.Increment(ref blockedCount);
            int now = Environment.TickCount;
            string k = exe + "|" + target + ":" + dport;
            lock (sync)
            {
                int prev;
                if (logThrottle.TryGetValue(k, out prev) && unchecked(now - prev) < 5000) return;
                if (logThrottle.Count > 500) logThrottle.Clear();
                logThrottle[k] = now;
            }
            Say("拦截 " + Path.GetFileName(exe) + " → " + target + ":" + dport + (tcp ? "" : " (UDP)") + "（防直连泄漏）");
        }

        void Loop()
        {
            byte[] p = new byte[65575];
            byte[] a = new byte[AddrLen];
            IntPtr h = hGuard;
            while (running)
            {
                uint n, s;
                if (!Native.WinDivertRecv(h, p, (uint)p.Length, out n, a)) { if (!running) return; Thread.Sleep(1); continue; }
                bool drop = false;
                try { drop = Inspect(p, (int)n); }
                catch { }
                if (!drop) Native.WinDivertSend(h, p, n, out s, a);
            }
        }

        bool Inspect(byte[] p, int len)
        {
            if (len < 28) return false;
            int ver = p[0] >> 4;
            int now = Environment.TickCount;
            if (ver == 4)
            {
                int ihl = (p[0] & 15) * 4;
                if (len < ihl + 8) return false;
                bool tcp = p[9] == 6;
                if (!tcp && p[9] != 17) return false;
                if (tcp && len < ihl + 20) return false;
                uint src = R32(p, 12), dst = R32(p, 16);
                if (IsPrivateV4(dst)) return false;
                int sport = R16(p, ihl), dport = R16(p, ihl + 2);
                if (tcp)
                {
                    bool syn = (p[ihl + 13] & 0x12) == 0x02;
                    ulong key = Key(sport, dst, dport);
                    if (!syn)
                    {
                        lock (sync)
                        {
                            if (allowV4Tcp.ContainsKey(key))
                            {
                                if ((p[ihl + 13] & 0x05) != 0) allowV4Tcp.Remove(key);
                                return false;
                            }
                        }
                        if ((p[ihl + 13] & 0x05) != 0) return false;
                    }
                    int pid = Procs.Owner(true, src, sport);
                    string exe = Procs.PathOf(pid);
                    if (ShouldBlock(pid, exe))
                    {
                        if (!syn) Engine.KillTcp(src, sport, dst, dport);
                        NoteBlock(exe, Net.S(dst), dport, true);
                        return true;
                    }
                    lock (sync)
                    {
                        if (allowV4Tcp.Count > 8000) allowV4Tcp.Clear();
                        allowV4Tcp[key] = now;
                    }
                    return false;
                }
                else
                {
                    UdpCache c;
                    lock (sync)
                        if (udpCache.TryGetValue(sport, out c) && unchecked(now - c.Tick) < 2000)
                        {
                            if (c.Blocked) NoteBlock(c.Exe, Net.S(dst), dport, false);
                            return c.Blocked;
                        }
                    int pid = Procs.Owner(false, src, sport);
                    string exe = Procs.PathOf(pid);
                    bool blk = ShouldBlock(pid, exe);
                    lock (sync)
                    {
                        if (udpCache.Count > 5000) udpCache.Clear();
                        udpCache[sport] = new UdpCache { Blocked = blk, Exe = exe, Tick = now };
                    }
                    if (blk) NoteBlock(exe, Net.S(dst), dport, false);
                    return blk;
                }
            }
            else if (ver == 6)
            {
                if (len < 48) return false;
                int nh = p[6];
                bool tcp = nh == 6;
                if (!tcp && nh != 17) return false;
                if (tcp && len < 60) return false;
                if (IsPrivateV6(p, 24)) return false;
                int sport = R16(p, 40), dport = R16(p, 42);
                if (tcp && (p[53] & 0x05) != 0) return false;
                byte[] src6 = new byte[16];
                Buffer.BlockCopy(p, 8, src6, 0, 16);
                int pid = Procs.Owner6(tcp, src6, sport);
                string exe = Procs.PathOf(pid);
                if (ShouldBlock(pid, exe))
                {
                    byte[] dst6 = new byte[16];
                    Buffer.BlockCopy(p, 24, dst6, 0, 16);
                    NoteBlock(exe, "[" + new IPAddress(dst6) + "]", dport, tcp);
                    return true;
                }
                return false;
            }
            return false;
        }
    }
}
