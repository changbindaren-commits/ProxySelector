// 每次打开软件的代理 / 本地流量总额统计与本地历史存档。
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Text;

namespace DirectApp
{
    struct TrafficTotals
    {
        public long ProxyUp, ProxyDown, DirectUp, DirectDown;
        public long ProxyTotal { get { return ProxyUp + ProxyDown; } }
        public long DirectTotal { get { return DirectUp + DirectDown; } }
    }

    class TrafficSession : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;
        void On(string p) { PropertyChangedEventHandler h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs(p)); }

        public string StartTime { get; set; }
        string endTime;
        public string EndTime { get { return endTime; } set { if (endTime != value) { endTime = value; On("EndTime"); On("TimeRange"); On("DurationText"); } } }
        bool active;
        public bool Active { get { return active; } set { if (active != value) { active = value; On("Active"); On("StateTag"); On("TimeRange"); } } }

        long proxyUp, proxyDown, directUp, directDown;
        public long ProxyUp { get { return proxyUp; } set { if (proxyUp != value) { proxyUp = value; On("ProxyTotalText"); On("ProxyDetail"); } } }
        public long ProxyDown { get { return proxyDown; } set { if (proxyDown != value) { proxyDown = value; On("ProxyTotalText"); On("ProxyDetail"); } } }
        public long DirectUp { get { return directUp; } set { if (directUp != value) { directUp = value; On("DirectTotalText"); On("DirectDetail"); } } }
        public long DirectDown { get { return directDown; } set { if (directDown != value) { directDown = value; On("DirectTotalText"); On("DirectDetail"); } } }

        public long ProxyTotal { get { return proxyUp + proxyDown; } }
        public long DirectTotal { get { return directUp + directDown; } }

        public string StateTag { get { return active ? "本次运行" : "已结束"; } }
        public string ProxyTotalText { get { return FormatBytes(ProxyTotal); } }
        public string DirectTotalText { get { return FormatBytes(DirectTotal); } }
        public string ProxyDetail { get { return "↓ " + FormatBytes(proxyDown) + " · ↑ " + FormatBytes(proxyUp); } }
        public string DirectDetail { get { return "↓ " + FormatBytes(directDown) + " · ↑ " + FormatBytes(directUp); } }

        public string TimeRange
        {
            get
            {
                if (active) return StartTime + " → 运行中";
                if (string.IsNullOrEmpty(endTime) || endTime == StartTime) return StartTime;
                string shortEnd = (endTime.Length >= 19 && StartTime != null && StartTime.Length >= 10 && endTime.Substring(0, 10) == StartTime.Substring(0, 10))
                    ? endTime.Substring(11) : endTime;
                return StartTime + " → " + shortEnd;
            }
        }

        public string DurationText
        {
            get
            {
                DateTime s, e;
                if (!DateTime.TryParse(StartTime, out s)) return "";
                if (!DateTime.TryParse(active ? DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") : endTime, out e)) return "";
                TimeSpan ts = e - s;
                if (ts.TotalSeconds < 0) ts = TimeSpan.Zero;
                if (ts.TotalHours >= 1) return ((int)ts.TotalHours) + " 小时 " + ts.Minutes + " 分钟";
                if (ts.TotalMinutes >= 1) return ((int)ts.TotalMinutes) + " 分钟 " + ts.Seconds + " 秒";
                return ((int)ts.TotalSeconds) + " 秒";
            }
        }

        public void Touch(TrafficTotals t)
        {
            ProxyUp = t.ProxyUp;
            ProxyDown = t.ProxyDown;
            DirectUp = t.DirectUp;
            DirectDown = t.DirectDown;
            EndTime = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            On("DurationText");
        }

        public static string FormatBytes(long b)
        {
            if (b < 0) b = 0;
            if (b >= 1073741824L) return (b / 1073741824.0).ToString("0.00") + " GB";
            if (b >= 1048576L) return (b / 1048576.0).ToString("0.0") + " MB";
            if (b >= 1024L) return (b / 1024.0).ToString("0.0") + " KB";
            return b + " B";
        }
    }

    static class TrafficStore
    {
        static string FilePath { get { return Path.Combine(Program.Dir, "traffic_history.tsv"); } }

        public static List<TrafficSession> Load()
        {
            List<TrafficSession> list = new List<TrafficSession>();
            if (!File.Exists(FilePath)) return list;
            try
            {
                foreach (string line in File.ReadAllLines(FilePath, Encoding.UTF8))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    string[] p = line.Split('\t');
                    if (p.Length < 6) continue;
                    long pu, pd, du, dd;
                    if (!long.TryParse(p[2], out pu)) pu = 0;
                    if (!long.TryParse(p[3], out pd)) pd = 0;
                    if (!long.TryParse(p[4], out du)) du = 0;
                    if (!long.TryParse(p[5], out dd)) dd = 0;
                    list.Add(new TrafficSession
                    {
                        StartTime = p[0],
                        EndTime = p[1],
                        Active = false,
                        ProxyUp = pu,
                        ProxyDown = pd,
                        DirectUp = du,
                        DirectDown = dd
                    });
                }
            }
            catch { }
            return list;
        }

        public static void Save(IEnumerable<TrafficSession> list)
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                foreach (TrafficSession s in list)
                {
                    sb.Append(s.StartTime ?? "").Append('\t')
                      .Append(s.EndTime ?? "").Append('\t')
                      .Append(s.ProxyUp).Append('\t')
                      .Append(s.ProxyDown).Append('\t')
                      .Append(s.DirectUp).Append('\t')
                      .AppendLine(s.DirectDown.ToString());
                }
                File.WriteAllText(FilePath, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        public static void ExportCsv(string path, IEnumerable<TrafficSession> list)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("启动时间,结束时间,运行时长,走代理总额,代理下载,代理上传,走本地总额,本地下载,本地上传");
            foreach (TrafficSession s in list)
            {
                sb.Append(Csv(s.StartTime)).Append(',')
                  .Append(Csv(s.Active ? "运行中" : s.EndTime)).Append(',')
                  .Append(Csv(s.DurationText)).Append(',')
                  .Append(Csv(s.ProxyTotalText)).Append(',')
                  .Append(Csv(TrafficSession.FormatBytes(s.ProxyDown))).Append(',')
                  .Append(Csv(TrafficSession.FormatBytes(s.ProxyUp))).Append(',')
                  .Append(Csv(s.DirectTotalText)).Append(',')
                  .Append(Csv(TrafficSession.FormatBytes(s.DirectDown))).Append(',')
                  .AppendLine(Csv(TrafficSession.FormatBytes(s.DirectUp)));
            }
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
        }

        static string Csv(string s)
        {
            s = s ?? "";
            if (s.IndexOfAny(new char[] { ',', '"', '\r', '\n' }) >= 0) return "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }
    }
}
