using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows;

namespace DirectApp
{
    static class Program
    {
        public static readonly string Dir = AppDomain.CurrentDomain.BaseDirectory;

        [STAThread]
        static int Main(string[] args)
        {
            // 测试用：DirectApp.exe --headless <秒数> <日志文件> <exe路径>...
            if (args.Length >= 4 && args[0] == "--headless") return Headless(args);

            // 仅看界面，不启动分流：DirectApp.exe --preview [light|dark]
            bool preview = args.Length > 0 && args[0] == "--preview";
            bool first;
            using (new Mutex(true, preview ? "DirectApp_Preview" : "DirectApp_SingleInstance", out first))
            {
                if (!first) { MessageBox.Show("程序已经在运行了，请看任务栏右下角的托盘图标。", "代理选择器"); return 1; }
                Application app = new Application();
                app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                app.Run(new MainWindow(preview, args.Length > 1 ? args[1] : null));
            }
            return 0;
        }

        static int Headless(string[] a)
        {
            using (StreamWriter w = new StreamWriter(a[2], false, new UTF8Encoding(false)))
            {
                w.AutoFlush = true;
                Engine e = new Engine();
                e.Log += delegate(string s) { lock (w) w.WriteLine(s); };
                try
                {
                    string why;
                    Net n = Net.Detect(out why);
                    if (n == null) { w.WriteLine(why); return 2; }
                    List<Rule> rules = new List<Rule>();
                    for (int i = 3; i < a.Length; i++) rules.Add(new Rule { Path = a[i] });
                    e.SetRules(rules);
                    e.Start(n);
                    Thread.Sleep(int.Parse(a[1]) * 1000);
                    e.Stop();
                    Engine.UnloadDriver();
                    return 0;
                }
                catch (Exception ex) { w.WriteLine("失败：" + ex); return 3; }
            }
        }
    }

    static class Config
    {
        static string File_ { get { return Path.Combine(Program.Dir, "proxy_rules.txt"); } }

        // 每行：exe|路径 或 dir|路径|软件目录
        public static List<Rule> Load()
        {
            List<Rule> r = new List<Rule>();
            if (!File.Exists(File_)) return r;
            foreach (string line in File.ReadAllLines(File_, Encoding.UTF8))
            {
                int i = line.IndexOf('|');
                if (i <= 0) continue;
                string[] p = line.Substring(i + 1).Trim().Split('|');
                if (p[0].Length <= 3) continue;
                string root = p.Length > 1 ? p[1] : Apps.RootOf(p[0]);
                r.Add(new Rule { Path = p[0], Root = root, WholeFolder = root != null && line.StartsWith("dir") });
            }
            return r;
        }

        public static void Save(IEnumerable<Rule> rules)
        {
            StringBuilder sb = new StringBuilder();
            foreach (Rule r in rules) sb.AppendLine(r.WholeFolder ? "dir|" + r.Path + "|" + r.Root : "exe|" + r.Path);
            File.WriteAllText(File_, sb.ToString(), new UTF8Encoding(false));
        }

        static string SettingsFile { get { return Path.Combine(Program.Dir, "settings.txt"); } }

        public static void LoadSettings(out bool killSwitch, out bool dnsGuard, out string themeMode)
        {
            killSwitch = true;
            dnsGuard = true;
            themeMode = "auto";
            if (!File.Exists(SettingsFile)) return;
            try
            {
                foreach (string line in File.ReadAllLines(SettingsFile, Encoding.UTF8))
                {
                    int i = line.IndexOf('=');
                    if (i <= 0) continue;
                    string k = line.Substring(0, i).Trim(), v = line.Substring(i + 1).Trim();
                    if (k == "killswitch") killSwitch = v != "0";
                    else if (k == "dnsguard") dnsGuard = v != "0";
                    else if (k == "theme" && (v == "auto" || v == "light" || v == "dark")) themeMode = v;
                }
            }
            catch { }
        }

        public static void SaveSettings(bool killSwitch, bool dnsGuard, string themeMode)
        {
            try
            {
                File.WriteAllText(SettingsFile,
                    "killswitch=" + (killSwitch ? "1" : "0") +
                    "\r\ndnsguard=" + (dnsGuard ? "1" : "0") +
                    "\r\ntheme=" + themeMode + "\r\n",
                    new UTF8Encoding(false));
            }
            catch { }
        }
    }
}
