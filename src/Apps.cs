// 找出桌面、开始菜单、Steam、应用商店里的软件，不要求正在运行。
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace DirectApp
{
    class Installed
    {
        public string Path, Name, IconFile;
        public int IconIndex;
        public bool Desktop;
    }

    static class Apps
    {
        [DllImport("msi.dll", CharSet = CharSet.Unicode)]
        static extern uint MsiGetShortcutTargetW(string lnk, StringBuilder product, StringBuilder feature, StringBuilder component);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)]
        static extern int MsiGetComponentPathW(string product, string component, StringBuilder path, ref int len);
        [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
        static extern int SHLoadIndirectString(string src, StringBuilder sb, int len, IntPtr reserved);

        static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

        static HashSet<string> Set(params string[] s) { return new HashSet<string>(s, StringComparer.OrdinalIgnoreCase); }

        // 装了很多软件的公共目录，不能当成“某个软件的文件夹”
        static readonly HashSet<string> Shared = Set("Program Files", "Program Files (x86)", "WindowsApps", "Users", "AppData", "Local", "Roaming",
            "LocalLow", "Programs", "ProgramData", "Common Files", "Desktop", "Downloads", "Documents", "Temp", "steamapps", "common", "Microsoft Office", "root");
        // 软件内部的通用子目录，往上一级才是软件自己的目录
        static readonly HashSet<string> Inner = Set("bin", "bin64", "win64", "win32", "x64", "x86", "64bit", "32bit", "win_b64", "launcher", "wegamelauncher",
            "current", "main", "application", "app", "resources", "install", "cmddirfeature", "code", "client", "cef");
        // 通用解释器和 Office 等，默认只算自己
        static readonly HashSet<string> Single = Set("python.exe", "pythonw.exe", "java.exe", "javaw.exe", "node.exe");

        // 软件所在的根目录；不适合按文件夹处理时返回 null
        public static string RootOf(string path)
        {
            if (path.StartsWith(Windows, StringComparison.OrdinalIgnoreCase)) return null;
            DirectoryInfo d;
            try { d = new DirectoryInfo(System.IO.Path.GetDirectoryName(path)); }
            catch (ArgumentException) { return null; }
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (Bad(d, home)) return null;
            while (Inner.Contains(d.Name) || Regex.IsMatch(d.Name, @"^(app-)?v?\d+(\.\d+)+$"))
            {
                if (d.Parent == null || Bad(d.Parent, home)) break;
                d = d.Parent;
            }
            return d.FullName;
        }

        static bool Bad(DirectoryInfo d, string home)
        {
            return d.Parent == null || Shared.Contains(d.Name) || string.Equals(d.FullName, home, StringComparison.OrdinalIgnoreCase);
        }

        public static bool FolderByDefault(string path)
        {
            return RootOf(path) != null && !Single.Contains(System.IO.Path.GetFileName(path)) &&
                   path.IndexOf("\\Microsoft Office\\", StringComparison.OrdinalIgnoreCase) < 0;
        }

        // 须在 STA 线程调用
        public static List<Installed> Find()
        {
            Dictionary<string, Installed> r = new Dictionary<string, Installed>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> packages = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); // 包族名 -> exe
            Dictionary<string, Installed> steam = new Dictionary<string, Installed>();
            List<Installed> store = new List<Installed>();
            Try(delegate { Steam(steam); });
            Try(delegate { Store(store, packages); });

            object sh = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
            object ex = Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application"));
            foreach (Environment.SpecialFolder f in new Environment.SpecialFolder[] { Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.CommonDesktopDirectory })
                Shortcuts(Environment.GetFolderPath(f), 1, true, sh, ex, r, steam, packages);
            foreach (Environment.SpecialFolder f in new Environment.SpecialFolder[] { Environment.SpecialFolder.Programs, Environment.SpecialFolder.CommonPrograms })
                Shortcuts(Environment.GetFolderPath(f), 4, false, sh, ex, r, steam, packages);
            foreach (Installed i in steam.Values) Add(r, i);
            foreach (Installed i in store) Add(r, i);
            return new List<Installed>(r.Values);
        }

        delegate void Act();
        static void Try(Act a)
        {
            try { a(); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (System.Security.SecurityException) { }
            catch (COMException) { }
            catch (XmlException) { }
        }

        static void Add(Dictionary<string, Installed> r, Installed i)
        {
            Installed old;
            if (!r.TryGetValue(i.Path, out old)) { r[i.Path] = i; return; }
            if (i.Desktop && !old.Desktop) r[i.Path] = i;
            else if (i.Desktop == old.Desktop && i.Name.Length < old.Name.Length) old.Name = i.Name;
        }

        static void Shortcuts(string dir, int depth, bool desktop, object sh, object ex, Dictionary<string, Installed> r,
                              Dictionary<string, Installed> steam, Dictionary<string, string> packages)
        {
            if (!Directory.Exists(dir)) return;
            Try(delegate
            {
                foreach (string f in Directory.GetFiles(dir))
                    Try(delegate
                    {
                        Installed i = null;
                        string e = System.IO.Path.GetExtension(f).ToLowerInvariant();
                        if (e == ".lnk") i = Lnk(f, sh, ex, packages);
                        else if (e == ".exe" && desktop) i = new Installed { Path = f };
                        else if (e == ".url")
                        {
                            Match m = Regex.Match(File.ReadAllText(f), @"steam://rungameid/(\d+)");
                            Installed g;
                            if (m.Success && steam.TryGetValue(m.Groups[1].Value, out g))
                                i = new Installed { Path = g.Path, IconFile = IniIcon(f) ?? g.IconFile };
                        }
                        if (i == null) return;
                        i.Name = System.IO.Path.GetFileNameWithoutExtension(f);
                        if (i.Name.EndsWith(" - 快捷方式")) i.Name = i.Name.Substring(0, i.Name.Length - 7);
                        i.Desktop = desktop;
                        if (!desktop && Junk(i)) return;
                        Add(r, i);
                    });
                if (depth > 0)
                    foreach (string d in Directory.GetDirectories(dir))
                        if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0)
                            Shortcuts(d, depth - 1, desktop, sh, ex, r, steam, packages);
            });
        }

        static string IniIcon(string url)
        {
            Match m = Regex.Match(File.ReadAllText(url, Encoding.Default), @"(?m)^IconFile=(.+?)\s*$");
            return m.Success && File.Exists(m.Groups[1].Value) ? m.Groups[1].Value : null;
        }

        static bool Junk(Installed i)
        {
            string s = i.Name + "|" + System.IO.Path.GetFileName(i.Path);
            if (Regex.IsMatch(s, @"卸载|uninst|unins\d|uninstall|修复或|\|setup\.exe|deactivate|\|explorer\.exe", RegexOptions.IgnoreCase)) return true;
            return i.Path.StartsWith(Windows, StringComparison.OrdinalIgnoreCase) || !i.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
        }

        static object Call(object o, string name, System.Reflection.BindingFlags k, params object[] a)
        {
            return o.GetType().InvokeMember(name, k, null, o, a);
        }

        static Installed Lnk(string file, object sh, object ex, Dictionary<string, string> packages)
        {
            const System.Reflection.BindingFlags Get = System.Reflection.BindingFlags.GetProperty, Run = System.Reflection.BindingFlags.InvokeMethod;
            object s = Call(sh, "CreateShortcut", Run, file);
            string target = (string)Call(s, "TargetPath", Get);
            string icon = Environment.ExpandEnvironmentVariables((string)Call(s, "IconLocation", Get) ?? "");
            Marshal.ReleaseComObject(s);

            Installed i = new Installed();
            int c = icon.LastIndexOf(',');
            if (c > 0 && int.TryParse(icon.Substring(c + 1), out i.IconIndex)) i.IconFile = icon.Substring(0, c).Trim('"');
            if (i.IconFile != null && !File.Exists(i.IconFile)) { i.IconFile = null; i.IconIndex = 0; }

            // MSI 快捷方式（如 SOLIDWORKS）指向安装缓存里的假 exe，要查真实位置
            StringBuilder p = new StringBuilder(39), ft = new StringBuilder(39), cp = new StringBuilder(39);
            if (MsiGetShortcutTargetW(file, p, ft, cp) == 0)
            {
                StringBuilder sb = new StringBuilder(1024); int n = sb.Capacity;
                if (MsiGetComponentPathW(p.ToString(), cp.ToString(), sb, ref n) == 3 && sb.ToString().EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    if (i.IconFile == null && File.Exists(target)) i.IconFile = target;
                    target = sb.ToString();
                }
            }
            if (string.IsNullOrEmpty(target))
            {
                // 商店应用快捷方式
                object ns = Call(ex, "NameSpace", Run, System.IO.Path.GetDirectoryName(file));
                object it = ns == null ? null : Call(ns, "ParseName", Run, System.IO.Path.GetFileName(file));
                string t = it == null ? null : Call(it, "ExtendedProperty", Run, "System.Link.TargetParsingPath") as string;
                Match m = Regex.Match(t ?? "", @"([^\\!]+)!");
                if (!m.Success || !packages.TryGetValue(m.Groups[1].Value, out target)) return null;
            }
            string e = System.IO.Path.GetExtension(target).ToLowerInvariant();
            if ((e != ".exe" && e != ".bat" && e != ".cmd") || !File.Exists(target)) return null;
            i.Path = target;
            return i;
        }

        static void Steam(Dictionary<string, Installed> r)
        {
            string root = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Valve\Steam", "SteamPath", null) as string;
            if (root == null) return;
            root = root.Replace('/', '\\');
            HashSet<string> libs = Set(root);
            string vdf = System.IO.Path.Combine(root, @"steamapps\libraryfolders.vdf");
            if (File.Exists(vdf))
                foreach (Match m in Regex.Matches(File.ReadAllText(vdf), "\"path\"\\s+\"([^\"]+)\"")) libs.Add(m.Groups[1].Value.Replace(@"\\", @"\"));
            foreach (string lib in libs)
            {
                string apps = System.IO.Path.Combine(lib, "steamapps");
                if (!Directory.Exists(apps)) continue;
                foreach (string f in Directory.GetFiles(apps, "appmanifest_*.acf"))
                {
                    string t = File.ReadAllText(f);
                    string id = Regex.Match(t, "\"appid\"\\s+\"(\\d+)\"").Groups[1].Value, name = Regex.Match(t, "\"name\"\\s+\"([^\"]+)\"").Groups[1].Value;
                    string dir = System.IO.Path.Combine(apps, "common", Regex.Match(t, "\"installdir\"\\s+\"([^\"]+)\"").Groups[1].Value);
                    if (id == "228980" || name.Length == 0 || !Directory.Exists(dir)) continue;
                    string exe = null; long best = 0;
                    Try(delegate
                    {
                        List<string> files = new List<string>(Directory.GetFiles(dir, "*.exe"));
                        if (files.Count == 0) files.AddRange(Directory.GetFiles(dir, "*.exe", SearchOption.AllDirectories));
                        foreach (string x in files)
                        {
                            if (Regex.IsMatch(System.IO.Path.GetFileName(x), "unins|crash|redist|setup|install", RegexOptions.IgnoreCase)) continue;
                            long n = new FileInfo(x).Length;
                            if (n > best) { best = n; exe = x; }
                        }
                    });
                    if (exe != null) r[id] = new Installed { Path = exe, Name = name };
                }
            }
        }

        static void Store(List<Installed> r, Dictionary<string, string> packages)
        {
            using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"))
            {
                if (k == null) return;
                foreach (string full in k.GetSubKeyNames())
                    Try(delegate
                    {
                        string dir, disp;
                        using (RegistryKey s = k.OpenSubKey(full)) { dir = s.GetValue("PackageRootFolder") as string; disp = s.GetValue("DisplayName") as string; }
                        if (dir == null || dir.StartsWith(Windows, StringComparison.OrdinalIgnoreCase)) return;
                        string man = System.IO.Path.Combine(dir, "AppxManifest.xml");
                        if (!File.Exists(man)) return;
                        XmlDocument x = new XmlDocument(); x.XmlResolver = null; x.Load(man);
                        foreach (XmlNode a in x.GetElementsByTagName("Application"))
                        {
                            XmlAttribute e = a.Attributes["Executable"];
                            if (e == null || a.InnerXml.Contains("AppListEntry=\"none\"")) continue;
                            string exe = System.IO.Path.Combine(dir, e.Value.Replace('/', '\\'));
                            if (!File.Exists(exe)) continue;
                            string[] q = full.Split('_');
                            packages[q[0] + "_" + q[q.Length - 1]] = exe;
                            StringBuilder sb = new StringBuilder(260);
                            string name = disp;
                            if (disp != null && disp.StartsWith("@") && SHLoadIndirectString(disp, sb, sb.Capacity, IntPtr.Zero) == 0) name = sb.ToString();
                            if (string.IsNullOrEmpty(name) || name.StartsWith("@")) name = q[0];
                            r.Add(new Installed { Path = exe, Name = name });
                            break;
                        }
                    });
            }
        }
    }
}
