using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Shell;
using System.Windows.Threading;
using Microsoft.Win32;

namespace DirectApp
{
    class AppItem : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;
        void On(string p) { PropertyChangedEventHandler h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs(p)); }

        public string Path { get; set; }
        string name;
        public string Name { get { return name; } set { if (name != value) { name = value; On("Name"); } } }
        public bool HasWindow, Desktop, Installed;
        public string Root;
        public string SortKey { get; set; }
        public Action<AppItem> Toggled;

        ImageSource icon;
        public ImageSource Icon { get { return icon; } set { icon = value; On("Icon"); } }
        bool running;
        public bool Running { get { return running; } set { if (running != value) { running = value; On("Running"); } } }
        bool proxy;
        public bool IsProxy { get { return proxy; } set { if (proxy != value) { proxy = value; On("IsProxy"); if (Toggled != null) Toggled(this); } } }
        bool folder;
        public bool Folder { get { return folder; } set { folder = value; On("Scope"); On("ScopeTip"); } }
        public bool CanFolder { get { return Root != null; } }
        public string ScopeTip { get { return folder ? "这个目录里的程序都走代理：\n" + Root + "\n点击改为只让这个程序走代理" : "只有这个程序走代理\n点击改为整个目录一起走代理：\n" + Root; } }
        string covered = "";
        public string Covered { get { return covered; } set { if (covered != value) { covered = value; On("Covered"); } } }
        public bool Match(string exe) { return new Rule { Path = Path, WholeFolder = Root != null, Root = Root }.Match(exe); }
        public string Scope { get { return folder ? "整个文件夹" : "仅此程序"; } }
        string live = "";
        public string Live { get { return live; } set { if (live != value) { live = value; On("Live"); } } }

        public Rule ToRule() { return new Rule { Path = Path, Root = Root, WholeFolder = folder && Root != null }; }
        public void Rank() { SortKey = (IsProxy ? "0" : "1") + Name; }
    }

    class LogItem
    {
        public string Time { get; set; }
        public string Kind { get; set; } // proxy | direct | warn | sys
        public string Tag { get; set; }
        public string Text { get; set; }
    }

    class MainWindow : Window
    {
        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int val, int size);

        class Found { public string Path, Name; public bool HasWindow; public ImageSource Icon; }

        const int ChartPoints = 32;
        readonly Engine engine = new Engine();
        readonly Guard guard = new Guard();
        readonly bool preview;
        readonly ObservableCollection<AppItem> items = new ObservableCollection<AppItem>();
        readonly Dictionary<string, AppItem> byPath = new Dictionary<string, AppItem>(StringComparer.OrdinalIgnoreCase);
        readonly ObservableCollection<LogItem> logs = new ObservableCollection<LogItem>();
        readonly Queue<LogItem> logQueue = new Queue<LogItem>();
        readonly ObservableCollection<IpRecord> ipRecords = new ObservableCollection<IpRecord>();
        readonly ObservableCollection<TrafficSession> sessions = new ObservableCollection<TrafficSession>();
        readonly TrafficSession currentSession;
        readonly DispatcherTimer timer = new DispatcherTimer();
        readonly System.Windows.Forms.NotifyIcon tray;
        readonly FrameworkElement root;
        readonly ListCollectionView view;
        readonly ListCollectionView logView;
        readonly ListCollectionView ipView;
        readonly long[] downHist = new long[ChartPoints];
        readonly long[] upHist = new long[ChartPoints];
        Dictionary<string, Stat> last = new Dictionary<string, Stat>(StringComparer.OrdinalIgnoreCase);
        bool want = true, killSwitch = true, dnsGuard = true, exiting, scanning, checkingIp, isDark;
        string error, guardError, dnsError, themeMode, lastNetKey, curProxyIp, curDirectIp;
        long peakDown, peakUp;
        int ticks;

        T Get<T>(string n) where T : class { return root.FindName(n) as T; }

        public MainWindow(bool preview, string theme)
        {
            this.preview = preview;
            string savedTheme;
            Config.LoadSettings(out killSwitch, out dnsGuard, out savedTheme);
            themeMode = (theme == "light" || theme == "dark") ? theme : savedTheme;
            Title = "代理选择器";
            Width = 1040; Height = 720; MinWidth = 840; MinHeight = 560;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 42, ResizeBorderThickness = new Thickness(6), GlassFrameThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(0), UseAeroCaptionButtons = false
            });
            Theme();
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("Main.xaml"))
                root = (FrameworkElement)XamlReader.Load(s);
            Content = root;

            SourceInitialized += delegate { ApplyDwm(); };

            System.Drawing.Icon ico = System.Drawing.Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            BitmapSource big = Icons.Load(Assembly.GetExecutingAssembly().Location);
            Icon = big; Get<Image>("Logo").Source = big;

            foreach (Button b in new Button[] { Get<Button>("BtnMin"), Get<Button>("BtnMax"), Get<Button>("BtnClose") })
                WindowChrome.SetIsHitTestVisibleInChrome(b, true);
            Get<Button>("BtnMin").Click += delegate { WindowState = WindowState.Minimized; };
            Get<Button>("BtnMax").Click += delegate { WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized; };
            Get<Button>("BtnClose").Click += delegate { Close(); };
            StateChanged += delegate
            {
                bool m = WindowState == WindowState.Maximized;
                root.Margin = m ? new Thickness(7) : new Thickness(0);
                Get<Button>("BtnMax").Content = m ? "" : "";
            };

            foreach (Rule r in Config.Load())
                Put(new AppItem { Path = r.Path, Root = r.Root, Name = Icons.NameOf(r.Path), IsProxy = true, Folder = r.WholeFolder, Icon = Icons.Load(r.Path) });

            view = (ListCollectionView)CollectionViewSource.GetDefaultView(items);
            view.Filter = Filter;
            view.SortDescriptions.Add(new SortDescription("SortKey", ListSortDirection.Ascending));
            ListBox list = Get<ListBox>("List");
            list.ItemsSource = view;
            list.AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler(RowClick));

            logView = (ListCollectionView)CollectionViewSource.GetDefaultView(logs);
            logView.Filter = LogFilter;
            Get<ListBox>("Log").ItemsSource = logView;

            foreach (IpRecord rec in IpStore.Load()) ipRecords.Add(rec);
            ipView = (ListCollectionView)CollectionViewSource.GetDefaultView(ipRecords);
            ipView.Filter = IpFilter;
            ListBox ipList = Get<ListBox>("IpList");
            ipList.ItemsSource = ipView;
            ipList.AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler(IpRowClick));

            foreach (TrafficSession ts in TrafficStore.Load()) sessions.Add(ts);
            string startNow = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            currentSession = new TrafficSession { StartTime = startNow, EndTime = startNow, Active = true };
            sessions.Insert(0, currentSession);
            while (sessions.Count > 500) sessions.RemoveAt(sessions.Count - 1);
            if (!preview) TrafficStore.Save(sessions);
            Get<ListBox>("TrafficList").ItemsSource = sessions;
            Get<Button>("BtnExportTraffic").Click += delegate { ExportTraffic(); };
            Get<Button>("BtnClearTraffic").Click += delegate { ClearTraffic(); };
            UpdateTrafficUi();

            foreach (string n in new string[] { "TabDesk", "TabAll", "TabRun", "TabProxy", "TabIp", "TabTraffic", "TabLog" })
                Get<RadioButton>(n).Checked += delegate { SwitchNav(); };
            Get<Button>("BtnHeroIp").Click += delegate { Get<RadioButton>("TabIp").IsChecked = true; };

            TextBox search = Get<TextBox>("Search");
            Button clearSearch = Get<Button>("BtnClearSearch");
            search.TextChanged += delegate
            {
                bool has = search.Text.Length > 0;
                Get<TextBlock>("Hint").Visibility = has ? Visibility.Collapsed : Visibility.Visible;
                clearSearch.Visibility = has ? Visibility.Visible : Visibility.Collapsed;
                Resort();
            };
            clearSearch.Click += delegate { search.Text = ""; search.Focus(); };
            Get<Button>("BtnAdd").Click += delegate { AddExe(); };

            foreach (string n in new string[] { "LogAll", "LogProxy", "LogDirect", "LogBlock" })
                Get<RadioButton>(n).Checked += delegate { RefreshLogs(); };
            TextBox logSearch = Get<TextBox>("LogSearch");
            logSearch.TextChanged += delegate
            {
                Get<TextBlock>("LogHint").Visibility = logSearch.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
                RefreshLogs();
            };
            Get<Button>("BtnClearLog").Click += delegate { logs.Clear(); RefreshLogs(); };

            foreach (string n in new string[] { "IpAll", "IpOnlyProxy", "IpOnlyDirect" })
                Get<RadioButton>(n).Checked += delegate { RefreshIps(); };
            TextBox ipSearch = Get<TextBox>("IpSearch");
            ipSearch.TextChanged += delegate
            {
                Get<TextBlock>("IpHint").Visibility = ipSearch.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
                RefreshIps();
            };
            Get<Button>("BtnCheckIp").Click += delegate { CheckIps(true); };
            Get<Button>("BtnCopyProxyIp").Click += delegate { CopyText(curProxyIp); };
            Get<Button>("BtnCopyDirectIp").Click += delegate { CopyText(curDirectIp); };
            Get<Button>("BtnExportIp").Click += delegate { ExportIps(); };
            Get<Button>("BtnClearIp").Click += delegate { ClearIps(); };
            RefreshIps();

            Get<Button>("BtnTheme").Click += delegate
            {
                themeMode = themeMode == "auto" ? "light" : themeMode == "light" ? "dark" : "auto";
                if (!preview) Config.SaveSettings(killSwitch, dnsGuard, themeMode);
                Theme();
                UpdateThemeButton();
                DrawCharts();
            };
            UpdateThemeButton();

            CheckBox ks = Get<CheckBox>("KillSwitch");
            ks.IsChecked = killSwitch;
            RoutedEventHandler ksFlip = delegate
            {
                killSwitch = ks.IsChecked == true;
                guardError = null;
                if (!preview) Config.SaveSettings(killSwitch, dnsGuard, themeMode);
                Sync();
            };
            ks.Checked += ksFlip; ks.Unchecked += ksFlip;

            CheckBox dg = Get<CheckBox>("DnsGuard");
            dg.IsChecked = dnsGuard;
            RoutedEventHandler dgFlip = delegate
            {
                dnsGuard = dg.IsChecked == true;
                dnsError = null;
                if (!preview)
                {
                    Config.SaveSettings(killSwitch, dnsGuard, themeMode);
                    ApplyDnsGuard(dnsGuard, true);
                }
                UpdateKillHint();
            };
            dg.Checked += dgFlip; dg.Unchecked += dgFlip;
            if (!preview) ApplyDnsGuard(dnsGuard, false);

            CheckBox master = Get<CheckBox>("Master");
            master.IsChecked = true;
            RoutedEventHandler flip = delegate { want = master.IsChecked == true; error = null; Sync(); };
            master.Checked += flip; master.Unchecked += flip;

            Get<RadioButton>("TabDesk").IsChecked = true;

            engine.Log += delegate(string s) { EnqueueLog(s); };
            guard.Log += delegate(string s) { EnqueueLog(s); };
            List<Rule> initRules = Snapshot();
            engine.SetRules(initRules);
            guard.SetRules(initRules);

            if (!preview)
            {
                tray = new System.Windows.Forms.NotifyIcon { Icon = ico, Text = Title, Visible = true };
                System.Windows.Forms.ContextMenuStrip menu = new System.Windows.Forms.ContextMenuStrip();
                menu.Items.Add("打开", null, delegate { ShowMe(); });
                menu.Items.Add("退出", null, delegate { Quit(); });
                tray.ContextMenuStrip = menu;
                tray.DoubleClick += delegate { ShowMe(); };
            }

            SystemEvents.UserPreferenceChanged += delegate { Dispatcher.BeginInvoke(new Action(delegate { Theme(); DrawCharts(); })); };
            SystemEvents.SessionEnding += delegate { SaveCurrentSession(true); };
            timer.Interval = TimeSpan.FromSeconds(1);
            timer.Tick += delegate { Tick(); };
            Loaded += delegate
            {
                DrawCharts();
                ScanInstalled();
                Scan();
                Sync();
                if (!preview) CheckIps(false);
                timer.Start();
            };
            SizeChanged += delegate { DrawCharts(); };
            Closing += delegate(object s, CancelEventArgs e)
            {
                if (exiting || preview) return;
                e.Cancel = true; Hide();
                tray.ShowBalloonTip(2000, Title, "仍在后台运行，右键托盘图标可以退出。", System.Windows.Forms.ToolTipIcon.Info);
            };
            Closed += delegate { Application.Current.Shutdown(); };
        }

        public void ShowMe() { Show(); if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal; Activate(); }

        void Quit()
        {
            exiting = true; timer.Stop();
            SaveCurrentSession(true);
            engine.Stop(); guard.Stop(); Engine.UnloadDriver();
            tray.Visible = false; tray.Dispose();
            Close();
        }

        void SaveCurrentSession(bool ending)
        {
            if (preview || currentSession == null) return;
            currentSession.Touch(engine.Totals());
            if (ending) currentSession.Active = false;
            TrafficStore.Save(sessions);
        }

        // ---- Windows 11 原生圆角与深色框架 ----
        void ApplyDwm()
        {
            try
            {
                IntPtr hwnd = new WindowInteropHelper(this).Handle;
                if (hwnd == IntPtr.Zero) return;
                int round = 2; // DWMWCP_ROUND
                DwmSetWindowAttribute(hwnd, 33, ref round, 4);
                int dark = isDark ? 1 : 0;
                DwmSetWindowAttribute(hwnd, 20, ref dark, 4);
            }
            catch { }
        }

        // ---- 主题（FlClash 现代清爽蓝 / 沉稳炭黑蓝，默认跟随系统） ----
        void Theme()
        {
            object v = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1);
            bool sysDark = v is int && (int)v == 0;
            isDark = themeMode == "dark" || (themeMode == "auto" && sysDark);
            string[] keys = {
                "Bg", "SideBg", "Card", "CardHover", "Well", "Stroke", "Text", "Sub", "Track", "Hover",
                "Accent", "Accent2", "OnAccent", "AccentSoft", "AccentText", "AccentBorder",
                "HeroBg", "HeroStroke",
                "OkSoft", "OkText", "OkDot",
                "WarnSoft", "WarnText", "BadSoft", "BadText"
            };
            string[] lightC = {
                "#F4F6FA", "#EDF1F7", "#FFFFFF", "#F8FAFD", "#E9EEF6", "#E2E8F0", "#0F172A", "#64748B", "#CBD5E1", "#E2E8F0",
                "#2563EB", "#0EA5E9", "#FFFFFF", "#DBEAFE", "#1D4ED8", "#93C5FD",
                "#EFF6FF", "#BFDBFE",
                "#DCFCE7", "#15803D", "#22C55E",
                "#FEF3C7", "#B45309", "#FEE2E2", "#B91C1C"
            };
            string[] darkC = {
                "#11161F", "#0C1017", "#18202C", "#1E2836", "#222C3C", "#263244", "#F1F5F9", "#94A3B8", "#334155", "#243042",
                "#3B82F6", "#38BDF8", "#FFFFFF", "#172A46", "#60A5FA", "#2563EB",
                "#142033", "#1E3A5F",
                "#0E2E22", "#4ADE80", "#22C55E",
                "#352811", "#FBBF24", "#3B181A", "#F87171"
            };
            ResourceDictionary d = Application.Current.Resources;
            for (int i = 0; i < keys.Length; i++)
            {
                SolidColorBrush b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(isDark ? darkC[i] : lightC[i]));
                b.Freeze(); d[keys[i]] = b;
            }
            ApplyDwm();
        }

        void UpdateThemeButton()
        {
            TextBlock icon = Get<TextBlock>("ThemeIcon");
            TextBlock label = Get<TextBlock>("ThemeLabel");
            if (icon == null || label == null) return;
            if (themeMode == "light") { icon.Text = "\uE706"; label.Text = "浅色模式"; }
            else if (themeMode == "dark") { icon.Text = "\uE708"; label.Text = "深色模式"; }
            else { icon.Text = "\uE793"; label.Text = "跟随系统"; }
        }

        // ---- 导航切换 ----
        void SwitchNav()
        {
            bool isLog = Get<RadioButton>("TabLog").IsChecked == true;
            bool isIp = Get<RadioButton>("TabIp").IsChecked == true;
            bool isTraffic = Get<RadioButton>("TabTraffic").IsChecked == true;
            Get<Grid>("AppsView").Visibility = (!isLog && !isIp && !isTraffic) ? Visibility.Visible : Visibility.Collapsed;
            Get<Grid>("IpView").Visibility = isIp ? Visibility.Visible : Visibility.Collapsed;
            Get<Grid>("TrafficView").Visibility = isTraffic ? Visibility.Visible : Visibility.Collapsed;
            Get<Grid>("LogView").Visibility = isLog ? Visibility.Visible : Visibility.Collapsed;
            string title = isLog ? "连接日志"
                : isIp ? "IP 检测与历史库"
                : isTraffic ? "流量统计"
                : Get<RadioButton>("TabProxy").IsChecked == true ? "已设代理"
                : Get<RadioButton>("TabRun").IsChecked == true ? "正在运行"
                : Get<RadioButton>("TabAll").IsChecked == true ? "全部软件"
                : "桌面软件";
            Get<TextBlock>("PageTitle").Text = title;
            if (isLog) RefreshLogs();
            else if (isIp) RefreshIps();
            else if (isTraffic) UpdateTrafficUi();
            else Resort();
        }

        // ---- 实时平滑折线面积图 ----
        void PushRate(long down, long up)
        {
            for (int i = 0; i < ChartPoints - 1; i++) { downHist[i] = downHist[i + 1]; upHist[i] = upHist[i + 1]; }
            downHist[ChartPoints - 1] = down;
            upHist[ChartPoints - 1] = up;
            if (down > peakDown) peakDown = down;
            if (up > peakUp) peakUp = up;
            Get<TextBlock>("DownPeak").Text = "峰值 " + Rate(peakDown);
            Get<TextBlock>("UpPeak").Text = "峰值 " + Rate(peakUp);
            DrawCharts();
        }

        void DrawCharts()
        {
            DrawSpark(Get<Canvas>("ChartDown"), downHist, "Accent");
            DrawSpark(Get<Canvas>("ChartUp"), upHist, "Accent2");
        }

        void DrawSpark(Canvas c, long[] data, string colorKey)
        {
            if (c == null) return;
            double w = c.ActualWidth, h = c.ActualHeight;
            if (w < 10) w = 158;
            if (h < 10) h = 38;
            c.Children.Clear();

            SolidColorBrush sb = Application.Current.Resources[colorKey] as SolidColorBrush;
            Color col = sb != null ? sb.Color : Color.FromRgb(37, 99, 235);

            long max = 4096;
            for (int i = 0; i < data.Length; i++) if (data[i] > max) max = data[i];

            Point[] pts = new Point[data.Length];
            double step = w / (data.Length - 1);
            double topPad = 4, botPad = 3, usable = h - topPad - botPad;
            for (int i = 0; i < data.Length; i++)
            {
                double ratio = (double)data[i] / max;
                double y = h - botPad - ratio * usable;
                pts[i] = new Point(i * step, y);
            }

            // 平滑三次贝塞尔路径
            PathFigure lineFig = new PathFigure { StartPoint = pts[0], IsClosed = false };
            PathFigure areaFig = new PathFigure { StartPoint = new Point(0, h), IsClosed = true };
            areaFig.Segments.Add(new LineSegment(pts[0], false));

            for (int i = 0; i < pts.Length - 1; i++)
            {
                Point p0 = pts[i], p1 = pts[i + 1];
                double midX = (p0.X + p1.X) / 2.0;
                Point c1 = new Point(midX, p0.Y);
                Point c2 = new Point(midX, p1.Y);
                lineFig.Segments.Add(new BezierSegment(c1, c2, p1, true));
                areaFig.Segments.Add(new BezierSegment(c1, c2, p1, true));
            }
            areaFig.Segments.Add(new LineSegment(new Point(w, h), false));

            PathGeometry areaGeo = new PathGeometry(); areaGeo.Figures.Add(areaFig);
            LinearGradientBrush fill = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0), EndPoint = new Point(0, 1)
            };
            fill.GradientStops.Add(new GradientStop(Color.FromArgb(isDark ? (byte)85 : (byte)58, col.R, col.G, col.B), 0.0));
            fill.GradientStops.Add(new GradientStop(Color.FromArgb(4, col.R, col.G, col.B), 1.0));
            c.Children.Add(new System.Windows.Shapes.Path { Data = areaGeo, Fill = fill });

            PathGeometry lineGeo = new PathGeometry(); lineGeo.Figures.Add(lineFig);
            c.Children.Add(new System.Windows.Shapes.Path
            {
                Data = lineGeo,
                Stroke = new SolidColorBrush(col),
                StrokeThickness = 2.0,
                StrokeLineJoin = PenLineJoin.Round,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round
            });
        }

        // ---- 彩色结构化日志 ----
        void EnqueueLog(string s)
        {
            string kind = "sys", tag = "系统", text = s;
            if (s.StartsWith("拦截 ")) { kind = "block"; tag = "拦截"; text = s.Substring(3); }
            else if (s.StartsWith("代理 ")) { kind = "proxy"; tag = "代理"; text = s.Substring(3); }
            else if (s.StartsWith("直连 ")) { kind = "direct"; tag = "直连"; text = s.Substring(3); }
            else if (s.IndexOf("失败") >= 0 || s.IndexOf("出错") >= 0 || s.IndexOf("未知") >= 0) { kind = "warn"; tag = "提示"; }
            LogItem it = new LogItem { Time = DateTime.Now.ToString("HH:mm:ss"), Kind = kind, Tag = tag, Text = text };
            lock (logQueue) if (logQueue.Count < 500) logQueue.Enqueue(it);
        }

        bool LogFilter(object o)
        {
            LogItem it = (LogItem)o;
            if (Get<RadioButton>("LogProxy").IsChecked == true && it.Kind != "proxy") return false;
            if (Get<RadioButton>("LogDirect").IsChecked == true && it.Kind != "direct") return false;
            if (Get<RadioButton>("LogBlock").IsChecked == true && it.Kind != "block") return false;
            string q = Get<TextBox>("LogSearch").Text.Trim();
            if (q.Length > 0) return it.Text.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 || it.Tag.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
            return true;
        }

        void RefreshLogs()
        {
            logView.Refresh();
            Get<TextBlock>("CntLog").Text = logs.Count.ToString();
            Get<StackPanel>("LogEmpty").Visibility = logView.IsEmpty ? Visibility.Visible : Visibility.Collapsed;
        }

        // ---- IP 检测与历史库 ----
        bool IpFilter(object o)
        {
            IpRecord r = (IpRecord)o;
            if (Get<RadioButton>("IpOnlyProxy").IsChecked == true && r.Mode != "proxy") return false;
            if (Get<RadioButton>("IpOnlyDirect").IsChecked == true && r.Mode != "direct") return false;
            string q = Get<TextBox>("IpSearch").Text.Trim();
            if (q.Length > 0)
            {
                return (r.Ip != null && r.Ip.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                       (r.Location != null && r.Location.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                       (r.Isp != null && r.Isp.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                       (r.Asn != null && r.Asn.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                       (r.LastTime != null && r.LastTime.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
            }
            return true;
        }

        void RefreshIps()
        {
            ipView.Refresh();
            Get<TextBlock>("CntIp").Text = ipRecords.Count.ToString();
            Get<StackPanel>("IpEmpty").Visibility = ipView.IsEmpty ? Visibility.Visible : Visibility.Collapsed;
        }

        void IpRowClick(object s, RoutedEventArgs e)
        {
            FrameworkElement f = e.OriginalSource as FrameworkElement;
            IpRecord r = f == null ? null : f.DataContext as IpRecord;
            if (r != null && (string)f.Tag == "copyip") CopyText(r.Ip);
        }

        static void CopyText(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            try { Clipboard.SetText(text); } catch { }
        }

        void CheckIps(bool manual)
        {
            if (checkingIp) return;
            checkingIp = true;
            Get<TextBlock>("CheckIpLabel").Text = "检测中…";
            Get<Button>("BtnCheckIp").IsEnabled = false;
            if (manual) Get<TextBlock>("ChipIp").Text = "检测中…";

            ThreadPool.QueueUserWorkItem(delegate
            {
                string why;
                Net n = Net.Detect(out why);
                Net phys = n ?? Net.DetectPhys();
                bool hasTun = n != null && n.TunIdx != 0;

                IpInfo proxyInfo = null, directInfo = null;
                ManualResetEvent ev = new ManualResetEvent(false);
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try { directInfo = IpService.CheckDirect(phys); }
                    finally { ev.Set(); }
                });
                proxyInfo = IpService.CheckProxy(hasTun);
                ev.WaitOne(8000);
                ev.Close();

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    checkingIp = false;
                    Get<TextBlock>("CheckIpLabel").Text = "立即检测";
                    Get<Button>("BtnCheckIp").IsEnabled = true;
                    ApplyIpResult(proxyInfo, true);
                    ApplyIpResult(directInfo, false);
                }));
            });
        }

        void ApplyIpResult(IpInfo info, bool isProxy)
        {
            if (info == null) return;
            TextBlock ipTx = Get<TextBlock>(isProxy ? "ProxyIpText" : "DirectIpText");
            TextBlock geoTx = Get<TextBlock>(isProxy ? "ProxyIpGeo" : "DirectIpGeo");
            TextBlock metaTx = Get<TextBlock>(isProxy ? "ProxyIpMeta" : "DirectIpMeta");
            Border typeBg = Get<Border>(isProxy ? "ProxyTypeBg" : "DirectTypeBg");
            TextBlock typeTx = Get<TextBlock>(isProxy ? "ProxyTypeTx" : "DirectTypeTx");

            if (!string.IsNullOrEmpty(info.Error) || string.IsNullOrEmpty(info.Ip))
            {
                if (isProxy) { curProxyIp = null; Get<TextBlock>("ChipIp").Text = "未连接"; }
                else curDirectIp = null;
                ipTx.Text = "—";
                geoTx.Text = info.Error ?? "检测失败";
                metaTx.Text = "检测于 " + info.CheckedAt;
                typeTx.Text = "不可用";
                typeBg.SetResourceReference(Border.BackgroundProperty, "Well");
                typeTx.SetResourceReference(TextBlock.ForegroundProperty, "Sub");
                return;
            }

            if (isProxy)
            {
                curProxyIp = info.Ip;
                string shortLoc = info.Location;
                int dot = shortLoc.IndexOf('·');
                if (dot > 0) shortLoc = shortLoc.Substring(0, dot).Trim();
                Get<TextBlock>("ChipIp").Text = info.Ip + (shortLoc.Length > 0 ? " · " + shortLoc : "");
            }
            else curDirectIp = info.Ip;

            ipTx.Text = info.Ip;
            geoTx.Text = info.Location + (string.IsNullOrEmpty(info.Isp) ? "" : "  ·  " + info.Isp);
            metaTx.Text = (string.IsNullOrEmpty(info.Asn) ? "" : info.Asn + "  ·  ") + "检测于 " + info.CheckedAt;
            typeTx.Text = info.IpType;
            string bgKey = info.TypeKind == "home" ? "OkSoft" : info.TypeKind == "dc" ? "WarnSoft" : "Well";
            string fgKey = info.TypeKind == "home" ? "OkText" : info.TypeKind == "dc" ? "WarnText" : "Sub";
            typeBg.SetResourceReference(Border.BackgroundProperty, bgKey);
            typeTx.SetResourceReference(TextBlock.ForegroundProperty, fgKey);

            RecordIp(info);
        }

        void RecordIp(IpInfo info)
        {
            if (info == null || string.IsNullOrEmpty(info.Ip)) return;
            IpRecord latestSameMode = null;
            int latestIdx = -1;
            for (int i = 0; i < ipRecords.Count; i++)
            {
                if (ipRecords[i].Mode == info.Mode) { latestSameMode = ipRecords[i]; latestIdx = i; break; }
            }

            if (latestSameMode != null && string.Equals(latestSameMode.Ip, info.Ip, StringComparison.OrdinalIgnoreCase))
            {
                IpRecord updated = new IpRecord
                {
                    Mode = latestSameMode.Mode,
                    Ip = latestSameMode.Ip,
                    Location = string.IsNullOrEmpty(info.Location) ? latestSameMode.Location : info.Location,
                    Isp = string.IsNullOrEmpty(info.Isp) ? latestSameMode.Isp : info.Isp,
                    Asn = string.IsNullOrEmpty(info.Asn) ? latestSameMode.Asn : info.Asn,
                    IpType = string.IsNullOrEmpty(info.IpType) ? latestSameMode.IpType : info.IpType,
                    TypeKind = string.IsNullOrEmpty(info.TypeKind) ? latestSameMode.TypeKind : info.TypeKind,
                    FirstTime = latestSameMode.FirstTime,
                    LastTime = info.CheckedAt,
                    Count = latestSameMode.Count + 1
                };
                ipRecords.RemoveAt(latestIdx);
                ipRecords.Insert(0, updated);
            }
            else
            {
                ipRecords.Insert(0, new IpRecord
                {
                    Mode = info.Mode,
                    Ip = info.Ip,
                    Location = info.Location,
                    Isp = info.Isp,
                    Asn = info.Asn,
                    IpType = info.IpType,
                    TypeKind = info.TypeKind,
                    FirstTime = info.CheckedAt,
                    LastTime = info.CheckedAt,
                    Count = 1
                });
                EnqueueLog("记录新" + (info.Mode == "proxy" ? "代理" : "直连") + " IP：" + info.Ip + " (" + info.Location + ")");
            }
            while (ipRecords.Count > 2000) ipRecords.RemoveAt(ipRecords.Count - 1);
            if (!preview) IpStore.Save(ipRecords);
            RefreshIps();
        }

        void ExportIps()
        {
            if (ipRecords.Count == 0) { MessageBox.Show(this, "当前没有可导出的 IP 记录。", Title); return; }
            SaveFileDialog d = new SaveFileDialog
            {
                Title = "导出 IP 历史库",
                Filter = "CSV 表格 (*.csv)|*.csv",
                FileName = "IP历史记录_" + DateTime.Now.ToString("yyyyMMdd_HHmm") + ".csv"
            };
            if (d.ShowDialog(this) != true) return;
            try
            {
                IpStore.ExportCsv(d.FileName, ipRecords);
                MessageBox.Show(this, "已导出 " + ipRecords.Count + " 条 IP 记录到：\n" + d.FileName, Title);
            }
            catch (Exception ex) { MessageBox.Show(this, "导出失败：" + ex.Message, Title); }
        }

        void ClearIps()
        {
            if (ipRecords.Count == 0) return;
            if (MessageBox.Show(this, "确定清空全部 " + ipRecords.Count + " 条历史 IP 记录吗？", Title, MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            ipRecords.Clear();
            if (!preview) IpStore.Save(ipRecords);
            RefreshIps();
        }

        // ---- 流量统计（每次启动） ----
        void UpdateTrafficUi()
        {
            if (currentSession == null) return;
            Get<TextBlock>("CardDirectSum").Text = "本次本地 " + currentSession.DirectTotalText;
            Get<TextBlock>("CardProxySum").Text = "本次代理 " + currentSession.ProxyTotalText;
            Get<TextBlock>("CntTraffic").Text = sessions.Count.ToString();
            Get<TextBlock>("TrafficSub").Text = "共 " + sessions.Count + " 次启动记录";

            Get<TextBlock>("CurDur").Text = currentSession.DurationText;
            Get<TextBlock>("CurProxyTotal").Text = currentSession.ProxyTotalText;
            Get<TextBlock>("CurProxyDetail").Text = currentSession.ProxyDetail;
            Get<TextBlock>("CurDirectTotal").Text = currentSession.DirectTotalText;
            Get<TextBlock>("CurDirectDetail").Text = currentSession.DirectDetail;

            long allPu = 0, allPd = 0, allDu = 0, allDd = 0;
            foreach (TrafficSession s in sessions)
            {
                allPu += s.ProxyUp; allPd += s.ProxyDown;
                allDu += s.DirectUp; allDd += s.DirectDown;
            }
            Get<TextBlock>("AllProxyTotal").Text = TrafficSession.FormatBytes(allPu + allPd);
            Get<TextBlock>("AllProxyDetail").Text = "↓ " + TrafficSession.FormatBytes(allPd) + " · ↑ " + TrafficSession.FormatBytes(allPu);
            Get<TextBlock>("AllDirectTotal").Text = TrafficSession.FormatBytes(allDu + allDd);
            Get<TextBlock>("AllDirectDetail").Text = "↓ " + TrafficSession.FormatBytes(allDd) + " · ↑ " + TrafficSession.FormatBytes(allDu);
        }

        void ExportTraffic()
        {
            if (sessions.Count == 0) { MessageBox.Show(this, "当前没有可导出的流量记录。", Title); return; }
            SaveFileDialog d = new SaveFileDialog
            {
                Title = "导出流量统计记录",
                Filter = "CSV 表格 (*.csv)|*.csv",
                FileName = "流量统计_" + DateTime.Now.ToString("yyyyMMdd_HHmm") + ".csv"
            };
            if (d.ShowDialog(this) != true) return;
            try
            {
                TrafficStore.ExportCsv(d.FileName, sessions);
                MessageBox.Show(this, "已导出 " + sessions.Count + " 次启动流量记录到：\n" + d.FileName, Title);
            }
            catch (Exception ex) { MessageBox.Show(this, "导出失败：" + ex.Message, Title); }
        }

        void ClearTraffic()
        {
            if (sessions.Count <= 1) { MessageBox.Show(this, "目前只有本次运行记录，没有可清空的历史记录。", Title); return; }
            int past = sessions.Count - 1;
            if (MessageBox.Show(this, "确定清空过去的 " + past + " 条历史流量记录吗？（本次运行记录会保留）", Title, MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            while (sessions.Count > 1) sessions.RemoveAt(sessions.Count - 1);
            if (!preview) TrafficStore.Save(sessions);
            UpdateTrafficUi();
        }

        // ---- 列表 ----
        void Put(AppItem it) { it.Toggled = delegate(AppItem a) { a.Folder = a.IsProxy && Apps.FolderByDefault(a.Path); if (!a.IsProxy) a.Live = ""; Apply(); }; it.Rank(); byPath[it.Path] = it; items.Add(it); }

        bool Filter(object o)
        {
            AppItem a = (AppItem)o;
            string q = Get<TextBox>("Search").Text.Trim();
            if (q.Length > 0)
                return a.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 || a.Path.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
            return InTab(a, Get<RadioButton>("TabProxy").IsChecked == true ? 3 : Get<RadioButton>("TabRun").IsChecked == true ? 2 : Get<RadioButton>("TabAll").IsChecked == true ? 1 : 0);
        }

        static bool InTab(AppItem a, int tab)
        {
            switch (tab)
            {
                case 0: return a.Desktop;
                case 1: return a.Desktop || a.Installed || a.HasWindow || a.IsProxy;
                case 2: return a.Running;
                default: return a.IsProxy;
            }
        }

        void Resort()
        {
            foreach (AppItem a in items) a.Rank();
            view.Refresh();
            Counts();
        }

        void Counts()
        {
            int[] n = new int[4];
            List<KeyValuePair<AppItem, Rule>> on = new List<KeyValuePair<AppItem, Rule>>();
            foreach (AppItem a in items)
            {
                for (int t = 0; t < 4; t++) if (InTab(a, t)) n[t]++;
                if (a.IsProxy && a.Folder) on.Add(new KeyValuePair<AppItem, Rule>(a, a.ToRule()));
            }
            foreach (AppItem a in items)
            {
                string by = "";
                if (!a.IsProxy) foreach (KeyValuePair<AppItem, Rule> kv in on) if (kv.Value.Match(a.Path)) { by = "随“" + kv.Key.Name + "”走代理"; break; }
                a.Covered = by;
            }
            Get<TextBlock>("CntDesk").Text = n[0].ToString();
            Get<TextBlock>("CntAll").Text = n[1].ToString();
            Get<TextBlock>("CntRun").Text = n[2].ToString();
            Get<TextBlock>("CntProxy").Text = n[3].ToString();

            bool empty = view.IsEmpty;
            Get<StackPanel>("Empty").Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
            if (!empty) return;
            bool q = Get<TextBox>("Search").Text.Trim().Length > 0;
            bool d = Get<RadioButton>("TabProxy").IsChecked == true;
            Get<TextBlock>("EmptyTitle").Text = q ? "没有找到匹配的软件" : d ? "还没有软件走代理" : scanning ? "正在查找软件…" : "这里没有软件";
            Get<TextBlock>("EmptyText").Text = q ? "可以用右上角「添加程序」直接选择它的 exe" : d ? "打开某个软件右侧的开关，它就会走代理（其余软件默认直连）" : "";
        }

        void RowClick(object s, RoutedEventArgs e)
        {
            FrameworkElement f = e.OriginalSource as FrameworkElement;
            AppItem a = f == null ? null : f.DataContext as AppItem;
            if (a == null) return;
            if ((string)f.Tag == "scope") a.Folder = !a.Folder;
            else return;
            Apply();
        }

        List<Rule> Snapshot()
        {
            List<Rule> r = new List<Rule>();
            foreach (AppItem a in items) if (a.IsProxy) r.Add(a.ToRule());
            return r;
        }

        void Apply()
        {
            List<Rule> r = Snapshot();
            engine.SetRules(r);
            guard.SetRules(r);
            if (!preview)
            {
                try { Config.Save(r); }
                catch (IOException ex) { error = "保存失败：" + ex.Message; }
                catch (UnauthorizedAccessException ex) { error = "保存失败：" + ex.Message; }
            }
            Counts(); Sync();
        }

        void AddExe()
        {
            OpenFileDialog d = new OpenFileDialog { Title = "选择要走代理的程序", Filter = "程序 (*.exe)|*.exe", Multiselect = true, DereferenceLinks = true };
            if (d.ShowDialog(this) != true) return;
            foreach (string f in d.FileNames)
            {
                AppItem a;
                if (byPath.TryGetValue(f, out a)) a.IsProxy = true;
                else Put(new AppItem { Path = f, Root = Apps.RootOf(f), Name = Icons.NameOf(f), IsProxy = true, Folder = Apps.FolderByDefault(f), Icon = Icons.Load(f) });
            }
            Apply(); Resort(); Scan();
        }

        // 桌面、开始菜单、Steam、应用商店
        void ScanInstalled()
        {
            HashSet<string> known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (AppItem a in items) if (a.Desktop || a.Installed) known.Add(a.Path);
            Thread th = new Thread(delegate()
            {
                List<Installed> list = new List<Installed>();
                Dictionary<string, ImageSource> pics = new Dictionary<string, ImageSource>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (Installed i in Apps.Find())
                    {
                        if (IsProxyCore(i.Path) || string.Equals(i.Path, Assembly.GetExecutingAssembly().Location, StringComparison.OrdinalIgnoreCase)) continue;
                        list.Add(i);
                        if (!known.Contains(i.Path)) pics[i.Path] = i.IconFile != null ? Icons.Load(i.IconFile, i.IconIndex) : Icons.Load(i.Path);
                    }
                }
                catch (Exception ex) { EnqueueLog("查找软件出错：" + ex.Message); return; }
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (Installed i in list)
                    {
                        seen.Add(i.Path);
                        AppItem a;
                        if (!byPath.TryGetValue(i.Path, out a)) Put(a = new AppItem { Path = i.Path, Root = Apps.RootOf(i.Path), Name = i.Name });
                        a.Name = i.Name; a.Desktop = i.Desktop; a.Installed = true;
                        if (pics.ContainsKey(i.Path)) a.Icon = pics[i.Path];
                    }
                    foreach (AppItem a in items) if (!seen.Contains(a.Path)) a.Desktop = a.Installed = false;
                    Resort(); Scan();
                }));
            });
            th.SetApartmentState(ApartmentState.STA);
            th.IsBackground = true;
            th.Start();
        }

        // 后台线程扫描，避免界面卡顿
        void Scan()
        {
            if (scanning) return;
            scanning = true;
            HashSet<string> known = new HashSet<string>(byPath.Keys, StringComparer.OrdinalIgnoreCase);
            ThreadPool.QueueUserWorkItem(delegate
            {
                Dictionary<string, Found> found = new Dictionary<string, Found>(StringComparer.OrdinalIgnoreCase);
                try { found = Find(known); }
                catch (Exception ex) { EnqueueLog("扫描出错：" + ex.Message); }
                Dispatcher.BeginInvoke(new Action(delegate { Merge(found); }));
            });
        }

        static Dictionary<string, Found> Find(HashSet<string> known)
        {
            HashSet<int> net = new HashSet<int>(), win = new HashSet<int>();
            foreach (bool tcp in new bool[] { true, false })
                Procs.Walk(tcp, delegate(uint ip, int port, int pid) { net.Add(pid); });
            foreach (Process p in Process.GetProcesses())
                using (p)
                {
                    try { if (p.MainWindowHandle != IntPtr.Zero && p.MainWindowTitle.Length > 0) win.Add(p.Id); }
                    catch (InvalidOperationException) { }
                }
            net.UnionWith(win);
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            string self = Assembly.GetExecutingAssembly().Location;
            Dictionary<string, Found> r = new Dictionary<string, Found>(StringComparer.OrdinalIgnoreCase);
            foreach (int pid in net)
            {
                string path = Procs.PathOf(pid);
                if (path == null || path.StartsWith(sys, StringComparison.OrdinalIgnoreCase)) continue;
                if (string.Equals(path, self, StringComparison.OrdinalIgnoreCase) || IsProxyCore(path)) continue;
                Found f;
                if (!r.TryGetValue(path, out f))
                {
                    r[path] = f = new Found { Path = path };
                    if (!known.Contains(path)) { f.Name = Icons.NameOf(path); f.Icon = Icons.Load(path); }
                }
                if (win.Contains(pid)) f.HasWindow = true;
            }
            return r;
        }

        static bool IsProxyCore(string path)
        {
            string f = System.IO.Path.GetFileName(path).ToLowerInvariant();
            foreach (string k in new string[] { "mihomo", "clash", "tagtunnel", "tag-helper", "sing-box", "xray", "v2ray" })
                if (f.Contains(k)) return true;
            return string.Equals(f, "tag.exe");
        }

        void Merge(Dictionary<string, Found> found)
        {
            scanning = false;
            if (found.Count == 0) { Counts(); return; }
            bool changed = false;
            foreach (Found f in found.Values)
            {
                AppItem a;
                if (byPath.TryGetValue(f.Path, out a))
                {
                    a.Running = true;
                    if (f.HasWindow && !a.HasWindow) { a.HasWindow = true; changed = true; }
                }
                else Put(new AppItem { Path = f.Path, Root = Apps.RootOf(f.Path), Name = f.Name, Icon = f.Icon, HasWindow = f.HasWindow, Running = true });
            }
            foreach (AppItem a in new List<AppItem>(items))
            {
                if (found.ContainsKey(a.Path)) continue;
                if (a.IsProxy || a.Desktop || a.Installed)
                {
                    bool run = false;
                    foreach (string p in found.Keys) if (a.Match(p)) { run = true; break; }
                    if (a.Running != run) { a.Running = run; changed = true; }
                    a.HasWindow = false;
                }
                else { items.Remove(a); byPath.Remove(a.Path); }
            }
            if (changed) view.Refresh();
            Counts();
        }

        // ---- 状态 ----
        void Sync()
        {
            string why = null;
            Net n = want ? Net.Detect(out why) : null;
            Net phys = n ?? Net.DetectPhys();
            if (!preview)
            {
                if (n == null) engine.Stop();
                else if (error == null && (!engine.Running || engine.Current.Key != n.Key))
                {
                    try { engine.Start(n); } catch (Exception ex) { error = ex.Message; }
                }

                if (!killSwitch || phys == null) guard.Stop();
                else if (guardError == null && (!guard.Running || guard.PhysIdx != phys.PhysIdx))
                {
                    try { guard.Start(phys); } catch (Exception ex) { guardError = ex.Message; }
                }

                string nk = n != null ? n.Key : (phys != null ? "phys/" + phys.PhysIdx + "/" + phys.PhysIp : "");
                if (lastNetKey != null && lastNetKey != nk && nk.Length > 0) CheckIps(false);
                lastNetKey = nk;
            }
            UpdateKillHint();
            int c = 0;
            foreach (AppItem a in items) if (a.IsProxy) c++;
            bool sysProxy = want && SystemProxyOn();

            Get<TextBlock>("ChipTun").Text = n != null ? n.TunName : "未连接";
            Get<TextBlock>("ChipPhys").Text = phys != null ? phys.PhysName : "未检测";
            Get<TextBlock>("SideNet").Text = n != null ? n.TunName + " / " + n.PhysName : (why ?? "已暂停分流");

            if (!want) Show("已停用", "已关闭分流，所有软件照常走代理", "已暂停", "\uE769", "Well", "Sub", "Track");
            else if (error != null) Show("无法启动", error, "异常", "\uE783", "BadSoft", "BadText", "BadText");
            else if (n == null) Show("等待代理", killSwitch && guard.Running ? why + "（已拦截选中软件防止直连泄漏）" : why, "等待中", "\uE7BA", "WarnSoft", "WarnText", "WarnText");
            else if (sysProxy) Show("部分软件可能不生效", "系统代理已打开，遵循系统代理的软件可能仍会走代理", "注意", "\uE7BA", "WarnSoft", "WarnText", "WarnText");
            else Show(c == 0 ? "全部软件默认直连" : "已设 " + c + " 个软件走代理",
                      c == 0 ? "所有软件经“" + n.PhysName + "”直连，打开开关可指定软件走 " + n.TunName : "选中软件走 " + n.TunName + "，其余软件默认经“" + n.PhysName + "”直连",
                      "分流运行中", "\uE73E", "OkSoft", "OkText", "OkDot");
            if (tray != null) tray.Text = Title + (engine.Running ? " · 运行中" : guard.Running ? " · 防泄漏守护中" : " · 未生效");
        }

        void ApplyDnsGuard(bool enable, bool logChange)
        {
            const string keyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
            try
            {
                using (RegistryKey k = Registry.LocalMachine.CreateSubKey(keyPath))
                {
                    if (k != null)
                    {
                        if (enable) k.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
                        else k.DeleteValue("DisableSmartNameResolution", false);
                    }
                }
                Native.DnsFlushResolverCache();
                dnsError = null;
                if (logChange) EnqueueLog(enable ? "已开启防 DNS 泄漏（禁用 Windows SMHNR 多网卡并发查询）" : "已关闭防 DNS 泄漏（恢复 Windows 默认 DNS 策略）");
            }
            catch (Exception ex)
            {
                dnsError = "DNS 策略写入失败：" + ex.Message;
                EnqueueLog(dnsError);
            }
        }

        void UpdateKillHint()
        {
            TextBlock hint = Get<TextBlock>("KillHint");
            TextBlock icon = Get<TextBlock>("KillIcon");
            TextBlock dicon = Get<TextBlock>("DnsIcon");
            Border card = Get<Border>("KillCard");
            if (hint == null || icon == null || dicon == null || card == null) return;
            long blk = guard.BlockedCount;
            dicon.SetResourceReference(TextBlock.ForegroundProperty, dnsError != null ? "BadText" : dnsGuard ? "Accent" : "Sub");

            if (guardError != null || dnsError != null)
            {
                hint.Text = guardError ?? dnsError;
                icon.SetResourceReference(TextBlock.ForegroundProperty, "BadText");
                card.SetResourceReference(Border.BorderBrushProperty, "BadText");
            }
            else if (!killSwitch && !dnsGuard)
            {
                hint.Text = "两项防护均已关闭";
                icon.SetResourceReference(TextBlock.ForegroundProperty, "Sub");
                card.SetResourceReference(Border.BorderBrushProperty, "Stroke");
            }
            else if (!killSwitch)
            {
                hint.Text = "防直连已关 · DNS 防护中";
                icon.SetResourceReference(TextBlock.ForegroundProperty, "Sub");
                card.SetResourceReference(Border.BorderBrushProperty, "AccentBorder");
            }
            else
            {
                string dnsPart = dnsGuard ? " · DNS 防护中" : "";
                hint.Text = (blk > 0 ? "已拦截 " + blk + " 次" : "拦截 0 次") + dnsPart;
                icon.SetResourceReference(TextBlock.ForegroundProperty, blk > 0 ? "BadText" : "Accent");
                card.SetResourceReference(Border.BorderBrushProperty, "AccentBorder");
            }
        }

        void Show(string title, string detail, string badgeText, string icon, string bg, string fg, string dotColor)
        {
            Get<TextBlock>("Title").Text = title;
            Get<TextBlock>("Detail").Text = detail;
            Get<TextBlock>("BadgeText").Text = badgeText;
            TextBlock t = Get<TextBlock>("BadgeIcon");
            t.Text = icon;
            t.SetResourceReference(TextBlock.ForegroundProperty, fg);
            Get<TextBlock>("BadgeText").SetResourceReference(TextBlock.ForegroundProperty, fg);
            Get<Border>("Badge").SetResourceReference(Border.BackgroundProperty, bg);
            Get<TextBlock>("SideState").Text = badgeText;
            Get<Ellipse>("SideDot").SetResourceReference(Shape.FillProperty, dotColor);
        }

        static bool SystemProxyOn()
        {
            object v = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings", "ProxyEnable", 0);
            return v is int && (int)v == 1;
        }

        static string Rate(long b)
        {
            if (b >= 1 << 20) return (b / 1048576.0).ToString("0.0") + " MB/s";
            return (b / 1024) + " KB/s";
        }

        void Tick()
        {
            ticks++;
            if (ticks % 3 == 0) Sync();
            if (ticks % 300 == 0 && !preview) CheckIps(false); // 每 5 分钟自动巡检一次出口 IP，自动入库
            if (ticks % 120 == 0 && IsVisible) ScanInstalled();
            else if (ticks % 8 == 0 && IsVisible) Scan();

            bool gotLog = false;
            lock (logQueue)
                while (logQueue.Count > 0) { logs.Insert(0, logQueue.Dequeue()); gotLog = true; }
            while (logs.Count > 300) logs.RemoveAt(logs.Count - 1);
            if (gotLog) RefreshLogs();

            Dictionary<string, Stat> now = engine.Stats();
            long up = 0, down = 0;
            foreach (KeyValuePair<string, Stat> kv in now)
            {
                Stat old;
                last.TryGetValue(kv.Key, out old);
                long du = kv.Value.Up - (old == null ? 0 : old.Up);
                long dd = kv.Value.Down - (old == null ? 0 : old.Down);
                if (du > 0) up += du;
                if (dd > 0) down += dd;
            }
            last = now;
            Get<TextBlock>("Down").Text = Rate(down);
            Get<TextBlock>("Up").Text = Rate(up);
            PushRate(down, up);
            UpdateKillHint();

            if (currentSession != null)
            {
                currentSession.Touch(engine.Totals());
                UpdateTrafficUi();
                if (ticks % 15 == 0 && !preview) TrafficStore.Save(sessions);
            }

            Dictionary<string, int> pstats = engine.ProxyStats();
            foreach (AppItem a in items)
            {
                if (!a.IsProxy) continue;
                Rule r = a.ToRule();
                int c = 0;
                foreach (KeyValuePair<string, int> kv in pstats) if (r.Match(kv.Key)) c += kv.Value;
                a.Live = c == 0 ? "" : c + " 个代理连接";
            }
        }
    }

    static class Icons
    {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern int SHDefExtractIconW(string file, int index, uint flags, out IntPtr large, IntPtr small, uint size);
        [DllImport("user32.dll")]
        static extern bool DestroyIcon(IntPtr h);

        public static BitmapSource Load(string path) { return Load(path, 0); }

        public static BitmapSource Load(string path, int index)
        {
            IntPtr h = IntPtr.Zero;
            try
            {
                if (SHDefExtractIconW(path, index, 0, out h, IntPtr.Zero, 64) != 0 || h == IntPtr.Zero) return From(System.Drawing.SystemIcons.Application.Handle);
                return From(h);
            }
            finally { if (h != IntPtr.Zero) DestroyIcon(h); }
        }

        static BitmapSource From(IntPtr h)
        {
            BitmapSource b = Imaging.CreateBitmapSourceFromHIcon(h, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            b.Freeze();
            return b;
        }

        public static string NameOf(string path)
        {
            try
            {
                string d = FileVersionInfo.GetVersionInfo(path).FileDescription;
                if (!string.IsNullOrWhiteSpace(d)) return d.Trim();
            }
            catch (FileNotFoundException) { }
            return System.IO.Path.GetFileNameWithoutExtension(path);
        }
    }
}
