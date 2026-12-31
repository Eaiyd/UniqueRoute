using System.Diagnostics;
using UniqueRoute.Models;
using UniqueRoute.Services;

namespace UniqueRoute;

public sealed class MainForm : Form
{
    // Dark Mode Color Palette
    private static readonly Color BgColor = Color.FromArgb(15, 17, 23);         // #0F1117
    private static readonly Color CardColor = Color.FromArgb(26, 29, 39);       // #1A1D27
    private static readonly Color BorderColor = Color.FromArgb(37, 42, 58);     // #252A3A
    private static readonly Color TextColor = Color.FromArgb(230, 234, 242);    // #E6EAF2
    private static readonly Color MutedColor = Color.FromArgb(148, 163, 184);   // #94A3B8
    private static readonly Color AccentColor = Color.FromArgb(59, 130, 246);   // #3B82F6
    private static readonly Color ConnectedColor = Color.FromArgb(34, 197, 94); // #22C55E
    private static readonly Color WarningColor = Color.FromArgb(245, 158, 11);  // #F59E0B
    private static readonly Color ErrorColor = Color.FromArgb(239, 68, 68);     // #EF4444
    private static readonly Color InputBgColor = Color.FromArgb(19, 22, 31);

    private readonly LoggerService _logger;
    private readonly AppConfig _config;
    private readonly UsedIpStore _usedIpStore;
    private readonly ProcessCleanup _processCleanup;
    private readonly TorController _torController;
    private readonly ProxyScraperService _scraper;
    private readonly HealthCheckPool _healthPool;
    private readonly LocalSocks5Server _socks5Server;
    private readonly ProxiFyreManager _proxiFyre;
    private readonly DependencyManager _deps;
    private GlobalHotkey? _globalHotkey;

    private EngineConnectionState _state = EngineConnectionState.Disconnected;
    private CancellationTokenSource? _engineCts;
    private bool _shuttingDown;

    // Header Controls
    private Label _lblStatusBadge = null!;
    private Label _lblActiveIp = null!;
    private Label _lblSourceBadge = null!;
    private Label _lblLatency = null!;
    private Label _lblKillSwitch = null!;
    private Label _lblProxiFyreLive = null!;

    // Primary Action Row
    private Button _btnConnect = null!;
    private Button _btnRefresh = null!;
    private Button _btnDisconnect = null!;
    private Label _lblHotkeyHint = null!;

    // Counters Strip
    private Label _lblUsedCount = null!;
    private Label _lblWarmCount = null!;
    private Label _lblSkippedCount = null!;
    private Label _lblRawPoolCount = null!;

    // Tab 1: Dashboard
    private DataGridView _gridApps = null!;
    private TextBox _txtHealthUrl = null!;
    private Label _lblHealthResult = null!;
    private Label _lblNoLeakResult = null!;
    private Label _lblAppCheckResult = null!;

    // Tab 2: Sources & Settings
    private CheckBox _chkTor = null!;
    private CheckBox _chkSocks5Feeds = null!;
    private CheckBox _chkHttpFeeds = null!;
    private TextBox _txtFeedUrls = null!;
    private NumericUpDown _numLocalPort = null!;
    private NumericUpDown _numTorSocksPort = null!;
    private NumericUpDown _numTorControlPort = null!;
    private NumericUpDown _numTimeout = null!;
    private NumericUpDown _numConcurrency = null!;
    private NumericUpDown _numWarmTarget = null!;
    private NumericUpDown _numMaxRetries = null!;
    private CheckBox _chkAutoConnect = null!;
    private CheckBox _chkRotatePerConn = null!;
    private TextBox _txtHotkey = null!;
    private ComboBox _cmbDnsMode = null!;
    private CheckBox _chkApiPrecheck = null!;
    private TextBox _txtApiPrecheckUrl = null!;

    // Tab 3: Used IPs & History
    private TextBox _txtHistorySearch = null!;
    private DataGridView _gridHistory = null!;

    // Tab 4: Logs & Setup
    private RichTextBox _rtbLogs = null!;
    private Label _lblAdminStatus = null!;
    private Label _lblDriverStatus = null!;
    private Label _lblProxiFyreStatus = null!;
    private Label _lblTorStatus = null!;
    private Button _btnDownloadDeps = null!;

    private readonly System.Windows.Forms.Timer _uiRefreshTimer;

    public MainForm(LoggerService logger)
    {
        _logger = logger;
        _config = AppConfig.Load();
        _usedIpStore = new UsedIpStore(_logger);
        _processCleanup = new ProcessCleanup(_logger);
        _processCleanup.CleanupOrphansFromDeps();

        _torController = new TorController(_logger, _processCleanup);
        _scraper = new ProxyScraperService(_logger);
        _healthPool = new HealthCheckPool(_logger, _usedIpStore, _torController, _scraper);
        _socks5Server = new LocalSocks5Server(_logger)
        {
            PerConnectionCandidateProvider = AcquireFreshUniqueForConnectionAsync
        };
        _proxiFyre = new ProxiFyreManager(_logger, _processCleanup);
        _proxiFyre.ProcessExitedUnexpectedly += _ =>
        {
            if (!IsDisposed && !_shuttingDown)
                try { BeginInvoke(UpdateHeaderVisuals); } catch { }
        };
        _deps = new DependencyManager(_logger);

        _socks5Server.UpstreamError += msg =>
        {
            if (!_shuttingDown && _state == EngineConnectionState.Connected)
            {
                _logger.Warn(msg);
            }
        };

        _logger.EntryAdded += OnLogEntryAdded;
        _usedIpStore.StoreChanged += UpdateCountersSafe;
        _healthPool.PoolStatsChanged += UpdateCountersSafe;

        InitializeUi();
        LoadConfigIntoControls();
        RefreshEnvironmentBadges();
        RefreshTargetAppsGrid();
        RefreshHistoryGrid();
        UpdateHeaderVisuals();
        UpdateCounters();

        _uiRefreshTimer = new System.Windows.Forms.Timer { Interval = 1500 };
        _uiRefreshTimer.Tick += (_, _) =>
        {
            if (!IsDisposed) UpdateCounters();
        };
        _uiRefreshTimer.Start();

        Shown += OnFormShown;
        FormClosing += OnFormClosing;
    }

    private async void OnFormShown(object? sender, EventArgs e)
    {
        _globalHotkey = new GlobalHotkey(Handle, 9001, _logger);
        _globalHotkey.TryRegister(_config.RefreshHotkey);

        // Background self-IP detection on startup
        _ = Task.Run(async () =>
        {
            try
            {
                var selfIp = await _healthPool.DetectRealPublicIpAsync(CancellationToken.None).ConfigureAwait(false);
                if (selfIp != null)
                {
                    _logger.Info($"Real ISP public IP detected & leak-guarded: {selfIp}");
                }
                else
                {
                    _logger.Warn("Could not detect real ISP public IP on startup (will retry on Connect).");
                }
            }
            catch { }
        });

        if (_config.AutoConnectOnLaunch)
        {
            await ConnectAsync();
        }
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == GlobalHotkey.WmHotkey && _globalHotkey != null && m.WParam.ToInt32() == _globalHotkey.Id)
        {
            if (_state == EngineConnectionState.Connected)
            {
                _ = RefreshAndBlacklistAsync();
            }
            return;
        }
        base.WndProc(ref m);
    }

    private void InitializeUi()
    {
        Text = "UniqueRoute — Per-App Rotating Unique-IP Router";
        Size = new Size(1060, 760);
        MinimumSize = new Size(920, 640);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = BgColor;
        ForeColor = TextColor;
        Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);
        try
        {
            var exePath = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
                Icon = Icon.ExtractAssociatedIcon(exePath);
        }
        catch { }

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4,
            Padding = new Padding(12),
            BackColor = BgColor
        };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); // Status Header
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); // Action Row
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); // Counters Strip
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); // Tabs

        root.Controls.Add(BuildStatusHeaderCard(), 0, 0);
        root.Controls.Add(BuildActionRow(), 0, 1);
        root.Controls.Add(BuildCountersStrip(), 0, 2);
        root.Controls.Add(BuildTabs(), 0, 3);

        Controls.Add(root);
    }

    private Control BuildStatusHeaderCard()
    {
        var card = CreateCardPanel(new Padding(14, 12, 14, 12));
        card.AutoSize = true;
        card.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        card.Dock = DockStyle.Fill;
        card.Margin = new Padding(0, 0, 0, 10);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            ColumnCount = 6,
            RowCount = 1,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            BackColor = CardColor
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); // Badge
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); // IP + Copy
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); // Source
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); // Latency
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); // Kill-Switch
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); // ProxiFyre Live

        _lblStatusBadge = new Label
        {
            Text = "DISCONNECTED",
            AutoSize = true,
            Padding = new Padding(10, 6, 10, 6),
            Margin = new Padding(0, 2, 16, 2),
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            BackColor = ErrorColor,
            ForeColor = Color.White,
            Anchor = AnchorStyles.Left
        };

        var ipFlow = new FlowLayoutPanel
        {
            AutoSize = true,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
            BackColor = CardColor,
            Anchor = AnchorStyles.Left
        };
        _lblActiveIp = new Label
        {
            Text = "—",
            AutoSize = true,
            Font = new Font("Consolas", 18f, FontStyle.Bold),
            ForeColor = TextColor,
            Margin = new Padding(0, 0, 10, 0)
        };
        var btnCopyIp = CreateStyledButton("Copy IP", BorderColor, TextColor, 76, 30);
        btnCopyIp.Margin = new Padding(0, 3, 0, 0);
        btnCopyIp.Click += (_, _) =>
        {
            var ip = _socks5Server.ActiveCandidate?.VerifiedExitIp;
            if (!string.IsNullOrWhiteSpace(ip))
            {
                try
                {
                    Clipboard.SetText(ip);
                    _logger.Info($"Copied active IP to clipboard: {ip}");
                }
                catch (Exception ex)
                {
                    _logger.Warn($"Clipboard is busy; could not copy IP: {ex.Message}");
                }
            }
        };
        ipFlow.Controls.Add(_lblActiveIp);
        ipFlow.Controls.Add(btnCopyIp);

        _lblSourceBadge = new Label
        {
            Text = "Source: —",
            AutoSize = true,
            Padding = new Padding(10, 5, 10, 5),
            Margin = new Padding(8, 2, 8, 2),
            BackColor = BorderColor,
            ForeColor = TextColor,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            Anchor = AnchorStyles.Right
        };

        _lblLatency = new Label
        {
            Text = "Latency: —",
            AutoSize = true,
            Padding = new Padding(8, 5, 8, 5),
            Margin = new Padding(4, 2, 8, 2),
            ForeColor = MutedColor,
            Anchor = AnchorStyles.Right
        };

        _lblKillSwitch = new Label
        {
            Text = "Kill-Switch: STANDBY",
            AutoSize = true,
            Padding = new Padding(10, 5, 10, 5),
            Margin = new Padding(4, 2, 0, 2),
            BackColor = BorderColor,
            ForeColor = MutedColor,
            Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
            Anchor = AnchorStyles.Right
        };

        layout.Controls.Add(_lblStatusBadge, 0, 0);
        layout.Controls.Add(ipFlow, 1, 0);
        layout.Controls.Add(_lblSourceBadge, 2, 0);
        layout.Controls.Add(_lblLatency, 3, 0);
        _lblProxiFyreLive = new Label
        {
            Text = "ProxiFyre: OFF",
            AutoSize = true,
            Padding = new Padding(10, 5, 10, 5),
            Margin = new Padding(6, 2, 0, 2),
            BackColor = BorderColor,
            ForeColor = MutedColor,
            Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
            Anchor = AnchorStyles.Right
        };
        layout.Controls.Add(_lblKillSwitch, 4, 0);
        layout.Controls.Add(_lblProxiFyreLive, 5, 0);

        card.Controls.Add(layout);
        return card;
    }

    private Control BuildActionRow()
    {
        var panel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.LeftToRight,
            Margin = new Padding(0, 0, 0, 10),
            BackColor = BgColor
        };

        _btnConnect = CreateStyledButton("Connect", ConnectedColor, Color.FromArgb(10, 20, 12), 140, 38);
        _btnConnect.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
        _btnConnect.Click += async (_, _) => await ConnectAsync();

        _btnRefresh = CreateStyledButton("Refresh & Blacklist IP", AccentColor, Color.White, 210, 38);
        _btnRefresh.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
        _btnRefresh.Margin = new Padding(10, 0, 10, 0);
        _btnRefresh.Enabled = false;
        _btnRefresh.Click += async (_, _) => await RefreshAndBlacklistAsync();

        _btnDisconnect = CreateStyledButton("Disconnect", ErrorColor, Color.White, 130, 38);
        _btnDisconnect.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
        _btnDisconnect.Enabled = false;
        _btnDisconnect.Click += (_, _) => DisconnectEngine();

        _lblHotkeyHint = new Label
        {
            Text = $"Hotkey: {_config.RefreshHotkey}",
            AutoSize = true,
            ForeColor = MutedColor,
            Margin = new Padding(14, 11, 0, 0)
        };

        panel.Controls.Add(_btnConnect);
        panel.Controls.Add(_btnRefresh);
        panel.Controls.Add(_btnDisconnect);
        panel.Controls.Add(_lblHotkeyHint);
        return panel;
    }

    private Control BuildCountersStrip()
    {
        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 4,
            RowCount = 1,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 10),
            BackColor = BgColor
        };
        for (int i = 0; i < 4; i++)
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));

        _lblUsedCount = CreateCounterCard(grid, 0, "USED UNIQUE IPS", "0");
        _lblWarmCount = CreateCounterCard(grid, 1, "WARM READY QUEUE", "0");
        _lblSkippedCount = CreateCounterCard(grid, 2, "SKIPPED (DEAD/DUP)", "0");
        _lblRawPoolCount = CreateCounterCard(grid, 3, "RAW POOL SIZE", "0");

        return grid;
    }

    private Label CreateCounterCard(TableLayoutPanel parent, int col, string title, string value)
    {
        var card = CreateCardPanel(new Padding(12, 8, 12, 8));
        card.AutoSize = true;
        card.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        card.Margin = new Padding(col == 0 ? 0 : 5, 0, col == 3 ? 0 : 5, 0);

        var stack = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            ColumnCount = 1,
            RowCount = 2,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            BackColor = CardColor
        };
        var lblTitle = new Label
        {
            Text = title,
            AutoSize = true,
            ForeColor = MutedColor,
            Font = new Font("Segoe UI", 7.8f, FontStyle.Bold)
        };
        var lblValue = new Label
        {
            Text = value,
            AutoSize = true,
            ForeColor = TextColor,
            Font = new Font("Consolas", 14f, FontStyle.Bold),
            Margin = new Padding(0, 2, 0, 0)
        };
        stack.Controls.Add(lblTitle, 0, 0);
        stack.Controls.Add(lblValue, 0, 1);
        card.Controls.Add(stack);
        parent.Controls.Add(card, col, 0);
        return lblValue;
    }

    private Control BuildTabs()
    {
        var tabs = new TabControl
        {
            Dock = DockStyle.Fill,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular)
        };

        tabs.TabPages.Add(BuildDashboardTab());
        tabs.TabPages.Add(BuildSettingsTab());
        tabs.TabPages.Add(BuildHistoryTab());
        tabs.TabPages.Add(BuildLogsAndSetupTab());

        return tabs;
    }

    private TabPage BuildDashboardTab()
    {
        var page = new TabPage("Dashboard") { BackColor = BgColor, Padding = new Padding(10) };
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2,
            BackColor = BgColor
        };
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 60));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 40));

        // Card 1: Target .exe manager
        var appsCard = CreateCardPanel(new Padding(12));
        appsCard.Margin = new Padding(0, 0, 0, 10);
        var appsLayout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, BackColor = CardColor };
        appsLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        appsLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var toolbar = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, BackColor = CardColor, Margin = new Padding(0, 0, 0, 8) };
        var btnAddExe = CreateStyledButton("Add .exe...", AccentColor, Color.White, 110, 32);
        btnAddExe.Click += OnAddExeClicked;

        var btnRemoveExe = CreateStyledButton("Remove Selected", BorderColor, TextColor, 130, 32);
        btnRemoveExe.Margin = new Padding(8, 0, 0, 0);
        btnRemoveExe.Click += OnRemoveExeClicked;

        var btnLaunchApp = CreateStyledButton("Launch Selected App", ConnectedColor, Color.FromArgb(10, 20, 12), 160, 32);
        btnLaunchApp.Margin = new Padding(8, 0, 0, 0);
        btnLaunchApp.Click += OnLaunchSelectedAppClicked;

        var btnCheckApp = CreateStyledButton("Check App Routing", BorderColor, TextColor, 150, 32);
        btnCheckApp.Margin = new Padding(8, 0, 0, 0);
        btnCheckApp.Click += OnCheckAppRoutingClicked;

        _lblAppCheckResult = new Label
        {
            Text = "Select an app and click Check App Routing after connecting.",
            AutoSize = true,
            ForeColor = MutedColor,
            Margin = new Padding(12, 8, 0, 0)
        };
        toolbar.WrapContents = true;
        toolbar.Controls.Add(btnAddExe);
        toolbar.Controls.Add(btnRemoveExe);
        toolbar.Controls.Add(btnLaunchApp);
        toolbar.Controls.Add(btnCheckApp);
        toolbar.Controls.Add(_lblAppCheckResult);

        _gridApps = CreateDarkGrid();
        _gridApps.Columns.Add(new DataGridViewCheckBoxColumn { Name = "Enabled", HeaderText = "Enabled", Width = 75 });
        _gridApps.Columns.Add(new DataGridViewCheckBoxColumn { Name = "IncludeChildren", HeaderText = "Include Children", Width = 120 });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "FileName", HeaderText = "Executable", Width = 180, ReadOnly = true });
        _gridApps.Columns.Add(new DataGridViewTextBoxColumn { Name = "FilePath", HeaderText = "Full Path", AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, ReadOnly = true });
        _gridApps.CellValueChanged += OnTargetAppCellChanged;
        _gridApps.CurrentCellDirtyStateChanged += (_, _) =>
        {
            if (_gridApps.IsCurrentCellDirty)
                _gridApps.CommitEdit(DataGridViewDataErrorContexts.Commit);
        };

        appsLayout.Controls.Add(toolbar, 0, 0);
        appsLayout.Controls.Add(_gridApps, 0, 1);
        appsCard.Controls.Add(appsLayout);

        // Card 2: Quick Health Test + No-Leak Self-Test
        var testCard = CreateCardPanel(new Padding(12));
        var testLayout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, AutoSize = true, BackColor = CardColor };
        testLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        testLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        testLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var testTitle = new Label
        {
            Text = "QUICK API HEALTH TEST & NO-LEAK VERIFICATION",
            AutoSize = true,
            ForeColor = MutedColor,
            Font = new Font("Segoe UI", 8.2f, FontStyle.Bold),
            Margin = new Padding(0, 0, 0, 8)
        };

        var urlRow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, BackColor = CardColor };
        _txtHealthUrl = new TextBox
        {
            Width = 430,
            BackColor = InputBgColor,
            ForeColor = TextColor,
            BorderStyle = BorderStyle.FixedSingle,
            Text = _config.HealthTestUrl
        };
        var btnTestUrl = CreateStyledButton("Test Through Active IP", AccentColor, Color.White, 170, 29);
        btnTestUrl.Margin = new Padding(8, 0, 8, 0);
        btnTestUrl.Click += async (_, _) => await RunApiHealthTestAsync();

        _lblHealthResult = new Label
        {
            Text = "Ready",
            AutoSize = true,
            ForeColor = MutedColor,
            Margin = new Padding(4, 6, 0, 0)
        };
        urlRow.Controls.Add(_txtHealthUrl);
        urlRow.Controls.Add(btnTestUrl);
        urlRow.Controls.Add(_lblHealthResult);

        var leakRow = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, BackColor = CardColor, Margin = new Padding(0, 12, 0, 0) };
        var btnNoLeak = CreateStyledButton("Verify No-Leak Self-Test", BorderColor, TextColor, 200, 32);
        btnNoLeak.Click += async (_, _) => await RunNoLeakSelfTestAsync();
        _lblNoLeakResult = new Label
        {
            Text = "Compares your direct ISP public IP vs proxied exit IP.",
            AutoSize = true,
            ForeColor = MutedColor,
            Margin = new Padding(10, 7, 0, 0)
        };
        leakRow.Controls.Add(btnNoLeak);
        leakRow.Controls.Add(_lblNoLeakResult);

        testLayout.Controls.Add(testTitle, 0, 0);
        testLayout.Controls.Add(urlRow, 0, 1);
        testLayout.Controls.Add(leakRow, 0, 2);
        testCard.Controls.Add(testLayout);

        layout.Controls.Add(appsCard, 0, 0);
        layout.Controls.Add(testCard, 0, 1);
        page.Controls.Add(layout);
        return page;
    }

    private TabPage BuildSettingsTab()
    {
        var page = new TabPage("Sources & Settings") { BackColor = BgColor, Padding = new Padding(10), AutoScroll = true };
        var card = CreateCardPanel(new Padding(14));
        card.Dock = DockStyle.Top;
        card.AutoSize = true;
        card.AutoSizeMode = AutoSizeMode.GrowAndShrink;

        var tbl = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 4, BackColor = CardColor };
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        tbl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));

        // Toggles row
        var toggles = new FlowLayoutPanel { AutoSize = true, BackColor = CardColor, Margin = new Padding(0, 0, 0, 10) };
        _chkTor = new CheckBox { Text = "Tor ExitNodes Pinning", AutoSize = true, ForeColor = TextColor, Margin = new Padding(0, 0, 18, 0) };
        _chkSocks5Feeds = new CheckBox { Text = "Free SOCKS5 Feeds", AutoSize = true, ForeColor = TextColor, Margin = new Padding(0, 0, 18, 0) };
        _chkHttpFeeds = new CheckBox { Text = "Free HTTP Feeds", AutoSize = true, ForeColor = TextColor, Margin = new Padding(0, 0, 18, 0) };
        _chkAutoConnect = new CheckBox { Text = "Auto-connect on launch", AutoSize = true, ForeColor = TextColor, Margin = new Padding(0, 0, 18, 0) };
        _chkRotatePerConn = new CheckBox { Text = "Every-Time New Unique IP (auto-rotate per connection)", AutoSize = true, ForeColor = ConnectedColor, Font = new Font("Segoe UI", 9f, FontStyle.Bold) };
        toggles.Controls.AddRange(new Control[] { _chkTor, _chkSocks5Feeds, _chkHttpFeeds, _chkAutoConnect, _chkRotatePerConn });
        tbl.Controls.Add(toggles, 0, 0);
        tbl.SetColumnSpan(toggles, 4);

        // Numeric settings
        _numLocalPort = AddNumRow(tbl, 1, 0, "Local SOCKS5 Port:", 1024, 65535);
        _numTorSocksPort = AddNumRow(tbl, 1, 2, "Tor SocksPort:", 1024, 65535);
        _numTorControlPort = AddNumRow(tbl, 2, 0, "Tor ControlPort:", 1024, 65535);
        _numTimeout = AddNumRow(tbl, 2, 2, "Check Timeout (s):", 2, 60);
        _numConcurrency = AddNumRow(tbl, 3, 0, "Max Concurrent Checks:", 1, 100);
        _numWarmTarget = AddNumRow(tbl, 3, 2, "Warm Pool Target:", 1, 100);
        _numMaxRetries = AddNumRow(tbl, 4, 0, "Max Retries / Refresh:", 5, 200);

        tbl.Controls.Add(new Label { Text = "Global Hotkey:", AutoSize = true, ForeColor = MutedColor, Margin = new Padding(0, 9, 8, 6) }, 2, 4);
        _txtHotkey = new TextBox { Width = 140, BackColor = InputBgColor, ForeColor = TextColor, BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(0, 5, 0, 6) };
        tbl.Controls.Add(_txtHotkey, 3, 4);

        tbl.Controls.Add(new Label { Text = "ProxiFyre DNS Mode:", AutoSize = true, ForeColor = MutedColor, Margin = new Padding(0, 9, 8, 6) }, 0, 5);
        _cmbDnsMode = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 140, BackColor = InputBgColor, ForeColor = TextColor };
        _cmbDnsMode.Items.AddRange(new object[] { "Direct", "Proxy" });
        tbl.Controls.Add(_cmbDnsMode, 1, 5);

        _chkApiPrecheck = new CheckBox
        {
            Text = "Pre-check IPs against Target API URL (200/401/404 = pass, 403/429 = skip; no API key sent)",
            AutoSize = true,
            ForeColor = TextColor,
            Margin = new Padding(0, 10, 0, 4)
        };
        tbl.Controls.Add(_chkApiPrecheck, 0, 6);
        tbl.SetColumnSpan(_chkApiPrecheck, 2);

        _txtApiPrecheckUrl = new TextBox
        {
            Dock = DockStyle.Fill,
            BackColor = InputBgColor,
            ForeColor = TextColor,
            BorderStyle = BorderStyle.FixedSingle,
            Margin = new Padding(0, 6, 0, 4)
        };
        tbl.Controls.Add(_txtApiPrecheckUrl, 2, 6);
        tbl.SetColumnSpan(_txtApiPrecheckUrl, 2);

        // Feed URLs
        var lblFeeds = new Label { Text = "Proxy Feed URLs (one per line, plain-text or JSON):", AutoSize = true, ForeColor = MutedColor, Margin = new Padding(0, 12, 0, 4) };
        tbl.Controls.Add(lblFeeds, 0, 7);
        tbl.SetColumnSpan(lblFeeds, 4);

        _txtFeedUrls = new TextBox
        {
            Multiline = true,
            ScrollBars = ScrollBars.Vertical,
            Height = 130,
            Dock = DockStyle.Fill,
            BackColor = InputBgColor,
            ForeColor = TextColor,
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Consolas", 9f)
        };
        tbl.Controls.Add(_txtFeedUrls, 0, 8);
        tbl.SetColumnSpan(_txtFeedUrls, 4);

        var btnRow = new FlowLayoutPanel { AutoSize = true, BackColor = CardColor, Margin = new Padding(0, 12, 0, 4) };
        var btnSaveSettings = CreateStyledButton("Save Settings", ConnectedColor, Color.FromArgb(10, 20, 12), 130, 32);
        btnSaveSettings.Click += (_, _) => SaveControlsToConfig();

        var btnRefreshFeeds = CreateStyledButton("Refresh Feeds Now", AccentColor, Color.White, 150, 32);
        btnRefreshFeeds.Margin = new Padding(8, 0, 8, 0);
        btnRefreshFeeds.Click += async (_, _) => await RefreshFeedsNowAsync();

        var btnExportTxt = CreateStyledButton("Export used_ips.txt", BorderColor, TextColor, 145, 32);
        btnExportTxt.Click += (_, _) => ExportUsedIpsTxt();

        var btnClearCache = CreateStyledButton("Clear Unused Pool Cache", BorderColor, WarningColor, 180, 32);
        btnClearCache.Margin = new Padding(8, 0, 8, 0);
        btnClearCache.Click += (_, _) =>
        {
            _healthPool.ClearUnusedPoolCache();
            _logger.Info("Cleared unused raw/warm proxy pool cache (used_ips.txt untouched).");
        };

        var btnResetUsed = CreateStyledButton("Reset used_ips.txt (Danger)", BorderColor, ErrorColor, 195, 32);
        btnResetUsed.Click += (_, _) =>
        {
            var res = MessageBox.Show(
                "This will permanently DELETE all saved history in data/used_ips.txt and data/used_ips_log.jsonl.\n\nPreviously used IPs could be assigned again.\n\nAre you sure?",
                "Confirm Reset",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (res == DialogResult.Yes)
            {
                _usedIpStore.ResetAllHistoryDangerous();
                RefreshHistoryGrid();
            }
        };

        btnRow.Controls.AddRange(new Control[] { btnSaveSettings, btnRefreshFeeds, btnExportTxt, btnClearCache, btnResetUsed });
        tbl.Controls.Add(btnRow, 0, 9);
        tbl.SetColumnSpan(btnRow, 4);

        card.Controls.Add(tbl);
        page.Controls.Add(card);
        return page;
    }

    private NumericUpDown AddNumRow(TableLayoutPanel tbl, int row, int labelCol, string label, int min, int max)
    {
        tbl.Controls.Add(new Label
        {
            Text = label,
            AutoSize = true,
            ForeColor = MutedColor,
            Margin = new Padding(labelCol > 0 ? 16 : 0, 9, 8, 6)
        }, labelCol, row);

        var num = new NumericUpDown
        {
            Minimum = min,
            Maximum = max,
            Width = 100,
            BackColor = InputBgColor,
            ForeColor = TextColor,
            BorderStyle = BorderStyle.FixedSingle,
            Margin = new Padding(0, 5, 0, 6)
        };
        tbl.Controls.Add(num, labelCol + 1, row);
        return num;
    }

    private TabPage BuildHistoryTab()
    {
        var page = new TabPage("Used IPs & History") { BackColor = BgColor, Padding = new Padding(10) };
        var card = CreateCardPanel(new Padding(12));
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, BackColor = CardColor };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var bar = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, BackColor = CardColor, Margin = new Padding(0, 0, 0, 8) };
        _txtHistorySearch = new TextBox
        {
            Width = 280,
            BackColor = InputBgColor,
            ForeColor = TextColor,
            BorderStyle = BorderStyle.FixedSingle,
            PlaceholderText = "Search IP, source, or status..."
        };
        _txtHistorySearch.TextChanged += (_, _) => RefreshHistoryGrid();

        var btnReload = CreateStyledButton("Refresh List", BorderColor, TextColor, 100, 29);
        btnReload.Margin = new Padding(8, 0, 8, 0);
        btnReload.Click += (_, _) => RefreshHistoryGrid();

        var btnExportTxt = CreateStyledButton("Export TXT", BorderColor, TextColor, 95, 29);
        btnExportTxt.Click += (_, _) => ExportUsedIpsTxt();

        var btnExportCsv = CreateStyledButton("Export CSV", BorderColor, TextColor, 95, 29);
        btnExportCsv.Margin = new Padding(8, 0, 0, 0);
        btnExportCsv.Click += (_, _) => ExportHistoryCsv();

        bar.Controls.AddRange(new Control[] { _txtHistorySearch, btnReload, btnExportTxt, btnExportCsv });

        _gridHistory = CreateDarkGrid();
        _gridHistory.ReadOnly = true;
        _gridHistory.Columns.Add(new DataGridViewTextBoxColumn { Name = "IP", HeaderText = "IP Address", Width = 160 });
        _gridHistory.Columns.Add(new DataGridViewTextBoxColumn { Name = "Timestamp", HeaderText = "Timestamp (Local)", Width = 165 });
        _gridHistory.Columns.Add(new DataGridViewTextBoxColumn { Name = "Source", HeaderText = "Source", Width = 90 });
        _gridHistory.Columns.Add(new DataGridViewTextBoxColumn { Name = "Status", HeaderText = "Status", Width = 150 });
        _gridHistory.Columns.Add(new DataGridViewTextBoxColumn { Name = "Latency", HeaderText = "Latency (ms)", Width = 100 });
        _gridHistory.Columns.Add(new DataGridViewTextBoxColumn { Name = "Note", HeaderText = "Details", AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill });

        layout.Controls.Add(bar, 0, 0);
        layout.Controls.Add(_gridHistory, 0, 1);
        card.Controls.Add(layout);
        page.Controls.Add(card);
        return page;
    }

    private TabPage BuildLogsAndSetupTab()
    {
        var page = new TabPage("Logs & Setup") { BackColor = BgColor, Padding = new Padding(10) };
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, BackColor = BgColor };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        // Setup Checklist Card (explicit AutoSize + GrowAndShrink prevents WinForms clipping)
        var setupCard = CreateCardPanel(new Padding(14));
        setupCard.AutoSize = true;
        setupCard.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        setupCard.Dock = DockStyle.Top;
        setupCard.Margin = new Padding(0, 0, 0, 10);

        var setupTbl = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 3,
            RowCount = 6,
            BackColor = CardColor
        };
        setupTbl.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        setupTbl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        setupTbl.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        for (int r = 0; r < 6; r++)
            setupTbl.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        _lblAdminStatus = AddSetupRow(setupTbl, 0, "Admin Rights:", "Checking...");
        _lblDriverStatus = AddSetupRow(setupTbl, 1, "Windows Packet Filter Driver:", "Checking...");
        var btnDriverPage = CreateStyledButton("Open Official Installer Page", BorderColor, TextColor, 215, 30);
        btnDriverPage.Anchor = AnchorStyles.Right;
        btnDriverPage.Click += (_, _) => OpenUrl(DependencyManager.WinpkFilterDownloadPageUrl);
        setupTbl.Controls.Add(btnDriverPage, 2, 1);

        _lblProxiFyreStatus = AddSetupRow(setupTbl, 2, "ProxiFyre Binary (deps/proxifyre/):", "Checking...");
        _lblTorStatus = AddSetupRow(setupTbl, 3, "Tor Expert Bundle (deps/tor/):", "Checking...");

        var depBtns = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            BackColor = CardColor,
            Margin = new Padding(0, 10, 0, 2)
        };
        _btnDownloadDeps = CreateStyledButton("Download / Verify Dependencies", AccentColor, Color.White, 235, 32);
        _btnDownloadDeps.Margin = new Padding(0, 0, 8, 4);
        _btnDownloadDeps.Click += async (_, _) => await DownloadDependenciesAsync();

        var btnRecheck = CreateStyledButton("Re-check Status", BorderColor, TextColor, 130, 32);
        btnRecheck.Margin = new Padding(0, 0, 8, 4);
        btnRecheck.Click += (_, _) =>
        {
            RefreshEnvironmentBadges();
            _logger.Info("Refreshed environment dependency status.");
        };

        var btnOpenDeps = CreateStyledButton("Open deps/ Folder", BorderColor, TextColor, 145, 32);
        btnOpenDeps.Margin = new Padding(0, 0, 8, 4);
        btnOpenDeps.Click += (_, _) => OpenFolder(Path.Combine(AppContext.BaseDirectory, "deps"));

        var btnOpenLogs = CreateStyledButton("Open Logs Folder", BorderColor, TextColor, 145, 32);
        btnOpenLogs.Margin = new Padding(0, 0, 0, 4);
        btnOpenLogs.Click += (_, _) => OpenFolder(_logger.LogsDirectory);

        depBtns.Controls.AddRange(new Control[] { _btnDownloadDeps, btnRecheck, btnOpenDeps, btnOpenLogs });
        setupTbl.Controls.Add(depBtns, 0, 4);
        setupTbl.SetColumnSpan(depBtns, 3);

        var lblSecurityNote = new Label
        {
            Text = "Security & DNS Note: Free public proxies should only be used with HTTPS API endpoints so credentials remain encrypted. " +
                   "ProxiFyre DNS routing covers conventional port-53 DNS only; built-in encrypted DNS (DoH/DoT/QUIC) in apps may bypass port-53 rules. " +
                   "Because Tor and HTTP CONNECT proxies are TCP-only (no UDP ASSOCIATE), DNS mode defaults to Direct; domain requests (ATYP=0x03) still resolve remotely through the active upstream.",
            AutoSize = true,
            Dock = DockStyle.Fill,
            MaximumSize = new Size(920, 0),
            ForeColor = WarningColor,
            Font = new Font("Segoe UI", 8.5f),
            Margin = new Padding(0, 8, 0, 0)
        };
        setupTbl.Controls.Add(lblSecurityNote, 0, 5);
        setupTbl.SetColumnSpan(lblSecurityNote, 3);

        setupCard.Controls.Add(setupTbl);

        // Live Scrolling Logs Card
        var logCard = CreateCardPanel(new Padding(10));
        logCard.Dock = DockStyle.Fill;
        _rtbLogs = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BackColor = InputBgColor,
            ForeColor = TextColor,
            BorderStyle = BorderStyle.None,
            Font = new Font("Consolas", 9f),
            WordWrap = false
        };
        foreach (var entry in _logger.GetRecentEntries())
        {
            AppendLogLineToBox(entry);
        }
        logCard.Controls.Add(_rtbLogs);

        layout.Controls.Add(setupCard, 0, 0);
        layout.Controls.Add(logCard, 0, 1);
        page.Controls.Add(layout);
        return page;
    }

    private Label AddSetupRow(TableLayoutPanel tbl, int row, string label, string value)
    {
        tbl.Controls.Add(new Label
        {
            Text = label,
            AutoSize = true,
            ForeColor = MutedColor,
            Margin = new Padding(0, 5, 10, 5)
        }, 0, row);

        var valLbl = new Label
        {
            Text = value,
            AutoSize = true,
            ForeColor = TextColor,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            Margin = new Padding(0, 5, 10, 5)
        };
        tbl.Controls.Add(valLbl, 1, row);
        return valLbl;
    }

    private async Task ConnectAsync()
    {
        if (_state is EngineConnectionState.Connecting or EngineConnectionState.Connected or EngineConnectionState.Rotating)
            return;

        SaveControlsToConfig();
        SetState(EngineConnectionState.Connecting);
        _engineCts?.Dispose();
        _perConnRotateLock.Dispose();
        _engineCts = new CancellationTokenSource();
        var ct = _engineCts.Token;

        try
        {
            // Port conflict checks with clear fallback selection
            int localPort = ResolvePortWithFallback(_config.LocalSocks5Port, "Local SOCKS5");
            int torSocksPort = ResolvePortWithFallback(_config.TorSocksPort, "Tor SocksPort");
            int torControlPort = ResolvePortWithFallback(_config.TorControlPort, "Tor ControlPort");

            // Ensure real ISP self-IP is known before locking any proxy
            if (string.IsNullOrEmpty(_usedIpStore.SelfIp))
            {
                var selfIp = await _healthPool.DetectRealPublicIpAsync(ct).ConfigureAwait(false);
                if (selfIp != null)
                    _logger.Info($"Detected real ISP public IP for leak guard: {selfIp}");
            }

            // Start Local SOCKS5 server with fail-closed kill-switch
            _socks5Server.Start(localPort);

            // Start isolated Tor Expert Bundle if enabled and binary present
            if (_config.EnableTor)
            {
                if (_torController.IsBinaryPresent())
                {
                    await _torController.StartAsync(torSocksPort, torControlPort, ct).ConfigureAwait(false);
                }
                else
                {
                    _logger.Warn("Tor Expert Bundle not installed in deps/tor/ — skipping Tor and using enabled proxy feeds.");
                }
            }

            // Start ProxiFyre if driver & binary present and target apps exist
            if (_proxiFyre.IsBinaryPresent())
            {
                if (!DependencyManager.IsWinpkFilterDriverInstalled())
                {
                    _logger.Warn("Windows Packet Filter driver (ndisrd.sys) not detected. Install it from Logs & Setup tab before routing apps.");
                }
                else
                {
                    _proxiFyre.Start(_config, localPort);
                }
            }
            else
            {
                _logger.Warn("ProxiFyre binary not found in deps/proxifyre/. Local SOCKS5 listener is active; install ProxiFyre in Logs & Setup for per-app routing.");
            }

            // Start background warm pool filler
            _healthPool.StartBackgroundWarmup(_config);

            // Lock first verified unused IP
            var (candidate, skipped) = await _healthPool.AcquireNextUniqueAsync(_config, ct).ConfigureAwait(false);
            if (candidate == null || string.IsNullOrWhiteSpace(candidate.VerifiedExitIp))
            {
                _logger.Error($"Could not acquire a verified unused IP after checking candidates (skipped {skipped}). Kill-switch remains ARMED (fail-closed).");
                SetState(EngineConnectionState.Error);
                return;
            }

            _usedIpStore.MarkUsed(candidate.VerifiedExitIp, candidate.DisplaySource, IpRecordStatus.USED, candidate.LatencyMs, candidate.ToString());
            _socks5Server.SetActiveCandidate(candidate);
            _logger.Success(skipped > 0
                ? $"Skipped {skipped} dead/used IPs — connected to {candidate.VerifiedExitIp} ({candidate.DisplaySource}, {candidate.LatencyMs} ms)"
                : $"Connected to {candidate.VerifiedExitIp} ({candidate.DisplaySource}, {candidate.LatencyMs} ms)");

            SetState(EngineConnectionState.Connected);
            RefreshHistoryGridSafe();
        }
        catch (OperationCanceledException)
        {
            DisconnectEngine();
        }
        catch (Exception ex)
        {
            _logger.Error("Connect failed", ex);
            SetState(EngineConnectionState.Error);
        }
    }

    private async Task RefreshAndBlacklistAsync()
    {
        if (_state == EngineConnectionState.Rotating) return;
        var ct = _engineCts?.Token ?? CancellationToken.None;

        var previous = _socks5Server.ActiveCandidate;
        SetState(EngineConnectionState.Rotating);
        _socks5Server.SetRotating(true); // Fail-closed + forcibly closes stale active TCP relays

        if (previous?.VerifiedExitIp != null)
        {
            _usedIpStore.MarkUsed(previous.VerifiedExitIp, previous.DisplaySource, IpRecordStatus.MANUAL_SKIP, previous.LatencyMs, "Blacklisted via Refresh");
            _logger.Info($"Blacklisted previous IP {previous.VerifiedExitIp} and closed stale TCP relays.");
        }

        try
        {
            var (next, skipped) = await _healthPool.AcquireNextUniqueAsync(_config, ct).ConfigureAwait(false);
            if (next == null || string.IsNullOrWhiteSpace(next.VerifiedExitIp))
            {
                _logger.Error($"Failed to find a fresh unused IP (skipped {skipped}). Kill-switch holding traffic closed.");
                SetState(EngineConnectionState.Error);
                return;
            }

            _usedIpStore.MarkUsed(next.VerifiedExitIp, next.DisplaySource, IpRecordStatus.USED, next.LatencyMs, next.ToString());
            _socks5Server.SetActiveCandidate(next);
            _logger.Success(skipped > 0
                ? $"Skipped {skipped} dead/used IPs — rotated to {next.VerifiedExitIp} ({next.DisplaySource}, {next.LatencyMs} ms)"
                : $"Instant swap from Warm Pool -> {next.VerifiedExitIp} ({next.DisplaySource}, {next.LatencyMs} ms)");

            SetState(EngineConnectionState.Connected);
            RefreshHistoryGridSafe();
        }
        catch (Exception ex)
        {
            _logger.Error("Rotation failed", ex);
            SetState(EngineConnectionState.Error);
        }
    }

    private void DisconnectEngine()
    {
        try { _engineCts?.Cancel(); } catch { }
        _healthPool.StopBackgroundWarmup();
        _proxiFyre.Stop();
        _torController.Stop();
        _socks5Server.Stop();
        SetState(EngineConnectionState.Disconnected);
        _logger.Info("Disconnected. Kill-switch released.");
    }

    private int ResolvePortWithFallback(int desiredPort, string label)
    {
        if (LocalSocks5Server.IsPortAvailable(desiredPort))
            return desiredPort;

        int fallback = LocalSocks5Server.FindFreeLoopbackPort(desiredPort + 1);
        _logger.Warn($"{label} port {desiredPort} is already busy — using fallback port {fallback}.");
        return fallback;
    }

    private async Task RunApiHealthTestAsync()
    {
        var candidate = _socks5Server.ActiveCandidate;
        if (candidate == null)
        {
            _lblHealthResult.ForeColor = WarningColor;
            _lblHealthResult.Text = "Not connected.";
            return;
        }

        _config.HealthTestUrl = _txtHealthUrl.Text.Trim();
        bool precheckChanged = _config.EnableTargetApiPrecheck != _chkApiPrecheck.Checked ||
                               !string.Equals(_config.TargetApiPrecheckUrl, _txtApiPrecheckUrl.Text.Trim(), StringComparison.OrdinalIgnoreCase);
        _config.EnableTargetApiPrecheck = _chkApiPrecheck.Checked;
        _config.TargetApiPrecheckUrl = _txtApiPrecheckUrl.Text.Trim();
        if (precheckChanged)
        {
            _healthPool.ClearUnusedPoolCache();
            _logger.Info("Target API pre-check changed — cleared unused Warm Pool so upcoming IPs are re-verified.");
        }
        _config.SaveAtomic();

        _lblHealthResult.ForeColor = MutedColor;
        _lblHealthResult.Text = "Testing...";

        var result = await _healthPool.TestUrlThroughProxyAsync(
            candidate,
            _config.HealthTestUrl,
            TimeSpan.FromSeconds(Math.Max(8, _config.CheckTimeoutSeconds)),
            CancellationToken.None);

        _lblHealthResult.ForeColor = result.Ok && result.StatusCode < 400 ? ConnectedColor : WarningColor;
        _lblHealthResult.Text = result.Message;
        _logger.Info($"API health test result: {result.Message}");
    }

    private async Task RunNoLeakSelfTestAsync()
    {
        if (!_socks5Server.IsRunning || _socks5Server.ActiveCandidate == null)
        {
            _lblNoLeakResult.ForeColor = WarningColor;
            _lblNoLeakResult.Text = "Connect first to run the no-leak self-test.";
            return;
        }

        _lblNoLeakResult.ForeColor = MutedColor;
        _lblNoLeakResult.Text = "Checking direct ISP IP vs proxied exit IP...";

        var directTask = _healthPool.DetectRealPublicIpAsync(CancellationToken.None);
        var proxiedTask = _healthPool.VerifyLocalSocks5EgressAsync(_socks5Server.ListeningPort, TimeSpan.FromSeconds(12), CancellationToken.None);
        await Task.WhenAll(directTask, proxiedTask);

        var directIp = await directTask;
        var proxied = await proxiedTask;

        if (!proxied.Ok || string.IsNullOrEmpty(proxied.ExitIp))
        {
            _lblNoLeakResult.ForeColor = ErrorColor;
            _lblNoLeakResult.Text = $"FAIL — Proxied check failed: {proxied.Message}";
            return;
        }

        if (!string.IsNullOrEmpty(directIp) && string.Equals(directIp, proxied.ExitIp, StringComparison.OrdinalIgnoreCase))
        {
            _lblNoLeakResult.ForeColor = ErrorColor;
            _lblNoLeakResult.Text = $"FAIL — LEAK DETECTED! Direct={directIp}, Proxied={proxied.ExitIp}";
            _logger.Error($"NO-LEAK TEST FAILED: Direct and proxied IP both returned {directIp}");
        }
        else
        {
            _lblNoLeakResult.ForeColor = ConnectedColor;
            _lblNoLeakResult.Text = $"PASS — Direct ISP: {directIp ?? "hidden"} | Proxied Exit: {proxied.ExitIp} ({proxied.LatencyMs} ms)";
            _logger.Success($"NO-LEAK TEST PASSED: Direct={directIp ?? "unknown"}, Proxied={proxied.ExitIp}");
        }
    }

    private async Task RefreshFeedsNowAsync()
    {
        SaveControlsToConfig();
        _logger.Info("Refreshing free proxy feeds...");
        var fetched = await _scraper.FetchAllFeedsAsync(
            _config.ProxyFeedUrls,
            _config.EnableSocks5Feeds,
            _config.EnableHttpFeeds,
            CancellationToken.None);
        _healthPool.EnqueueRawCandidates(fetched);
        _logger.Success($"Feed refresh complete: {fetched.Count} raw candidates queued.");
        UpdateCountersSafe();
    }

    private async Task DownloadDependenciesAsync()
    {
        _btnDownloadDeps.Enabled = false;
        _btnDownloadDeps.Text = "Downloading...";
        try
        {
            if (!_proxiFyre.IsBinaryPresent())
            {
                var pf = await _deps.DownloadProxiFyreAsync(CancellationToken.None);
                if (!pf.Ok)
                {
                    MessageBox.Show(pf.Message, "ProxiFyre Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }

            if (!_torController.IsBinaryPresent())
            {
                var tor = await _deps.DownloadTorExpertBundleAsync(CancellationToken.None);
                if (!tor.Ok)
                {
                    MessageBox.Show(tor.Message, "Tor Expert Bundle Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }

            RefreshEnvironmentBadges();
        }
        finally
        {
            _btnDownloadDeps.Text = "Download / Verify Dependencies";
            _btnDownloadDeps.Enabled = true;
        }
    }

    private void OnAddExeClicked(object? sender, EventArgs e)
    {
        using var ofd = new OpenFileDialog
        {
            Title = "Select target Windows executable (.exe)",
            Filter = "Executable files (*.exe)|*.exe",
            CheckFileExists = true
        };
        if (ofd.ShowDialog(this) != DialogResult.OK) return;

        if (_config.TargetApps.Any(a => a.FilePath.Equals(ofd.FileName, StringComparison.OrdinalIgnoreCase)))
        {
            _logger.Warn($"Executable already listed: {Path.GetFileName(ofd.FileName)}");
            return;
        }

        _config.TargetApps.Add(new TargetExeEntry
        {
            FilePath = ofd.FileName,
            Enabled = true,
            IncludeChildren = _config.IncludeChildrenDefault
        });
        _config.SaveAtomic();
        RefreshTargetAppsGrid();

        if (_proxiFyre.IsRunning)
        {
            _proxiFyre.Start(_config, _socks5Server.ListeningPort);
        }
    }

    private void OnRemoveExeClicked(object? sender, EventArgs e)
    {
        if (_gridApps.SelectedRows.Count == 0) return;
        var idx = _gridApps.SelectedRows[0].Index;
        if (idx >= 0 && idx < _config.TargetApps.Count)
        {
            var removed = _config.TargetApps[idx];
            _config.TargetApps.RemoveAt(idx);
            _config.SaveAtomic();
            RefreshTargetAppsGrid();
            _logger.Info($"Removed target app: {removed.FileName}");

            if (_proxiFyre.IsRunning)
            {
                _proxiFyre.Start(_config, _socks5Server.ListeningPort);
            }
        }
    }

    private void OnLaunchSelectedAppClicked(object? sender, EventArgs e)
    {
        if (_gridApps.SelectedRows.Count == 0)
        {
            MessageBox.Show("Select an app in the list first.", "UniqueRoute", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        var idx = _gridApps.SelectedRows[0].Index;
        if (idx < 0 || idx >= _config.TargetApps.Count) return;

        var entry = _config.TargetApps[idx];
        if (!File.Exists(entry.FilePath))
        {
            MessageBox.Show($"Executable not found:\n{entry.FilePath}", "UniqueRoute", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (_state != EngineConnectionState.Connected || !_proxiFyre.IsRunning)
        {
            var res = MessageBox.Show(
                "UniqueRoute or ProxiFyre is NOT running yet.\n\nIf you launch this app now, it will use your real ISP IP.\n\nLaunch anyway?",
                "Not Connected",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (res != DialogResult.Yes) return;
        }

        try
        {
            var exeNameNoExt = Path.GetFileNameWithoutExtension(entry.FilePath);
            var existing = Process.GetProcessesByName(exeNameNoExt);
            if (existing.Length > 0)
            {
                _logger.Warn($"{entry.FileName} already has {existing.Length} running process(es). Close them fully first so ProxiFyre captures the fresh process tree.");
                foreach (var p in existing) p.Dispose();
            }

            Process.Start(new ProcessStartInfo
            {
                FileName = entry.FilePath,
                WorkingDirectory = Path.GetDirectoryName(entry.FilePath) ?? string.Empty,
                UseShellExecute = true
            });
            _logger.Success($"Launched {entry.FileName} through UniqueRoute.");
            _lblAppCheckResult.ForeColor = ConnectedColor;
            _lblAppCheckResult.Text = $"Launched {entry.FileName} — click Check App Routing after making a request.";
        }
        catch (Exception ex)
        {
            _logger.Error($"Failed launching {entry.FileName}", ex);
            _lblAppCheckResult.ForeColor = ErrorColor;
            _lblAppCheckResult.Text = $"Launch failed: {ex.Message}";
        }
    }

    private void OnCheckAppRoutingClicked(object? sender, EventArgs e)
    {
        if (_gridApps.SelectedRows.Count == 0 && _config.TargetApps.Count > 0)
            _gridApps.Rows[0].Selected = true;

        if (_gridApps.SelectedRows.Count == 0)
        {
            _lblAppCheckResult.ForeColor = WarningColor;
            _lblAppCheckResult.Text = "No target .exe added yet.";
            return;
        }

        var idx = _gridApps.SelectedRows[0].Index;
        if (idx < 0 || idx >= _config.TargetApps.Count) return;

        var entry = _config.TargetApps[idx];
        bool connected = _state == EngineConnectionState.Connected;
        bool pfRunning = _proxiFyre.IsRunning;
        long totalRouted = _socks5Server.TotalRoutedConnections;
        var lastRouted = _socks5Server.LastRoutedAt;
        var pfStarted = _proxiFyre.StartedAtUtc;

        int runningCount = 0;
        int startedBeforePf = 0;
        try
        {
            var procs = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(entry.FilePath));
            runningCount = procs.Length;
            foreach (var p in procs)
            {
                try
                {
                    if (pfStarted.HasValue && p.StartTime.ToUniversalTime() < pfStarted.Value.UtcDateTime)
                        startedBeforePf++;
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }

        string msg;
        Color color;

        if (!connected)
        {
            msg = $"NOT CONNECTED — Click Connect first ({entry.FileName}).";
            color = ErrorColor;
        }
        else if (!pfRunning)
        {
            msg = "FAIL — ProxiFyre is NOT running! Check Logs & Setup.";
            color = ErrorColor;
        }
        else if (!entry.Enabled)
        {
            msg = $"DISABLED — Check the Enabled box for {entry.FileName}.";
            color = WarningColor;
        }
        else if (runningCount == 0)
        {
            msg = $"READY — {entry.FileName} is not running yet. Click Launch Selected App.";
            color = WarningColor;
        }
        else if (startedBeforePf > 0)
        {
            msg = $"WARNING — {startedBeforePf}/{runningCount} {entry.FileName} process(es) started BEFORE ProxiFyre! Fully close & relaunch.";
            color = WarningColor;
        }
        else if (totalRouted == 0)
        {
            msg = $"WAITING — {entry.FileName} running ({runningCount} proc), 0 proxied connections seen yet.";
            color = WarningColor;
        }
        else
        {
            var ago = lastRouted.HasValue ? $"{(int)Math.Max(0, (DateTimeOffset.UtcNow - lastRouted.Value).TotalSeconds)}s ago" : "now";
            msg = $"ACTIVE — {entry.FileName} ({runningCount} proc), {totalRouted} proxied connection(s) routed (last {ago}).";
            color = ConnectedColor;
        }

        _lblAppCheckResult.ForeColor = color;
        _lblAppCheckResult.Text = msg;
        _logger.Log(color == ConnectedColor ? LogLevel.Success : (color == ErrorColor ? LogLevel.Error : LogLevel.Warning), $"App check: {msg}");
    }

    private void OnTargetAppCellChanged(object? sender, DataGridViewCellEventArgs e)
    {
        if (e.RowIndex < 0 || e.RowIndex >= _config.TargetApps.Count) return;
        var row = _gridApps.Rows[e.RowIndex];
        _config.TargetApps[e.RowIndex].Enabled = Convert.ToBoolean(row.Cells["Enabled"].Value ?? false);
        _config.TargetApps[e.RowIndex].IncludeChildren = Convert.ToBoolean(row.Cells["IncludeChildren"].Value ?? true);
        _config.SaveAtomic();
        if (_proxiFyre.IsRunning)
        {
            _proxiFyre.Start(_config, _socks5Server.ListeningPort);
        }
    }

    private void LoadConfigIntoControls()
    {
        _chkTor.Checked = _config.EnableTor;
        _chkSocks5Feeds.Checked = _config.EnableSocks5Feeds;
        _chkHttpFeeds.Checked = _config.EnableHttpFeeds;
        _chkAutoConnect.Checked = _config.AutoConnectOnLaunch;
        _chkRotatePerConn.Checked = _config.RotateOnEveryConnection;
        _socks5Server.RotateOnEveryConnection = _config.RotateOnEveryConnection;
        _numLocalPort.Value = _config.LocalSocks5Port;
        _numTorSocksPort.Value = _config.TorSocksPort;
        _numTorControlPort.Value = _config.TorControlPort;
        _numTimeout.Value = _config.CheckTimeoutSeconds;
        _numConcurrency.Value = _config.MaxConcurrentChecks;
        _numWarmTarget.Value = _config.WarmPoolTarget;
        _numMaxRetries.Value = _config.MaxAutoRetriesPerRefresh;
        _txtHotkey.Text = _config.RefreshHotkey;
        _txtHealthUrl.Text = _config.HealthTestUrl;
        _chkApiPrecheck.Checked = _config.EnableTargetApiPrecheck;
        _txtApiPrecheckUrl.Text = _config.TargetApiPrecheckUrl;
        _cmbDnsMode.SelectedItem = _config.ProxiFyreDnsMode.Equals("Proxy", StringComparison.OrdinalIgnoreCase) ? "Proxy" : "Direct";
        _txtFeedUrls.Text = string.Join(Environment.NewLine, _config.ProxyFeedUrls);
    }

    private void SaveControlsToConfig()
    {
        _config.EnableTor = _chkTor.Checked;
        _config.EnableSocks5Feeds = _chkSocks5Feeds.Checked;
        _config.EnableHttpFeeds = _chkHttpFeeds.Checked;
        _config.AutoConnectOnLaunch = _chkAutoConnect.Checked;
        _config.RotateOnEveryConnection = _chkRotatePerConn.Checked;
        _socks5Server.RotateOnEveryConnection = _config.RotateOnEveryConnection;
        _config.LocalSocks5Port = (int)_numLocalPort.Value;
        _config.TorSocksPort = (int)_numTorSocksPort.Value;
        _config.TorControlPort = (int)_numTorControlPort.Value;
        _config.CheckTimeoutSeconds = (int)_numTimeout.Value;
        _config.MaxConcurrentChecks = (int)_numConcurrency.Value;
        _config.WarmPoolTarget = (int)_numWarmTarget.Value;
        _config.MaxAutoRetriesPerRefresh = (int)_numMaxRetries.Value;
        _config.RefreshHotkey = _txtHotkey.Text.Trim();
        _config.HealthTestUrl = _txtHealthUrl.Text.Trim();
        bool precheckChanged = _config.EnableTargetApiPrecheck != _chkApiPrecheck.Checked ||
                               !string.Equals(_config.TargetApiPrecheckUrl, _txtApiPrecheckUrl.Text.Trim(), StringComparison.OrdinalIgnoreCase);
        _config.EnableTargetApiPrecheck = _chkApiPrecheck.Checked;
        _config.TargetApiPrecheckUrl = _txtApiPrecheckUrl.Text.Trim();
        if (precheckChanged)
        {
            _healthPool.ClearUnusedPoolCache();
            _logger.Info("Target API pre-check changed — cleared unused Warm Pool so upcoming IPs are re-verified.");
        }
        _config.ProxiFyreDnsMode = _cmbDnsMode.SelectedItem?.ToString() ?? "Direct";
        _config.ProxyFeedUrls = _txtFeedUrls.Lines
            .Select(l => l.Trim())
            .Where(l => !string.IsNullOrEmpty(l))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        _config.SaveAtomic();
        _globalHotkey?.TryRegister(_config.RefreshHotkey);
        if (_lblHotkeyHint != null) _lblHotkeyHint.Text = $"Hotkey: {_config.RefreshHotkey}";
    }

    private void RefreshTargetAppsGrid()
    {
        _gridApps.CellValueChanged -= OnTargetAppCellChanged;
        _gridApps.Rows.Clear();
        foreach (var app in _config.TargetApps)
        {
            _gridApps.Rows.Add(app.Enabled, app.IncludeChildren, app.FileName, app.FilePath);
        }
        _gridApps.CellValueChanged += OnTargetAppCellChanged;
    }

    private void RefreshHistoryGridSafe()
    {
        if (IsDisposed || _shuttingDown) return;
        if (InvokeRequired)
        {
            try { BeginInvoke(RefreshHistoryGrid); } catch { }
            return;
        }
        RefreshHistoryGrid();
    }

    private void RefreshHistoryGrid()
    {
        var items = _usedIpStore.GetHistorySnapshot(_txtHistorySearch?.Text);
        _gridHistory.Rows.Clear();
        foreach (var r in items.Take(500))
        {
            _gridHistory.Rows.Add(
                r.Ip,
                r.Timestamp.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss"),
                r.Source,
                r.Status,
                r.LatencyMs > 0 ? r.LatencyMs.ToString() : "—",
                r.Note ?? string.Empty);
        }
    }

    private void RefreshEnvironmentBadges()
    {
        var status = _deps.CheckEnvironment(_proxiFyre, _torController);
        SetBadge(_lblAdminStatus, status.IsAdmin ? "OK (Elevated)" : "Missing (Run as Admin)", status.IsAdmin);
        SetBadge(_lblDriverStatus, status.IsWinpkFilterInstalled ? "Installed" : "Missing — Install from official page", status.IsWinpkFilterInstalled);
        SetBadge(_lblProxiFyreStatus, status.IsProxiFyrePresent ? "Found" : "Missing — Place in deps/proxifyre/", status.IsProxiFyrePresent);
        SetBadge(_lblTorStatus, status.IsTorPresent ? "Found" : "Missing — Place in deps/tor/", status.IsTorPresent);
    }

    private static void SetBadge(Label lbl, string text, bool ok)
    {
        lbl.Text = text;
        lbl.ForeColor = ok ? ConnectedColor : WarningColor;
    }

    private void SetState(EngineConnectionState state)
    {
        _state = state;
        if (IsDisposed || _shuttingDown) return;
        if (InvokeRequired)
        {
            try { BeginInvoke(UpdateHeaderVisuals); } catch { }
            return;
        }
        UpdateHeaderVisuals();
    }

    private void UpdateHeaderVisuals()
    {
        if (IsDisposed) return;

        var (label, color) = _state switch
        {
            EngineConnectionState.Connected => ("CONNECTED", ConnectedColor),
            EngineConnectionState.Connecting => ("CONNECTING", WarningColor),
            EngineConnectionState.Rotating => ("ROTATING", WarningColor),
            EngineConnectionState.Error => ("ERROR", ErrorColor),
            _ => ("DISCONNECTED", ErrorColor)
        };

        _lblStatusBadge.Text = label;
        _lblStatusBadge.BackColor = color;
        _lblStatusBadge.ForeColor = _state == EngineConnectionState.Connected ? Color.FromArgb(10, 20, 12) : Color.White;

        var candidate = _socks5Server.ActiveCandidate;
        _lblActiveIp.Text = candidate?.VerifiedExitIp ?? "—";
        _lblSourceBadge.Text = candidate != null ? $"Source: {candidate.DisplaySource}" : "Source: —";
        _lblLatency.Text = candidate != null ? $"Latency: {candidate.LatencyMs} ms" : "Latency: —";

        bool armed = _socks5Server.KillSwitchArmed;
        _lblKillSwitch.Text = armed ? "Kill-Switch: ARMED" : "Kill-Switch: STANDBY";
        _lblKillSwitch.ForeColor = armed ? ConnectedColor : MutedColor;
        if (_lblProxiFyreLive != null)
        {
            bool pfRunning = _proxiFyre.IsRunning;
            _lblProxiFyreLive.Text = pfRunning ? "ProxiFyre: RUNNING" : "ProxiFyre: OFF";
            _lblProxiFyreLive.ForeColor = pfRunning ? ConnectedColor : (_state == EngineConnectionState.Connected ? ErrorColor : MutedColor);
        }

        _btnConnect.Enabled = _state is EngineConnectionState.Disconnected or EngineConnectionState.Error;
        _btnRefresh.Enabled = _state is EngineConnectionState.Connected or EngineConnectionState.Error;
        _btnDisconnect.Enabled = _state != EngineConnectionState.Disconnected;
    }

    private void UpdateCountersSafe()
    {
        if (IsDisposed || _shuttingDown) return;
        if (InvokeRequired)
        {
            try { BeginInvoke(UpdateCounters); } catch { }
            return;
        }
        UpdateCounters();
    }

    private void UpdateCounters()
    {
        if (IsDisposed) return;
        _lblUsedCount.Text = _usedIpStore.UniqueUsedCount.ToString();
        _lblWarmCount.Text = _healthPool.WarmReadyCount.ToString();
        _lblSkippedCount.Text = _healthPool.SkippedCount.ToString();
        _lblRawPoolCount.Text = _healthPool.RawPoolCount.ToString();
        if (_lblProxiFyreLive != null)
        {
            bool pfRunning = _proxiFyre.IsRunning;
            _lblProxiFyreLive.Text = pfRunning ? "ProxiFyre: RUNNING" : "ProxiFyre: OFF";
            _lblProxiFyreLive.ForeColor = pfRunning ? ConnectedColor : (_state == EngineConnectionState.Connected ? ErrorColor : MutedColor);
        }
    }

    private void OnLogEntryAdded(LogEntry entry)
    {
        if (IsDisposed || _shuttingDown || _rtbLogs == null) return;
        if (InvokeRequired)
        {
            try { BeginInvoke(() => AppendLogLineToBox(entry)); } catch { }
            return;
        }
        AppendLogLineToBox(entry);
    }

    private void AppendLogLineToBox(LogEntry entry)
    {
        if (IsDisposed || _rtbLogs.IsDisposed) return;

        var color = entry.Level switch
        {
            LogLevel.Success => ConnectedColor,
            LogLevel.Warning => WarningColor,
            LogLevel.Error => ErrorColor,
            _ => TextColor
        };

        _rtbLogs.SelectionStart = _rtbLogs.TextLength;
        _rtbLogs.SelectionLength = 0;
        _rtbLogs.SelectionColor = color;
        _rtbLogs.AppendText(entry.FormatLine() + Environment.NewLine);
        _rtbLogs.ScrollToCaret();
    }

    private void ExportUsedIpsTxt()
    {
        using var sfd = new SaveFileDialog
        {
            Title = "Export used_ips.txt",
            Filter = "Text files (*.txt)|*.txt",
            FileName = "used_ips.txt"
        };
        if (sfd.ShowDialog(this) != DialogResult.OK) return;
        _usedIpStore.ExportUsedIpsTxt(sfd.FileName);
        _logger.Success($"Exported used_ips.txt to {sfd.FileName}");
    }

    private void ExportHistoryCsv()
    {
        using var sfd = new SaveFileDialog
        {
            Title = "Export IP history CSV",
            Filter = "CSV files (*.csv)|*.csv",
            FileName = "uniqueroute_history.csv"
        };
        if (sfd.ShowDialog(this) != DialogResult.OK) return;
        _usedIpStore.ExportHistoryCsv(sfd.FileName);
        _logger.Success($"Exported IP history CSV to {sfd.FileName}");
    }

    private static void OpenUrl(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
        }
        catch { }
    }

    private static void OpenFolder(string path)
    {
        try
        {
            Directory.CreateDirectory(path);
            Process.Start(new ProcessStartInfo { FileName = path, UseShellExecute = true });
        }
        catch { }
    }

    private static Panel CreateCardPanel(Padding padding)
    {
        return new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = CardColor,
            Padding = padding
        };
    }

    private static Button CreateStyledButton(string text, Color back, Color fore, int width, int height)
    {
        var btn = new Button
        {
            Text = text,
            Width = width,
            Height = height,
            FlatStyle = FlatStyle.Flat,
            BackColor = back,
            ForeColor = fore,
            Cursor = Cursors.Hand
        };
        btn.FlatAppearance.BorderSize = 0;
        return btn;
    }

    private static DataGridView CreateDarkGrid()
    {
        var grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            BackgroundColor = InputBgColor,
            GridColor = BorderColor,
            BorderStyle = BorderStyle.FixedSingle,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            EnableHeadersVisualStyles = false,
            MultiSelect = false
        };
        grid.ColumnHeadersDefaultCellStyle.BackColor = BorderColor;
        grid.ColumnHeadersDefaultCellStyle.ForeColor = TextColor;
        grid.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 8.8f, FontStyle.Bold);
        grid.DefaultCellStyle.BackColor = InputBgColor;
        grid.DefaultCellStyle.ForeColor = TextColor;
        grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(40, 62, 102);
        grid.DefaultCellStyle.SelectionForeColor = TextColor;
        return grid;
    }

    private readonly SemaphoreSlim _perConnRotateLock = new(1, 1);

    private async Task<ProxyCandidate?> AcquireFreshUniqueForConnectionAsync(CancellationToken ct)
    {
        if (_shuttingDown || IsDisposed) return null;

        bool lockHeld = false;
        using var boundedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        boundedCts.CancelAfter(TimeSpan.FromSeconds(Math.Max(10, _config.CheckTimeoutSeconds * 2)));

        try
        {
            await _perConnRotateLock.WaitAsync(boundedCts.Token).ConfigureAwait(false);
            lockHeld = true;

            if (_shuttingDown || IsDisposed) return null;

            var (candidate, skipped) = await _healthPool.AcquireNextUniqueAsync(_config, boundedCts.Token).ConfigureAwait(false);
            if (candidate == null || string.IsNullOrWhiteSpace(candidate.VerifiedExitIp))
            {
                _logger.Warn($"Every-Time Unique IP: no fresh unused IP available (skipped {skipped}). Blocking connection (fail-closed).");
                return null;
            }

            _usedIpStore.MarkUsed(candidate.VerifiedExitIp, candidate.DisplaySource, IpRecordStatus.USED, candidate.LatencyMs, "Auto-rotated per connection");
            _socks5Server.SetActiveCandidate(candidate);
            _logger.Info($"New unique IP for connection: {candidate.VerifiedExitIp} ({candidate.DisplaySource}, {candidate.LatencyMs} ms)");
            if (!IsDisposed && !_shuttingDown)
            {
                try { BeginInvoke(UpdateHeaderVisuals); } catch { }
            }
            RefreshHistoryGridSafe();
            return candidate;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (lockHeld && !_shuttingDown)
            {
                try { _perConnRotateLock.Release(); } catch (ObjectDisposedException) { }
            }
        }
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        _shuttingDown = true;
        _uiRefreshTimer.Stop();
        _uiRefreshTimer.Dispose();
        _globalHotkey?.Dispose();
        _logger.EntryAdded -= OnLogEntryAdded;
        _usedIpStore.StoreChanged -= UpdateCountersSafe;
        _healthPool.PoolStatsChanged -= UpdateCountersSafe;

        DisconnectEngine();
        _healthPool.Dispose();
        _proxiFyre.Dispose();
        _torController.Dispose();
        _socks5Server.Dispose();
        _processCleanup.Dispose();
        _usedIpStore.Dispose();
        _engineCts?.Dispose();
        _perConnRotateLock.Dispose();
    }
}
