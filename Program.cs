using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace QuickIPSwitch
{
    internal class MainForm : Form
    {
        private readonly ComboBox _adapterBox;
        private readonly Button _refreshBtn;
        private readonly System.Windows.Forms.Timer _refreshResetTimer;
        private readonly FlowLayoutPanel _quickChannelBar;

        // Card 1: Live monitor & IPs
        private readonly Label _liveProtocolBadge;
        private readonly Label _modeBadge;
        private readonly Label _adapterProxyNotice;
        private readonly Label _pubV4Val;
        private readonly Label _pubV6Val;
        private readonly Label _locV4Val;
        private readonly Label _locV6Val;
        private readonly Label _geoLabel;

        // Mode buttons
        private readonly Button _btnIpv4Only;
        private readonly Button _btnDualStack;
        private readonly Button _btnIpv6Only;

        // Card 2: Speed & Purity
        private readonly Button _btnSpeedTest;
        private readonly Label _speedResultLabel;
        private readonly Button _btnPurityTest;
        private readonly Label _purityBadge;
        private readonly Label _purityDetailLabel;

        // Card 3: Proxy & Accelerator adaptation (separated)
        private readonly Label _proxyStatusLabel;
        private readonly Label _accStatusLabel;
        private readonly Button _btnFlushDns;
        private readonly Button _btnSysProxy;
        private readonly CheckBox _chkAutoFlushDns;
        private string _lastAdapterSignature = "";

        private readonly Label _statusBar;
        private readonly ToolTip _toolTip;
        private readonly NotifyIcon _trayIcon;
        private readonly Icon _appIcon;

        private readonly System.Windows.Forms.Timer _liveMonitorTimer;
        private readonly EventWaitHandle _wakeupEvent;
        private Thread _wakeupThread;

        private bool _isBusy;
        private int _probeGen;
        private bool _suppressAdapterEvent;
        private bool _isTestingSpeed;
        private bool _isTestingPurity;
        private bool _reallyExiting;
        private string _lastKnownPublicV4 = "";
        private ProxyStatusInfo _lastProxyStatus = new ProxyStatusInfo();

        private static readonly Color BgDark = Color.FromArgb(22, 25, 31);
        private static readonly Color BgCard = Color.FromArgb(31, 35, 43);
        private static readonly Color BorderCard = Color.FromArgb(52, 58, 70);
        private static readonly Color TextPrimary = Color.FromArgb(236, 240, 246);
        private static readonly Color TextMuted = Color.FromArgb(148, 160, 178);
        private static readonly Color IpLinkColor = Color.FromArgb(125, 211, 252);
        private static readonly Color IpHoverColor = Color.FromArgb(186, 230, 253);

        public MainForm(EventWaitHandle wakeupEvent)
        {
            _wakeupEvent = wakeupEvent;
            try
            {
                _appIcon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            }
            catch { }
            if (_appIcon == null) _appIcon = SystemIcons.Application;

            Text = "快捷IP调整";
            Icon = _appIcon;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(524, 632);
            BackColor = BgDark;
            ForeColor = TextPrimary;
            Font = new Font("Microsoft YaHei UI", 9f);
            DoubleBuffered = true;

            _toolTip = new ToolTip { InitialDelay = 200 };

            // --- Top Bar: Adapter selector & Refresh ---
            Controls.Add(new Label
            {
                Text = "网络适配器：",
                Location = new Point(16, 17),
                AutoSize = true,
                ForeColor = TextMuted
            });

            _adapterBox = new ComboBox
            {
                Location = new Point(100, 13),
                Size = new Size(326, 24),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Color.FromArgb(40, 45, 55),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            _adapterBox.SelectedIndexChanged += (s, e) => OnAdapterChanged();
            Controls.Add(_adapterBox);

            _refreshBtn = CreateFlatBtn("刷新", new Point(434, 12), new Size(74, 27), Color.FromArgb(50, 56, 68), Color.White);
            _refreshBtn.Click += OnManualRefreshClick;
            Controls.Add(_refreshBtn);

            _refreshResetTimer = new System.Windows.Forms.Timer { Interval = 1200 };
            _refreshResetTimer.Tick += (s, e) =>
            {
                _refreshResetTimer.Stop();
                _refreshBtn.Text = "刷新";
                _refreshBtn.BackColor = Color.FromArgb(50, 56, 68);
                _refreshBtn.ForeColor = Color.White;
            };

            // --- Quick Simultaneous Multi-Channel Switcher Bar (Physical + Proxy + Accelerators at a glance) ---
            _quickChannelBar = new FlowLayoutPanel
            {
                Location = new Point(16, 44),
                Size = new Size(492, 30),
                BackColor = Color.Transparent,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = false,
                AutoScroll = false
            };
            Controls.Add(_quickChannelBar);

            // --- Card 1: Real-time IPv4/IPv6 Monitor & Click-to-Copy IPs ---
            Panel cardNet = CreateCard(new Point(16, 78), new Size(492, 178));
            Controls.Add(cardNet);

            _liveProtocolBadge = new Label
            {
                Text = "● 实时出口：检测中...",
                Location = new Point(12, 10),
                AutoSize = true,
                Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(250, 204, 21),
                BackColor = Color.FromArgb(45, 48, 56),
                Padding = new Padding(8, 3, 8, 3)
            };
            cardNet.Controls.Add(_liveProtocolBadge);

            _modeBadge = new Label
            {
                Text = "网卡：检测中...",
                Location = new Point(265, 13),
                Size = new Size(215, 22),
                TextAlign = ContentAlignment.MiddleRight,
                ForeColor = TextMuted,
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Bold)
            };
            cardNet.Controls.Add(_modeBadge);

            _adapterProxyNotice = new Label
            {
                Text = "",
                Location = new Point(12, 41),
                Size = new Size(468, 22),
                ForeColor = Color.FromArgb(253, 224, 71),
                BackColor = Color.FromArgb(62, 50, 24),
                Font = new Font("Microsoft YaHei UI", 8f, FontStyle.Bold),
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(6, 0, 0, 0),
                Visible = false
            };
            cardNet.Controls.Add(_adapterProxyNotice);

            // Public IPv4
            cardNet.Controls.Add(new Label
            {
                Text = "公网 IPv4：",
                Location = new Point(14, 70),
                AutoSize = true,
                ForeColor = TextMuted
            });
            _pubV4Val = CreateCopyableIpLabel(new Point(92, 70), 160);
            cardNet.Controls.Add(_pubV4Val);

            // Local IPv4
            cardNet.Controls.Add(new Label
            {
                Text = "本地 IPv4：",
                Location = new Point(260, 70),
                AutoSize = true,
                ForeColor = TextMuted
            });
            _locV4Val = CreateCopyableIpLabel(new Point(338, 70), 144);
            cardNet.Controls.Add(_locV4Val);

            // Public IPv6
            cardNet.Controls.Add(new Label
            {
                Text = "公网 IPv6：",
                Location = new Point(14, 98),
                AutoSize = true,
                ForeColor = TextMuted
            });
            _pubV6Val = CreateCopyableIpLabel(new Point(92, 98), 388);
            cardNet.Controls.Add(_pubV6Val);

            // Local IPv6
            cardNet.Controls.Add(new Label
            {
                Text = "本地 IPv6：",
                Location = new Point(14, 124),
                AutoSize = true,
                ForeColor = TextMuted
            });
            _locV6Val = CreateCopyableIpLabel(new Point(92, 124), 388);
            cardNet.Controls.Add(_locV6Val);

            _geoLabel = new Label
            {
                Text = "归属地：检测中...   (左键点击任意 IP 地址即可复制)",
                Location = new Point(14, 150),
                Size = new Size(466, 20),
                ForeColor = Color.FromArgb(120, 132, 150),
                Font = new Font("Microsoft YaHei UI", 8f)
            };
            cardNet.Controls.Add(_geoLabel);

            // --- Protocol Switch Buttons ---
            _btnIpv4Only = CreateFlatBtn("仅 IPv4\r\n(禁用 IPv6)", new Point(16, 266), new Size(156, 48), Color.FromArgb(37, 99, 185), Color.White);
            _btnIpv4Only.Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
            _btnIpv4Only.Click += (s, e) => SwitchMode(true, false, "仅 IPv4");
            Controls.Add(_btnIpv4Only);

            _btnDualStack = CreateFlatBtn("双栈 (默认)\r\nIPv4 + IPv6", new Point(184, 266), new Size(156, 48), Color.FromArgb(22, 130, 88), Color.White);
            _btnDualStack.Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
            _btnDualStack.Click += (s, e) => SwitchMode(true, true, "双栈 (IPv4 + IPv6)");
            Controls.Add(_btnDualStack);

            _btnIpv6Only = CreateFlatBtn("仅 IPv6\r\n(禁用 IPv4)", new Point(352, 266), new Size(156, 48), Color.FromArgb(154, 88, 42), Color.White);
            _btnIpv6Only.Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
            _btnIpv6Only.Click += (s, e) => SwitchMode(false, true, "仅 IPv6");
            Controls.Add(_btnIpv6Only);

            // --- Card 2: Speed Test & IP Purity Test ---
            Panel cardTools = CreateCard(new Point(16, 324), new Size(492, 126));
            Controls.Add(cardTools);

            cardTools.Controls.Add(new Label
            {
                Text = "网络测速 & IP 纯净度（污染/被标记程度）",
                Location = new Point(12, 9),
                AutoSize = true,
                Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
                ForeColor = Color.FromArgb(203, 213, 225)
            });

            _btnSpeedTest = CreateFlatBtn("一键测速", new Point(12, 36), new Size(92, 30), Color.FromArgb(37, 99, 235), Color.White);
            _btnSpeedTest.Click += OnSpeedTestClick;
            cardTools.Controls.Add(_btnSpeedTest);

            _speedResultLabel = new Label
            {
                Text = "点击测速查看当前节点延迟与下载速率",
                Location = new Point(114, 42),
                Size = new Size(366, 22),
                ForeColor = TextPrimary
            };
            cardTools.Controls.Add(_speedResultLabel);

            _btnPurityTest = CreateFlatBtn("纯净度检测", new Point(12, 78), new Size(92, 30), Color.FromArgb(79, 70, 229), Color.White);
            _btnPurityTest.Click += OnPurityTestClick;
            cardTools.Controls.Add(_btnPurityTest);

            _purityBadge = new Label
            {
                Text = "未检测",
                Location = new Point(114, 81),
                Size = new Size(62, 24),
                TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Bold),
                BackColor = Color.FromArgb(51, 58, 72),
                ForeColor = TextMuted
            };
            cardTools.Controls.Add(_purityBadge);

            _purityDetailLabel = new Label
            {
                Text = "检测当前出口 IP 是否被标记代理、机房段及黑名单",
                Location = new Point(184, 84),
                Size = new Size(298, 22),
                ForeColor = TextMuted,
                Font = new Font("Microsoft YaHei UI", 8.5f)
            };
            cardTools.Controls.Add(_purityDetailLabel);

            // --- Card 3: Proxy & Accelerator Adaptation (Clearly Separated) ---
            Panel cardProxy = CreateCard(new Point(16, 460), new Size(492, 128));
            Controls.Add(cardProxy);

            cardProxy.Controls.Add(new Label
            {
                Text = "代理软件 & 游戏加速器实时状态",
                Location = new Point(12, 9),
                AutoSize = true,
                Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
                ForeColor = Color.FromArgb(203, 213, 225)
            });

            cardProxy.Controls.Add(new Label
            {
                Text = "代理软件：",
                Location = new Point(12, 34),
                AutoSize = true,
                ForeColor = TextMuted,
                Font = new Font("Microsoft YaHei UI", 8.5f)
            });
            _proxyStatusLabel = new Label
            {
                Text = "检测中...",
                Location = new Point(84, 34),
                Size = new Size(396, 20),
                ForeColor = TextMuted,
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Bold)
            };
            cardProxy.Controls.Add(_proxyStatusLabel);

            cardProxy.Controls.Add(new Label
            {
                Text = "游戏加速器：",
                Location = new Point(12, 58),
                AutoSize = true,
                ForeColor = TextMuted,
                Font = new Font("Microsoft YaHei UI", 8.5f)
            });
            _accStatusLabel = new Label
            {
                Text = "检测中...",
                Location = new Point(96, 58),
                Size = new Size(384, 20),
                ForeColor = TextMuted,
                Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Bold)
            };
            cardProxy.Controls.Add(_accStatusLabel);

            _btnFlushDns = CreateFlatBtn("刷新 DNS", new Point(12, 86), new Size(92, 28), Color.FromArgb(50, 56, 68), Color.White);
            _btnFlushDns.Click += OnFlushDnsClick;
            cardProxy.Controls.Add(_btnFlushDns);

            _btnSysProxy = CreateFlatBtn("系统代理: 检测中", new Point(112, 86), new Size(134, 28), Color.FromArgb(50, 56, 68), Color.White);
            _btnSysProxy.Click += OnToggleSysProxyClick;
            cardProxy.Controls.Add(_btnSysProxy);

            _chkAutoFlushDns = new CheckBox
            {
                Text = "切换协议后自动清 DNS",
                Checked = true,
                Location = new Point(260, 90),
                AutoSize = true,
                ForeColor = TextMuted,
                Font = new Font("Microsoft YaHei UI", 8.5f)
            };
            cardProxy.Controls.Add(_chkAutoFlushDns);

            // --- Bottom Status Bar ---
            _statusBar = new Label
            {
                Text = "就绪 · 每 5 秒自动监测实时 IPv4/IPv6 与代理/加速器状态",
                Location = new Point(16, 600),
                Size = new Size(492, 20),
                ForeColor = Color.FromArgb(145, 210, 165),
                Font = new Font("Microsoft YaHei UI", 8.5f)
            };
            Controls.Add(_statusBar);

            // --- System Tray ---
            var trayMenu = new ContextMenuStrip();
            trayMenu.Items.Add("打开主界面", null, (s, e) => ShowPanel());
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add("切换为：仅 IPv4", null, (s, e) => SwitchMode(true, false, "仅 IPv4"));
            trayMenu.Items.Add("切换为：双栈 (IPv4 + IPv6)", null, (s, e) => SwitchMode(true, true, "双栈 (IPv4 + IPv6)"));
            trayMenu.Items.Add("切换为：仅 IPv6", null, (s, e) => SwitchMode(false, true, "仅 IPv6"));
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add("刷新 DNS 缓存", null, OnFlushDnsClick);
            trayMenu.Items.Add("退出", null, (s, e) => ExitApplication());

            _trayIcon = new NotifyIcon
            {
                Icon = _appIcon,
                Text = "快捷IP调整",
                ContextMenuStrip = trayMenu,
                Visible = true
            };
            _trayIcon.MouseClick += (s, e) =>
            {
                if (e.Button == MouseButtons.Left)
                {
                    if (Visible) Hide();
                    else ShowPanel();
                }
            };

            // Live real-time IPv4/IPv6 & proxy monitor timer (5s)
            _liveMonitorTimer = new System.Windows.Forms.Timer { Interval = 5000 };
            _liveMonitorTimer.Tick += (s, e) =>
            {
                if (Visible && WindowState != FormWindowState.Minimized)
                {
                    ProbeLiveAsync();
                }
            };

            Load += (s, e) =>
            {
                LoadAdapters(false);
                ProbeLiveAsync();
                _liveMonitorTimer.Start();
            };

            StartWakeupListener();
        }

        private Panel CreateCard(Point location, Size size)
        {
            Panel p = new Panel
            {
                Location = location,
                Size = size,
                BackColor = BgCard
            };
            p.Paint += (s, e) =>
            {
                using (Pen pen = new Pen(BorderCard))
                    e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
            };
            return p;
        }

        private Button CreateFlatBtn(string text, Point loc, Size size, Color bg, Color fg)
        {
            Button btn = new Button
            {
                Text = text,
                Location = loc,
                Size = size,
                FlatStyle = FlatStyle.Flat,
                BackColor = bg,
                ForeColor = fg,
                Cursor = Cursors.Hand
            };
            btn.FlatAppearance.BorderSize = 0;
            return btn;
        }

        private Label CreateCopyableIpLabel(Point loc, int width)
        {
            Label lbl = new Label
            {
                Text = "检测中...",
                Location = loc,
                Size = new Size(width, 20),
                ForeColor = IpLinkColor,
                Cursor = Cursors.Hand,
                AutoEllipsis = true
            };
            _toolTip.SetToolTip(lbl, "左键点击复制 IP 地址");
            lbl.MouseEnter += (s, e) => { lbl.ForeColor = IpHoverColor; };
            lbl.MouseLeave += (s, e) => { lbl.ForeColor = IpLinkColor; };
            lbl.MouseClick += (s, e) =>
            {
                if (e.Button != MouseButtons.Left) return;
                string ip = (lbl.Text ?? "").Trim();
                if (string.IsNullOrEmpty(ip) || ip == "无" || ip == "检测中..." || ip == "未知" || ip == "未连接")
                    return;
                try
                {
                    Clipboard.SetText(ip);
                    SetStatus("✓ 已复制 IP：" + ip, Color.FromArgb(74, 222, 128));
                }
                catch (Exception ex)
                {
                    SetStatus("复制失败：" + ex.Message, Color.FromArgb(248, 113, 113));
                }
            };
            return lbl;
        }

        private void SetStatus(string text, Color color)
        {
            if (IsDisposed) return;
            _statusBar.ForeColor = color;
            _statusBar.Text = text;
        }

        private void OnManualRefreshClick(object sender, EventArgs e)
        {
            LoadAdapters(true);
            ProbeLiveAsync();
            _refreshBtn.Text = "✓ 已刷新";
            _refreshBtn.BackColor = Color.FromArgb(22, 130, 88);
            _refreshBtn.ForeColor = Color.White;
            _refreshResetTimer.Stop();
            _refreshResetTimer.Start();
        }

        private void LoadAdapters(bool keepSelection)
        {
            List<AdapterItem> adapters = NetSwitchHelper.GetAdapters();
            ApplyAdapterList(adapters, keepSelection, true);
        }

        private void ApplyAdapterList(List<AdapterItem> adapters, bool keepSelection, bool triggerChangeIfSame)
        {
            string prevGuid = null;
            if (keepSelection)
            {
                var prev = _adapterBox.SelectedItem as AdapterItem;
                if (prev != null) prevGuid = prev.Guid;
            }

            _lastAdapterSignature = BuildAdapterSignature(adapters);
            _suppressAdapterEvent = true;
            try
            {
                _adapterBox.BeginUpdate();
                _adapterBox.Items.Clear();
                int selectedIndex = 0;
                bool keptSame = false;
                for (int i = 0; i < adapters.Count; i++)
                {
                    _adapterBox.Items.Add(adapters[i]);
                    if (prevGuid != null && string.Equals(adapters[i].Guid, prevGuid, StringComparison.OrdinalIgnoreCase))
                    {
                        selectedIndex = i;
                        keptSame = true;
                    }
                }

                if (_adapterBox.Items.Count > 0)
                {
                    _adapterBox.SelectedIndex = selectedIndex;
                }
                else
                {
                    _modeBadge.Text = "无可用网卡";
                }
                _adapterBox.EndUpdate();

                RebuildQuickChannelBar(adapters);

                if (_adapterBox.Items.Count > 0 && (!keptSame || triggerChangeIfSame))
                {
                    _suppressAdapterEvent = false;
                    OnAdapterChanged();
                }
            }
            finally
            {
                _suppressAdapterEvent = false;
            }
        }

        private void RebuildQuickChannelBar(List<AdapterItem> adapters)
        {
            var current = _adapterBox.SelectedItem as AdapterItem;
            string curGuid = current != null ? current.Guid : null;

            _quickChannelBar.SuspendLayout();
            _quickChannelBar.Controls.Clear();

            int shown = 0;
            foreach (AdapterItem a in adapters)
            {
                if (a.Status != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                if (shown >= 4) break;
                shown++;

                bool isSelected = (curGuid != null && string.Equals(curGuid, a.Guid, StringComparison.OrdinalIgnoreCase));
                string prefix = a.IsProxyTun ? "🌐 " : (a.IsAccelerator ? "🎮 " : "● ");
                string shortName = a.Name;
                if (shortName.Length > 12) shortName = shortName.Substring(0, 12);
                string btnText = prefix + shortName;

                Color bg, fg;
                if (isSelected)
                {
                    bg = a.IsProxyTun ? Color.FromArgb(2, 132, 199)
                        : (a.IsAccelerator ? Color.FromArgb(124, 58, 237) : Color.FromArgb(22, 130, 88));
                    fg = Color.White;
                }
                else
                {
                    bg = Color.FromArgb(40, 45, 56);
                    fg = a.IsProxyTun ? Color.FromArgb(125, 211, 252)
                        : (a.IsAccelerator ? Color.FromArgb(196, 181, 253) : TextPrimary);
                }

                Button pill = new Button
                {
                    Text = btnText,
                    AutoSize = true,
                    Height = 25,
                    FlatStyle = FlatStyle.Flat,
                    BackColor = bg,
                    ForeColor = fg,
                    Font = new Font("Microsoft YaHei UI", 8f, isSelected ? FontStyle.Bold : FontStyle.Regular),
                    Cursor = Cursors.Hand,
                    Margin = new Padding(0, 2, 6, 0),
                    Padding = new Padding(6, 0, 6, 0)
                };
                pill.FlatAppearance.BorderSize = isSelected ? 0 : 1;
                pill.FlatAppearance.BorderColor = Color.FromArgb(65, 72, 88);

                string targetGuid = a.Guid;
                pill.Click += (s, e) => SelectAdapterByGuid(targetGuid);
                _quickChannelBar.Controls.Add(pill);
            }
            _quickChannelBar.ResumeLayout();
        }

        private void SelectAdapterByGuid(string guid)
        {
            for (int i = 0; i < _adapterBox.Items.Count; i++)
            {
                var item = _adapterBox.Items[i] as AdapterItem;
                if (item != null && string.Equals(item.Guid, guid, StringComparison.OrdinalIgnoreCase))
                {
                    if (_adapterBox.SelectedIndex != i)
                    {
                        _adapterBox.SelectedIndex = i;
                    }
                    else
                    {
                        ProbeLiveAsync();
                    }
                    return;
                }
            }
        }

        private void SetBusy(bool busy, string statusText)
        {
            _isBusy = busy;
            _adapterBox.Enabled = !busy;
            _btnIpv4Only.Enabled = !busy;
            _btnDualStack.Enabled = !busy;
            _btnIpv6Only.Enabled = !busy;
            if (!string.IsNullOrEmpty(statusText))
                SetStatus(statusText, Color.FromArgb(165, 195, 235));
        }

        private void OnAdapterChanged()
        {
            if (_suppressAdapterEvent) return;
            var item = _adapterBox.SelectedItem as AdapterItem;
            if (item != null)
            {
                _pubV4Val.Text = "检测中...";
                _pubV6Val.Text = "检测中...";
                _geoLabel.Text = "归属地：正在检测 [" + item.Name + "]...";
                _lastKnownPublicV4 = "";
                if (!_isTestingSpeed)
                {
                    _speedResultLabel.ForeColor = TextPrimary;
                    string modeHint = item.IsProxyTun ? " 代理速度" : (item.IsAccelerator ? " 加速器速度" : " 直连速度");
                    _speedResultLabel.Text = "点击测速测试 [" + item.Name + "]" + modeHint;
                }
                if (!_isTestingPurity)
                {
                    _purityBadge.Text = "未检测";
                    _purityBadge.BackColor = Color.FromArgb(51, 58, 72);
                    _purityBadge.ForeColor = TextMuted;
                    _purityDetailLabel.ForeColor = TextMuted;
                    _purityDetailLabel.Text = "点击检测 [" + item.Name + "] 自身出口 IP 纯净度";
                }
            }
            // Refresh pill highlight immediately
            List<AdapterItem> currentList = new List<AdapterItem>();
            foreach (object obj in _adapterBox.Items)
            {
                var a = obj as AdapterItem;
                if (a != null) currentList.Add(a);
            }
            RebuildQuickChannelBar(currentList);

            RefreshCurrentState();
            ProbeLiveAsync();
        }

        private void RefreshCurrentState()
        {
            var item = _adapterBox.SelectedItem as AdapterItem;
            if (item == null || _isBusy) return;

            if (item.IsVirtualProxyEntry)
            {
                _modeBadge.Text = "通道：加速器本地代理";
                _locV4Val.Text = item.LocalProxyPort > 0 ? ("127.0.0.1:" + item.LocalProxyPort) : "驱动级加速";
                _locV6Val.Text = "无";
                _btnIpv4Only.Enabled = false;
                _btnDualStack.Enabled = false;
                _btnIpv6Only.Enabled = false;
                SetStatus("已选中加速器通道 [" + item.DisplayLabel + "]，可直接测速与纯净度检测", Color.FromArgb(196, 181, 253));
                return;
            }

            _btnIpv4Only.Enabled = true;
            _btnDualStack.Enabled = true;
            _btnIpv6Only.Enabled = true;

            string guid = item.Guid;
            string name = item.Name;
            SetBusy(true, "正在读取 [" + name + "] 协议状态...");

            ThreadPool.QueueUserWorkItem(_ =>
            {
                BindingState state = NetSwitchHelper.QueryBindingState(guid);
                SafeInvoke(() =>
                {
                    ApplyBindingStateToUi(name, state);
                    SetBusy(false, state.QuerySuccess ? "网卡状态已更新" : ("读取失败：" + state.Error));
                    if (!state.QuerySuccess) SetStatus("读取失败：" + state.Error, Color.FromArgb(248, 113, 113));
                    else SetStatus("就绪 · 左键点击任意 IP 即可复制", Color.FromArgb(145, 210, 165));
                });
            });
        }

        private void ApplyBindingStateToUi(string adapterName, BindingState state)
        {
            if (!state.QuerySuccess)
            {
                _modeBadge.Text = "网卡：查询失败";
                _locV4Val.Text = "未知";
                _locV6Val.Text = "未知";
                return;
            }

            string modeText;
            if (state.IPv4Enabled && state.IPv6Enabled) modeText = "双栈 (IPv4+IPv6)";
            else if (state.IPv4Enabled) modeText = "仅 IPv4";
            else if (state.IPv6Enabled) modeText = "仅 IPv6";
            else modeText = "均已禁用";

            _modeBadge.Text = "网卡：" + modeText;
            if (_locV4Val.Text != state.IPv4Address) _locV4Val.Text = state.IPv4Address;
            if (_locV6Val.Text != state.IPv6Address) _locV6Val.Text = state.IPv6Address;

            string trayTip = string.Format("快捷IP调整 - {0}: {1}", adapterName, modeText);
            _trayIcon.Text = trayTip.Length > 63 ? trayTip.Substring(0, 63) : trayTip;
        }

        private static string BuildAdapterSignature(List<AdapterItem> adapters)
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            foreach (AdapterItem a in adapters)
                sb.Append(a.Guid).Append('|').Append((int)a.Status).Append('|').Append((int)a.Kind).Append('|').Append(a.DisplayLabel).Append(';');
            return sb.ToString();
        }

        private void ProbeLiveAsync()
        {
            var selectedAdapter = _adapterBox.SelectedItem as AdapterItem;
            string selectedGuid = selectedAdapter != null ? selectedAdapter.Guid : null;
            int myGen = Interlocked.Increment(ref _probeGen);

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    List<AdapterItem> freshAdapters = NetSwitchHelper.GetAdapters();
                    string freshSig = BuildAdapterSignature(freshAdapters);
                    ProxyStatusInfo proxy = ProxyHelper.Detect();
                    bool isProxied = proxy.HasActiveProxy || proxy.ActiveAcceleratorAdapters.Count > 0;
                    LiveEgressInfo live = NetworkTester.ProbeLiveEgress(selectedAdapter, isProxied);

                    SafeInvoke(() =>
                    {
                        if (myGen != Thread.VolatileRead(ref _probeGen)) return;
                        _lastProxyStatus = proxy;

                        // Auto-sync adapter dropdown + quick pills without freezing UI or wiping current IP!
                        if (freshSig != _lastAdapterSignature && !_isBusy)
                        {
                            ApplyAdapterList(freshAdapters, true, false);
                        }

                        var currentAdapter = _adapterBox.SelectedItem as AdapterItem;
                        if (selectedGuid != null && currentAdapter != null &&
                            !string.Equals(selectedGuid, currentAdapter.Guid, StringComparison.OrdinalIgnoreCase))
                        {
                            return;
                        }

                        // Proxy / Accelerator notice banner inside Card 1 (ONLY when actually actively proxying/accelerating!)
                        if (currentAdapter != null && currentAdapter.Kind == AdapterKind.Physical && (proxy.HasActiveProxy || proxy.HasActiveAccelerator))
                        {
                            List<string> activeNames = new List<string>();
                            if (proxy.HasActiveProxy)
                            {
                                if (proxy.ActiveProxyClients.Count > 0) activeNames.AddRange(proxy.ActiveProxyClients);
                                else if (proxy.ActiveTunAdapters.Count > 0) activeNames.AddRange(proxy.ActiveTunAdapters);
                                else activeNames.Add("系统代理");
                            }
                            if (proxy.HasActiveAccelerator)
                            {
                                if (proxy.ActiveAccelerators.Count > 0) activeNames.AddRange(proxy.ActiveAccelerators);
                                else if (proxy.ActiveAcceleratorAdapters.Count > 0) activeNames.AddRange(proxy.ActiveAcceleratorAdapters);
                            }
                            string byName = string.Join(" / ", activeNames.ToArray());
                            _adapterProxyNotice.Text = string.Format("⚡ 当前正被 {0} 代理/加速 · 下方已绕过直连探测本网卡真实 IP", byName);
                            _adapterProxyNotice.ForeColor = Color.FromArgb(253, 224, 71);
                            _adapterProxyNotice.BackColor = Color.FromArgb(62, 50, 24);
                            _adapterProxyNotice.Visible = true;
                        }
                        else if (currentAdapter != null && currentAdapter.IsProxyTun)
                        {
                            _adapterProxyNotice.Text = string.Format("🌐 代理虚拟网卡 [{0}] · 下方显示代理节点实际出口", currentAdapter.DisplayLabel);
                            _adapterProxyNotice.ForeColor = Color.FromArgb(125, 211, 252);
                            _adapterProxyNotice.BackColor = Color.FromArgb(23, 52, 74);
                            _adapterProxyNotice.Visible = true;
                        }
                        else if (currentAdapter != null && currentAdapter.IsAccelerator)
                        {
                            _adapterProxyNotice.Text = string.Format("🎮 加速器虚拟网卡 [{0}] · 可独立测速与风险/纯净度检测", currentAdapter.DisplayLabel);
                            _adapterProxyNotice.ForeColor = Color.FromArgb(196, 181, 253);
                            _adapterProxyNotice.BackColor = Color.FromArgb(46, 32, 74);
                            _adapterProxyNotice.Visible = true;
                        }
                        else
                        {
                            _adapterProxyNotice.Visible = false;
                        }

                        string protoPrefix = live.IsDirectBypass ? "● 本网卡直连：" : "● 实时出口：";
                        if (live.ActiveProtocol == "IPv6")
                        {
                            _liveProtocolBadge.Text = protoPrefix + "正在使用 IPv6";
                            _liveProtocolBadge.ForeColor = Color.FromArgb(56, 189, 248);
                            _liveProtocolBadge.BackColor = Color.FromArgb(23, 52, 74);
                        }
                        else if (live.ActiveProtocol == "IPv4")
                        {
                            _liveProtocolBadge.Text = protoPrefix + "正在使用 IPv4";
                            _liveProtocolBadge.ForeColor = Color.FromArgb(74, 222, 128);
                            _liveProtocolBadge.BackColor = Color.FromArgb(22, 62, 42);
                        }
                        else
                        {
                            _liveProtocolBadge.Text = protoPrefix + "离线 / 未连接";
                            _liveProtocolBadge.ForeColor = Color.FromArgb(248, 113, 113);
                            _liveProtocolBadge.BackColor = Color.FromArgb(74, 28, 34);
                        }

                        if (_pubV4Val.Text != live.PublicIPv4) _pubV4Val.Text = live.PublicIPv4;
                        if (_pubV6Val.Text != live.PublicIPv6) _pubV6Val.Text = live.PublicIPv6;
                        if (!string.IsNullOrEmpty(live.PublicIPv4) && live.PublicIPv4 != "无")
                            _lastKnownPublicV4 = live.PublicIPv4;

                        string geoText = live.IsDirectBypass ? "本网卡真实归属：" : "归属地：";
                        if (!string.IsNullOrEmpty(live.Location)) geoText += live.Location;
                        if (!string.IsNullOrEmpty(live.Isp)) geoText += " · " + live.Isp;
                        if (geoText.EndsWith("：")) geoText += "未知";
                        geoText += "   (左键点击 IP 复制)";
                        if (_geoLabel.Text != geoText) _geoLabel.Text = geoText;

                        // Separated Proxy & Accelerator lines in Card 3
                        string proxyLine = proxy.ProxyLineText;
                        if (_proxyStatusLabel.Text != proxyLine) _proxyStatusLabel.Text = proxyLine;
                        _proxyStatusLabel.ForeColor = proxy.HasActiveProxy
                            ? Color.FromArgb(74, 222, 128)
                            : TextMuted;

                        string accLine = proxy.AcceleratorLineText;
                        if (_accStatusLabel.Text != accLine) _accStatusLabel.Text = accLine;
                        _accStatusLabel.ForeColor = proxy.HasActiveAccelerator
                            ? Color.FromArgb(196, 181, 253)
                            : TextMuted;

                        _btnSysProxy.Text = proxy.SystemProxyEnabled ? "系统代理：已开启" : "系统代理：已关闭";
                        _btnSysProxy.BackColor = proxy.SystemProxyEnabled
                            ? Color.FromArgb(22, 130, 88)
                            : Color.FromArgb(50, 56, 68);
                    });
                }
                catch { }
            });
        }

        private void SwitchMode(bool enableIPv4, bool enableIPv6, string label)
        {
            var item = _adapterBox.SelectedItem as AdapterItem;
            if (item == null || _isBusy) return;

            string guid = item.Guid;
            string adapterName = item.Name;
            bool autoFlush = _chkAutoFlushDns.Checked;
            SetBusy(true, "正在切换 [" + adapterName + "] 为 " + label + "...");

            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err;
                bool ok = NetSwitchHelper.SetProtocolMode(guid, enableIPv4, enableIPv6, out err);
                if (ok && autoFlush)
                {
                    string dnsMsg;
                    NetSwitchHelper.FlushDns(out dnsMsg);
                }
                Thread.Sleep(700);
                BindingState state = NetSwitchHelper.QueryBindingState(guid);

                SafeInvoke(() =>
                {
                    ApplyBindingStateToUi(adapterName, state);
                    SetBusy(false, "");
                    SetStatus(
                        ok ? ("已切换为：" + label + (autoFlush ? "（已自动刷新 DNS）" : "")) : ("切换失败：" + err),
                        ok ? Color.FromArgb(74, 222, 128) : Color.FromArgb(248, 113, 113));

                    ProbeLiveAsync();

                    if (!Visible)
                    {
                        _trayIcon.ShowBalloonTip(1500, "快捷IP调整",
                            ok ? (adapterName + " 已切换为：" + label) : ("切换失败：" + err),
                            ok ? ToolTipIcon.Info : ToolTipIcon.Error);
                    }
                });
            });
        }

        private void OnSpeedTestClick(object sender, EventArgs e)
        {
            if (_isTestingSpeed) return;
            var selectedAdapter = _adapterBox.SelectedItem as AdapterItem;
            bool isProxied = _lastProxyStatus.HasActiveProxy || _lastProxyStatus.ActiveAcceleratorAdapters.Count > 0;

            _isTestingSpeed = true;
            _btnSpeedTest.Enabled = false;
            _btnSpeedTest.Text = "测速中...";
            _speedResultLabel.ForeColor = Color.FromArgb(250, 204, 21);
            _speedResultLabel.Text = "正在启动测速...";

            ThreadPool.QueueUserWorkItem(_ =>
            {
                SpeedTestResult res = NetworkTester.RunSpeedTest(selectedAdapter, isProxied, msg =>
                {
                    SafeInvoke(() => { _speedResultLabel.Text = msg; });
                });

                SafeInvoke(() =>
                {
                    _isTestingSpeed = false;
                    _btnSpeedTest.Enabled = true;
                    _btnSpeedTest.Text = "一键测速";
                    if (res.Success)
                    {
                        _speedResultLabel.ForeColor = Color.FromArgb(74, 222, 128);
                        if (res.DownloadMbps < 0)
                        {
                            _speedResultLabel.Text = string.Format("[{0}] 节点延迟: {1} ms（加速器已限制大文件测速）",
                                res.TargetNode, res.LatencyMs);
                        }
                        else
                        {
                            _speedResultLabel.Text = string.Format("[{0}] 延迟: {1} ms | 下载: {2:F1} Mbps ({3:F2} MB/s)",
                                res.TargetNode, res.LatencyMs, res.DownloadMbps, res.DownloadMBps);
                        }
                        SetStatus("测速完成 (" + res.TargetNode + ")", Color.FromArgb(74, 222, 128));
                    }
                    else
                    {
                        _speedResultLabel.ForeColor = Color.FromArgb(248, 113, 113);
                        _speedResultLabel.Text = "测速失败：" + res.Error;
                    }
                });
            });
        }

        private void OnPurityTestClick(object sender, EventArgs e)
        {
            if (_isTestingPurity) return;
            var selectedAdapter = _adapterBox.SelectedItem as AdapterItem;
            bool isProxied = _lastProxyStatus.HasActiveProxy || _lastProxyStatus.ActiveAcceleratorAdapters.Count > 0;

            _isTestingPurity = true;
            _btnPurityTest.Enabled = false;
            _btnPurityTest.Text = "检测中...";
            _purityBadge.Text = "检测中";
            _purityBadge.BackColor = Color.FromArgb(51, 58, 72);
            _purityBadge.ForeColor = Color.FromArgb(250, 204, 21);
            _purityDetailLabel.Text = "正在查询代理标记、机房属性与 DNSBL 黑名单...";
            _purityDetailLabel.ForeColor = TextMuted;

            string knownV4 = _lastKnownPublicV4;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                PurityResult res = NetworkTester.RunPurityTest(selectedAdapter, isProxied, knownV4);
                SafeInvoke(() =>
                {
                    _isTestingPurity = false;
                    _btnPurityTest.Enabled = true;
                    _btnPurityTest.Text = "纯净度检测";

                    if (!res.Success)
                    {
                        _purityBadge.Text = "失败";
                        _purityBadge.BackColor = Color.FromArgb(90, 32, 38);
                        _purityBadge.ForeColor = Color.FromArgb(248, 113, 113);
                        _purityDetailLabel.Text = res.Error;
                        return;
                    }

                    _purityBadge.Text = res.TierLabel;
                    if (res.Tier == PurityTier.Good)
                    {
                        _purityBadge.BackColor = Color.FromArgb(22, 101, 52);
                        _purityBadge.ForeColor = Color.FromArgb(134, 239, 172);
                    }
                    else if (res.Tier == PurityTier.Normal)
                    {
                        _purityBadge.BackColor = Color.FromArgb(120, 72, 15);
                        _purityBadge.ForeColor = Color.FromArgb(253, 224, 71);
                    }
                    else
                    {
                        _purityBadge.BackColor = Color.FromArgb(127, 29, 29);
                        _purityBadge.ForeColor = Color.FromArgb(252, 165, 165);
                    }

                    _purityDetailLabel.Text = res.Summary;
                    _purityDetailLabel.ForeColor = TextPrimary;
                    _toolTip.SetToolTip(_purityDetailLabel, res.Summary + " (污染分: " + res.RiskScore + "/100)");
                    SetStatus(string.Format("纯净度检测完成：{0}（污染指数 {1}/100）", res.TierLabel, res.RiskScore), _purityBadge.ForeColor);
                });
            });
        }

        private void OnFlushDnsClick(object sender, EventArgs e)
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string msg;
                bool ok = NetSwitchHelper.FlushDns(out msg);
                SafeInvoke(() =>
                {
                    SetStatus(msg, ok ? Color.FromArgb(74, 222, 128) : Color.FromArgb(248, 113, 113));
                    ProbeLiveAsync();
                });
            });
        }

        private void OnToggleSysProxyClick(object sender, EventArgs e)
        {
            bool newState;
            string msg;
            bool ok = ProxyHelper.ToggleSystemProxy(out newState, out msg);
            SetStatus(msg, ok ? Color.FromArgb(74, 222, 128) : Color.FromArgb(248, 113, 113));
            ProbeLiveAsync();
        }

        private void StartWakeupListener()
        {
            _wakeupThread = new Thread(() =>
            {
                while (!_reallyExiting)
                {
                    try
                    {
                        _wakeupEvent.WaitOne();
                        if (_reallyExiting) break;
                        SafeInvoke(ShowPanel);
                    }
                    catch { break; }
                }
            });
            _wakeupThread.IsBackground = true;
            _wakeupThread.Start();
        }

        private void SafeInvoke(Action action)
        {
            if (!IsHandleCreated || IsDisposed) return;
            try { BeginInvoke(action); } catch { }
        }

        private void ShowPanel()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
            BringToFront();
            ProbeLiveAsync();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_reallyExiting && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                return;
            }
            base.OnFormClosing(e);
        }

        private void ExitApplication()
        {
            _reallyExiting = true;
            try { _wakeupEvent.Set(); } catch { }
            _liveMonitorTimer.Stop();
            _liveMonitorTimer.Dispose();
            _refreshResetTimer.Dispose();
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            Close();
            Application.Exit();
        }
    }

    internal static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        private static void Main()
        {
            try { SetProcessDPIAware(); } catch { }

            const string mutexName = @"Global\QuickIPSwitch_SingleInstance";
            const string wakeupName = @"Global\QuickIPSwitch_Wakeup";

            bool createdNew;
            using (var mutex = new Mutex(true, mutexName, out createdNew))
            {
                if (!createdNew)
                {
                    try
                    {
                        using (var ev = EventWaitHandle.OpenExisting(wakeupName))
                        {
                            ev.Set();
                        }
                    }
                    catch { }
                    return;
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                using (var wakeupEvent = new EventWaitHandle(false, EventResetMode.AutoReset, wakeupName))
                {
                    Application.Run(new MainForm(wakeupEvent));
                }
            }
        }
    }
}
