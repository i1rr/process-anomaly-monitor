// Standalone Windows inbox. Only the private worker can read or write review data.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

internal sealed class Finding
{
    public string key { get; set; }
    public string host { get; set; }
    public long number { get; set; }
    public string cluster { get; set; }
    public string launcher { get; set; }
    public int occurrences { get; set; }
    public string level { get; set; }
    public string status { get; set; }
    public string program { get; set; }
    public string parent { get; set; }
    public string command { get; set; }
    public string signals { get; set; }
    public string when { get; set; }
    public string group { get; set; }
    public string family { get; set; }
    public int related { get; set; }
    public int repeats { get; set; }
    public int separate { get; set; }
    public string score { get; set; }
    public bool proposal { get; set; }
    public string[] actions { get; set; }
    public string Search;
    public int Count;
    public bool Pending { get { return status == "open" || status == "investigate" ||
        (status == "monitor" && level != "info"); } }
    public int Rank { get { return level == "high" ? 0 : level == "suspicious" ? 1 : level == "review" ? 2 : 3; } }
}

internal sealed class ResourceRow
{
    public int hour { get; set; }
    public int rank { get; set; }
    public string metric { get; set; }
    public string program { get; set; }
    public string value { get; set; }
    public string observed { get; set; }
}

internal sealed class JournalPage
{
    public long retained { get; set; }
    public long highs { get; set; }
    public long evicted { get; set; }
    public long high_lost { get; set; }
    public long matches { get; set; }
    public long older { get; set; }
}

internal sealed class Reply
{
    public JournalPage page { get; set; }
    public ResourceRow[] resources { get; set; }
    public bool limited { get; set; }
    public int seq { get; set; }
    public bool disabled { get; set; }
    public string error { get; set; }
    public Finding[] items { get; set; }
    public string[] messages { get; set; }
    public string history { get; set; }
    public bool ai { get; set; }
    public string details { get; set; }
    public string text { get; set; }
    public string prompt { get; set; }
}

internal sealed class Worker : IDisposable
{
    readonly Process process;
    readonly Dictionary<int, TaskCompletionSource<Reply>> pending = new Dictionary<int, TaskCompletionSource<Reply>>();
    int serial;
    bool ended;

    public Worker(bool smoke)
    {
        string root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\..\.."));
        var start = new ProcessStartInfo {
            FileName = Path.Combine(root, @"runtime\python\python.exe"),
            Arguments = "-I -B \"" + Path.Combine(root, "review_hosts.py") + "\" " +
                (smoke ? "--test-worker" : "--review-worker"),
            WorkingDirectory = root, CreateNoWindow = true, UseShellExecute = false,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.ASCII
        };
        process = Process.Start(start);
        process.BeginErrorReadLine();
        Task.Run((Action)Read);
    }

    static JavaScriptSerializer Json()
    {
        return new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024, RecursionLimit = 12 };
    }

    static Reply Failed()
    {
        return new Reply { error = "No confirmation. Refresh and check History before retrying." };
    }

    void Read()
    {
        try {
            string line;
            while ((line = process.StandardOutput.ReadLine()) != null) {
                var reply = Json().Deserialize<Reply>(line);
                TaskCompletionSource<Reply> done;
                lock (pending) {
                    if (!pending.TryGetValue(reply.seq, out done)) continue;
                    pending.Remove(reply.seq);
                }
                done.TrySetResult(reply);
            }
        } catch (Exception) {
            // No untrusted exception text or protocol data in diagnostics.
        } finally {
            lock (pending) {
                ended = true;
                foreach (var task in pending.Values) task.TrySetResult(Failed());
                pending.Clear();
            }
        }
    }

    public async Task<Reply> Call(string host, string op, string key = "", string action = "", string reason = "",
                                  object query = null, long number = 0)
    {
        var task = new TaskCompletionSource<Reply>();
        int seq = ++serial;
        lock (pending) {
            if (ended || pending.Count >= 16) return Failed();
            pending.Add(seq, task);
        }
        try {
            // Escape non-ASCII before writing through the platform's console encoding.
            var line = Json().Serialize(new { seq, host, op, key, action, reason, query, number });
            var text = new StringBuilder();
            foreach (char c in line)
                if (c <= 127) text.Append(c); else text.AppendFormat("\\u{0:x4}", (int)c);
            process.StandardInput.WriteLine(text.ToString());
            process.StandardInput.Flush();
            if (await Task.WhenAny(task.Task, Task.Delay(26000)) == task.Task) return await task.Task;
        } catch (IOException) {
        } catch (InvalidOperationException) {
        } finally { lock (pending) pending.Remove(seq); }
        return Failed();
    }

    public void Dispose()
    {
        try { process.StandardInput.Close(); } catch (IOException) {}
        if (!process.WaitForExit(800)) process.Kill();
        process.Dispose();
    }
}

internal sealed class Review : Form
{
    static readonly Color Ink = Color.FromArgb(20, 44, 60);
    static readonly Color Teal = Color.FromArgb(9, 102, 96);
    static readonly Color Paper = Color.FromArgb(242, 246, 247);
    static readonly Color Muted = Color.FromArgb(70, 96, 110);
    static readonly string[] Hosts = { "Windows", "Linux" };
    static readonly Dictionary<string, string> Labels = new Dictionary<string, string> {
        {"expected","Expected this time"}, {"investigate","Investigate"}, {"defer","Later (1 hour)"},
        {"remember","Remember for 7 days"}, {"session","CPU for 1 hour"}, {"revoke","Revoke rule"},
        {"undo","Undo review"}, {"ai","Ask AI"}, {"batch","Review matches"}
    };
    readonly bool smoke;
    readonly Stopwatch clock = Stopwatch.StartNew();
    readonly Dictionary<string, Reply> pages = new Dictionary<string, Reply>();
    readonly Dictionary<string, Label> health = new Dictionary<string, Label>();
    readonly Dictionary<string, Button> actions = new Dictionary<string, Button>();
    readonly HashSet<string> busy = new HashSet<string>();
    readonly List<Finding> rows = new List<Finding>();
    readonly ListView list = new ListView();
    readonly TextBox search = new TextBox(), note = new TextBox(), details = new TextBox();
    readonly ComboBox mode = new ComboBox(), machine = new ComboBox();
    readonly CheckBox grouped = new CheckBox { Text = "Group repeats", AutoSize = true, Checked = true };
    readonly Label count = TextLabel("Opening inbox...", 10, Teal);
    readonly Label title = TextLabel("Select a finding", 15, Ink);
    readonly Label summary = TextLabel("", 10, Muted);
    readonly Label feedback = TextLabel("Manual review. All times are UTC.", 9, Muted);
    readonly Button related = MakeButton("Show related");
    readonly Button repeatView = MakeButton("Repeat review");
    readonly Timer debounce = new Timer { Interval = 110 };
    readonly Timer selection = new Timer { Interval = 70 };
    Worker worker;
    Finding selected;
    int generation;
    bool changing, saving, historyVisible;
    string family;
    long localMs, linuxMs;

    static Label TextLabel(string text, float size, Color color)
    {
        return TextLabel(text, new Font("Segoe UI", size, size >= 13 ? FontStyle.Bold : FontStyle.Regular), color);
    }

    static Label TextLabel(string text, Font font, Color color)
    {
        return new Label { Text = text, Font = font,
            ForeColor = color, UseMnemonic = false, AutoEllipsis = true,
            TextAlign = ContentAlignment.MiddleLeft, Dock = DockStyle.Fill };
    }

    static Button MakeButton(string text, bool primary = false)
    {
        var b = new Button { Text = text, AutoSize = true, MinimumSize = new Size(0, 32),
            BackColor = primary ? Teal : Color.White, ForeColor = primary ? Color.White : Ink,
            FlatStyle = FlatStyle.Flat, Padding = new Padding(6, 1, 6, 1), Cursor = Cursors.Hand };
        b.FlatAppearance.BorderColor = primary ? Teal : Color.FromArgb(185, 202, 209);
        return b;
    }

    static TableLayoutPanel Column(params float[] heights)
    {
        var panel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = heights.Length,
                                           Margin = Padding.Empty };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (float height in heights)
            panel.RowStyles.Add(new RowStyle(height == 0 ? SizeType.Percent : SizeType.Absolute, height == 0 ? 100 : height));
        return panel;
    }

    static FlowLayoutPanel Flow(params Control[] children)
    {
        var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, Margin = Padding.Empty, WrapContents = true };
        flow.Controls.AddRange(children);
        return flow;
    }

    public Review(bool testing)
    {
        smoke = testing;
        if (smoke) { Opacity = 0; ShowInTaskbar = false; }
        Text = "Process Review";
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 10);
        BackColor = Paper;
        ForeColor = Ink;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1190, 750);
        MinimumSize = new Size(1000, 660);
        Padding = new Padding(18, 10, 18, 10);
        var main = Column(48, 27, 27, 44, 0, 30);
        Controls.Add(main);
        var heading = TextLabel("Process Review", 18, Ink);
        heading.Dock = DockStyle.None;
        heading.Size = new Size(211, 40);
        var reload = MakeButton("Refresh");
        var showHistory = MakeButton("History");
        var resources = MakeButton("Resources");
        resources.Click += (s,e) => ShowResources();
        count.Dock = DockStyle.None;
        count.Size = new Size(214, 38);
        var journal = MakeButton("Journal", true);
        journal.Click += async (s,e) => await BrowseJournal();
        main.Controls.Add(Flow(heading, count, reload, journal, resources, showHistory, repeatView), 0, 0);
        for (int i = 0; i < 2; i++) {
            health[Hosts[i]] = TextLabel(Hosts[i] + "    Loading...", 9.5f, Muted);
            main.Controls.Add(health[Hosts[i]], 0, i+1);
        }
        mode.Items.AddRange(new object[] { "Needs review", "Suggestions", "Reviewed / deferred", "All activity",
                                           "Repeat review", "Individual only" });
        machine.Items.AddRange(new object[] { "Both hosts", "Windows", "Linux" });
        mode.DropDownStyle = machine.DropDownStyle = ComboBoxStyle.DropDownList;
        mode.SelectedIndex = machine.SelectedIndex = 0;
        mode.Width = 165;
        machine.Width = 125;
        search.Width = 228;
        search.MaxLength = 96;
        search.AccessibleName = "Search by program, parent, direct command, signal or ID";
        grouped.Margin = new Padding(8, 6, 8, 0);
        related.Enabled = false;
        var find = TextLabel("Search", 10, Ink);
        find.Dock = DockStyle.None;
        find.Size = new Size(55, 29);
        main.Controls.Add(Flow(mode, machine, find, search, grouped, related), 0, 3);
        var split = new SplitContainer { Dock = DockStyle.Fill, Size = new Size(1150, 520),
            SplitterDistance = 605, SplitterWidth = 10, Panel1MinSize = 448, Panel2MinSize = 395 };
        main.Controls.Add(split, 0, 4);
        main.Controls.Add(feedback, 0, 5);

        list.Dock = DockStyle.Fill;
        list.View = View.Details;
        list.BorderStyle = BorderStyle.None;
        list.FullRowSelect = true;
        list.MultiSelect = false;
        list.HideSelection = false;
        list.HeaderStyle = ColumnHeaderStyle.Nonclickable;
        list.VirtualMode = true;
        list.AccessibleName = "Findings";
        list.Columns.Add("Priority", 92);
        list.Columns.Add("Program / direct command", 146);
        list.Columns.Add("Host", 78);
        list.Columns.Add("ID", 64);
        list.Columns.Add("Count", 58);
        list.Columns.Add("Evidence", 80);
        list.Columns.Add("Last seen", 96);
        list.RetrieveVirtualItem += (s,e) => {
            if (e.ItemIndex >= rows.Count) { e.Item = new ListViewItem(""); return; }
            var r = rows[e.ItemIndex];
            var description = String.IsNullOrEmpty(r.command) ? r.program : r.program + " → " + r.command;
            e.Item = new ListViewItem(new[] { r.level, description, r.host, "#" + r.number, r.Count.ToString(),
                r.score, r.when.Substring(5,11) });
            e.Item.ForeColor = r.Rank == 0 ? Color.Firebrick : r.Rank == 1 ? Color.SaddleBrown : Ink;
            e.Item.BackColor = e.ItemIndex % 2 == 0 ? Color.White : Color.FromArgb(247,250,251);
        };
        list.Resize += (s,e) => list.Columns[1].Width = Math.Max(110, list.ClientSize.Width - 493);
        split.Panel1.Controls.Add(list);
        var detail = Column(42, 50, 0, 24, 34, 93);
        detail.BackColor = Color.White;
        detail.Padding = new Padding(12, 6, 12, 5);
        split.Panel2.Controls.Add(detail);
        detail.Controls.Add(title, 0, 0);
        detail.Controls.Add(summary, 0, 1);
        details.Multiline = true;
        details.ReadOnly = true;
        details.BackColor = Color.White;
        details.ForeColor = Ink;
        details.ScrollBars = ScrollBars.Vertical;
        details.BorderStyle = BorderStyle.None;
        details.Dock = DockStyle.Fill;
        details.AccessibleName = "Evidence and next checks";
        detail.Controls.Add(details, 0, 2);
        detail.Controls.Add(TextLabel("Reason for this decision", 9, Muted), 0, 3);
        note.Dock = DockStyle.Fill;
        note.AccessibleName = "Review reason";
        note.MaxLength = 160;
        detail.Controls.Add(note, 0, 4);
        var buttons = Flow();
        buttons.AutoScroll = true;
        foreach (var pair in Labels.OrderBy(p => p.Key == "batch" ? 0 : 1)) {
            string choice = pair.Key;
            var b = MakeButton(pair.Value, choice == "expected");
            actions[choice] = b;
            b.Visible = false;
            b.Click += async (s,e) => await Choose(choice);
            buttons.Controls.Add(b);
        }
        detail.Controls.Add(buttons, 0, 5);
        debounce.Tick += (s,e) => { debounce.Stop(); Rebuild(); };
        selection.Tick += async (s,e) => { selection.Stop(); await Display(); };
        list.SelectedIndexChanged += (s,e) => {
            if (changing) return;
            ClearDetail();
            selection.Start();
        };
        mode.SelectedIndexChanged += (s,e) => { family = null; Rebuild(); };
        machine.SelectedIndexChanged += (s,e) => { family = null; Rebuild(); };
        grouped.CheckedChanged += (s,e) => { family = null; Rebuild(); };
        search.TextChanged += (s,e) => { family = null; debounce.Stop(); debounce.Start(); };
        related.Click += (s,e) => {
            string next = family != null || selected == null ? null : selected.family;
            search.Clear(); debounce.Stop(); family = next; Rebuild();
        };
        showHistory.Click += (s,e) => {
            ClearDetail();
            historyVisible = true;
            title.Text = "Recent decisions";
            summary.Text = "Up to 50 per host. Select a different row to return.";
            details.Text = String.Join("\r\n", pages.Values.Select(p => p.history));
        };
        reload.Click += async (s,e) => { if (!saving) await RefreshAll(); };
        repeatView.Click += (s,e) => {
            search.Clear(); debounce.Stop();
            mode.SelectedIndex = mode.SelectedIndex == 4 ? 0 : 4;
        };
        Shown += async (s,e) => await Open();
        FormClosing += (s,e) => { if (saving && !smoke) e.Cancel = true; };
        FormClosed += (s,e) => { debounce.Dispose(); selection.Dispose(); if (worker != null) worker.Dispose(); };
    }
    async Task BrowseJournal()
    {
        if (saving || busy.Count != 0) { feedback.Text = "Wait for the current refresh to finish."; return; }
        ClearDetail();
        using (var dialog = new Form { Text = "Retained journal", StartPosition = FormStartPosition.CenterParent,
            Font = Font, BackColor = Paper, ClientSize = new Size(1040, 640), MinimumSize = new Size(925, 480),
            Padding = new Padding(14), AutoScaleMode = AutoScaleMode.Dpi }) {
            var layout = Column(46, 36, 0, 42, 36);
            dialog.Controls.Add(layout);
            var source = new ComboBox { Width = 116, DropDownStyle = ComboBoxStyle.DropDownList };
            source.Items.AddRange(Hosts);
            source.SelectedIndex = machine.SelectedIndex == 2 ? 1 : 0;
            var view = new ComboBox { Width = 142, DropDownStyle = ComboBoxStyle.DropDownList };
            view.Items.AddRange(new object[] { "All highs", "All records" });
            view.SelectedIndex = 0;
            var term = new TextBox { Width = 236, MaxLength = 96, AccessibleName = "Search the retained journal" };
            var together = new CheckBox { Text = "Group shells", Checked = true, AutoSize = true, Margin = new Padding(5,6,4,0) };
            var find = MakeButton("Search", true);
            var reset = MakeButton("Reset");
            var prev = MakeButton("Newer");
            var next = MakeButton("Older");
            var choose = MakeButton("Review ID", true);
            var back = MakeButton("All results");
            var info = TextLabel("", 10, Ink);
            var hint = TextLabel("Search by #ID, program, launcher, command, signal or review note. Times are UTC.", 9, Muted);
            layout.Controls.Add(Flow(source, view, term, together, find, reset), 0, 0);
            layout.Controls.Add(info, 0, 1);
            var table = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true,
                MultiSelect = false, HideSelection = false, AccessibleName = "Retained incidents" };
            table.Columns.Add("ID", 85);
            table.Columns.Add("Priority", 93);
            table.Columns.Add("Launcher / program / command", 325);
            table.Columns.Add("Signals", 210);
            table.Columns.Add("IDs", 50);
            table.Columns.Add("Review", 100);
            table.Columns.Add("Last UTC", 126);
            table.Resize += (s,e) => table.Columns[2].Width = Math.Max(170, table.ClientSize.Width - 690);
            layout.Controls.Add(table, 0, 2);
            layout.Controls.Add(Flow(prev, next, back, choose), 0, 3);
            layout.Controls.Add(hint, 0, 4);
            var cursors = new Stack<long>();
            long cursor = 0, older = 0;
            string scope = "", applied = "", chosenHost = "";
            long chosen = 0;
            bool loading = false;
            Func<Task> read = async () => {
                if (loading) return;
                loading = true;
                table.Items.Clear();
                foreach (Control c in new Control[]{source,view,term,together,find,reset,prev,next,back,choose}) c.Enabled = false;
                info.Text = "Reading " + source.Text + " journal...";
                var query = new { view = view.SelectedIndex == 0 ? "highs" : "records", before = cursor,
                    search = applied, group = together.Checked && view.SelectedIndex == 0 && scope == "", scope };
                Reply reply = await worker.Call(source.Text, "archive", query: query);
                if (dialog.IsDisposed) return;
                older = 0;
                if (reply.error != null || reply.page == null || reply.items == null || reply.items.Length > 120) {
                    info.Text = "Journal unavailable. Check the host and refresh.";
                } else {
                    var p = reply.page;
                    info.Text = String.Format("{0:N0} matching IDs  /  {1:N0} retained  /  {2:N0} high  /  {3:N0} removed at capacity ({4:N0} high since tracking)",
                        p.matches, p.retained, p.highs, p.evicted, p.high_lost);
                    older = p.older;
                    table.BeginUpdate();
                    foreach (var r in reply.items) {
                        string chain = (String.IsNullOrEmpty(r.launcher) ? "" : r.launcher + " → ") + r.program +
                            (String.IsNullOrEmpty(r.command) ? "" : " → " + r.command);
                        var item = new ListViewItem(new[] { "#" + r.number, r.level, chain, r.signals,
                            r.occurrences.ToString(), r.status, r.when.Substring(0,16) });
                        item.Tag = r;
                        item.ForeColor = r.Rank == 0 ? Color.Firebrick : Ink;
                        table.Items.Add(item);
                    }
                    table.EndUpdate();
                }
                loading = false;
                source.Enabled = view.Enabled = term.Enabled = find.Enabled = reset.Enabled = true;
                together.Enabled = view.SelectedIndex == 0 && scope == "";
                prev.Enabled = cursors.Count > 0;
                next.Enabled = older > 0;
                back.Enabled = scope != "";
                hint.Text = scope != "" ? "One occurrence per row. Each decision covers only one ID." :
                    "Enter #ID or search for a program, signal or review note. Open a group to see its individual IDs.";
            };
            Func<Task> first = async () => {
                if (loading) return;
                cursors.Clear(); cursor = 0; scope = ""; applied = term.Text.Trim();
                await read();
            };
            source.SelectedIndexChanged += async (s,e) => await first();
            view.SelectedIndexChanged += async (s,e) => await first();
            together.CheckedChanged += async (s,e) => await first();
            find.Click += async (s,e) => await first();
            back.Click += async (s,e) => await first();
            reset.Click += async (s,e) => { term.Clear(); await first(); };
            next.Click += async (s,e) => { cursors.Push(cursor); cursor = older; await read(); };
            prev.Click += async (s,e) => { cursor = cursors.Pop(); await read(); };
            table.SelectedIndexChanged += (s,e) => {
                choose.Enabled = !loading && table.SelectedItems.Count == 1;
                if (choose.Enabled) choose.Text = ((Finding)table.SelectedItems[0].Tag).occurrences > 1 ? "Show IDs" : "Review ID";
            };
            choose.Click += async (s,e) => {
                if (loading || table.SelectedItems.Count != 1) return;
                var r = (Finding)table.SelectedItems[0].Tag;
                if (r.occurrences > 1) {
                    if (String.IsNullOrEmpty(r.cluster)) return;
                    scope = r.cluster; cursor = 0; cursors.Clear(); await read();
                } else {
                    chosenHost = source.Text; chosen = r.number; dialog.Close();
                }
            };
            table.DoubleClick += (s,e) => choose.PerformClick();
            dialog.AcceptButton = find;
            dialog.Shown += async (s,e) => await first();
            dialog.ShowDialog(this);
            if (chosen == 0 || IsDisposed) return;
            search.Clear(); debounce.Stop(); family = null;
            machine.SelectedIndex = chosenHost == "Windows" ? 1 : 2;
            mode.SelectedIndex = 3;
            await Reload(chosenHost, chosen);
            if (!IsDisposed && rows.Count == 1 && rows[0].host == chosenHost && rows[0].number == chosen) {
                list.SelectedIndices.Add(0);
                feedback.Text = "Viewing one retained ID. Refresh returns to recent activity.";
            }
        }
    }

    void ShowResources()
    {
        using (var dialog = new Form { Text = "Resource averages", StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(865, 595), MinimumSize = new Size(730, 460), ShowInTaskbar = false,
                AutoScaleMode = AutoScaleMode.Dpi, Font = Font, ForeColor = Ink, BackColor = Paper, Padding = new Padding(16) }) {
            var layout = Column(42, 44, 0, 66, 40);
            dialog.Controls.Add(layout);
            layout.Controls.Add(TextLabel("Top programs by resource", title.Font, Ink), 0, 0);
            var host = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 125, AccessibleName = "Host" };
            var metric = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 142, AccessibleName = "Resource" };
            var period = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 260, AccessibleName = "Time period" };
            host.Items.AddRange(new object[] { "Both hosts", "Windows", "Linux" });
            host.SelectedIndex = machine.SelectedIndex;
            metric.Items.AddRange(new object[] { "All resources", "CPU", "Memory", "Read", "Write" });
            metric.SelectedIndex = 0;
            period.Items.Add("Current hour + previous 23");
            period.Items.Add("Hourly leaders · 7 days (UTC)");
            for (int h = 0; h < 24; h++) period.Items.Add(String.Format("{0:00}:00–{0:00}:59 UTC · 7 days", h));
            period.SelectedIndex = 0;
            layout.Controls.Add(Flow(host, metric, period), 0, 1);
            var table = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true,
                BorderStyle = BorderStyle.None, HeaderStyle = ColumnHeaderStyle.Nonclickable,
                AccessibleName = "Average use over observed time", ShowItemToolTips = true };
            table.Columns.Add("Host", 86);
            table.Columns.Add("UTC", 70);
            table.Columns.Add("Resource", 94);
            table.Columns.Add("#", 38);
            table.Columns.Add("Program", 255);
            table.Columns.Add("Average", 128, HorizontalAlignment.Right);
            table.Columns.Add("Observed", 100, HorizontalAlignment.Right);
            table.Resize += (s,e) => table.Columns[4].Width = Math.Max(135, table.ClientSize.Width - 540);
            layout.Controls.Add(table, 0, 2);
            var caption = TextLabel("", feedback.Font, Muted);
            layout.Controls.Add(caption, 0, 3);
            var close = MakeButton("Close");
            close.DialogResult = DialogResult.Cancel;
            dialog.CancelButton = close;
            layout.Controls.Add(Flow(close), 0, 4);
            Action populate = () => {
                table.BeginUpdate();
                table.Items.Clear();
                bool limited = false;
                foreach (var name in Hosts) {
                    Reply page;
                    if (host.SelectedIndex > 0 && name != host.Text) continue;
                    if (!pages.TryGetValue(name, out page) || page.resources == null) continue;
                    limited |= page.limited;
                    foreach (var row in page.resources) {
                        if (metric.SelectedIndex > 0 && metric.Text != row.metric) continue;
                        if (period.SelectedIndex == 0 && row.hour != -1) continue;
                        if (period.SelectedIndex == 1 && (row.hour < 0 || row.rank != 1)) continue;
                        if (period.SelectedIndex >= 2 && row.hour != period.SelectedIndex - 2) continue;
                        var item = new ListViewItem(new[] { name, row.hour < 0 ? "All" : row.hour.ToString("00") + ":00",
                            row.metric, row.rank.ToString(), row.program, row.value, row.observed });
                        item.ToolTipText = row.program;
                        item.ForeColor = row.rank == 1 ? Teal : Ink;
                        item.BackColor = table.Items.Count % 2 == 0 ? Color.White : Paper;
                        table.Items.Add(item);
                    }
                }
                table.EndUpdate();
                caption.Text = (table.Items.Count == 0 ? "No positive measurements for this selection. " :
                    "Averages use observed time only. Concurrent processes are summed. ") +
                    (limited ? "Tracking limits reached. " : "") +
                    "100% CPU = one core. Resident memory may count shared pages twice. " +
                    "I/O can include non-disk traffic. GPU unavailable. Close and refresh for new data.";
            };
            host.SelectedIndexChanged += (s,e) => populate();
            metric.SelectedIndexChanged += (s,e) => populate();
            period.SelectedIndexChanged += (s,e) => populate();
            populate();
            if (smoke) {
                int recent = table.Items.Count;
                period.SelectedIndex = 1;
                int hourly = table.Items.Count;
                metric.SelectedIndex = 1;
                period.SelectedIndex = 2;
                using (var output = new StreamWriter(Console.OpenStandardOutput()))
                    output.WriteLine("Resource ranks {0}, hourly leaders {1}", recent, hourly);
                return;
            }
            dialog.ShowDialog(this);
        }
    }

    void ClearDetail()
    {
        generation++;
        historyVisible = false;
        selection.Stop();
        selected = null;
        related.Enabled = family != null;
        related.Text = family == null ? "Show related" : "Back to list";
        foreach (var b in actions.Values) b.Visible = false;
        title.Text = "Select a finding";
        summary.Text = mode.SelectedIndex == 4 ? "Review a first example, then preview exact matches." :
            "Use Repeat review for matching routine findings. Sensitive alerts stay individual.";
        note.Clear();
        details.Clear();
    }

    void Rebuild()
    {
        changing = true;
        list.BeginUpdate();
        try {
            list.SelectedIndices.Clear();
            list.VirtualListSize = 0;
            ClearDetail();
            rows.Clear();
            var groups = new Dictionary<string, Finding>();
            string query = search.Text.Trim();
            int n = 0;
            foreach (var r in pages.Values.SelectMany(p => p.items)
                     .OrderBy(x => x.Pending ? 0 : 1).ThenBy(x => x.Rank)
                     .ThenByDescending(x => x.when, StringComparer.Ordinal).ThenByDescending(x => x.number)) {
                if (machine.SelectedIndex > 0 && machine.Text != r.host) continue;
                if ((mode.SelectedIndex == 4) != (r.repeats > 0)) continue;
                if ((mode.SelectedIndex == 5) != (r.separate > 0)) continue;
                if (mode.SelectedIndex == 0 && !r.Pending || mode.SelectedIndex == 1 && !r.proposal ||
                    mode.SelectedIndex == 2 && (r.Pending || r.status == "monitor")) continue;
                if (family != null && family != r.family) continue;
                if (query.Length > 0 && r.Search.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0) continue;
                n++;
                Finding prior;
                if (r.repeats == 0 && family == null && grouped.Checked && query.Length == 0 && groups.TryGetValue(r.group, out prior)) {
                    prior.Count++;
                    continue;
                }
                groups[r.group] = r;
                r.Count = Math.Max(1, Math.Max(r.repeats, r.separate));
                rows.Add(r);
            }
            list.VirtualListSize = rows.Count;
            int matches = pages.Values.Sum(p => p.items.Count(r => r.repeats > 0));
            repeatView.Text = mode.SelectedIndex == 4 ? "Back to inbox" : "Repeat review (" + matches + ")";
            grouped.Enabled = mode.SelectedIndex < 4;
            list.Columns[4].Text = mode.SelectedIndex >= 4 ? "Runs" : "Count";
            count.Text = rows.Count == n ? n + " findings" : rows.Count + " rows  /  " + n + " occurrences";
            if (mode.SelectedIndex == 4) {
                count.Text = n + " groups  /  " + rows.Count(x => x.actions.Contains("batch")) + " ready";
                if (n == 0) summary.Text = "Choose Individual only to see why other groups need review.";
            }
            if (mode.SelectedIndex == 5) {
                count.Text = n + " groups for individual review";
                summary.Text = "Select a group to inspect the evidence and missing checks.";
            }
            if (n == 0) title.Text = mode.SelectedIndex == 4 ? "No eligible repeats" : "No matching items";
        } finally {
            list.EndUpdate();
            changing = false;
        }
    }

    async Task Display()
    {
        if (list.SelectedIndices.Count == 0) return;
        var r = rows[list.SelectedIndices[0]];
        int before = generation;
        var reply = await worker.Call(r.host, "detail", r.key);
        if (before != generation || IsDisposed) return;
        if (reply.error != null) { feedback.Text = reply.error; return; }
        selected = r;
        related.Enabled = family != null || r.related > 1;
        if (family == null) related.Text = r.related > 1 ? "Show related (" + r.related + ")" : "Show related";
        title.Text = r.program + "   /   " + r.host + " #" + r.number;
        summary.Text = (r.Count > 1 ? "Latest of " + r.Count + ". Decision covers only #" + r.number + ". " : "") + r.signals;
        if (r.separate > 0) summary.Text = r.separate + " distinct runs. This decision covers only #" + r.number + ".";
        if (r.repeats > 0) {
            summary.Text = (r.actions.Contains("batch") ? "Review " + r.repeats + " matches. " :
                            "Review the first example individually. ") + r.signals;
            actions["batch"].Text = "Review " + r.repeats + " matches";
        }
        details.Text = reply.details;
        details.SelectionStart = 0;
        details.ScrollToCaret();
        foreach (var pair in actions)
            pair.Value.Visible = !saving && !busy.Contains(r.host) &&
                (pair.Key == "ai" ? pages[r.host].ai : r.actions.Contains(pair.Key));
    }

    async Task Reload(string host, long number = 0)
    {
        if (!busy.Add(host)) return;
        health[host].Text = host + "    Loading...";
        if (selected != null && selected.host == host) ClearDetail();
        Reply result = await worker.Call(host, number == 0 ? "refresh" : "open_one", number: number);
        busy.Remove(host);
        if (IsDisposed) return;
        if (result.disabled || result.error != null || result.items == null || result.items.Length > 1160) {
            pages.Remove(host);
            health[host].Text = host + (result.disabled ? "    Not configured" : "    Unavailable. Refresh to retry.");
        } else {
            if (number != 0 && pages.ContainsKey(host)) {
                result.resources = pages[host].resources;
                result.limited = pages[host].limited;
            }
            pages[host] = result;
            foreach (var r in result.items) {
                r.Search = String.Join(" ", r.host, "#" + r.number, r.program, r.parent, r.command, r.signals, r.level, r.status);
            }
            health[host].Text = String.Join(" ", result.messages);
        }
        // Keep a selection, a draft note and keyboard focus when the other host arrives.
        var keep = selected;
        string draft = note.Text;
        bool log = historyVisible;
        string oldHistory = details.Text;
        Rebuild();
        if (keep != null && keep.host != host) {
            int i = rows.IndexOf(keep);
            if (i >= 0) {
                changing = true;
                list.SelectedIndices.Add(i);
                list.EnsureVisible(i);
                changing = false;
                note.Text = draft;
                await Display();
            }
        } else if (log) {
            title.Text = "Recent decisions";
            historyVisible = true;
            details.Text = oldHistory;
        }
        if (host == "Windows") localMs = clock.ElapsedMilliseconds;
        else linuxMs = clock.ElapsedMilliseconds;
    }

    async Task RefreshAll()
    {
        await Task.WhenAll(Reload("Windows"), Reload("Linux"));
        if (!IsDisposed && !pages.Values.Any(p => p.ai))
            feedback.Text = "Manual review    /    AI off    /    All times UTC";
    }

    string ConfirmMatches(string preview, int count, string reason)
    {
        using (var dialog = new Form { Text = "Review matching occurrences", StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(790,520), MinimumSize = new Size(520,340), ShowInTaskbar = false,
                Font = Font, BackColor = Paper }) {
            var layout = Column(0, 28, 36, 54);
            layout.Padding = new Padding(14);
            dialog.Controls.Add(layout);
            var evidence = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
                BackColor = Color.White, ScrollBars = ScrollBars.Vertical, AccessibleName = "Exact incidents in this review",
                Text = preview };
            layout.Controls.Add(evidence,0,0);
            var cancel = MakeButton("Cancel");
            cancel.DialogResult = DialogResult.Cancel;
            var save = MakeButton("Mark " + count + " expected", true);
            save.DialogResult = DialogResult.OK;
            var explanation = new TextBox { Dock = DockStyle.Fill, MaxLength = 160, Text = reason,
                AccessibleName = "Reason for these matches" };
            save.Enabled = reason.Length > 0;
            explanation.TextChanged += (s,e) => save.Enabled = explanation.Text.Trim().Length > 0;
            layout.Controls.Add(TextLabel("Why are these occurrences expected?", 10, Ink),0,1);
            layout.Controls.Add(explanation,0,2);
            layout.Controls.Add(Flow(cancel,save),0,3);
            dialog.CancelButton = cancel;
            dialog.AcceptButton = cancel;
            dialog.ActiveControl = cancel;
            return dialog.ShowDialog(this) == DialogResult.OK ? explanation.Text.Trim() : null;
        }
    }

    async Task Choose(string action)
    {
        Finding r = selected;
        if (saving || r == null || busy.Contains(r.host)) return;
        int before = generation;
        string reason = note.Text.Trim();
        bool future = action == "remember" || action == "session";
        if (future && reason.Length == 0) {
            feedback.Text = "Add a reason before creating a future rule.";
            note.Focus();
            return;
        }
        if (action == "ai") {
            Reply preview = await worker.Call(r.host, "preview", r.key);
            if (IsDisposed || generation != before) return;
            if (preview.error != null) { feedback.Text = preview.error; return; }
            if (MessageBox.Show(this, preview.prompt, "Optional guidance", MessageBoxButtons.YesNo,
                                MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            if (before != generation) return;
            feedback.Text = "Waiting for advice...";
            Reply advice = await worker.Call(r.host, "advice", r.key);
            if (!IsDisposed) {
                feedback.Text = "Advice never changes a decision.";
                MessageBox.Show(this, advice.text ?? advice.error, "Read-only advice");
            }
            return;
        }
        string question = Labels[action] + " for " + r.host + " #" + r.number + "?\n\n" +
            (future || action == "revoke" ? "This changes future priority for the scope shown." :
             "This applies only to the selected occurrence.");
        if (action == "batch") {
            Reply preview = await worker.Call(r.host, "match_preview", r.key);
            if (IsDisposed || generation != before || selected != r || saving || reason != note.Text.Trim()) return;
            if (String.IsNullOrEmpty(preview.prompt)) { feedback.Text = "Refresh and review the group again."; return; }
            reason = ConfirmMatches(preview.prompt, r.repeats, reason);
            if (String.IsNullOrEmpty(reason)) return;
        } else if (MessageBox.Show(this, question, "Confirm review", MessageBoxButtons.YesNo,
                                   MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        if (before != generation || selected != r) {
            feedback.Text = "The view changed. Check the evidence and confirm again.";
            return;
        }
        saving = true;
        try {
            feedback.Text = "Saving " + r.host + " #" + r.number + "...";
            ClearDetail();
            Reply result = await worker.Call(r.host, "decide", r.key, action, reason.Length == 0 ? Labels[action] : reason);
            feedback.Text = result.text ?? result.error;
            await Reload(r.host);
        } finally {
            saving = false;
            if (selected != null) selection.Start();
        }
    }


    async Task Open()
    {
        try {
            worker = new Worker(smoke);
            await RefreshAll();
            if (!smoke) return;
            ShowResources();
            if (!pages.ContainsKey("Windows") || pages["Windows"].items.Length == 0)
                throw new InvalidOperationException();
            mode.SelectedIndex = 3;
            int total = pages.Values.Sum(p => p.items.Count(r => r.repeats == 0 && r.separate == 0));
            int groups = rows.Count;
            if (groups == 0 || rows.Sum(x => x.Count) != total) throw new InvalidOperationException();
            var one = rows[0];
            search.Text = "#" + one.number;
            debounce.Stop();
            var timer = Stopwatch.StartNew();
            Rebuild();
            long searchMs = timer.ElapsedMilliseconds;
            int index = rows.IndexOf(one);
            if (index < 0) throw new InvalidOperationException();
            list.SelectedIndices.Add(index);
            selection.Stop();
            await Display();
            if (selected == null || !details.Text.Contains("Local evidence")) throw new InvalidOperationException();
            if (one.related > 1) {
                search.Clear();
                debounce.Stop();
                family = one.family;
                Rebuild();
                if (rows.Count != one.related || rows.Any(x => x.Count != 1)) throw new InvalidOperationException();
            }
            search.Clear();
            debounce.Stop();
            mode.SelectedIndex = 4;
            int matched = pages.Values.Sum(p => p.items.Count(r => r.repeats > 0));
            if (matched != rows.Count) throw new InvalidOperationException();
            var ready = rows.FirstOrDefault(r => r.actions.Contains("batch"));
            if (ready != null) {
                var check = await worker.Call(ready.host, "match_preview", ready.key);
                if (String.IsNullOrEmpty(check.prompt) || !check.prompt.Contains("exact matches"))
                    throw new InvalidOperationException();
            }
            mode.SelectedIndex = 5;
            if (rows.Count != pages.Values.Sum(p => p.items.Count(r => r.separate > 0)) ||
                rows.Any(r => r.actions.Any(a => a != "expected" && a != "investigate" && a != "undo")))
                throw new InvalidOperationException();
            var query = new { view = "records", search = "#" + one.number, before = 0, group = false, scope = "" };
            var archive = await worker.Call(one.host, "archive", query: query);
            if (archive.page == null || archive.page.matches != 1 || archive.items.Length != 1 ||
                archive.items[0].number != one.number || archive.items[0].actions.Length != 0)
                throw new InvalidOperationException("journal lookup");
            await Reload(one.host, one.number);
            if (!pages.ContainsKey(one.host) || pages[one.host].items.Length != 1 ||
                pages[one.host].items[0].number != one.number)
                throw new InvalidOperationException("single record");
            using (var output = new StreamWriter(Console.OpenStandardOutput())) {
                output.WriteLine("Journal lookup and individual selection passed");
                output.WriteLine("Repeat groups {0}, ready for preview {1}", matched, ready != null);
                output.WriteLine("Local ms {0}, remote ms {1}, search ms {2}, rows {3}, occurrences {4}",
                                 localMs, linuxMs, searchMs, groups, total);
            }
            Environment.ExitCode = 0;
        } catch (Exception) {
            Environment.ExitCode = 1;
            if (!smoke) MessageBox.Show(this, "Check the private installation, configuration and journal.", "Could not open review");
        } finally {
            if (smoke) Close();
        }
    }

    [STAThread]
    public static int Main(string[] args)
    {
        bool smoke = args.Length == 1 && args[0] == "--self-test";
        if (!smoke && args.Length != 0) return 2;
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Environment.ExitCode = smoke ? 1 : 0;
        Application.Run(new Review(smoke));
        return Environment.ExitCode;
    }
}
