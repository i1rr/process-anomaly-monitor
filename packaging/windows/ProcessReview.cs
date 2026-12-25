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
    public int number { get; set; }
    public string level { get; set; }
    public string status { get; set; }
    public string program { get; set; }
    public string parent { get; set; }
    public string signals { get; set; }
    public string when { get; set; }
    public string group { get; set; }
    public string family { get; set; }
    public int related { get; set; }
    public bool proposal { get; set; }
    public string[] actions { get; set; }
    public string Search;
    public int Count;
    public bool Pending { get { return status == "open" || status == "investigate" ||
        (status == "monitor" && level != "info"); } }
    public int Rank { get { return level == "high" ? 0 : level == "suspicious" ? 1 : level == "review" ? 2 : 3; } }
}

internal sealed class Reply
{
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

    public async Task<Reply> Call(string host, string op, string key = "", string action = "", string reason = "")
    {
        var task = new TaskCompletionSource<Reply>();
        int seq = ++serial;
        lock (pending) {
            if (ended || pending.Count >= 16) return Failed();
            pending.Add(seq, task);
        }
        try {
            // Escape non-ASCII before writing through the platform's console encoding.
            var line = Json().Serialize(new { seq, host, op, key, action, reason });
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
        {"undo","Undo review"}, {"ai","Ask AI"}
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
    readonly Label feedback = TextLabel("Individual decisions only. All times are UTC.", 9, Muted);
    readonly Button related = MakeButton("Show related");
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
        return new Label { Text = text, Font = new Font("Segoe UI", size, size >= 13 ? FontStyle.Bold : FontStyle.Regular),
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
        heading.Size = new Size(235, 40);
        var reload = MakeButton("Refresh");
        var showHistory = MakeButton("History");
        count.Dock = DockStyle.None;
        count.Size = new Size(350, 38);
        main.Controls.Add(Flow(heading, count, reload, showHistory), 0, 0);
        for (int i = 0; i < 2; i++) {
            health[Hosts[i]] = TextLabel(Hosts[i] + "    Loading...", 9.5f, Muted);
            main.Controls.Add(health[Hosts[i]], 0, i+1);
        }
        mode.Items.AddRange(new object[] { "Needs review", "Suggestions", "Reviewed / deferred", "All activity" });
        machine.Items.AddRange(new object[] { "Both hosts", "Windows", "Linux" });
        mode.DropDownStyle = machine.DropDownStyle = ComboBoxStyle.DropDownList;
        mode.SelectedIndex = machine.SelectedIndex = 0;
        mode.Width = 165;
        machine.Width = 125;
        search.Width = 228;
        search.MaxLength = 96;
        search.AccessibleName = "Search by program, parent, signal or ID";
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
        list.Columns.Add("Program", 146);
        list.Columns.Add("Host", 78);
        list.Columns.Add("ID", 64);
        list.Columns.Add("Count", 58);
        list.Columns.Add("Last seen", 96);
        list.RetrieveVirtualItem += (s,e) => {
            if (e.ItemIndex >= rows.Count) { e.Item = new ListViewItem(""); return; }
            var r = rows[e.ItemIndex];
            e.Item = new ListViewItem(new[] { r.level, r.program, r.host, "#" + r.number, r.Count.ToString(),
                r.when.Substring(5,11) });
            e.Item.ForeColor = r.Rank == 0 ? Color.Firebrick : r.Rank == 1 ? Color.SaddleBrown : Ink;
            e.Item.BackColor = e.ItemIndex % 2 == 0 ? Color.White : Color.FromArgb(247,250,251);
        };
        list.Resize += (s,e) => list.Columns[1].Width = Math.Max(110, list.ClientSize.Width - 413);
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
        foreach (var pair in Labels) {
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
        Shown += async (s,e) => await Open();
        FormClosing += (s,e) => { if (saving && !smoke) e.Cancel = true; };
        FormClosed += (s,e) => { debounce.Dispose(); selection.Dispose(); if (worker != null) worker.Dispose(); };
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
        summary.Text = "Count shows matching occurrences. Decisions apply to one incident at a time.";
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
                if (mode.SelectedIndex == 0 && !r.Pending || mode.SelectedIndex == 1 && !r.proposal ||
                    mode.SelectedIndex == 2 && (r.Pending || r.status == "monitor")) continue;
                if (family != null && family != r.family) continue;
                if (query.Length > 0 && r.Search.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0) continue;
                n++;
                Finding prior;
                if (family == null && grouped.Checked && query.Length == 0 && groups.TryGetValue(r.group, out prior)) {
                    prior.Count++;
                    continue;
                }
                groups[r.group] = r;
                r.Count = 1;
                rows.Add(r);
            }
            list.VirtualListSize = rows.Count;
            count.Text = rows.Count == n ? n + " findings" : rows.Count + " rows  /  " + n + " occurrences";
            if (n == 0) title.Text = "No matching items";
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
        summary.Text = (r.Count > 1 ? "Latest of " + r.Count + " occurrences. " : "") + r.signals;
        details.Text = reply.details;
        details.SelectionStart = 0;
        details.ScrollToCaret();
        foreach (var pair in actions)
            pair.Value.Visible = !saving && !busy.Contains(r.host) &&
                (pair.Key == "ai" ? pages[r.host].ai : r.actions.Contains(pair.Key));
    }

    async Task Reload(string host)
    {
        if (!busy.Add(host)) return;
        health[host].Text = host + "    Loading...";
        if (selected != null && selected.host == host) ClearDetail();
        Reply result = await worker.Call(host, "refresh");
        busy.Remove(host);
        if (IsDisposed) return;
        if (result.disabled || result.error != null || result.items == null || result.items.Length > 1000) {
            pages.Remove(host);
            health[host].Text = host + (result.disabled ? "    Not configured" : "    Unavailable. Refresh to retry.");
        } else {
            pages[host] = result;
            foreach (var r in result.items) {
                r.Search = String.Join(" ", r.host, "#" + r.number, r.program, r.parent, r.signals, r.level, r.status);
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
        if (MessageBox.Show(this, question, "Confirm review", MessageBoxButtons.YesNo,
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
            if (!pages.ContainsKey("Windows") || pages["Windows"].items.Length == 0)
                throw new InvalidOperationException();
            mode.SelectedIndex = 3;
            int total = pages.Values.Sum(p => p.items.Length);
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
            using (var output = new StreamWriter(Console.OpenStandardOutput())) {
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
