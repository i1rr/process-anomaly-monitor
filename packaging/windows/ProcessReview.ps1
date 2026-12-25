# Native review client. Isolated launcher pipes carry JSON, never executable code.
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Windows.Forms.Application]::EnableVisualStyles()

function Invoke-ReviewRequest([hashtable]$Data) {
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $Data -Compress))
    [Console]::Out.Flush()
    $line = [Console]::In.ReadLine()
    if (!$line) { throw 'Review connection closed.' }
    $answer = ConvertFrom-Json -InputObject $line
    if ($answer.error) { throw $answer.error }
    return $answer
}

function New-ReviewControl($Type, $Owner, $Left, $Top, $Width, $Height, $Caption, $Anchors) {
    $control = New-Object ('System.Windows.Forms.' + $Type)
    $control.SetBounds($Left, $Top, $Width, $Height)
    $control.Text = $Caption
    $control.Anchor = $Anchors
    $Owner.Controls.Add($control)
    return $control
}

$form = [Windows.Forms.Form]::new()
$form.Text = 'Process Review   |   Process Anomaly Monitor'
$form.Font = [Drawing.Font]::new('Segoe UI', 10)
$form.ForeColor = [Drawing.Color]::FromArgb(27, 49, 64)
$form.BackColor = [Drawing.Color]::FromArgb(242, 246, 248)
$form.StartPosition = 'CenterScreen'
$form.ClientSize = [Drawing.Size]::new(1150, 720)
$form.MinimumSize = [Drawing.Size]::new(1020, 630)
$heading = New-ReviewControl Label $form 20 16 330 39 'Review activity' 'Top,Left'
$heading.Font = [Drawing.Font]::new('Segoe UI Semibold', 17)
$findLabel = New-ReviewControl Label $form 356 22 62 25 'Search' 'Top,Left'
$search = New-ReviewControl TextBox $form 420 19 226 30 '' 'Top,Left,Right'
$search.MaxLength = 96
$script:family = ''
$refresh = New-ReviewControl Button $form 1008 16 122 34 'Refresh' 'Top,Right'
$history = New-ReviewControl Button $form 864 16 136 34 'History' 'Top,Right'
$filter = New-ReviewControl ComboBox $form 658 19 196 32 '' 'Top,Right'
$filter.DropDownStyle = 'DropDownList'
$filter.Items.AddRange([object[]]@('Needs review','Suggestions','Reviewed / deferred','All activity'))
$filter.SelectedIndex = 0
$health = New-ReviewControl Label $form 22 61 1110 48 'Reading private journals...' 'Top,Left,Right'
$health.UseMnemonic = $false
$list = New-ReviewControl ListView $form 20 113 536 488 '' 'Top,Left,Bottom'
$list.View = 'Details'
$list.MultiSelect = $false
$list.FullRowSelect = $true
$list.HideSelection = $false
$list.HeaderStyle = 'Nonclickable'
foreach ($column in @(@('Host',74), @('ID',53), @('Priority',82), @('Program',141), @('Review',101), @('Alike',54))) {
    [void]$list.Columns.Add($column[0], $column[1])
}
$detail = New-ReviewControl TextBox $form 570 113 560 435 '' 'Top,Bottom,Left,Right'
$detail.Multiline = $true
$detail.Height = 435
$detail.ReadOnly = $true
$detail.BackColor = [Drawing.Color]::White
$detail.ScrollBars = 'Vertical'
$detail.Font = [Drawing.Font]::new('Consolas', 10)
$noteLabel = New-ReviewControl Label $form 570 556 62 30 'Reason' 'Bottom,Left'
$note = New-ReviewControl TextBox $form 640 552 490 35 '' 'Bottom,Left,Right'
$note.MaxLength = 160
$footer = New-ReviewControl Label $form 570 582 560 32 '' 'Bottom,Left,Right'
$footer.ForeColor = [Drawing.Color]::FromArgb(17, 102, 94)
$bar = New-ReviewControl FlowLayoutPanel $form 16 622 1118 86 '' 'Bottom,Left,Right'
$related = New-ReviewControl Button $bar 0 0 150 35 'Show related' 'Left,Top'
$related.Enabled = $false
$labels = [ordered]@{expected='Expected this time';investigate='Investigate';defer='Later (1 hour)';
                      remember='Remember for 7 days';session='CPU for 1 hour';undo='Undo review';
                      revoke='Revoke rule';ai='Ask AI'}
$buttons = @{}
foreach ($name in $labels.Keys) {
    $button = New-ReviewControl Button $bar 0 0 120 35 $labels[$name] 'Left,Top'
    $button.AutoSize = $true
    $button.Tag = $name
    $button.Visible = $false
    $button.Add_Click({ Invoke-ReviewChoice $this.Tag })
    $buttons[$name] = $button
}
$buttons.expected.FlatStyle = 'Flat'
$buttons.expected.BackColor = [Drawing.Color]::FromArgb(13,102,95)
$buttons.expected.ForeColor = [Drawing.Color]::White

function Set-ReviewSelection {
    $script:selected = $null
    $note.Clear()
    $detail.Clear()
    $related.Enabled = [bool]$script:family
    $related.Text = if ($script:family) { 'Back to list' } else { 'Show related' }
    foreach ($b in $buttons.Values) { $b.Visible = $false }
    if ($list.SelectedItems.Count -ne 1) { return }
    $item = $list.SelectedItems[0].Tag
    $detail.Text = (Invoke-ReviewRequest @{op='detail';key=$item.key}).details
    $detail.SelectionStart = 0
    $script:selected = $item
    if (!$script:family -and $item.related -gt 1) {
        $related.Text = 'Show related (' + $item.related + ')'
        $related.Enabled = $true
    }
    foreach ($action in $item.actions) { $buttons[$action].Visible = $true }
    $buttons.ai.Visible = $script:page.ai
}

function Show-ReviewRows {
    $list.BeginUpdate()
    try {
        $list.Items.Clear()
        Set-ReviewSelection
        $query = $search.Text.Trim()
        foreach ($item in $script:page.items) {
            if ($script:family -and $script:family -ne $item.family) { continue }
            if ($query) {
                $haystack = "$($item.host) #$($item.number) $($item.level) $($item.program) $($item.parent) $($item.signals)"
                if ($haystack.IndexOf($query,[StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            }
            $pending = $item.status -in 'open','investigate' -or ($item.status -eq 'monitor' -and $item.level -ne 'info')
            if ($filter.SelectedIndex -eq 0 -and !$pending) { continue }
            if ($filter.SelectedIndex -eq 1 -and !$item.proposal) { continue }
            if ($filter.SelectedIndex -eq 2 -and ($pending -or $item.status -eq 'monitor')) { continue }
            $row = [Windows.Forms.ListViewItem]::new([string]$item.host)
            $row.Tag = $item
            foreach ($value in $item.number,$item.level,$item.program,$item.status,$item.related) {
                [void]$row.SubItems.Add([string]$value)
            }
            if ($item.level -eq 'high') { $row.ForeColor = [Drawing.Color]::Firebrick }
            if ($item.level -eq 'suspicious') { $row.ForeColor = [Drawing.Color]::SaddleBrown }
            [void]$list.Items.Add($row)
        }
        $heading.Text = 'Review activity  /  ' + $list.Items.Count
        $detail.Text = 'Search by host, program, parent, signal or #ID. Alike counts rows with the same host, program, parent, signals and review state. Inspect each separately. Accounts, files and destinations can differ.'
        if ($script:family) { $detail.Text = 'Related activity. Select one occurrence to inspect its evidence. Each decision applies separately.' }
        if (!$list.Items.Count) { $detail.Text = 'No items in this view. Check host coverage above or change the filter.' }
    } finally { $list.EndUpdate() }
}

function Update-ReviewInbox {
    $form.UseWaitCursor = $true
    $script:selected = $null
    $bar.Enabled = $false
    try {
        $script:family = ''
        $script:page = Invoke-ReviewRequest @{op='refresh'}
        $health.Text = $script:page.messages -join [Environment]::NewLine
        Show-ReviewRows
        $bar.Enabled = $true
    } finally { $form.UseWaitCursor = $false }
}

function Invoke-ReviewChoice($Action) {
    $item = $script:selected
    if (!$item) { return }
    $form.UseWaitCursor = $true
    try {
        if ($Action -eq 'ai') {
            $preview = Invoke-ReviewRequest @{op='preview'; key=$item.key}
            if ([Windows.Forms.MessageBox]::Show($form,$preview.prompt,'Optional AI review','YesNo','Question','Button2') -eq 'Yes') {
                $advice = Invoke-ReviewRequest @{op='advice'; key=$item.key}
                [void][Windows.Forms.MessageBox]::Show($form,$advice.text,'Read-only advice')
            }
            return
        }
        if (!$note.Text.Trim() -and $Action -in 'remember','session') {
            $footer.Text = 'Add a reason before creating a future rule.'
            $note.Focus()
            return
        }
        $question = $labels[$Action] + ' for ' + $item.host + ' #' + $item.number + '?'
        if ($Action -in 'remember','session','revoke') {
            $question += [Environment]::NewLine + 'This changes future review priority for the exact scope shown.'
        }
        if ([Windows.Forms.MessageBox]::Show($form,$question,'Confirm review','YesNo','Question','Button2') -ne 'Yes') { return }
        $reason = $note.Text.Trim()
        if (!$reason) { $reason = $labels[$Action] }
        $result = Invoke-ReviewRequest @{op='decide';key=$item.key;action=$Action;reason=$reason}
        $footer.Text = $result.text
        Update-ReviewInbox
    } catch {
        $bar.Enabled = $false
        $footer.Text = 'No confirmation. Refresh before retrying.'
    } finally { $form.UseWaitCursor = $false }
}
$filter.Add_SelectedIndexChanged({ $script:family = ''; Show-ReviewRows })
$searchTimer = [Windows.Forms.Timer]::new()
$searchTimer.Interval = 220
$searchTimer.Add_Tick({ $searchTimer.Stop(); $script:family = ''; Show-ReviewRows })
$search.Add_TextChanged({ $searchTimer.Stop(); $searchTimer.Start() })
$related.Add_Click({
    $next = if ($script:family) { '' } else { $script:selected.family }
    $search.Clear()
    $searchTimer.Stop()
    $script:family = $next
    Show-ReviewRows
})
$list.Add_SelectedIndexChanged({ Set-ReviewSelection })
$refresh.Add_Click({ $footer.Text = ''; Update-ReviewInbox })
$history.Add_Click({
    $list.SelectedItems.Clear()
    Set-ReviewSelection
    $detail.Text = "Recent decisions (UTC)"+[Environment]::NewLine+$script:page.history
})
if ($SelfTest) {
    Update-ReviewInbox
    if (!$script:page.messages -or $script:page.messages[0] -match 'Unavailable') { throw 'Missing Windows report' }
    $filter.SelectedIndex = 3
    if (!$list.Items.Count) { throw 'Missing items' }
    [void]$list.Handle
    $list.Items[0].Selected = $true
    Set-ReviewSelection
    if (!$detail.Text.Contains('Local evidence')) { throw 'Missing detail view' }
    $search.Text = '#' + $script:selected.number
    $searchTimer.Stop()
    Show-ReviewRows
    if (!$list.Items.Count) { throw 'Missing search results' }
} else {
    $form.Add_Shown({ Update-ReviewInbox })
    [void]$form.ShowDialog()
}
$searchTimer.Dispose()
$form.Dispose()
