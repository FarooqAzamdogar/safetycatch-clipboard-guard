# ActionGuard Desktop - Windows helper
# Copyright 2026 The ActionGuard Authors
# SPDX-License-Identifier: Apache-2.0
#
# The only part of ActionGuard Desktop that touches Windows APIs. It is started
# by the Node service and talks to it over stdin/stdout, one JSON object per
# line. It makes no decisions: it reports what is on the clipboard and which
# browser processes exist, and it carries out the few actions the service asks
# for (replace clipboard text, show a notification, manage the Startup shortcut).
#
# Rules this file must keep (they are part of the threat model):
#   - Plain Windows PowerShell 5.1. Only signed .NET Framework assemblies are
#     loaded. The one piece of compiled code is a fixed one-line declaration of
#     the Windows function GetClipboardSequenceNumber (see "clipboard" below);
#     no other "Add-Type" with source text, no reflection into native
#     functions.
#   - No Invoke-Expression and no script text built from data. Everything that
#     arrives on stdin is data.
#   - No network access.
#   - Clipboard text is written to stdout only (base64), never to a file, the
#     registry, the event log or stderr. Error replies carry a short code and
#     an exception type name, never an exception message.
#   - Clipboard content that its owner marked as private (password managers)
#     is never read.
#   - ASCII only (Windows PowerShell reads BOM-less files as ANSI).
#   - Exit when stdin closes: that means the service is gone.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Proto = 1
$script:TextCap = 400000     # UTF-16 units of clipboard text sent per event
$script:MaxLine = 2000000    # longest request line accepted (characters)
$script:CmdCap = 32767       # Windows command lines cannot be longer
$script:Running = $true
$script:Loops = 0
$script:Clock = [System.Diagnostics.Stopwatch]::StartNew()

Add-Type -AssemblyName System.Windows.Forms

# ---------------------------------------------------------------- output

$script:Out = New-Object System.IO.StreamWriter(([System.Console]::OpenStandardOutput()), (New-Object System.Text.UTF8Encoding($false)), 65536)
$script:Out.NewLine = "`n"

function Send-Line([hashtable]$Message) {
  try {
    $script:Out.WriteLine((ConvertTo-Json -InputObject $Message -Compress -Depth 6))
    $script:Out.Flush()
  } catch {
    # The pipe is gone: the service died. Stop quietly.
    $script:Running = $false
  }
}

function ConvertTo-B64([string]$Text) {
  if ($null -eq $Text) { return $null }
  return [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Text))
}

function ConvertFrom-B64Text($Value, [int]$MaxChars) {
  if ($null -eq $Value) { return $null }
  if (-not ($Value -is [string])) { throw (New-Object System.ArgumentException('b64')) }
  if ($Value.Length -gt (4 * $MaxChars + 8)) { throw (New-Object System.ArgumentException('b64')) }
  $text = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($Value))
  if ($text.Length -gt $MaxChars) { throw (New-Object System.ArgumentException('b64')) }
  return $text
}

function Get-Field($Object, [string]$Name) {
  if ($null -eq $Object) { return $null }
  $property = $Object.PSObject.Properties[$Name]
  if ($null -eq $property) { return $null }
  return $property.Value
}

function Limit-Text([string]$Text, [int]$Max) {
  if ($null -eq $Text) { return '' }
  if ($Text.Length -gt $Max) { return $Text.Substring(0, $Max) }
  return $Text
}

# ---------------------------------------------------------------- clipboard

$script:WatchClip = $false
$script:ClipMs = 250
$script:ClipDelay = 250
$script:NextClip = 0
$script:LastFp = $null       # fingerprint of what was last seen (never the text itself)
$script:ClipSeq = 0
$script:ClipErrors = 0
$script:Sha = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider
$saltBytes = New-Object 'byte[]' 24
$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
$rng.GetBytes($saltBytes)
$rng.Dispose()
$script:Salt = [System.Convert]::ToBase64String($saltBytes)

# Formats an application adds to say "do not record or process this" (see
# https://learn.microsoft.com/windows/win32/dataxchg/clipboard-formats).
$script:FormatExclude = 'ExcludeClipboardContentFromMonitorProcessing'
$script:FormatHistory = 'CanIncludeInClipboardHistory'
$script:FormatCloud = 'CanUploadToCloudClipboard'
# Windows adds this (together with the "exclude" format) when the person picks
# an entry from clipboard history (Win+V). Such an entry was allowed into the
# history when it was first copied, so it is not private content. It must be
# looked at: otherwise a command removed by the guard could be fetched back
# from the history unseen.
$script:FormatHistoryItem = 'ClipboardHistoryItemId'

# Windows numbers every change of the clipboard (GetClipboardSequenceNumber
# in user32.dll). Reading that number costs almost nothing, so the clipboard
# is opened and its text read only when the number has changed since the last
# complete look, instead of several times per second. This needs the one
# piece of compiled code in the helper: the fixed declaration below, compiled
# in memory by the C# compiler of the .NET Framework (signed by Microsoft) the
# first time the clipboard is watched (before the "watch" request is
# answered). It is a constant; nothing from outside goes into it. If it cannot
# be compiled (for example where an application control policy forbids it),
# or Windows answers 0 (no clipboard access), the helper reads the clipboard
# on every look, as before.
$script:SeqTried = $false
$script:SeqApi = $false
$script:LastSeq = $null

function Initialize-ClipboardSequence {
  $script:SeqTried = $true
  try {
    Add-Type -Namespace 'ActionGuard' -Name 'ClipboardSequence' -MemberDefinition '[DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();'
    $script:SeqApi = ([ActionGuard.ClipboardSequence]::GetClipboardSequenceNumber() -ne 0)
  } catch {
    $script:SeqApi = $false
  }
}

function Get-Fingerprint([string]$Text) {
  $bytes = [System.Text.Encoding]::Unicode.GetBytes($script:Salt + $Text)
  return ([string]$Text.Length) + ':' + [System.Convert]::ToBase64String($script:Sha.ComputeHash($bytes))
}

# Reads one of the DWORD "may I record this?" formats. 1 means "yes"; 0 means
# "no" or "could not be read" (fail private). Call only when the format exists.
function Get-ClipboardFlag($Data, [string]$Name) {
  try {
    $raw = $Data.GetData($Name, $false)
    $bytes = $null
    if ($raw -is [System.IO.MemoryStream]) { $bytes = $raw.ToArray() }
    elseif ($raw -is [byte[]]) { $bytes = $raw }
    if (($null -ne $bytes) -and ($bytes.Length -ge 4)) {
      if ([System.BitConverter]::ToInt32($bytes, 0) -ne 0) { return 1 }
    }
  } catch { }
  return 0
}

# This runs several times per second, so it is kept short. It is the single
# place that decides whether the text may be read at all.
function Get-ClipboardSnapshot {
  $snapshot = @{ kind = 'none'; formats = $null; hist = $null; cloud = $null; text = $null }
  $data = [System.Windows.Forms.Clipboard]::GetDataObject()
  if ($null -eq $data) { return $snapshot }
  $formats = $data.GetFormats($false)
  $snapshot.formats = $formats
  $private = ($formats -contains $script:FormatExclude) -and -not ($formats -contains $script:FormatHistoryItem)
  if ($formats -contains $script:FormatHistory) {
    $snapshot.hist = Get-ClipboardFlag $data $script:FormatHistory
    if ($snapshot.hist -eq 0) { $private = $true }
  }
  if ($formats -contains $script:FormatCloud) {
    $snapshot.cloud = Get-ClipboardFlag $data $script:FormatCloud
    if ($snapshot.cloud -eq 0) { $private = $true }
  }
  if ($private) {
    # Marked private by the application that copied it. Do not read the text.
    $snapshot.kind = 'private'
    return $snapshot
  }
  if ($data.GetDataPresent([System.Windows.Forms.DataFormats]::UnicodeText, $true)) {
    $text = $data.GetData([System.Windows.Forms.DataFormats]::UnicodeText, $true)
    if (($text -is [string]) -and ($text.Length -gt 0)) {
      $snapshot.kind = 'text'
      $snapshot.text = $text
    }
  }
  return $snapshot
}

function ConvertTo-ClipMessage($Snapshot) {
  $names = New-Object System.Collections.ArrayList
  foreach ($format in @($Snapshot.formats)) {
    if ($names.Count -ge 48) { break }
    if ($null -ne $format) { $null = $names.Add((Limit-Text ([string]$format) 96)) }
  }
  $message = @{
    kind = $Snapshot.kind; n = $script:ClipSeq; formats = $names.ToArray()
    hist = $Snapshot.hist; cloud = $Snapshot.cloud
    text = $null; chars = 0; truncated = $false
  }
  if ($Snapshot.kind -eq 'text') {
    $text = [string]$Snapshot.text
    $message.chars = $text.Length
    if ($text.Length -gt $script:TextCap) {
      $text = $text.Substring(0, $script:TextCap)
      $message.truncated = $true
    }
    $message.text = ConvertTo-B64 $text
  }
  return $message
}

function Get-SnapshotFingerprint($Snapshot) {
  if ($Snapshot.kind -eq 'private') { return 'private' }
  if ($Snapshot.kind -eq 'text') { return (Get-Fingerprint ([string]$Snapshot.text)) }
  return 'none'
}

function Invoke-ClipboardPoll {
  $seq = $null
  if ($script:SeqApi) {
    $seq = [ActionGuard.ClipboardSequence]::GetClipboardSequenceNumber()
    # Nothing was copied since the last complete look: there is nothing to read.
    if (($seq -ne 0) -and ($seq -eq $script:LastSeq)) { return }
  }
  $snapshot = $null
  try { $snapshot = Get-ClipboardSnapshot } catch {
    # Another program has the clipboard open. Windows already retried for
    # about a second; wait a little longer before the next look (which reads
    # again, because the last look was not complete).
    $script:ClipErrors++
    $script:ClipDelay = [Math]::Max(1000, $script:ClipMs)
    return
  }
  $script:LastSeq = $seq
  $script:ClipDelay = $script:ClipMs
  $fingerprint = 'none'
  if ($snapshot.kind -eq 'text') {
    $fingerprint = Get-Fingerprint $snapshot.text
    if ((-not $script:SeqApi) -and ($snapshot.text.Length -gt 20000)) {
      # Without the change number, large text is read again on every look,
      # which is expensive; look less often while it stays there.
      $script:ClipDelay = [Math]::Min(2000, $script:ClipMs * (1 + [int]($snapshot.text.Length / 20000)))
    }
  } elseif ($snapshot.kind -eq 'private') {
    $fingerprint = 'private'
  }
  if ($fingerprint -ceq $script:LastFp) { return }
  $script:LastFp = $fingerprint
  if ($snapshot.kind -eq 'none') { return }
  $script:ClipSeq++
  $message = ConvertTo-ClipMessage $snapshot
  $message['ev'] = 'clip'
  Send-Line $message
}

function Invoke-ReadClip {
  $snapshot = Get-ClipboardSnapshot
  $message = ConvertTo-ClipMessage $snapshot
  $message['ok'] = $true
  return $message
}

function Invoke-SetClip($Request) {
  $text = ConvertFrom-B64Text (Get-Field $Request 'text') $script:TextCap
  if ($null -eq $text -or $text.Length -eq 0) { return @{ ok = $false; err = 'bad-request' } }
  $private = ((Get-Field $Request 'private') -eq $true)
  $ifN = Get-Field $Request 'ifN'
  if ($ifN -is [int]) {
    # Only replace the text this helper reported as event number ifN. If the
    # person has copied something else since then, leave it alone.
    $current = Get-SnapshotFingerprint (Get-ClipboardSnapshot)
    if (($ifN -ne $script:ClipSeq) -or -not ($current -ceq $script:LastFp)) {
      return @{ ok = $true; replaced = $false }
    }
  }
  $data = New-Object System.Windows.Forms.DataObject
  $data.SetData([System.Windows.Forms.DataFormats]::UnicodeText, $true, $text)
  if ($private) {
    foreach ($format in @($script:FormatExclude, $script:FormatHistory, $script:FormatCloud)) {
      $data.SetData($format, $false, (New-Object System.IO.MemoryStream(, [byte[]](0, 0, 0, 0))))
    }
  }
  [System.Windows.Forms.Clipboard]::SetDataObject($data, $true, 10, 50)
  # Remember our own write so the next poll does not report it as a new copy.
  if ($private) { $script:LastFp = 'private' } else { $script:LastFp = Get-Fingerprint $text }
  return @{ ok = $true; replaced = $true }
}

# ---------------------------------------------------------------- notifications

$script:Windows = @{}
$script:ToastGroup = 'actionguard'

function Test-AppId([string]$AppId) { return ($AppId -cmatch '\A[A-Za-z0-9.]{3,64}\z') }

function Get-AppIdKey([string]$AppId) { return 'HKCU:\Software\Classes\AppUserModelId\' + $AppId }

# Windows shows toasts only for a known application identity. For a program
# without an installer that is one per-user registry key holding a display name.
function Initialize-AppId([string]$AppId, [string]$DisplayName) {
  $key = Get-AppIdKey $AppId
  if (-not (Test-Path -LiteralPath $key)) { $null = New-Item -Path $key -Force }
  $current = Get-ItemProperty -LiteralPath $key -Name 'DisplayName' -ErrorAction SilentlyContinue
  if (($null -eq $current) -or -not ($current.DisplayName -ceq $DisplayName)) {
    $null = New-ItemProperty -LiteralPath $key -Name 'DisplayName' -Value $DisplayName -PropertyType String -Force
  }
}

function Import-ToastTypes {
  $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
  $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType = WindowsRuntime]
}

# Returns 'shown', 'disabled' (notifications are turned off for this app or
# for the whole account) or 'failed'. The text is added through the XML DOM as
# text nodes, so it can never be read as markup.
function Show-Toast([string]$AppId, [string]$DisplayName, [string]$Tag, [string[]]$Lines) {
  try {
    Import-ToastTypes
    Initialize-AppId $AppId $DisplayName
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($AppId)
    # Before the very first toast of a new identity Windows reports no setting
    # at all; only an explicit "Disabled..." value means "do not show".
    $setting = [string]$notifier.Setting
    if ($setting -like 'Disabled*') { return @{ state = 'disabled'; setting = (Limit-Text $setting 40) } }
    foreach ($template in @('<toast duration="long" scenario="urgent"><visual><binding template="ToastGeneric"></binding></visual></toast>',
        '<toast duration="long"><visual><binding template="ToastGeneric"></binding></visual></toast>')) {
      try {
        $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
        $xml.LoadXml($template)
        $binding = $xml.GetElementsByTagName('binding').Item(0)
        foreach ($line in $Lines) {
          $element = $xml.CreateElement('text')
          $null = $element.AppendChild($xml.CreateTextNode($line))
          $null = $binding.AppendChild($element)
        }
        $toast = New-Object Windows.UI.Notifications.ToastNotification $xml
        $toast.Tag = $Tag
        $toast.Group = $script:ToastGroup
        $notifier.Show($toast)
        $after = [string]$notifier.Setting
        if ($after -like 'Disabled*') { return @{ state = 'disabled'; setting = (Limit-Text $after 40) } }
        return @{ state = 'shown'; setting = (Limit-Text $after 40) }
      } catch { }
    }
    return @{ state = 'failed'; setting = (Limit-Text $setting 40) }
  } catch {
    return @{ state = 'failed'; setting = '' }
  }
}

function Get-ToastCount([string]$AppId) {
  Import-ToastTypes
  $count = 0
  foreach ($toast in [Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory($AppId)) {
    if ($toast.Group -ceq $script:ToastGroup) { $count++ }
  }
  return $count
}

# A window that stays on top of other windows. Used when toasts are turned
# off, or when the person asked for it. Nothing in it is a default button:
# pressing Enter or Space by reflex does not dismiss it; Esc or the button does.
function Show-AlertWindow([string]$Tag, [string]$Caption, [string]$Title, [string]$Body, [string]$CloseLabel, [bool]$Rtl) {
  Add-Type -AssemblyName System.Drawing
  if ($script:Windows.ContainsKey($Tag)) {
    $old = $script:Windows[$Tag]
    $script:Windows.Remove($Tag)
    try { $old.Close() } catch { }
  }
  $form = New-Object System.Windows.Forms.Form
  $form.Text = $Caption
  $form.Tag = $Tag
  $form.TopMost = $true
  $form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
  $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
  $form.MaximizeBox = $false
  $form.MinimizeBox = $false
  $form.ShowInTaskbar = $true
  $form.BackColor = [System.Drawing.Color]::White
  $form.ForeColor = [System.Drawing.Color]::Black
  $form.Font = New-Object System.Drawing.Font('Segoe UI', 11)
  $form.ClientSize = New-Object System.Drawing.Size(620, 360)
  if ($Rtl) {
    $form.RightToLeft = [System.Windows.Forms.RightToLeft]::Yes
    $form.RightToLeftLayout = $true
  }

  $heading = New-Object System.Windows.Forms.Label
  $heading.Text = $Title
  $heading.Font = New-Object System.Drawing.Font('Segoe UI', 15, [System.Drawing.FontStyle]::Bold)
  $heading.ForeColor = [System.Drawing.Color]::FromArgb(139, 0, 0)
  $heading.Location = New-Object System.Drawing.Point(20, 14)
  $heading.Size = New-Object System.Drawing.Size(580, 70)

  $text = New-Object System.Windows.Forms.TextBox
  $text.Multiline = $true
  $text.ReadOnly = $true
  $text.BorderStyle = [System.Windows.Forms.BorderStyle]::None
  $text.BackColor = [System.Drawing.Color]::White
  $text.ScrollBars = [System.Windows.Forms.ScrollBars]::Vertical
  $text.TabIndex = 0
  $text.Location = New-Object System.Drawing.Point(20, 92)
  $text.Size = New-Object System.Drawing.Size(580, 200)
  $text.Text = ($Body -replace "`r?`n", "`r`n")
  $text.AccessibleName = $Title

  $button = New-Object System.Windows.Forms.Button
  $button.Text = $CloseLabel
  $button.TabIndex = 1
  $button.AutoSize = $true
  $button.MinimumSize = New-Object System.Drawing.Size(150, 38)
  $button.Location = New-Object System.Drawing.Point(450, 306)
  $button.Add_Click({ $this.FindForm().Close() })

  $form.Controls.Add($heading)
  $form.Controls.Add($text)
  $form.Controls.Add($button)
  $form.CancelButton = $button
  $form.Add_FormClosed({
      $tagValue = [string]$this.Tag
      if ($script:Windows.ContainsKey($tagValue) -and [object]::ReferenceEquals($script:Windows[$tagValue], $this)) { $script:Windows.Remove($tagValue) }
    })
  $script:Windows[$Tag] = $form
  $form.Show()
  $text.Select(0, 0)
}

function Close-AllWindows {
  foreach ($form in @($script:Windows.Values)) { try { $form.Close() } catch { } }
  $script:Windows = @{}
}

function Invoke-Notify($Request) {
  $appId = [string](Get-Field $Request 'appId')
  $tag = [string](Get-Field $Request 'tag')
  $style = [string](Get-Field $Request 'style')
  if (-not (Test-AppId $appId) -or -not ($tag -cmatch '\A[a-z0-9-]{1,32}\z')) { return @{ ok = $false; err = 'bad-request' } }
  if (@('toast', 'window', 'both') -cnotcontains $style) { return @{ ok = $false; err = 'bad-request' } }
  $appName = ConvertFrom-B64Text (Get-Field $Request 'appName') 64
  $title = ConvertFrom-B64Text (Get-Field $Request 'title') 200
  $body = ConvertFrom-B64Text (Get-Field $Request 'body') 600
  $more = ConvertFrom-B64Text (Get-Field $Request 'more') 400
  $long = ConvertFrom-B64Text (Get-Field $Request 'long') 4000
  $close = ConvertFrom-B64Text (Get-Field $Request 'close') 60
  if ([string]::IsNullOrEmpty($appName) -or [string]::IsNullOrEmpty($title) -or [string]::IsNullOrEmpty($body) -or [string]::IsNullOrEmpty($close)) {
    return @{ ok = $false; err = 'bad-request' }
  }
  if ([string]::IsNullOrEmpty($long)) { $long = $body }
  $rtl = ((Get-Field $Request 'rtl') -eq $true)
  $fallback = -not ((Get-Field $Request 'fallback') -eq $false)

  $reply = @{ ok = $true; toast = 'skipped'; setting = ''; window = $false }
  if ($style -ne 'window') {
    $lines = New-Object System.Collections.ArrayList
    $null = $lines.Add($title)
    $null = $lines.Add($body)
    if (-not [string]::IsNullOrEmpty($more)) { $null = $lines.Add($more) }
    $result = Show-Toast $appId $appName $tag ([string[]]$lines.ToArray())
    $reply.toast = $result.state
    $reply.setting = $result.setting
  }
  if (($style -ne 'toast') -or (($reply.toast -ne 'shown') -and $fallback)) {
    try {
      Show-AlertWindow $tag $appName $title $long $close $rtl
      $reply.window = $true
    } catch {
      $reply.window = $false
    }
  }
  return $reply
}

function Invoke-AppId($Request) {
  $appId = [string](Get-Field $Request 'appId')
  if (-not (Test-AppId $appId)) { return @{ ok = $false; err = 'bad-request' } }
  $key = Get-AppIdKey $appId
  switch -CaseSensitive ([string](Get-Field $Request 'action')) {
    'status' { return @{ ok = $true; registered = [bool](Test-Path -LiteralPath $key) } }
    'toasts' { return @{ ok = $true; count = (Get-ToastCount $appId) } }
    'clear' {
      Import-ToastTypes
      [Windows.UI.Notifications.ToastNotificationManager]::History.Clear($appId)
      return @{ ok = $true }
    }
    'remove' {
      # Our own registration, then the entry Windows keeps for the app's
      # notification settings once it has shown a toast.
      if (Test-Path -LiteralPath $key) { Remove-Item -LiteralPath $key -Recurse -Force }
      $settingsKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\' + $appId
      if (Test-Path -LiteralPath $settingsKey) { Remove-Item -LiteralPath $settingsKey -Recurse -Force }
      return @{ ok = $true; registered = [bool](Test-Path -LiteralPath $key) }
    }
  }
  return @{ ok = $false; err = 'bad-request' }
}

# ---------------------------------------------------------------- browser processes

$script:WatchProcs = $false
$script:ProcMs = 3000
$script:NextProc = 0
$script:BrowserNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$script:KnownPids = New-Object 'System.Collections.Generic.HashSet[int]'
$script:PendingPids = New-Object 'System.Collections.Generic.List[int]'
$script:Job = $null
$script:ProcRunspace = $null
$script:ProcErrors = 0
$script:GetName = $null
$script:GetId = $null
try {
  $script:GetName = [System.Delegate]::CreateDelegate([Func[System.Diagnostics.Process, string]], [System.Diagnostics.Process].GetProperty('ProcessName').GetGetMethod())
  $script:GetId = [System.Delegate]::CreateDelegate([Func[System.Diagnostics.Process, int]], [System.Diagnostics.Process].GetProperty('Id').GetGetMethod())
} catch {
  $script:GetName = $null
}

# Process details come from WMI, which can take a second or more. The lookup
# runs in a second runspace so that it never delays the clipboard. This text is
# a constant that defines two functions once; process ids are passed to them
# as arguments.
$script:ProcSetupText = @'
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Management
$global:AgEpoch = New-Object System.DateTime(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
function global:Find-AgRows([int[]]$Ids) {
  $rows = New-Object System.Collections.ArrayList
  for ($offset = 0; $offset -lt $Ids.Length; $offset += 40) {
    $last = [Math]::Min($offset + 39, $Ids.Length - 1)
    $clauses = New-Object System.Collections.ArrayList
    for ($index = $offset; $index -le $last; $index++) {
      $null = $clauses.Add('ProcessId=' + ([int]$Ids[$index]).ToString([System.Globalization.CultureInfo]::InvariantCulture))
    }
    $query = 'SELECT ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath,CreationDate FROM Win32_Process WHERE ' + ($clauses -join ' OR ')
    $searcher = New-Object System.Management.ManagementObjectSearcher($query)
    try {
      foreach ($row in $searcher.Get()) {
        $created = $null
        try {
          $raw = [string]$row['CreationDate']
          if ($raw.Length -gt 0) {
            $created = [long]((([System.Management.ManagementDateTimeConverter]::ToDateTime($raw)).ToUniversalTime() - $global:AgEpoch).TotalMilliseconds)
          }
        } catch { $created = $null }
        $null = $rows.Add(@{
            pid = [int]$row['ProcessId']; ppid = [int]$row['ParentProcessId']; name = [string]$row['Name']
            path = [string]$row['ExecutablePath']; cmd = [string]$row['CommandLine']; created = $created; anc = @()
          })
      }
    } finally { $searcher.Dispose() }
  }
  return , $rows.ToArray()
}
function global:Get-AgProcessRows([int[]]$Pids, [int[]]$BrowserPids) {
  $browserSet = New-Object 'System.Collections.Generic.HashSet[int]'
  foreach ($one in $BrowserPids) { $null = $browserSet.Add($one) }
  $rows = Find-AgRows $Pids
  # Parents that are not browser processes themselves: look up to three levels up.
  $cache = @{}
  $frontier = New-Object 'System.Collections.Generic.HashSet[int]'
  foreach ($row in $rows) {
    if (($row.ppid -gt 4) -and -not $browserSet.Contains($row.ppid)) { $null = $frontier.Add($row.ppid) }
  }
  for ($level = 0; ($level -lt 3) -and ($frontier.Count -gt 0); $level++) {
    $ids = New-Object 'int[]' $frontier.Count
    $frontier.CopyTo($ids)
    $frontier = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($found in (Find-AgRows $ids)) {
      $cache[$found.pid] = $found
      if (($found.ppid -gt 4) -and -not $cache.ContainsKey($found.ppid)) { $null = $frontier.Add($found.ppid) }
    }
  }
  foreach ($row in $rows) {
    $chain = New-Object System.Collections.ArrayList
    $next = $row.ppid
    while (($chain.Count -lt 3) -and $cache.ContainsKey($next)) {
      $ancestor = $cache[$next]
      $null = $chain.Add($ancestor)
      if ($ancestor.ppid -eq $ancestor.pid) { break }
      $next = $ancestor.ppid
    }
    $row['anc'] = $chain.ToArray()
    $row
  }
}
'@

function Get-BrowserPids {
  $found = New-Object 'System.Collections.Generic.HashSet[int]'
  $all = [System.Diagnostics.Process]::GetProcesses()
  $fast = $false
  if ($null -ne $script:GetName) {
    try {
      $names = [System.Linq.Enumerable]::ToArray([System.Linq.Enumerable]::Select([System.Diagnostics.Process[]]$all, $script:GetName))
      $ids = [System.Linq.Enumerable]::ToArray([System.Linq.Enumerable]::Select([System.Diagnostics.Process[]]$all, $script:GetId))
      for ($index = 0; $index -lt $names.Length; $index++) {
        if ($script:BrowserNames.Contains($names[$index])) { $null = $found.Add($ids[$index]) }
      }
      $fast = $true
    } catch { $found.Clear() }
  }
  if (-not $fast) {
    foreach ($process in $all) {
      try { if ($script:BrowserNames.Contains($process.ProcessName)) { $null = $found.Add($process.Id) } } catch { }
    }
  }
  return , $found
}

function Invoke-ProcessPoll {
  $current = $null
  try { $current = Get-BrowserPids } catch { $script:ProcErrors++; return }
  foreach ($id in $current) {
    if (-not $script:KnownPids.Contains($id)) { $script:PendingPids.Add($id) }
  }
  $script:KnownPids = $current
}

function Start-ProcQuery {
  if (($null -ne $script:Job) -or ($script:PendingPids.Count -eq 0)) { return }
  $take = [Math]::Min(120, $script:PendingPids.Count)
  $batch = $script:PendingPids.GetRange(0, $take).ToArray()
  $script:PendingPids.RemoveRange(0, $take)
  $known = New-Object 'int[]' $script:KnownPids.Count
  $script:KnownPids.CopyTo($known)
  try {
    if ($null -eq $script:ProcRunspace) {
      $script:ProcRunspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
      $script:ProcRunspace.Open()
      $setup = [System.Management.Automation.PowerShell]::Create()
      $setup.Runspace = $script:ProcRunspace
      try { $null = $setup.AddScript($script:ProcSetupText).Invoke() } finally { $setup.Dispose() }
    }
    $shell = [System.Management.Automation.PowerShell]::Create()
    $shell.Runspace = $script:ProcRunspace
    $null = $shell.AddCommand('Get-AgProcessRows').AddArgument([int[]]$batch).AddArgument([int[]]$known)
    $script:Job = @{ shell = $shell; handle = $shell.BeginInvoke(); started = $script:Clock.ElapsedMilliseconds }
  } catch {
    $script:ProcErrors++
    $script:Job = $null
  }
}

function ConvertTo-ProcWire($Row, [bool]$WithAncestors) {
  $wire = @{
    pid = [int]$Row['pid']; ppid = [int]$Row['ppid']
    name = ConvertTo-B64 (Limit-Text ([string]$Row['name']) 260)
    path = ConvertTo-B64 (Limit-Text ([string]$Row['path']) 1024)
    cmd = ConvertTo-B64 (Limit-Text ([string]$Row['cmd']) $script:CmdCap)
    created = $Row['created']
  }
  if ($WithAncestors) {
    $list = New-Object System.Collections.ArrayList
    foreach ($ancestor in @($Row['anc'])) {
      if ($null -ne $ancestor) { $null = $list.Add((ConvertTo-ProcWire $ancestor $false)) }
    }
    $wire['anc'] = $list.ToArray()
  }
  return $wire
}

function Complete-ProcQuery {
  if ($null -eq $script:Job) { return }
  $job = $script:Job
  if (-not $job.handle.IsCompleted) {
    if (($script:Clock.ElapsedMilliseconds - $job.started) -gt 30000) {
      # Give up on a stuck query; a fresh runspace is made for the next one.
      # The stop is only requested, never waited for: waiting on a stuck WMI
      # call here would freeze the clipboard loop.
      $script:ProcErrors++
      $script:Job = $null
      try { $null = $job.shell.BeginStop($null, $null) } catch { }
      $script:ProcRunspace = $null
    }
    return
  }
  $script:Job = $null
  $rows = @()
  try { $rows = @($job.shell.EndInvoke($job.handle)) } catch { $script:ProcErrors++ }
  try { $job.shell.Dispose() } catch { }
  $items = New-Object System.Collections.ArrayList
  $size = 0
  foreach ($row in $rows) {
    if ($null -eq $row) { continue }
    $wire = ConvertTo-ProcWire $row $true
    $null = $items.Add($wire)
    $size += $wire.cmd.Length
    if (($items.Count -ge 12) -or ($size -gt 200000)) {
      Send-Line @{ ev = 'procs'; items = $items.ToArray() }
      $items.Clear()
      $size = 0
    }
  }
  if ($items.Count -gt 0) { Send-Line @{ ev = 'procs'; items = $items.ToArray() } }
}

function Invoke-Watch($Request) {
  $clip = ((Get-Field $Request 'clip') -eq $true)
  $procs = ((Get-Field $Request 'procs') -eq $true)
  $clipMs = Get-Field $Request 'clipMs'
  $procMs = Get-Field $Request 'procMs'
  if ($clipMs -is [int]) { $script:ClipMs = [Math]::Max(100, [Math]::Min(5000, $clipMs)) }
  if ($procMs -is [int]) { $script:ProcMs = [Math]::Max(1000, [Math]::Min(60000, $procMs)) }
  $names = Get-Field $Request 'names'
  if ($null -ne $names) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($name in @($names)) {
      if (($set.Count -lt 32) -and ($name -is [string]) -and ($name -cmatch '\A[A-Za-z0-9_.-]{1,48}\z')) { $null = $set.Add($name) }
    }
    $script:BrowserNames = $set
  }
  # Prepare the change number before answering, so the first look comes right after the answer.
  if ($clip -and -not $script:SeqTried) { Initialize-ClipboardSequence }
  if ($clip -and -not $script:WatchClip) {
    # Forget what was seen so that the current content is reported once.
    $script:LastFp = $null
    $script:LastSeq = $null
    $script:NextClip = 0
  }
  if ($procs -and -not $script:WatchProcs) {
    $script:KnownPids = New-Object 'System.Collections.Generic.HashSet[int]'
    $script:PendingPids.Clear()
    $script:NextProc = 0
  }
  $script:WatchClip = $clip
  $script:WatchProcs = $procs -and ($script:BrowserNames.Count -gt 0)
  $script:ClipDelay = $script:ClipMs
  return @{ ok = $true; clip = $script:WatchClip; procs = $script:WatchProcs }
}

# ---------------------------------------------------------------- startup shortcut

function Invoke-Startup($Request) {
  $name = [string](Get-Field $Request 'name')
  if (-not ($name -cmatch '\A[A-Za-z0-9 ._-]{1,64}\z')) { return @{ ok = $false; err = 'bad-request' } }
  $dir = ConvertFrom-B64Text (Get-Field $Request 'dir') 1024
  if ([string]::IsNullOrEmpty($dir)) { $dir = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::Startup) }
  if ([string]::IsNullOrEmpty($dir) -or -not (Test-Path -LiteralPath $dir -PathType Container)) { return @{ ok = $false; err = 'no-startup-folder' } }
  $link = [System.IO.Path]::Combine($dir, $name + '.lnk')
  $action = [string](Get-Field $Request 'action')
  if ($action -ceq 'remove') {
    $existed = [bool](Test-Path -LiteralPath $link -PathType Leaf)
    if ($existed) { Remove-Item -LiteralPath $link -Force }
    return @{ ok = $true; removed = $existed; link = (ConvertTo-B64 $link) }
  }
  if (($action -cne 'status') -and ($action -cne 'install')) { return @{ ok = $false; err = 'bad-request' } }
  $shell = New-Object -ComObject WScript.Shell
  try {
    if ($action -ceq 'install') {
      $target = ConvertFrom-B64Text (Get-Field $Request 'target') 1024
      $arguments = ConvertFrom-B64Text (Get-Field $Request 'args') 4096
      $workdir = ConvertFrom-B64Text (Get-Field $Request 'workdir') 1024
      $description = ConvertFrom-B64Text (Get-Field $Request 'desc') 200
      if ([string]::IsNullOrEmpty($target) -or -not (Test-Path -LiteralPath $target -PathType Leaf)) { return @{ ok = $false; err = 'bad-target' } }
      $shortcut = $shell.CreateShortcut($link)
      $shortcut.TargetPath = $target
      if ($null -ne $arguments) { $shortcut.Arguments = $arguments }
      if (-not [string]::IsNullOrEmpty($workdir)) { $shortcut.WorkingDirectory = $workdir }
      if (-not [string]::IsNullOrEmpty($description)) { $shortcut.Description = $description }
      $shortcut.WindowStyle = 7
      $shortcut.Save()
    }
    $exists = [bool](Test-Path -LiteralPath $link -PathType Leaf)
    $reply = @{ ok = $true; installed = $exists; link = (ConvertTo-B64 $link); target = $null; args = $null }
    if ($exists) {
      $existing = $shell.CreateShortcut($link)
      $reply.target = ConvertTo-B64 ([string]$existing.TargetPath)
      $reply.args = ConvertTo-B64 ([string]$existing.Arguments)
    }
    return $reply
  } finally {
    $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
  }
}

# ---------------------------------------------------------------- requests

function Invoke-RequestLine([string]$Line) {
  if ($Line.Length -eq 0) { return }
  if ($Line.Length -gt $script:MaxLine) { Send-Line @{ ev = 'error'; code = 'line-too-long' }; return }
  $request = $null
  try { $request = ConvertFrom-Json -InputObject $Line } catch { Send-Line @{ ev = 'error'; code = 'bad-json' }; return }
  $id = Get-Field $request 'id'
  $op = Get-Field $request 'op'
  if (-not ($id -is [int]) -or -not ($op -is [string])) { Send-Line @{ ev = 'error'; code = 'bad-request' }; return }
  $reply = $null
  try {
    switch -CaseSensitive ($op) {
      'ping' {
        $self = [System.Diagnostics.Process]::GetCurrentProcess()
        $reply = @{
          ok = $true; up = [long]$script:Clock.ElapsedMilliseconds; clipErrors = $script:ClipErrors; procErrors = $script:ProcErrors
          windows = $script:Windows.Count; clip = $script:WatchClip; procs = $script:WatchProcs
          cpu = [long]$self.TotalProcessorTime.TotalMilliseconds; mem = [long]($self.PrivateMemorySize64 / 1048576)
          loops = [long]$script:Loops; seq = $script:SeqApi
        }
        $self.Dispose()
      }
      'watch' { $reply = Invoke-Watch $request }
      'read-clip' { $reply = Invoke-ReadClip }
      'set-clip' { $reply = Invoke-SetClip $request }
      'clear-clip' {
        # Used by the smoke run to leave an empty clipboard the way it found it.
        [System.Windows.Forms.Clipboard]::Clear()
        $script:LastFp = 'none'
        $reply = @{ ok = $true }
      }
      'notify' { $reply = Invoke-Notify $request }
      'appid' { $reply = Invoke-AppId $request }
      'startup' { $reply = Invoke-Startup $request }
      'close-windows' { Close-AllWindows; $reply = @{ ok = $true } }
      'quit' { $script:Running = $false; $reply = @{ ok = $true } }
      default { $reply = @{ ok = $false; err = 'unknown-op' } }
    }
  } catch {
    $reply = @{ ok = $false; err = 'exception'; type = (Limit-Text ($_.Exception.GetBaseException().GetType().Name) 80) }
  }
  if (-not ($reply -is [hashtable])) { $reply = @{ ok = $false; err = 'no-reply' } }
  $reply['id'] = $id
  Send-Line $reply
}

# ---------------------------------------------------------------- main loop

$reader = New-Object System.IO.StreamReader(([System.Console]::OpenStandardInput()), (New-Object System.Text.UTF8Encoding($false)), $false, 65536)
$pending = $reader.ReadLineAsync()
$waitHandle = ([System.IAsyncResult]$pending).AsyncWaitHandle

Send-Line @{
  ev = 'hello'; proto = $script:Proto; pid = $PID
  ps = $PSVersionTable.PSVersion.ToString()
  sta = ([System.Threading.Thread]::CurrentThread.GetApartmentState() -eq [System.Threading.ApartmentState]::STA)
  mode = [string]$ExecutionContext.SessionState.LanguageMode
}

try {
  while ($script:Running) {
    $script:Loops++
    $now = $script:Clock.ElapsedMilliseconds
    $tick = 1000
    if ($script:WatchClip) { $tick = [Math]::Min($tick, $script:NextClip - $now) }
    if ($script:WatchProcs) { $tick = [Math]::Min($tick, $script:NextProc - $now) }
    if ($null -ne $script:Job) { $tick = [Math]::Min($tick, 100) }
    if ($script:Windows.Count -gt 0) { $tick = [Math]::Min($tick, 40) }
    $tick = [int][Math]::Max(5, $tick)

    if ($waitHandle.WaitOne($tick)) {
      $line = $null
      try { $line = $pending.Result } catch { $line = $null }
      if ($null -eq $line) { break }   # stdin closed: the service is gone
      $pending = $reader.ReadLineAsync()
      $waitHandle = ([System.IAsyncResult]$pending).AsyncWaitHandle
      Invoke-RequestLine $line
    }

    $now = $script:Clock.ElapsedMilliseconds
    if ($script:WatchClip -and ($now -ge $script:NextClip)) {
      Invoke-ClipboardPoll
      $script:NextClip = $script:Clock.ElapsedMilliseconds + $script:ClipDelay
    }
    if ($script:WatchProcs) {
      if ($now -ge $script:NextProc) {
        Invoke-ProcessPoll
        $script:NextProc = $script:Clock.ElapsedMilliseconds + $script:ProcMs
      }
      if ($null -ne $script:Job) { Complete-ProcQuery }
      if (($null -eq $script:Job) -and ($script:PendingPids.Count -gt 0)) { Start-ProcQuery }
    } elseif ($null -ne $script:Job) {
      Complete-ProcQuery
    }
    if ($script:Windows.Count -gt 0) {
      try { [System.Windows.Forms.Application]::DoEvents() } catch { }
    }
  }
} finally {
  try { Close-AllWindows } catch { }
}
exit 0
