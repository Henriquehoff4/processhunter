param([string]$Exe, [string]$Lang, [string]$Out)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class W { [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int w, int he, uint f); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h); [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); }
"@
[W]::SetProcessDPIAware() | Out-Null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
New-Item -ItemType Directory -Force $Out | Out-Null
$A = [System.Windows.Automation.AutomationElement]; $Scope = [System.Windows.Automation.TreeScope]; $Ct = [System.Windows.Automation.ControlType]
function Cond($p, $v) { New-Object System.Windows.Automation.PropertyCondition($p, $v) }
function ById($root, $id) { $root.FindFirst($Scope::Descendants, (Cond $A::AutomationIdProperty $id)) }
function Shot($name) { $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $w = [Math]::Min(1440, $b.Width); $h = [Math]::Min(900, $b.Height); $bmp = New-Object System.Drawing.Bitmap $w, $h; $g = [System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen(0, 0, 0, 0, $bmp.Size); $bmp.Save("$Out\$Lang-$name.png"); $g.Dispose(); $bmp.Dispose() }
function Texts($root) { $all = $root.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition); $s = New-Object System.Collections.Generic.List[string]; foreach ($e in $all) { try { $n = $e.Current.Name; if ($n -and $n -notmatch '^[\uE000-\uF8FF]$' -and -not $s.Contains($n)) { $s.Add($n) } } catch {} }; $s }
$env:PROCESSHUNTER_LANG = $Lang
Write-Host "UI culture of the machine: $((Get-UICulture).Name); screen: $([System.Windows.Forms.Screen]::PrimaryScreen.Bounds)"
Get-Process ProcessHunter -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
$p = Start-Process $Exe -PassThru
for ($i = 0; $i -lt 60; $i++) { Start-Sleep -Milliseconds 500; $p.Refresh(); if ($p.HasExited) { throw "exited $($p.ExitCode)" }; if ($p.MainWindowHandle -ne 0) { break } }
Start-Sleep 5; $p.Refresh(); $h = $p.MainWindowHandle
[W]::SetWindowPos($h, [IntPtr](-1), 0, 0, 1440, 900, 0x40) | Out-Null; [W]::SetForegroundWindow($h) | Out-Null
$root = $A::FromHandle($h); Write-Host "title: $($root.Current.Name)"
$tabs = $root.FindAll($Scope::Descendants, (Cond $A::ControlTypeProperty $Ct::RadioButton)) | Where-Object { $_.Current.AutomationId -like 'Nav*' }
Write-Host "tabs: $(($tabs | ForEach-Object { $_.Current.AutomationId }) -join ', ')"
$n = 0
foreach ($tab in $tabs) {
  $id = $tab.Current.AutomationId; $n++
  $tab.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select(); Start-Sleep 3
  if ($id -like '*Proc*') { $g = ById $root 'GridProcesses'; if ($g) { $row = $g.FindFirst($Scope::Descendants, (Cond $A::ControlTypeProperty $Ct::DataItem)); if ($row) { try { $row.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select() } catch { Write-Host "select: $_" }; Start-Sleep 1 } } }
  Shot ('{0:00}-{1}' -f $n, $id)
  $x = Texts $root | Where-Object { $_ -notmatch '^[\d.,%\s\-]*$' } | Select-Object -First 170
  Write-Host "=== $id"; Write-Host ($x -join ' | ')
  $p.Refresh(); if ($p.HasExited) { throw "closed on $id" }
}
$log = "$env:APPDATA\ProcessHunter\crash.log"
if (Test-Path $log) { Write-Host "CRASH LOG"; Get-Content $log | Select-Object -First 60; Stop-Process $p -Force; exit 1 }
Write-Host "no crash; memory $([int]($p.WorkingSet64/1MB)) MB"
Stop-Process $p -Force
