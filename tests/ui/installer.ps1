param([string]$Exe, [string]$Lang, [string]$Out, [string]$Target)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
$A = [System.Windows.Automation.AutomationElement]; $T = [System.Windows.Automation.TreeScope]
function ById($r, $id) { $r.FindFirst($T::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, $id))) }
function Shot($name) { $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height; $g = [System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen(0, 0, 0, 0, $bmp.Size); $bmp.Save("$Out\$Lang-installer-$name.png") }
$env:PROCESSHUNTER_LANG = $Lang
Get-Process ProcessHunter -ErrorAction SilentlyContinue | Stop-Process -Force
$p = Start-Process $Exe -PassThru
for ($i = 0; $i -lt 90; $i++) { Start-Sleep -Milliseconds 500; $p.Refresh(); if ($p.HasExited) { throw "exited $($p.ExitCode)" }; if ($p.MainWindowHandle -ne 0) { break } }
Start-Sleep 2; $p.Refresh(); $root = $A::FromHandle($p.MainWindowHandle); Shot 'start'
(ById $root 'TxtPath').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($Target)
(ById $root 'ChkLaunch').GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
(ById $root 'BtnInstall').GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
for ($i = 0; $i -lt 60; $i++) { Start-Sleep 1; if ((ById $root 'TxtStatus').Current.Name -match 'finished|sucesso|erro|error') { break } }
Start-Sleep 1; Write-Host "status: $((ById $root 'TxtStatus').Current.Name)"; Shot 'done'
Get-ChildItem $Target | Format-Table Name, Length; Get-Content "$Target\Uninstall.cmd" | Select-String 'echo Pro'
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ProcessHunter' | Format-List DisplayName, DisplayVersion, InstallLocation
Write-Host "desktop shortcut: $(Test-Path "$([Environment]::GetFolderPath('Desktop'))\ProcessHunter.lnk")"
Stop-Process $p -Force
if ((Get-FileHash "$Target\ProcessHunter.exe").Hash -ne (Get-FileHash 'publish\standalone\ProcessHunter.exe').Hash) { throw 'installed file differs' }
