# Records the auto-demo page in a fullscreen Edge window with ffmpeg, then lays the narration
# clips (n1..n11.wav, generated with the Windows voice) onto the timeline using the page's marks.
# Do NOT touch the PC while this runs (about 4 minutes): it records the whole screen.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot
$dir = $PSScriptRoot
$ff = (Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Recurse -Filter ffmpeg.exe | Select-Object -First 1).FullName
$py = Join-Path $root ".venv\Scripts\python.exe"
$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
$base = "http://127.0.0.1:8765"

# fresh server so marks and code are current
Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -match 'uvicorn' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep 1
Start-Process $py -ArgumentList "-m","uvicorn","server:app","--port","8765" -WorkingDirectory $root -WindowStyle Hidden
Start-Sleep 4
Invoke-RestMethod "$base/api/marks_reset" -Method Post | Out-Null

$raw = Join-Path $dir "raw.mp4"
Remove-Item $raw -ErrorAction SilentlyContinue
$ffp = Start-Process $ff -ArgumentList "-y","-f","gdigrab","-framerate","30","-draw_mouse","0","-i","desktop","-t","270","-c:v","libx264","-preset","veryfast","-crf","23","-pix_fmt","yuv420p",$raw -PassThru -WindowStyle Hidden
while (-not (Test-Path $raw)) { Start-Sleep -Milliseconds 100 }
$ffStart = (Get-Item $raw).CreationTimeUtc

$prof = Join-Path $env:TEMP "crucible_edge_profile"
$t = "intro:24500,rec:1700,proof:7000,try1:6500,p0:11000,p3:12500,outro:16000"
Start-Process $edge -ArgumentList "--kiosk","$base/?demo=1&t=$t","--edge-kiosk-type=fullscreen","--no-first-run","--user-data-dir=$prof"

# wait for the page to finish its script
$deadline = (Get-Date).AddSeconds(260)
do { Start-Sleep 2; $m = Invoke-RestMethod "$base/api/marks" } until ($m.finish -or (Get-Date) -gt $deadline)
Start-Sleep 2
Stop-Process -Name msedge -Force -ErrorAction SilentlyContinue
Stop-Process -Id $ffp.Id -ErrorAction SilentlyContinue
Start-Sleep 2
$m = Invoke-RestMethod "$base/api/marks"
$epoch = [DateTime]::new(1970,1,1,0,0,0,[DateTimeKind]::Utc)
$ffEpoch = ($ffStart - $epoch).TotalSeconds
function At($label, $plus) { [int]((($m.$label - $ffEpoch) + $plus) * 1000) }
$cues = @(
  @("n1", (At "start" 0.8)), @("n2", (At "run" 0.4)), @("n3", (At "proof0" 0.3)),
  @("n4", (At "arena_start" 0.5)), @("n5", (At "arena_start" 23)), @("n6", (At "arena_start" 37)), @("n7", (At "arena_start" 51)),
  @("n8", (At "try_open" 0.3)), @("n9", (At "preset0" 0.3)), @("n10", (At "preset3" 0.3)), @("n11", (At "end" 0.3)))
$inputs = @(); $filters = @(); $i = 0
foreach ($c in $cues) {
  $inputs += @("-i", (Join-Path $dir "$($c[0]).wav"))
  $filters += "[$i]adelay=$($c[1])|$($c[1])[a$i]"; $i++
}
$mix = ($filters -join ";") + ";" + ((0..($i-1) | ForEach-Object { "[a$_]" }) -join "") + "amix=inputs=$i`:normalize=0[aout]"
$dur = (($m.finish - $ffEpoch) + 1.0)
$final = Join-Path $dir "crucible_demo.mp4"
& $ff -y -i $raw @inputs -filter_complex $mix -map 0:v -map "[aout]" -c:v copy -c:a aac -b:a 160k -t $dur $final 2>&1 | Select-Object -Last 2
Write-Host "wrote $final"
