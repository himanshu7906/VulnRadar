# Starts VulnRadar. Settings come from .env (optional) and from the setup wizard.
Set-Location $PSScriptRoot
if (Test-Path .env) {
    Get-Content .env | Where-Object { $_ -match '^[A-Z_]+=' } | ForEach-Object {
        $k, $v = $_ -split '=', 2
        Set-Item "env:$k" $v
    }
}
$env:Path += ";C:\Program Files\Go\bin"
# Optional: forward GitHub webhooks for instant updates (polling works without it).
if ($env:SMEE_URL) {
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "npx -y smee-client --url $env:SMEE_URL --target http://localhost:8080/webhook"
}
go run ./cmd/radar
