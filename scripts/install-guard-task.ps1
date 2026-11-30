# Registers (or re-registers) the daily ARTEX runtime egress guard as a
# Windows scheduled task and runs it once immediately as a smoke test.
# Run from anywhere:  powershell -File scripts/install-guard-task.ps1
# Remove with:        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false

$taskName = "ARTEX Runtime Egress Guard"
$action = New-ScheduledTaskAction -Execute "$PSScriptRoot\runtime-guard.cmd"
# 06:17 daily: off the hour/half-hour so it does not collide with other schedulers.
$trigger = New-ScheduledTaskTrigger -Daily -At 06:17
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Write-Host "Registered scheduled task '$taskName' (daily 06:17). Running once now as a smoke test..."
& "$PSScriptRoot\runtime-guard.cmd"
Write-Host "Smoke test exit code: $LASTEXITCODE (0 = sandbox holds)"
exit $LASTEXITCODE
