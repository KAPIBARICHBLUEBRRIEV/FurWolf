# RU: Регистрируем только этот каталог для текущего пользователя или снимаем его регистрацию.
# EN: Register only this installation for the current user or remove its registration.
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot 'furwolf.archive.json'
$key = 'HKCU:\Software\Mozilla\NativeMessagingHosts\furwolf.archive'
if (Test-Path -LiteralPath $key) {
    $existing = (Get-Item -LiteralPath $key).GetValue('')
    if ($existing -and $existing -ne $manifest) { throw 'Another FurWolf installation is registered. Unregister it first.' }
}
if ($Remove) {
    if ($existing -eq $manifest) { Remove-Item -LiteralPath $key }
    Write-Output 'FurWolf unregistered. Archive unchanged.'
    return
}
$binary = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\furwolf-host.exe')).Path
$config = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'host.json.in') | ConvertFrom-Json
$config.path = $binary
[IO.File]::WriteAllText($manifest, ($config | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
New-Item -Path $key -Force | Out-Null
Set-Item -LiteralPath $key -Value $manifest
Write-Output 'FurWolf registered for Firefox.'
