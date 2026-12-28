#Requires -Version 5.1
# Установить последний стабильный GitHub Release без запуска сервера.
# Использование: install.ps1 [-InstallDir DIR] [-Version X.Y.Z] [-BaseUrl URL]
#   [-FromDir DIR] [-Proxy URL] [-AddToPath] [-Quiet] [-Uninstall] [-Help]
# Env: RESOCKS5_INSTALL_DIR, RESOCKS5_VERSION, RESOCKS5_BASE_URL,
# RESOCKS5_FROM_DIR. Ошибки — исключения, поэтому скрипт безопасен и в iex.
[CmdletBinding()]
param(
    [string] $InstallDir = '',
    [string] $Version = '',
    [string] $BaseUrl = '',
    [string] $FromDir = '',
    [string] $Proxy = '',
    [switch] $AddToPath,
    [switch] $Quiet,
    [switch] $Uninstall,
    [switch] $Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Этот установщик предназначен для Windows. На Linux/macOS используйте install.sh.'
}
function Show-Usage {
    Write-Output @'
Использование: install.ps1 [параметры]

  -InstallDir DIR  Каталог установки (default %LOCALAPPDATA%\resocks5\bin).
  -Version X.Y.Z   Эта версия вместо последней.
  -BaseUrl URL     Откуда брать архив и sha256sums.txt: https://, file://
                   или локальный каталог.
  -FromDir DIR     Установить распакованный архив из каталога, без загрузки
                   и без проверки SHA-256.
  -Proxy URL       HTTP-прокси для загрузки (без него — системный).
  -AddToPath       Добавить каталог в PATH пользователя.
  -Quiet           Только ошибки и предупреждения.
  -Uninstall       Удалить установленные файлы. Конфиги и каталог mcp-jack
                   остаются.
  -Help            Эта справка.
'@
}

function Write-Info([string] $Message) {
    if (-not $Quiet) { Write-Host $Message }
}

if ($Help) {
    Show-Usage
    return
}

if (-not $Version) { $Version = [string] $env:RESOCKS5_VERSION }
if (-not $BaseUrl) { $BaseUrl = [string] $env:RESOCKS5_BASE_URL }
if (-not $FromDir) { $FromDir = [string] $env:RESOCKS5_FROM_DIR }
$dirGiven = $PSBoundParameters.ContainsKey('InstallDir')
if (-not $dirGiven -and $env:RESOCKS5_INSTALL_DIR) {
    $InstallDir = $env:RESOCKS5_INSTALL_DIR
    $dirGiven = $true
}
if ($FromDir -and ($Version -or $BaseUrl)) {
    throw '-FromDir не сочетается с -Version и -BaseUrl.'
}
if ($Version.StartsWith('v')) { $Version = $Version.Substring(1) }
if ($Version -and $Version -cnotmatch '\A[0-9A-Za-z.+-]+\z') {
    throw "Недопустимая версия: $Version"
}
$architecture = $env:PROCESSOR_ARCHITEW6432
if ([string]::IsNullOrEmpty($architecture)) {
    $architecture = $env:PROCESSOR_ARCHITECTURE
}
if ($architecture -ne 'AMD64' -and $architecture -ne 'ARM64') {
    throw "Готовый Windows-релиз для $architecture не выпускается; требуется x86_64 или ARM64."
}
if (-not $dirGiven) {
    if ([string]::IsNullOrEmpty($env:LOCALAPPDATA)) {
        throw 'Не задан LOCALAPPDATA; укажите -InstallDir.'
    }
    $InstallDir = Join-Path $env:LOCALAPPDATA 'resocks5\bin'
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    throw 'Каталог установки не может быть пустым.'
}
$InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$shareDir = [IO.Path]::GetFullPath((Join-Path $InstallDir '..\share\resocks5'))
$licenses = @('LICENSE-MIT', 'LICENSE-APACHE', 'THIRD-PARTY-LICENSES.txt')

# Временные сбои (таймаут, 429, 5xx) повторяются до трёх раз, как curl --retry 3.
function Get-HttpsResponse([uri] $Uri) {
    for ($attempt = 0; ; $attempt++) {
        $request = [Net.HttpWebRequest]::Create($Uri)
        $request.AllowAutoRedirect = $false
        $request.Timeout = 120000
        $request.ReadWriteTimeout = 300000
        $request.UserAgent = 'resocks5-installer'
        if ($Proxy) { $request.Proxy = New-Object Net.WebProxy($Proxy) }
        try {
            return $request.GetResponse()
        }
        catch {
            $web = $_.Exception
            while ($web -and $web -isnot [Net.WebException]) { $web = $web.InnerException }
            if (-not $web -or $attempt -ge 3) { throw }
            $status = if ($web.Response) { [int] $web.Response.StatusCode } else { 0 }
            if ($status -ne 0 -and $status -ne 429 -and $status -lt 500) { throw }
            Start-Sleep -Seconds 2
        }
    }
}

function Save-HttpsFile([uri] $Uri, [string] $Destination) {
    for ($redirect = 0; $redirect -le 5; $redirect++) {
        if ($Uri.Scheme -ne 'https') {
            throw 'Загрузка и все перенаправления должны использовать HTTPS.'
        }
        $response = Get-HttpsResponse $Uri
        try {
            $status = [int] $response.StatusCode
            if ($status -in @(301, 302, 303, 307, 308)) {
                $location = $response.Headers['Location']
                if ([string]::IsNullOrEmpty($location)) {
                    throw 'Перенаправление без Location.'
                }
                $Uri = [uri]::new($Uri, $location)
                continue
            }
            if ($status -ne 200) {
                throw "Неожиданный HTTP-статус загрузки: $status"
            }
            $source = $response.GetResponseStream()
            try {
                $output = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew)
                try { $source.CopyTo($output) }
                finally { $output.Dispose() }
            }
            finally { $source.Dispose() }
            return
        }
        finally { $response.Close() }
    }
    throw 'Слишком много перенаправлений при загрузке.'
}

function Remove-OldBinaries([string] $Directory) {
    try { $files = @(Get-ChildItem -LiteralPath $Directory -File -Force) }
    catch {
        Write-Warning "Не удалось проверить старые бинарники: $($_.Exception.Message)"
        return
    }
    foreach ($file in $files) {
        if ($file.Name -cnotmatch '\A\.resocks5-old-[0-9a-f]{32}\.exe\z' -or
            ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            continue
        }
        $guard = $null
        try {
            # Write-доступ запрещён для активного image; handle закрывает гонку с запуском.
            $guard = [IO.File]::Open($file.FullName, [IO.FileMode]::Open,
                [IO.FileAccess]::ReadWrite, [IO.FileShare]::Delete)
            [IO.File]::Delete($file.FullName)
            Write-Info "Удалён старый бинарник: $($file.Name)"
        }
        catch [IO.IOException] {
            Write-Warning "Старая копия занята или недоступна, оставлена: $($file.FullName)"
        }
        catch [UnauthorizedAccessException] {
            Write-Warning "Старая копия занята или недоступна, оставлена: $($file.FullName)"
        }
        finally {
            if ($guard) { $guard.Dispose() }
        }
    }
}

# PATH пользователя читается и пишется без раскрытия %VAR%, чтобы не терять
# тип значения в реестре.
function Add-UserPath([string] $Directory) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        $raw = ''
        if ($key.GetValueNames() -contains 'Path') {
            $kind = $key.GetValueKind('Path')
            $raw = [string] $key.GetValue('Path', '',
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        foreach ($entry in @($raw -split ';')) {
            $expanded = [Environment]::ExpandEnvironmentVariables($entry).TrimEnd('\')
            if ($expanded -ieq $Directory.TrimEnd('\')) { return $false }
        }
        $new = if ($raw) { $raw.TrimEnd(';') + ';' + $Directory } else { $Directory }
        $key.SetValue('Path', $new, $kind)
    }
    finally { $key.Close() }
    # Установка и снятие переменной рассылают WM_SETTINGCHANGE.
    [Environment]::SetEnvironmentVariable('RESOCKS5_PATH_REFRESH', '1', 'User')
    [Environment]::SetEnvironmentVariable('RESOCKS5_PATH_REFRESH', $null, 'User')
    return $true
}

function Remove-Installed {
    if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
        Write-Info "Удалять нечего: $InstallDir"
        return
    }
    $destination = Join-Path $InstallDir 'resocks5.exe'
    if (Test-Path -LiteralPath $destination -PathType Leaf) {
        # Автозапуск именно этого бинарника уходит вместе с ним.
        try {
            $note = & $destination autostart off --own 2>$null
            if ($LASTEXITCODE -eq 0 -and $note) { Write-Info ($note -join [Environment]::NewLine) }
        }
        catch {
            # Старая версия без autostart или повреждённый файл: удаляем как есть.
            Write-Verbose "autostart: $_"
        }
        try {
            [IO.File]::Delete($destination)
            Write-Info "Удалено: $destination"
        }
        catch [UnauthorizedAccessException] {
            # Работающий exe удалить нельзя, но можно переименовать.
            $aside = Join-Path $InstallDir ('.resocks5-old-' + [guid]::NewGuid().ToString('N') + '.exe')
            [IO.File]::Move($destination, $aside)
            Write-Info "resocks5 работает: файл переименован в $aside"
        }
    }
    else {
        Write-Info "Удалять нечего: $InstallDir"
    }
    Remove-OldBinaries -Directory $InstallDir
    Remove-Item -LiteralPath (Join-Path $InstallDir '.resocks5-install.lock') -Force -ErrorAction SilentlyContinue
    foreach ($name in $licenses) {
        Remove-Item -LiteralPath (Join-Path $shareDir $name) -Force -ErrorAction SilentlyContinue
    }
    if ((Test-Path -LiteralPath $shareDir) -and -not (Get-ChildItem -LiteralPath $shareDir -Force)) {
        Remove-Item -LiteralPath $shareDir -Force
    }
    Write-Info 'Конфиги и каталог mcp-jack не тронуты.'
}

if ($Uninstall) {
    Remove-Installed
    return
}

# Архив и checksums: GitHub, другой https-адрес, file:// или каталог.
function Save-Source([string] $Source, [string] $Destination) {
    if ($Source -match '\Ahttps://') {
        Save-HttpsFile -Uri $Source -Destination $Destination
        return
    }
    $path = $Source
    if ($Source -match '\Afile://') { $path = ([uri] $Source).LocalPath }
    elseif ($Source -match '\A[A-Za-z][A-Za-z0-9+.-]+://') {
        throw '-BaseUrl: только https://, file:// или локальный каталог.'
    }
    [IO.File]::Copy($path, $Destination)
}

$previousTls = [Net.ServicePointManager]::SecurityProtocol
$scratch = $null
$staged = $null
$installLock = $null
try {
    [Net.ServicePointManager]::SecurityProtocol = $previousTls -bor [Net.SecurityProtocolType]::Tls12
    $scratchPath = Join-Path ([IO.Path]::GetTempPath()) ("resocks5-install-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $scratchPath
    $scratch = $scratchPath
    # Загрузки, извлечённые данные и сам скрипт находятся отдельно.
    $metadataDir = Join-Path $scratch 'metadata'
    $archiveDir = Join-Path $scratch 'archive'
    $checksumDir = Join-Path $scratch 'checksums'
    $extractedDir = Join-Path $scratch 'extracted'
    foreach ($directory in @($metadataDir, $archiveDir, $checksumDir, $extractedDir)) {
        $null = New-Item -ItemType Directory -Path $directory
    }

    if ($FromDir) {
        $source = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FromDir)
        if (-not (Test-Path -LiteralPath (Join-Path $source 'resocks5.exe'))) {
            $source = Join-Path $source 'bin'
        }
        if (-not (Test-Path -LiteralPath (Join-Path $source 'resocks5.exe'))) {
            throw "В $FromDir нет файла resocks5.exe."
        }
        foreach ($name in @('resocks5.exe') + $licenses) {
            $file = Join-Path $source $name
            if (Test-Path -LiteralPath $file -PathType Leaf) {
                Copy-Item -LiteralPath $file -Destination (Join-Path $extractedDir $name)
            }
        }
        $binary = Join-Path $extractedDir 'resocks5.exe'
    }
    else {
        if ($BaseUrl) {
            $base = $BaseUrl.TrimEnd('/', '\')
            $tag = $base
        }
        else {
            if ($Version) {
                $tag = "v$Version"
            }
            else {
                $metadata = Join-Path $metadataDir 'release.json'
                Save-HttpsFile -Uri 'https://api.github.com/repos/PHPCraftdream/resocks5/releases/latest' -Destination $metadata
                $release = Get-Content -LiteralPath $metadata -Raw | ConvertFrom-Json
                $tag = [string] $release.tag_name
                if ($tag -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]*\z') {
                    throw 'GitHub вернул недопустимый тег релиза.'
                }
            }
            $base = "https://github.com/PHPCraftdream/resocks5/releases/download/$tag"
        }
        $checksums = Join-Path $checksumDir 'sha256sums.txt'
        Save-Source "$base/sha256sums.txt" $checksums
        $lines = @(Get-Content -LiteralPath $checksums)
        function Find-Entry([string] $Name) {
            @($lines | Where-Object {
                $_ -cmatch ('\A[0-9A-Fa-f]{64}\s+' + [regex]::Escape($Name) + '\z')
            })
        }
        $asset = 'resocks5-x86_64-pc-windows-msvc.zip'
        if ($architecture -eq 'ARM64') {
            $native = 'resocks5-aarch64-pc-windows-msvc.zip'
            if ((Find-Entry $native).Count -eq 1) {
                $asset = $native
            }
            else {
                Write-Info "В релизе $tag нет ARM64-сборки: ставится x86_64 (эмуляция Windows 11)."
            }
        }
        $matchingLines = @(Find-Entry $asset)
        if ($matchingLines.Count -ne 1) {
            throw 'В sha256sums.txt нет единственной корректной записи архива.'
        }
        $expected = ($matchingLines[0] -split '\s+')[0]
        $archive = Join-Path $archiveDir $asset
        Write-Info "Установка resocks5 $tag ($asset)…"
        Save-Source "$base/$asset" $archive
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            $archiveStream = [IO.File]::OpenRead($archive)
            try { $actual = [BitConverter]::ToString($sha256.ComputeHash($archiveStream)).Replace('-', '') }
            finally { $archiveStream.Dispose() }
        }
        finally { $sha256.Dispose() }
        if ($actual -ine $expected) {
            throw 'SHA-256 не совпадает; установка отменена.'
        }

        # Не распаковываем пути из ZIP: читаем только ожидаемые файлы.
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            foreach ($name in @('resocks5.exe') + $licenses) {
                $entries = @($zip.Entries | Where-Object {
                    $_.FullName -ceq $name -or $_.FullName -ceq "./$name"
                })
                if ($name -ne 'resocks5.exe' -and $entries.Count -eq 0) { continue }
                if ($entries.Count -ne 1 -or $entries[0].Length -le 0) {
                    throw "В архиве нет единственного непустого $name."
                }
                $entry = $entries[0]
                $fileType = ($entry.ExternalAttributes -shr 16) -band 0xF000
                if ($fileType -ne 0 -and $fileType -ne 0x8000) {
                    throw "$name в ZIP не является обычным файлом."
                }
                $target = Join-Path $extractedDir $name
                $inputStream = $entry.Open()
                try {
                    $outputStream = [IO.File]::Open($target, [IO.FileMode]::CreateNew)
                    try { $inputStream.CopyTo($outputStream) }
                    finally { $outputStream.Dispose() }
                }
                finally { $inputStream.Dispose() }
                if ((Get-Item -LiteralPath $target).Length -ne $entry.Length) {
                    throw "Неполный $name в ZIP."
                }
            }
        }
        finally {
            $zip.Dispose()
        }
        $binary = Join-Path $extractedDir 'resocks5.exe'
    }

    $null = New-Item -ItemType Directory -Path $InstallDir -Force
    $lockPath = Join-Path $InstallDir '.resocks5-install.lock'
    $existingLock = Get-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
    if ($existingLock -and ($existingLock.PSIsContainer -or
        ($existingLock.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        throw "Нельзя использовать каталог или ссылку как блокировку: $lockPath"
    }
    # Файл остаётся на месте, блокировка действует только пока открыт handle.
    $installLock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate,
        [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $destination = Join-Path $InstallDir 'resocks5.exe'
    if (Test-Path -LiteralPath $destination) {
        $existing = Get-Item -LiteralPath $destination -Force
        if ($existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Нельзя заменить каталог или ссылку: $destination"
        }
    }
    # Готовим новый файл до переименования работающего бинарника.
    $stagePath = Join-Path $InstallDir ('.resocks5-' + [guid]::NewGuid().ToString('N') + '.exe')
    $stageStream = [IO.File]::Open($stagePath, [IO.FileMode]::CreateNew)
    $staged = $stagePath
    try {
        $sourceStream = [IO.File]::OpenRead($binary)
        try { $sourceStream.CopyTo($stageStream) }
        finally { $sourceStream.Dispose() }
    }
    finally { $stageStream.Dispose() }
    $backup = $null
    if ([IO.File]::Exists($destination)) {
        $backup = Join-Path $InstallDir ('.resocks5-old-' + [guid]::NewGuid().ToString('N') + '.exe')
        [IO.File]::Move($destination, $backup)
    }
    try {
        [IO.File]::Move($staged, $destination)
        $staged = $null
    }
    catch {
        $installFailure = $_
        if ($backup) {
            try { [IO.File]::Move($backup, $destination) }
            catch {
                throw "Установка не выполнена, восстановление имени тоже не удалось. Старый бинарник сохранён: $backup. Ошибка: $($_.Exception.Message)"
            }
        }
        throw $installFailure
    }
    foreach ($name in $licenses) {
        $file = Join-Path $extractedDir $name
        if (Test-Path -LiteralPath $file) {
            $null = New-Item -ItemType Directory -Path $shareDir -Force
            Copy-Item -LiteralPath $file -Destination (Join-Path $shareDir $name) -Force
        }
    }
    Remove-OldBinaries -Directory $InstallDir
    Write-Info "Установлено: $destination"
    if ($AddToPath) {
        if (Add-UserPath $InstallDir) {
            Write-Info "Каталог добавлен в PATH пользователя (для новых окон): $InstallDir"
        }
    }
    else {
        Write-Info "Добавьте каталог в PATH, если его там нет (или -AddToPath): $InstallDir"
    }
    if ($backup -and (Test-Path -LiteralPath $backup)) {
        Write-Info 'Работающий resocks5 остаётся на старой версии: `resocks5 restart` включит новую.'
    }
    Write-Info 'Конфиги не изменены; сервер не запущен.'
    Write-Info 'Запуск в фоне: resocks5 start (состояние: resocks5 status).'
}
finally {
    [Net.ServicePointManager]::SecurityProtocol = $previousTls
    if ($installLock) { $installLock.Dispose() }
    if ($staged -and (Test-Path -LiteralPath $staged)) {
        Remove-Item -LiteralPath $staged -Force
    }
    if ($scratch -and (Test-Path -LiteralPath $scratch)) {
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
}
