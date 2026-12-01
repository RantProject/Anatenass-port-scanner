<#
.SYNOPSIS
    Pemindai port TCP paralel untuk localhost (Windows PowerShell 5.1+).

.DESCRIPTION
    Memindai port TCP pada 127.0.0.1 (default) atau host lain yang kamu
    berwenang memindainya. Koneksi dijalankan paralel lewat runspace pool,
    jadi rentang port besar tetap cepat. Tanpa modul eksternal.

    Status:
      open     - koneksi TCP berhasil (ada layanan mendengarkan)
      closed   - host menjawab dengan RST (port tertutup)
      filtered - tidak ada jawaban sampai timeout (firewall drop / lambat)

.PARAMETER Target
    Host/IP tujuan. Default 127.0.0.1. Non-loopback butuh -AllowRemote.

.PARAMETER Ports
    Spesifikasi port: '22,80,443', '1-1024', atau campuran '22,8000-8100'.
    Default '1-1024'.

.PARAMETER TimeoutMs
    Timeout koneksi per port (ms). Default 400.

.PARAMETER Throttle
    Jumlah koneksi paralel. Default 64.

.PARAMETER ShowClosed
    Tampilkan juga port tertutup/tersaring.

.PARAMETER AllowRemote
    Izinkan target non-loopback.

.EXAMPLE
    .\Scan-Localhost.ps1

.EXAMPLE
    .\Scan-Localhost.ps1 -Ports 1-10000 -Throttle 128 -TimeoutMs 500

.EXAMPLE
    .\Scan-Localhost.ps1 -Ports '22,80,443,3306' -ShowClosed

.EXAMPLE
    .\Scan-Localhost.ps1 | Export-Csv open-ports.csv -NoTypeInformation
#>
[CmdletBinding()]
param(
    [string]$Target = '127.0.0.1',
    [string]$Ports = '1-1024',
    [int]$TimeoutMs = 1000,
    [int]$Throttle = 64,
    [switch]$ShowClosed,
    [switch]$AllowRemote
)

$ErrorActionPreference = 'Stop'

$WellKnown = @{
    21 = 'ftp'; 22 = 'ssh'; 23 = 'telnet'; 25 = 'smtp'; 53 = 'dns'
    80 = 'http'; 110 = 'pop3'; 135 = 'msrpc'; 139 = 'netbios'; 143 = 'imap'
    443 = 'https'; 445 = 'microsoft-ds'; 1433 = 'mssql'; 1521 = 'oracle'
    3306 = 'mysql'; 3389 = 'rdp'; 5432 = 'postgres'; 5900 = 'vnc'
    6379 = 'redis'; 8000 = 'http-alt'; 8080 = 'http-proxy'; 8443 = 'https-alt'
    9200 = 'elasticsearch'; 11211 = 'memcached'; 27017 = 'mongodb'
}

# Kode yang berjalan di dalam runspace: harus mandiri (tanpa variabel luar).
$Scanner = {
    param([string]$Address, [int]$Port, [int]$TimeoutMs)

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $client = New-Object System.Net.Sockets.TcpClient
    $state = 'filtered'
    try {
        $task = $client.ConnectAsync($Address, $Port)
        if ($task.Wait($TimeoutMs)) {
            if ($client.Connected) { $state = 'open' } else { $state = 'closed' }
        }
    }
    catch {
        # ConnectAsync gagal dengan RST -> port tertutup.
        $state = 'closed'
    }
    finally {
        try { $client.Close() } catch { }
    }
    $watch.Stop()

    [pscustomobject]@{
        Port      = $Port
        State     = $state
        LatencyMs = [Math]::Round($watch.Elapsed.TotalMilliseconds, 1)
    }
}

function Resolve-PortSpec {
    param([string]$Spec)

    $list = New-Object System.Collections.Generic.List[int]
    foreach ($chunk in ($Spec -replace '\s', '').Split(',')) {
        if ([string]::IsNullOrEmpty($chunk)) { continue }
        if ($chunk -match '^(\d+)-(\d+)$') {
            $start = [int]$Matches[1]
            $end   = [int]$Matches[2]
            if ($start -gt $end) { $tmp = $start; $start = $end; $end = $tmp }
            for ($p = $start; $p -le $end; $p++) { $list.Add($p) }
        }
        elseif ($chunk -match '^\d+$') {
            $list.Add([int]$chunk)
        }
        else {
            throw "Spesifikasi port tidak valid: '$chunk'"
        }
    }

    $bad = @($list | Where-Object { $_ -lt 1 -or $_ -gt 65535 })
    if ($bad.Count -gt 0) {
        throw "Port di luar 1-65535: $(($bad | Select-Object -First 5) -join ', ')"
    }
    if ($list.Count -eq 0) { throw 'Daftar port kosong.' }

    return @($list | Sort-Object -Unique)
}

# --- validasi -------------------------------------------------------------
if ($TimeoutMs -lt 1) { throw '-TimeoutMs harus >= 1.' }
if ($Throttle -lt 1) { throw '-Throttle harus >= 1.' }

$portList = Resolve-PortSpec -Spec $Ports

$addresses = @([System.Net.Dns]::GetHostAddresses($Target) |
    Where-Object { $_.AddressFamily -eq 'InterNetwork' })
if ($addresses.Count -eq 0) { throw "Gagal resolve '$Target' ke alamat IPv4." }
$ip = $addresses[0].ToString()

if (-not [System.Net.IPAddress]::IsLoopback($addresses[0]) -and -not $AllowRemote) {
    throw "Menolak memindai $Target ($ip): bukan loopback. Gunakan -AllowRemote hanya untuk host yang kamu berwenang memindainya."
}

# --- scan paralel ---------------------------------------------------------
$total = $portList.Count
Write-Host ("Memindai {0} ({1}) - {2} port TCP, timeout {3}ms, {4} paralel ..." -f `
    $Target, $ip, $total, $TimeoutMs, $Throttle) -ForegroundColor Cyan
Write-Host ''

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

$pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Min($Throttle, $total))
$pool.Open()

$jobs = New-Object System.Collections.Generic.List[object]
try {
    foreach ($port in $portList) {
        $shell = [powershell]::Create()
        $shell.RunspacePool = $pool
        [void]$shell.AddScript($Scanner)
        [void]$shell.AddArgument($ip)
        [void]$shell.AddArgument($port)
        [void]$shell.AddArgument($TimeoutMs)
        $jobs.Add([pscustomobject]@{
            Port   = $port
            Shell  = $shell
            Handle = $shell.BeginInvoke()
        })
    }

    $results = New-Object System.Collections.Generic.List[object]
    foreach ($job in $jobs) {
        $output = $job.Shell.EndInvoke($job.Handle)
        foreach ($err in $job.Shell.Streams.Error) {
            Write-Verbose ("Port {0}: {1}" -f $job.Port, $err)
        }
        $job.Shell.Dispose()

        $row = @($output) | Select-Object -First 1
        if (-not $row) {
            $row = [pscustomobject]@{ Port = $job.Port; State = 'filtered'; LatencyMs = 0 }
        }
        $service = ''
        if ($WellKnown.ContainsKey($job.Port)) { $service = $WellKnown[$job.Port] }
        $results.Add([pscustomobject]@{
            Port      = $job.Port
            State     = $row.State
            Service   = $service
            LatencyMs = $row.LatencyMs
        })
    }
}
finally {
    $pool.Close()
    $pool.Dispose()
}

$stopwatch.Stop()

# --- tampilan -------------------------------------------------------------
$open     = @($results | Where-Object State -eq 'open')
$closed   = @($results | Where-Object State -eq 'closed')
$filtered = @($results | Where-Object State -eq 'filtered')

# Catatan: @($list) langsung pada List[object] memicu bug PS 5.1
# "Argument types do not match", jadi pakai ToArray().
if ($ShowClosed) {
    $visible = @($results.ToArray())
}
else {
    $visible = @($open)
}

if ($visible.Count -eq 0) {
    Write-Host 'Tidak ada port terbuka.' -ForegroundColor DarkGray
}

Write-Host ''
Write-Host ("Host      : {0} ({1})" -f $Target, $ip)
Write-Host ("Dipindai  : {0} port dalam {1:N2}s" -f $total, $stopwatch.Elapsed.TotalSeconds)
Write-Host ("Terbuka   : {0}" -f $open.Count) -ForegroundColor Green
Write-Host ("Tertutup  : {0}" -f $closed.Count)
Write-Host ("Tersaring : {0}" -f $filtered.Count) -ForegroundColor Yellow

if ($filtered.Count -eq $total -and $total -gt 0) {
    Write-Host 'Catatan   : tidak ada jawaban sama sekali - firewall kemungkinan men-drop paket.' -ForegroundColor DarkYellow
}
elseif ($filtered.Count -gt 0 -and $closed.Count -eq 0) {
    Write-Host 'Catatan   : tidak ada RST. Di Windows port tertutup kadang baru menjawab' -ForegroundColor DarkYellow
    Write-Host '            setelah ~2 detik; coba -TimeoutMs 2500 untuk membedakannya.' -ForegroundColor DarkYellow
}

# Hasil sebagai objek agar bisa di-pipe: Export-Csv / ConvertTo-Json / Where-Object.
$visible | Sort-Object Port |
    Select-Object Port, State, Service, LatencyMs
