function Invoke-IPScan {
    <#
    .SYNOPSIS
        Interactive network/IP address scanner, similar to Advanced IP Scanner.

    .DESCRIPTION
        Scans a subnet or IP range and displays a live, interactive TUI showing
        host status, ping latency, resolved hostname, and open ports.

        All hosts are dispatched to a parallel runspace pool simultaneously.
        The display updates in real-time as results arrive. Navigate into any
        discovered host to inspect its scanned port list.

    .PARAMETER Target
        CIDR notation    : 192.168.1.0/24
        Short range      : 192.168.1.1-254
        Full range       : 192.168.1.1-192.168.1.254
        Single host      : 192.168.1.1

    .PARAMETER Ports
        Array of TCP ports to probe on each host.
        Defaults to the most common 18 service ports.

    .PARAMETER PingTimeoutMs
        ICMP echo timeout in milliseconds. Default 800.

    .PARAMETER PortTimeoutMs
        TCP connect timeout per port in milliseconds. Default 400.

    .PARAMETER MaxThreads
        Maximum parallel runspaces. Default 64 (network-bound, not CPU-bound).

    .EXAMPLE
        Invoke-IPScan -Target 192.168.1.0/24
        Invoke-IPScan -Target 10.0.0.1-50 -Ports 22,80,443,3389
        Invoke-IPScan -Target 172.16.0.1
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Target,

        [int[]]$Ports = @(21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
                          443, 445, 993, 1433, 3306, 3389, 5900, 8080),

        [int]$PingTimeoutMs = 800,
        [int]$PortTimeoutMs = 400,
        [int]$MaxThreads    = 64
    )

    #region - Colours -----------------------------
    $C = @{
        Header   = 'Cyan';      Selected = 'Yellow';  Up       = 'Green'
        Down     = 'DarkGray';  Scanning = 'DarkYellow'; PortOpen = 'Green'
        Help     = 'DarkCyan';  Err      = 'Red';     Info     = 'White'
        Crumb    = 'Magenta';   ColHdr   = 'DarkCyan'
    }
    #endregion

    #region - Static lookup tables -------------------------
    $ServiceNames = @{
        21='FTP'; 22='SSH'; 23='Telnet'; 25='SMTP'; 53='DNS';
        80='HTTP'; 110='POP3'; 135='MS-RPC'; 137='NetBIOS-NS';
        139='NetBIOS-SSN'; 143='IMAP'; 443='HTTPS'; 445='SMB';
        993='IMAPS'; 995='POP3S'; 1433='MSSQL'; 1521='Oracle';
        3306='MySQL'; 3389='RDP'; 5432='PostgreSQL';
        5900='VNC'; 6379='Redis'; 8080='HTTP-Alt'; 8443='HTTPS-Alt';
        27017='MongoDB'
    }
    #endregion

    #region - Helper functions ---------------------------
    function Format-Latency([long]$Ms) {
        if ($Ms -lt 0)  { return "      -  " }
        if ($Ms -eq 0)  { return "  < 1 ms " }
        return ("{0,5} ms " -f $Ms)
    }

    function IP-ToLong([string]$IP) {
        try {
            $b = [System.Net.IPAddress]::Parse($IP).GetAddressBytes()
            return ([long]$b[0] -shl 24) -bor ([long]$b[1] -shl 16) -bor ([long]$b[2] -shl 8) -bor [long]$b[3]
        } catch { return 0L }
    }

    function Get-IPList([string]$Tgt) {
        $list = [System.Collections.Generic.List[string]]::new()

        # CIDR  e.g. 192.168.1.0/24
        if ($Tgt -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})$') {
            $ipBytes = [System.Net.IPAddress]::Parse($Matches[1]).GetAddressBytes()
            [Array]::Reverse($ipBytes)
            $ipInt  = [BitConverter]::ToUInt32($ipBytes, 0)
            $prefix = [int]$Matches[2]
            $mask   = if ($prefix -eq 0) { 0u } else { [uint32](0xFFFFFFFF) -shl (32 - $prefix) }
            $net    = $ipInt -band $mask
            $bcast  = $net -bor (-bnot $mask -band 0xFFFFFFFF)
            $start  = if ($prefix -ge 31) { $net }   else { $net + 1 }
            $end    = if ($prefix -ge 31) { $bcast } else { $bcast - 1 }
            for ([uint32]$n = $start; $n -le $end; $n++) {
                $b = [BitConverter]::GetBytes($n); [Array]::Reverse($b)
                $list.Add([System.Net.IPAddress]::new($b).ToString())
            }
            return $list
        }

        # Short range  e.g. 192.168.1.1-254
        if ($Tgt -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$') {
            $base = $Matches[1]; $s = [int]$Matches[2]; $e = [int]$Matches[3]
            for ($i = $s; $i -le $e; $i++) { $list.Add("$base$i") }
            return $list
        }

        # Full range  e.g. 10.0.0.1-10.0.0.50
        if ($Tgt -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})-(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$') {
            $s = IP-ToLong $Matches[1]; $e = IP-ToLong $Matches[2]
            for ([long]$n = $s; $n -le $e; $n++) {
                $b = [BitConverter]::GetBytes([uint32]$n); [Array]::Reverse($b)
                $list.Add([System.Net.IPAddress]::new($b).ToString())
            }
            return $list
        }

        # Single IP
        if ($Tgt -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
            $list.Add($Tgt); return $list
        }

        return $list   # empty -> caller will error out
    }
    #endregion

    #region - Runspace scan block --------------------------
    # Injected into every runspace; $PSIPScanQueue is the shared ConcurrentQueue.
    $ScanBlock = {
        param([string]$IPAddress, [int[]]$ScanPorts, [int]$PingMs, [int]$PortMs)

        $result = [PSCustomObject]@{
            IP        = $IPAddress
            Status    = 'Down'
            Latency   = -1L
            Hostname  = ''
            OpenPorts = [System.Collections.Generic.List[int]]::new()
            Error     = $false
        }

        # - ICMP Ping -------------------------------
        $ping = $null
        try {
            $ping  = [System.Net.NetworkInformation.Ping]::new()
            $opts  = [System.Net.NetworkInformation.PingOptions]::new()
            $opts.DontFragment = $true
            $buf   = [byte[]]::new(32)
            $reply = $ping.Send($IPAddress, $PingMs, $buf, $opts)
            if ($reply.Status -eq 'Success') {
                $result.Status  = 'Up'
                $result.Latency = $reply.RoundtripTime
            }
        } catch { $result.Error = $true }
        finally  { if ($ping) { try { $ping.Dispose() } catch {} } }

        # - TCP Port Scan -----------------------------
        foreach ($port in $ScanPorts) {
            $tcp = $null
            try {
                $tcp = [System.Net.Sockets.TcpClient]::new()
                $ar  = $tcp.BeginConnect($IPAddress, $port, $null, $null)
                if ($ar.AsyncWaitHandle.WaitOne($PortMs) -and $tcp.Connected) {
                    [void]$result.OpenPorts.Add($port)
                    $result.Status = 'Up'   # host is up even if ICMP was blocked
                }
            } catch {} finally { if ($tcp) { try { $tcp.Close() } catch {} } }
        }

        # - Reverse DNS (only when host is reachable) ---------------
        if ($result.Status -eq 'Up') {
            try {
                $entry = [System.Net.Dns]::GetHostEntry($IPAddress)
                if ($entry.HostName -and $entry.HostName -ne $IPAddress) {
                    $result.Hostname = $entry.HostName
                }
            } catch {}
        }

        $PSIPScanQueue.Enqueue($result)
    }
    #endregion

    #region - Build IP list & pre-populate host table ----------------
    $IPList = Get-IPList $Target
    if ($IPList.Count -eq 0) {
        Write-Error ("Could not parse target: '$Target'. " +
                     "Use CIDR (192.168.1.0/24), range (192.168.1.1-254), or a single IP.")
        return
    }

    Write-Host ("  Preparing to scan " + $IPList.Count + " addresses...") -ForegroundColor $C.Help

    # HostTable: IP string -> host object (shared mutable reference)
    $HostTable = [System.Collections.Generic.Dictionary[string,object]]::new()
    foreach ($ip in $IPList) {
        $HostTable[$ip] = [PSCustomObject]@{
            IP        = $ip
            IPNum     = (IP-ToLong $ip)
            Status    = 'Scanning'
            Latency   = -1L
            Hostname  = ''
            OpenPorts = [System.Collections.Generic.List[int]]::new()
            ScanPorts = $Ports   # kept on object so detail view can list all probed ports
            Error     = $false
        }
    }
    #endregion

    #region - Runspace pool -----------------------------
    $ResultQueue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $iss.Variables.Add(
        [System.Management.Automation.Runspaces.SessionStateVariableEntry]::new(
            'PSIPScanQueue', $ResultQueue, 'PSIPScan shared result queue'))

    $Threads = [math]::Min($MaxThreads, [math]::Max(8, $IPList.Count))
    $RSPool  = [RunspaceFactory]::CreateRunspacePool(1, $Threads, $iss, $Host)
    $RSPool.Open()

    $ActiveJobs = [System.Collections.Generic.List[hashtable]]::new()

    function Start-HostScan([string]$IPAddress) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $RSPool
        [void]$ps.AddScript($ScanBlock)
        [void]$ps.AddParameter('IPAddress', $IPAddress)
        [void]$ps.AddParameter('ScanPorts', $Ports)
        [void]$ps.AddParameter('PingMs',    $PingTimeoutMs)
        [void]$ps.AddParameter('PortMs',    $PortTimeoutMs)
        $h = $ps.BeginInvoke()
        $ActiveJobs.Add(@{ PS = $ps; Handle = $h; IP = $IPAddress })
    }

    foreach ($ip in $IPList) { Start-HostScan $ip }
    #endregion

    #region - Queue drain ------------------------------
    function Update-FromQueue {
        $item = $null
        while ($ResultQueue.TryDequeue([ref]$item)) {
            if ($HostTable.ContainsKey($item.IP)) {
                $h           = $HostTable[$item.IP]
                $h.Status    = $item.Status
                $h.Latency   = $item.Latency
                $h.Hostname  = $item.Hostname
                $h.OpenPorts = $item.OpenPorts
                $h.Error     = $item.Error
            }
            $job = $ActiveJobs | Where-Object { $_.IP -eq $item.IP } | Select-Object -First 1
            if ($job) {
                try { $job.PS.Dispose() } catch {}
                [void]$ActiveJobs.Remove($job)
            }
        }
    }
    #endregion

    #region - Interactive TUI ----------------------------
    $view       = 'list'    # 'list' | 'host'
    $selected   = 0         # cursor row in list view
    $scrollTop  = 0
    $detailHost = $null     # host object being inspected
    $detailSel  = 0         # cursor row in port list
    $spinChars  = '|','/','-','\'
    $spinIdx    = 0
    $exportMsg  = ''
    $exportExp  = [DateTime]::MinValue

    function Get-SortedHosts { return @($HostTable.Values | Sort-Object IPNum) }

    [System.Console]::CursorVisible = $false
    Clear-Host

    try {
        while ($true) {

            Update-FromQueue

            $hosts     = Get-SortedHosts
            $count     = $hosts.Count
            $upCount   = @($hosts | Where-Object { $_.Status -eq 'Up'       }).Count
            $doneCount = @($hosts | Where-Object { $_.Status -ne 'Scanning' }).Count
            $pending   = $ActiveJobs.Count
            $pageSize  = [System.Console]::WindowHeight - 11
            $W         = [System.Console]::WindowWidth
            $divider   = "=" * $W

            # Clamp selection / scroll
            if ($count -eq 0) { $selected = 0 }
            else {
                if ($selected -ge $count)                   { $selected  = $count - 1 }
                if ($selected -lt $scrollTop)               { $scrollTop = $selected }
                if ($selected -ge ($scrollTop + $pageSize)) { $scrollTop = $selected - $pageSize + 1 }
                if ($scrollTop -lt 0)                       { $scrollTop = 0 }
            }

            [System.Console]::SetCursorPosition(0, 0)

            # - Header ----------------------------
            Write-Host $divider -ForegroundColor $C.Header
            if ($pending -gt 0) {
                $spin = "  [" + $spinChars[$spinIdx % 4] + "  $pending scanning...]"
                $spinIdx++
            } else {
                $spin = "  [** Scan complete]"
            }
            Write-Host ("  PScan  --  Network Scanner" + $spin) -ForegroundColor $C.Header
            Write-Host ("  Target: $Target    Total: $count    " +
                        "Up: $upCount    Done: $doneCount / $count") -ForegroundColor $C.Info
            Write-Host $divider -ForegroundColor $C.Header

            # - List View -----------------------------
            if ($view -eq 'list') {

                $ipW   = 17
                $stW   = 10
                $latW  = 11
                $portW = 28
                $nameW = [math]::Max(12, $W - $ipW - $stW - $latW - $portW - 4)

                $hdrLine = ("  " +
                    "IP Address".PadRight($ipW) +
                    "Status".PadRight($stW)     +
                    "Latency".PadRight($latW)   +
                    "Hostname".PadRight($nameW) +
                    "Open Ports")
                Write-Host $hdrLine -ForegroundColor $C.ColHdr
                Write-Host ("-" * $W) -ForegroundColor $C.Header

                $visEnd = [math]::Min($scrollTop + $pageSize, $count)
                for ($i = $scrollTop; $i -lt $visEnd; $i++) {
                    $h = $hosts[$i]

                    $statusStr = switch ($h.Status) {
                        'Up'       { "(+) UP     " }
                        'Down'     { "(-) DOWN   " }
                        'Scanning' { "... ...    " }
                        default    { "(??) ????  " }
                    }

                    $latStr = Format-Latency $h.Latency

                    $name = if ($h.Hostname) { $h.Hostname } else { "-" }
                    if ($name.Length -gt ($nameW - 1)) { $name = $name.Substring(0, $nameW - 2) + "~" }

                    $portsStr = if ($h.OpenPorts.Count -gt 0) {
                        $h.OpenPorts -join ','
                    } elseif ($h.Status -eq 'Scanning') { "..." } else { "-" }
                    if ($portsStr.Length -gt $portW) { $portsStr = $portsStr.Substring(0, $portW - 1) + "~" }

                    $line = ("  " + $h.IP.PadRight($ipW) +
                             $statusStr.PadRight($stW)   +
                             $latStr.PadRight($latW)     +
                             $name.PadRight($nameW)      +
                             $portsStr)
                    if ($line.Length -gt $W) { $line = $line.Substring(0, $W) }

                    if ($i -eq $selected) {
                        Write-Host $line -ForegroundColor $C.Selected -BackgroundColor DarkGray
                    } else {
                        $col = switch ($h.Status) {
                            'Up'       { $C.Up       }
                            'Down'     { $C.Down     }
                            'Scanning' { $C.Scanning }
                            default    { $C.Info     }
                        }
                        Write-Host $line -ForegroundColor $col
                    }
                }

                # Blank padding to prevent leftover text on resize
                for ($p = ($visEnd - $scrollTop); $p -lt $pageSize; $p++) {
                    Write-Host ("".PadRight($W))
                }

                Write-Host $divider -ForegroundColor $C.Header

                # Export confirmation ribbon (auto-clears after 4 s)
                if ($exportMsg -and [DateTime]::UtcNow -lt $exportExp) {
                    Write-Host ("  " + $exportMsg) -ForegroundColor $C.Up
                } else {
                    Write-Host ("  [Up/Dn] Navigate  [Enter/Right] Details  [r] Rescan  [e] Export CSV  [q] Quit") `
                        -ForegroundColor $C.Help
                }
            }

            # - Host Detail View -----------------------
            elseif ($view -eq 'host' -and $null -ne $detailHost) {

                $h     = $detailHost   # live reference - auto-updates as scan finishes
                $stCol = if ($h.Status -eq 'Up') { $C.Up } else { $C.Down }

                Write-Host ("  IP Address : " + $h.IP) -ForegroundColor $C.Info
                $hnDisplay = if ($h.Hostname) { $h.Hostname } else { "(none)" }
                Write-Host ("  Hostname   : " + $hnDisplay) -ForegroundColor $C.Info
                $stLabel = if ($h.Status -eq 'Scanning') { "Scanning..." } else { $h.Status.ToUpper() }
                Write-Host ("  Status     : $stLabel   Latency: " + (Format-Latency $h.Latency).Trim()) `
                    -ForegroundColor $stCol
                Write-Host ("-" * $W) -ForegroundColor $C.Header

                $portPageSize = [System.Console]::WindowHeight - 16
                $portList     = @($h.ScanPorts | Sort-Object)
                $pCount       = $portList.Count

                if ($detailSel -ge $pCount -and $pCount -gt 0) { $detailSel = $pCount - 1 }
                $pScrollTop = [math]::Max(0, $detailSel - $portPageSize + 1)
                $pVisEnd    = [math]::Min($pScrollTop + $portPageSize, $pCount)

                $phdr = "  " + "Port".PadRight(8) + "Service".PadRight(18) + "Status"
                Write-Host $phdr -ForegroundColor $C.ColHdr
                Write-Host ("-" * $W) -ForegroundColor $C.Header

                for ($i = $pScrollTop; $i -lt $pVisEnd; $i++) {
                    $port = $portList[$i]
                    $svc  = if ($ServiceNames.ContainsKey($port)) { $ServiceNames[$port] } else { "Unknown" }
                    $open = $h.OpenPorts -contains $port
                    $st   = if ($open) { "[OPEN]  " } else { "closed  " }
                    $line = "  " + ([string]$port).PadRight(8) + $svc.PadRight(18) + $st
                    $col  = if ($open) { $C.PortOpen } else { $C.Down }

                    if ($i -eq $detailSel) {
                        Write-Host $line -ForegroundColor $C.Selected -BackgroundColor DarkGray
                    } else {
                        Write-Host $line -ForegroundColor $col
                    }
                }

                for ($p = ($pVisEnd - $pScrollTop); $p -lt ($portPageSize + 2); $p++) {
                    Write-Host ("".PadRight($W))
                }

                Write-Host $divider -ForegroundColor $C.Header
                Write-Host ("  [Up/Dn] Navigate  [Bksp/Left] Back to List  [r] Rescan This Host  [q] Quit") `
                    -ForegroundColor $C.Help
            }

            # - Key polling (same 200ms pattern as PSdu) -----------
            $deadline = [DateTime]::UtcNow.AddMilliseconds(200)
            while (-not [System.Console]::KeyAvailable) {
                if ([DateTime]::UtcNow -ge $deadline) { break }
                if ($ResultQueue.Count -gt 0)          { break }
                [System.Threading.Thread]::Sleep(30)
            }
            if (-not [System.Console]::KeyAvailable) { continue }

            $key = [System.Console]::ReadKey($true)

            # - List View Keys ------------------------
            if ($view -eq 'list') {
                switch ($key.Key) {

                    'UpArrow'   { if ($selected -gt 0)            { $selected-- } }
                    'DownArrow' { if ($selected -lt ($count - 1)) { $selected++ } }
                    'PageUp'    { $selected = [math]::Max(0, $selected - $pageSize) }
                    'PageDown'  { $selected = [math]::Min([math]::Max(0,$count-1), $selected + $pageSize) }
                    'Home'      { $selected = 0 }
                    'End'       { $selected = [math]::Max(0, $count - 1) }

                    { $_ -in 'Enter','RightArrow' } {
                        if ($count -gt 0) {
                            $detailHost = $hosts[$selected]
                            $detailSel  = 0
                            $view       = 'host'
                        }
                    }

                    'R' {
                        if ($count -gt 0) {
                            $t = $hosts[$selected]
                            if ($t.Status -ne 'Scanning') {
                                $t.Status    = 'Scanning'
                                $t.OpenPorts = [System.Collections.Generic.List[int]]::new()
                                $t.Latency   = -1L
                                $t.Hostname  = ''
                                $t.Error     = $false
                                Start-HostScan $t.IP
                            }
                        }
                    }

                    'E' {
                        $ts      = Get-Date -Format 'yyyyMMdd-HHmmss'
                        $csvPath = Join-Path ([Environment]::GetFolderPath('Desktop')) "PScan-$ts.csv"
                        try {
                            $hosts | Select-Object IP, Status, Latency, Hostname,
                                @{ N='OpenPorts'; E={ $_.OpenPorts -join ',' } } |
                                Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
                            $exportMsg = "Exported -> $csvPath"
                        } catch {
                            $exportMsg = "Export failed: $_"
                        }
                        $exportExp = [DateTime]::UtcNow.AddSeconds(4)
                    }

                    'Q' {
                        [System.Console]::CursorVisible = $true
                        Clear-Host
                        Write-Host "  PScan complete.  Up: $upCount / $count hosts." -ForegroundColor $C.Help
                        return
                    }
                }
            }

            # - Host Detail View Keys -----------------------
            elseif ($view -eq 'host') {
                $pCount = $detailHost.ScanPorts.Count
                switch ($key.Key) {

                    'UpArrow'   { if ($detailSel -gt 0)              { $detailSel-- } }
                    'DownArrow' { if ($detailSel -lt ($pCount - 1))  { $detailSel++ } }

                    { $_ -in 'Backspace','LeftArrow' } {
                        $view       = 'list'
                        $detailHost = $null
                    }

                    'R' {
                        $t = $detailHost
                        if ($t.Status -ne 'Scanning') {
                            $t.Status    = 'Scanning'
                            $t.OpenPorts = [System.Collections.Generic.List[int]]::new()
                            $t.Latency   = -1L
                            $t.Hostname  = ''
                            $t.Error     = $false
                            Start-HostScan $t.IP
                        }
                    }

                    'Q' {
                        [System.Console]::CursorVisible = $true
                        Clear-Host
                        Write-Host "  PScan complete.  Up: $upCount / $count hosts." -ForegroundColor $C.Help
                        return
                    }
                }
            }
        }

    } finally {
        foreach ($job in $ActiveJobs) {
            try { $job.PS.Stop()    } catch {}
            try { $job.PS.Dispose() } catch {}
        }
        $RSPool.Close()
        $RSPool.Dispose()
        [System.Console]::CursorVisible = $true
    }
    #endregion
}