function Invoke-IPScan {
    <#
    .SYNOPSIS
        Interactive network/IP address scanner with MAC address and manufacturer lookup.

    .DESCRIPTION
        Scans a subnet or IP range and displays a live, interactive TUI showing
        host status, ping latency, MAC address, manufacturer (OUI lookup),
        resolved hostname, and open ports.

        All hosts are dispatched to a parallel runspace pool simultaneously.
        The display updates in real-time as results arrive. Navigate into any
        discovered host to inspect its full detail including port list.

    .PARAMETER Target
        CIDR notation    : 192.168.1.0/24
        Short range      : 192.168.1.1-254
        Full range       : 192.168.1.1-192.168.1.254
        Single host      : 192.168.1.1

    .PARAMETER Ports
        TCP ports to probe. Defaults to 18 common service ports.

    .PARAMETER PingTimeoutMs
        ICMP echo timeout in milliseconds. Default 800.

    .PARAMETER PortTimeoutMs
        TCP connect timeout per port in milliseconds. Default 400.

    .PARAMETER MaxThreads
        Maximum parallel runspaces. Default 64.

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

    #region -- Colours ----------------------------------------------------------
    $C = @{
        Header   = 'Cyan';      Selected = 'Yellow';  Up       = 'Green'
        Down     = 'DarkGray';  Scanning = 'DarkYellow'; PortOpen = 'Green'
        Help     = 'DarkCyan';  Err      = 'Red';     Info     = 'White'
        ColHdr   = 'DarkCyan';  Mac      = 'Magenta'; Vendor   = 'DarkMagenta'
    }
    #endregion

    #region -- OUI vendor table (IEEE first 3 octets -> manufacturer) -----------
    # Covers ~300 common OUIs. Format: 'XX:XX:XX' (uppercase, colon-separated).
    $OuiTable = @{
        # -- Virtualization / Hypervisors --
        '00:0C:29'='VMware';           '00:50:56'='VMware';           '00:05:69'='VMware'
        '08:00:27'='Oracle VirtualBox';'0A:00:27'='Oracle VirtualBox'
        '00:03:FF'='Microsoft Hyper-V';'00:15:5D'='Microsoft Hyper-V'
        '52:54:00'='QEMU/KVM'
        # -- Raspberry Pi Foundation --
        'B8:27:EB'='Raspberry Pi';     'DC:A6:32'='Raspberry Pi';     'E4:5F:01'='Raspberry Pi'
        'D8:3A:DD'='Raspberry Pi';     '2C:CF:67'='Raspberry Pi';     '28:CD:C1'='Raspberry Pi'
        # -- Apple --
        '00:03:93'='Apple';'00:05:02'='Apple';'00:0A:27'='Apple';'00:0A:95'='Apple'
        '00:11:24'='Apple';'00:14:51'='Apple';'00:16:CB'='Apple';'00:17:F2'='Apple'
        '00:19:E3'='Apple';'00:1B:63'='Apple';'00:1C:B3'='Apple';'00:1D:4F'='Apple'
        '00:1E:52'='Apple';'00:1E:C2'='Apple';'00:1F:5B'='Apple';'00:1F:F3'='Apple'
        '00:21:E9'='Apple';'00:22:41'='Apple';'00:23:12'='Apple';'00:25:00'='Apple'
        '00:25:4B'='Apple';'00:25:BC'='Apple';'00:26:08'='Apple';'00:26:4A'='Apple'
        '00:26:BB'='Apple';'04:52:F3'='Apple';'04:D3:CF'='Apple';'04:F7:E4'='Apple'
        '08:00:07'='Apple';'0C:74:C2'='Apple';'0C:BC:9F'='Apple';'0C:D7:46'='Apple'
        '18:20:32'='Apple';'18:65:90'='Apple';'1C:36:BB'='Apple';'20:78:F0'='Apple'
        '24:A0:74'='Apple';'28:6A:B8'='Apple';'34:08:BC'='Apple';'38:0F:4A'='Apple'
        '3C:07:54'='Apple';'3C:D0:F8'='Apple';'40:6C:8F'='Apple';'44:2A:60'='Apple'
        '48:43:7C'='Apple';'4C:32:75'='Apple';'54:26:96'='Apple';'54:AE:27'='Apple'
        '58:1F:AA'='Apple';'5C:97:F3'='Apple';'5C:E9:1E'='Apple';'5C:F9:38'='Apple'
        '60:33:4B'='Apple';'60:69:44'='Apple';'60:C5:47'='Apple';'60:F4:45'='Apple'
        '64:76:BA'='Apple';'68:64:4B'='Apple';'68:96:A0'='Apple';'6C:40:08'='Apple'
        '6C:70:9F'='Apple';'6C:96:CF'='Apple';'70:56:81'='Apple';'74:1B:B2'='Apple'
        '74:E2:F5'='Apple';'78:31:C1'='Apple';'78:4F:43'='Apple';'78:6C:1C'='Apple'
        '7C:04:D0'='Apple';'7C:6D:62'='Apple';'7C:D1:C3'='Apple';'80:49:71'='Apple'
        '84:29:99'='Apple';'84:78:8B'='Apple';'84:85:06'='Apple';'88:63:DF'='Apple'
        '88:E8:7F'='Apple';'8C:00:6D'='Apple';'8C:7C:92'='Apple';'8C:FA:BA'='Apple'
        '90:3C:92'='Apple';'90:72:40'='Apple';'98:01:A7'='Apple';'9C:04:EB'='Apple'
        'A0:99:9B'='Apple';'A4:5E:60'='Apple';'A4:B1:97'='Apple';'A4:C3:61'='Apple'
        'A4:F1:E8'='Apple';'A8:51:AB'='Apple';'A8:88:08'='Apple';'AC:29:3A'='Apple'
        'AC:3C:0B'='Apple';'AC:87:A3'='Apple';'AC:BC:32'='Apple';'B0:34:95'='Apple'
        'B0:9F:BA'='Apple';'B0:CA:68'='Apple';'B4:8B:19'='Apple';'B4:F0:AB'='Apple'
        'B8:09:8A'='Apple';'B8:17:C2'='Apple';'BC:3B:AF'='Apple';'BC:4C:C4'='Apple'
        'C0:63:94'='Apple';'C0:84:7A'='Apple';'C0:CE:CD'='Apple';'C4:2C:03'='Apple'
        'C8:1E:E7'='Apple';'C8:2A:14'='Apple';'C8:33:4B'='Apple';'C8:85:50'='Apple'
        'CC:08:8D'='Apple';'CC:44:63'='Apple';'D0:03:4B'='Apple';'D0:23:DB'='Apple'
        'D0:A6:37'='Apple';'D4:61:9D'='Apple';'D4:9A:20'='Apple';'D8:00:4D'='Apple'
        'D8:1D:72'='Apple';'D8:30:62'='Apple';'DC:2B:2A'='Apple';'DC:37:14'='Apple'
        'DC:9B:9C'='Apple';'E0:AC:CB'='Apple';'E0:B5:5F'='Apple';'E4:25:E7'='Apple'
        'E8:04:0B'='Apple';'E8:80:2E'='Apple';'EC:35:86'='Apple';'F0:18:98'='Apple'
        'F0:5C:D8'='Apple';'F0:D1:A9'='Apple';'F4:0F:24'='Apple';'F4:37:B7'='Apple'
        'F8:1E:DF'='Apple';'F8:2D:7C'='Apple';'FC:25:3F'='Apple'
        # -- Cisco --
        '00:00:0C'='Cisco';'00:01:42'='Cisco';'00:01:64'='Cisco';'00:01:96'='Cisco'
        '00:02:16'='Cisco';'00:03:6B'='Cisco';'00:03:FD'='Cisco';'00:04:6D'='Cisco'
        '00:05:9A'='Cisco';'00:07:EB'='Cisco';'00:08:E3'='Cisco';'00:09:43'='Cisco'
        '00:0A:41'='Cisco';'00:0A:B7'='Cisco';'00:0B:45'='Cisco';'00:0B:5F'='Cisco'
        '00:0C:CE'='Cisco';'00:0D:28'='Cisco';'00:0D:ED'='Cisco';'00:0E:38'='Cisco'
        '00:0E:83'='Cisco';'00:0E:D7'='Cisco';'00:0F:23'='Cisco';'00:0F:8F'='Cisco'
        '00:0F:F7'='Cisco';'00:10:07'='Cisco';'00:10:11'='Cisco';'00:10:14'='Cisco'
        '00:10:79'='Cisco';'00:10:7B'='Cisco';'00:11:20'='Cisco';'00:11:92'='Cisco'
        '00:11:BB'='Cisco';'00:12:00'='Cisco';'00:12:7F'='Cisco';'00:12:D9'='Cisco'
        '00:13:1A'='Cisco';'00:13:5F'='Cisco';'00:13:7F'='Cisco';'00:13:C3'='Cisco'
        '00:14:1B'='Cisco';'00:14:69'='Cisco';'00:14:A8'='Cisco';'00:14:F1'='Cisco'
        '00:15:2B'='Cisco';'00:15:62'='Cisco';'00:15:C6'='Cisco';'00:15:F9'='Cisco'
        '00:16:46'='Cisco';'00:16:9C'='Cisco';'00:17:0E'='Cisco';'00:17:3B'='Cisco'
        '00:17:94'='Cisco';'00:18:18'='Cisco';'00:18:68'='Cisco';'00:18:74'='Cisco'
        '00:18:B9'='Cisco';'00:19:06'='Cisco';'00:19:2F'='Cisco';'00:19:55'='Cisco'
        '00:19:A9'='Cisco';'00:1A:2F'='Cisco';'00:1A:6C'='Cisco';'00:1A:A1'='Cisco'
        '00:1A:E2'='Cisco';'00:1B:0C'='Cisco';'00:1B:2A'='Cisco';'00:1B:53'='Cisco'
        '00:1B:8F'='Cisco';'00:1B:D4'='Cisco';'00:1C:10'='Cisco';'00:1C:57'='Cisco'
        '00:1C:F6'='Cisco';'00:1D:45'='Cisco';'00:1D:70'='Cisco';'00:1D:A1'='Cisco'
        '00:1E:13'='Cisco';'00:1E:49'='Cisco';'00:1E:7A'='Cisco';'00:1E:BD'='Cisco'
        '00:1F:26'='Cisco';'00:1F:6C'='Cisco';'00:1F:9E'='Cisco';'00:1F:CA'='Cisco'
        '00:21:1B'='Cisco';'00:21:55'='Cisco';'00:21:A0'='Cisco';'00:21:BE'='Cisco'
        '00:22:0C'='Cisco';'00:22:55'='Cisco';'00:22:90'='Cisco';'00:22:BD'='Cisco'
        '00:23:04'='Cisco';'00:23:33'='Cisco';'00:23:5E'='Cisco';'00:23:AB'='Cisco'
        '00:23:BE'='Cisco';'00:23:EA'='Cisco';'00:24:13'='Cisco';'00:24:97'='Cisco'
        '00:24:C4'='Cisco';'00:24:F7'='Cisco';'00:25:45'='Cisco';'00:25:84'='Cisco'
        '00:25:B4'='Cisco';'00:26:0A'='Cisco';'00:26:CB'='Cisco';'04:6C:9D'='Cisco'
        '0C:27:24'='Cisco';'0C:68:03'='Cisco';'10:05:CA'='Cisco';'10:BD:18'='Cisco'
        '14:1A:74'='Cisco';'18:33:9D'='Cisco';'18:8B:9D'='Cisco';'1C:E6:C7'='Cisco'
        '20:37:06'='Cisco';'20:BB:C0'='Cisco';'24:B6:57'='Cisco';'28:6F:7F'='Cisco'
        '2C:36:F8'='Cisco';'2C:AB:25'='Cisco';'30:37:A6'='Cisco';'38:ED:18'='Cisco'
        '3C:08:F6'='Cisco';'40:F4:EC'='Cisco';'44:2B:03'='Cisco';'44:61:32'='Cisco'
        '48:0F:CF'='Cisco';'4C:4E:35'='Cisco';'50:06:04'='Cisco';'58:AC:78'='Cisco'
        '58:BC:27'='Cisco';'5C:FC:66'='Cisco';'60:2A:D0'='Cisco';'64:A0:E7'='Cisco'
        '6C:20:56'='Cisco';'6C:41:6A'='Cisco';'70:10:6F'='Cisco';'74:26:AC'='Cisco'
        '74:86:7A'='Cisco';'78:DA:6E'='Cisco';'7C:69:F6'='Cisco';'84:3D:C6'='Cisco'
        '84:B8:02'='Cisco';'88:5A:92'='Cisco';'8C:60:4F'='Cisco';'90:8D:78'='Cisco'
        '94:0C:6D'='Cisco';'98:5D:82'='Cisco';'A0:36:FA'='Cisco';'A0:93:51'='Cisco'
        'A4:93:4C'='Cisco';'A8:9D:21'='Cisco';'AC:16:2D'='Cisco';'B0:AA:77'='Cisco'
        'B4:14:89'='Cisco';'B8:38:61'='Cisco';'BC:16:F5'='Cisco';'BC:F1:F2'='Cisco'
        'C0:62:6B'='Cisco';'C4:7D:4F'='Cisco';'C8:9C:1D'='Cisco';'CC:98:91'='Cisco'
        'D0:57:4C'='Cisco';'D0:C7:89'='Cisco';'D4:8C:B5'='Cisco';'D8:67:D9'='Cisco'
        'DC:7B:94'='Cisco';'E0:D1:73'='Cisco';'E4:C7:22'='Cisco';'E8:65:D4'='Cisco'
        'EC:30:91'='Cisco';'F0:29:29'='Cisco';'F4:CF:E2'='Cisco';'FC:FB:FB'='Cisco'
        # -- Intel NICs --
        '00:02:B3'='Intel';'00:03:47'='Intel';'00:04:23'='Intel';'00:07:E9'='Intel'
        '00:0C:F1'='Intel';'00:0E:0C'='Intel';'00:11:11'='Intel';'00:12:F0'='Intel'
        '00:13:02'='Intel';'00:13:20'='Intel';'00:13:CE'='Intel';'00:15:00'='Intel'
        '00:15:17'='Intel';'00:16:76'='Intel';'00:16:EA'='Intel';'00:18:DE'='Intel'
        '00:19:D1'='Intel';'00:1B:21'='Intel';'00:1C:BF'='Intel';'00:1D:E0'='Intel'
        '00:1E:64'='Intel';'00:1F:3B'='Intel';'00:21:5C'='Intel';'00:21:6A'='Intel'
        '00:22:FA'='Intel';'00:23:14'='Intel';'00:24:D7'='Intel';'00:27:10'='Intel'
        '14:AB:C5'='Intel';'18:03:73'='Intel';'18:5E:0F'='Intel';'1C:69:7A'='Intel'
        '20:16:D8'='Intel';'24:77:03'='Intel';'28:B2:BD'='Intel';'2C:41:38'='Intel'
        '2C:60:0C'='Intel';'34:02:86'='Intel';'38:2C:4A'='Intel';'3C:A9:F4'='Intel'
        '40:25:C2'='Intel';'44:85:00'='Intel';'48:45:20'='Intel';'4C:79:6E'='Intel'
        '50:7B:9D'='Intel';'5C:51:4F'='Intel';'60:57:18'='Intel';'60:67:20'='Intel'
        '68:05:CA'='Intel';'6C:88:14'='Intel';'70:77:81'='Intel';'78:92:9C'='Intel'
        '7C:7A:91'='Intel';'80:19:34'='Intel';'84:3A:4B'='Intel';'84:8F:69'='Intel'
        '88:53:2E'='Intel';'8C:8D:28'='Intel';'8C:EC:4B'='Intel';'90:61:AE'='Intel'
        '94:65:9C'='Intel';'98:4F:EE'='Intel';'A0:A8:CD'='Intel';'A4:34:D9'='Intel'
        'A4:C3:F0'='Intel';'A8:7E:EA'='Intel';'AC:7B:A1'='Intel';'B4:96:91'='Intel'
        'BC:77:37'='Intel';'C4:D9:87'='Intel';'C8:D9:D2'='Intel';'D0:37:45'='Intel'
        'D4:3D:7E'='Intel';'DC:53:60'='Intel';'E4:70:B8'='Intel';'E8:2A:44'='Intel'
        'EC:A8:6B'='Intel';'F0:DE:F1'='Intel';'F4:06:69'='Intel';'FC:F8:AE'='Intel'
        # -- Dell --
        '00:06:5B'='Dell';'00:08:74'='Dell';'00:0B:DB'='Dell';'00:0D:56'='Dell'
        '00:0F:1F'='Dell';'00:11:43'='Dell';'00:12:3F'='Dell';'00:13:72'='Dell'
        '00:14:22'='Dell';'00:15:C5'='Dell';'00:16:F0'='Dell';'00:18:8B'='Dell'
        '00:19:B9'='Dell';'00:1A:A0'='Dell';'00:1C:23'='Dell';'00:1D:09'='Dell'
        '00:1E:4F'='Dell';'00:21:70'='Dell';'00:22:19'='Dell';'00:23:AE'='Dell'
        '00:24:E8'='Dell';'00:25:64'='Dell';'08:00:69'='Dell';'08:9E:01'='Dell'
        '10:98:36'='Dell';'14:18:77'='Dell';'14:FE:B5'='Dell';'18:A9:9B'='Dell'
        '18:DB:F2'='Dell';'1C:40:24'='Dell';'20:04:0F'='Dell';'24:B6:FD'='Dell'
        '28:F1:0E'='Dell';'2C:76:8A'='Dell';'34:17:EB'='Dell';'34:E6:D7'='Dell'
        '38:EA:A7'='Dell';'3C:2C:30'='Dell';'44:A8:42'='Dell';'48:4D:7E'='Dell'
        '4C:D9:8F'='Dell';'50:9A:4C'='Dell';'54:9F:35'='Dell';'58:8A:5A'='Dell'
        '5C:26:0A'='Dell';'5C:F3:FC'='Dell';'60:A4:4C'='Dell';'64:00:6A'='Dell'
        '74:86:E2'='Dell';'78:45:C4'='Dell';'7C:C3:A1'='Dell';'84:7B:EB'='Dell'
        '8C:04:BA'='Dell';'90:B1:1C'='Dell';'98:90:96'='Dell';'A4:1F:72'='Dell'
        'B0:83:FE'='Dell';'B8:2A:72'='Dell';'BC:30:5B'='Dell';'C4:CB:E1'='Dell'
        'D4:AE:52'='Dell';'D4:BE:D9'='Dell';'D8:9E:F3'='Dell';'E0:DB:55'='Dell'
        'E4:43:4B'='Dell';'EC:F4:BB'='Dell';'F0:1F:AF'='Dell';'F4:8E:38'='Dell'
        'F8:DB:88'='Dell';'FC:15:B4'='Dell'
        # -- HP / Hewlett-Packard --
        '00:01:E6'='HP';'00:02:A5'='HP';'00:04:EA'='HP';'00:08:02'='HP'
        '00:0B:CD'='HP';'00:0F:20'='HP';'00:10:83'='HP';'00:11:0A'='HP'
        '00:12:79'='HP';'00:13:21'='HP';'00:14:38'='HP';'00:15:60'='HP'
        '00:16:35'='HP';'00:17:08'='HP';'00:18:71'='HP';'00:19:BB'='HP'
        '00:1A:4B'='HP';'00:1B:78'='HP';'00:1C:C4'='HP';'00:1D:00'='HP'
        '00:1E:0B'='HP';'00:1F:29'='HP';'00:21:5A'='HP';'00:22:64'='HP'
        '00:23:7D'='HP';'00:24:81'='HP';'00:25:B3'='HP';'00:26:55'='HP'
        '10:60:4B'='HP';'14:02:EC'='HP';'14:58:D0'='HP';'1C:C1:DE'='HP'
        '20:89:84'='HP';'28:80:23'='HP';'2C:23:3A'='HP';'30:8D:99'='HP'
        '3C:4A:92'='HP';'3C:D9:2B'='HP';'40:A8:F0'='HP';'50:65:F3'='HP'
        '5C:B9:01'='HP';'60:EB:69'='HP';'64:51:06'='HP';'78:48:59'='HP'
        '80:CE:62'='HP';'84:34:97'='HP';'9C:8E:99'='HP';'A0:1D:48'='HP'
        'A0:48:1C'='HP';'A0:B3:CC'='HP';'A8:BD:27'='HP';'B4:B5:2F'='HP'
        'BC:EA:FA'='HP';'C0:91:34'='HP';'C4:34:6B'='HP';'C8:CB:B8'='HP'
        'D4:85:64'='HP';'D8:D3:85'='HP';'DC:4A:9E'='HP';'E4:11:5B'='HP'
        'EC:B1:D7'='HP';'F0:92:1C'='HP';'F4:CE:46'='HP'
        # -- Lenovo --
        '00:04:C1'='Lenovo';'00:09:2D'='Lenovo';'00:21:CC'='Lenovo';'10:02:B5'='Lenovo'
        '10:65:30'='Lenovo';'28:D2:44'='Lenovo';'2C:44:FD'='Lenovo';'34:73:5A'='Lenovo'
        '40:2C:F4'='Lenovo';'44:1C:A8'='Lenovo';'54:EE:75'='Lenovo';'58:00:E3'='Lenovo'
        '68:F7:28'='Lenovo';'78:2B:CB'='Lenovo';'84:7A:88'='Lenovo';'88:70:8C'='Lenovo'
        '90:48:9A'='Lenovo';'A4:4E:31'='Lenovo';'A8:6B:AD'='Lenovo';'AC:FD:CE'='Lenovo'
        'C0:3F:D5'='Lenovo';'C8:DD:C9'='Lenovo';'D4:25:8B'='Lenovo';'DC:FE:07'='Lenovo'
        'E0:6F:38'='Lenovo';'E8:D8:D1'='Lenovo'
        # -- Samsung --
        '00:02:78'='Samsung';'00:12:47'='Samsung';'00:15:99'='Samsung';'00:16:32'='Samsung'
        '00:17:C9'='Samsung';'00:17:D5'='Samsung';'00:18:AF'='Samsung';'00:1A:8A'='Samsung'
        '00:1B:98'='Samsung';'00:1C:43'='Samsung';'00:1D:25'='Samsung';'00:1E:7D'='Samsung'
        '00:1F:CC'='Samsung';'00:21:19'='Samsung';'00:21:D1'='Samsung';'00:23:39'='Samsung'
        '00:23:D6'='Samsung';'00:24:54'='Samsung';'00:24:90'='Samsung';'00:26:37'='Samsung'
        '08:08:C2'='Samsung';'08:D4:2B'='Samsung';'0C:14:20'='Samsung';'10:1D:C0'='Samsung'
        '14:49:E0'='Samsung';'14:89:FD'='Samsung';'14:A3:64'='Samsung';'18:22:7E'='Samsung'
        '1C:62:B8'='Samsung';'20:64:32'='Samsung';'24:4B:03'='Samsung';'28:BA:B5'='Samsung'
        '2C:AE:2B'='Samsung';'30:19:66'='Samsung';'34:14:5F'='Samsung';'34:31:C4'='Samsung'
        '38:AA:3C'='Samsung';'3C:5A:37'='Samsung';'3C:8B:FE'='Samsung';'40:0E:85'='Samsung'
        '44:F4:59'='Samsung';'48:44:F7'='Samsung';'4C:3C:16'='Samsung';'50:01:BB'='Samsung'
        '50:32:75'='Samsung';'54:92:BE'='Samsung';'58:EF:68'='Samsung';'5C:49:79'='Samsung'
        '60:6B:BD'='Samsung';'64:77:91'='Samsung';'68:27:37'='Samsung';'6C:83:36'='Samsung'
        '70:F9:27'='Samsung';'74:45:8A'='Samsung';'7C:0B:C6'='Samsung';'80:57:19'='Samsung'
        '84:25:DB'='Samsung';'88:32:9B'='Samsung';'8C:71:F8'='Samsung';'90:18:7C'='Samsung'
        '90:F1:AA'='Samsung';'94:35:0A'='Samsung';'98:52:B1'='Samsung';'A0:07:98'='Samsung'
        'A0:0B:BA'='Samsung';'A4:84:31'='Samsung';'A8:06:00'='Samsung';'AC:36:13'='Samsung'
        'AC:5F:3E'='Samsung';'B4:07:F9'='Samsung';'B4:3A:28'='Samsung';'BC:20:A4'='Samsung'
        'BC:44:86'='Samsung';'BC:72:B1'='Samsung';'BC:79:AD'='Samsung';'C0:BD:D1'='Samsung'
        'C4:42:02'='Samsung';'C4:73:1E'='Samsung';'C8:38:70'='Samsung';'CC:07:AB'='Samsung'
        'CC:3A:61'='Samsung';'D0:22:BE'='Samsung';'D0:59:E4'='Samsung';'D0:66:7B'='Samsung'
        'D4:88:90'='Samsung';'D4:E8:B2'='Samsung';'D8:57:EF'='Samsung';'D8:90:E8'='Samsung'
        'DC:71:96'='Samsung';'E0:99:71'='Samsung';'E4:40:E2'='Samsung';'E4:92:FB'='Samsung'
        'E8:50:8B'='Samsung';'EC:1F:72'='Samsung';'F0:25:B7'='Samsung';'F0:6B:CA'='Samsung'
        'F4:09:D8'='Samsung';'F8:3F:51'='Samsung';'FC:19:10'='Samsung';'FC:A1:3E'='Samsung'
        # -- Ubiquiti --
        '00:27:22'='Ubiquiti';'04:18:D6'='Ubiquiti';'18:E8:29'='Ubiquiti';'24:A4:3C'='Ubiquiti'
        '44:D9:E7'='Ubiquiti';'50:43:B7'='Ubiquiti';'60:22:32'='Ubiquiti';'68:72:51'='Ubiquiti'
        '70:A7:41'='Ubiquiti';'74:83:C2'='Ubiquiti';'78:8A:20'='Ubiquiti';'80:2A:A8'='Ubiquiti'
        '9C:05:D6'='Ubiquiti';'B4:FB:E4'='Ubiquiti';'DC:9F:DB'='Ubiquiti';'E0:63:DA'='Ubiquiti'
        'F0:9F:C2'='Ubiquiti';'F4:92:BF'='Ubiquiti'
        # -- Netgear --
        '00:09:5B'='Netgear';'00:0F:B5'='Netgear';'00:14:6C'='Netgear';'00:1B:2F'='Netgear'
        '00:1E:2A'='Netgear';'00:22:3F'='Netgear';'00:24:B2'='Netgear';'00:26:F2'='Netgear'
        '10:0D:7F'='Netgear';'10:DA:43'='Netgear';'20:0C:C8'='Netgear';'20:4E:7F'='Netgear'
        '28:C6:8E'='Netgear';'2C:B0:5D'='Netgear';'30:46:9A'='Netgear';'44:94:FC'='Netgear'
        '4C:60:DE'='Netgear';'50:6A:03'='Netgear';'6C:B0:CE'='Netgear';'74:44:01'='Netgear'
        '84:1B:5E'='Netgear';'9C:3D:CF'='Netgear';'A0:21:B7'='Netgear';'C0:3F:0E'='Netgear'
        'C4:3D:C7'='Netgear';'E0:46:9A'='Netgear';'E4:F4:C6'='Netgear'
        # -- TP-Link --
        '00:1D:0F'='TP-Link';'14:CC:20'='TP-Link';'1C:3B:F3'='TP-Link';'1C:61:B4'='TP-Link'
        '2C:D0:5A'='TP-Link';'30:B5:C2'='TP-Link';'34:96:72'='TP-Link';'38:D5:47'='TP-Link'
        '3C:84:6A'='TP-Link';'40:16:9F'='TP-Link';'44:33:4C'='TP-Link';'50:2B:73'='TP-Link'
        '50:C7:BF'='TP-Link';'54:AF:97'='TP-Link';'5C:63:BF'='TP-Link';'60:32:B1'='TP-Link'
        '60:A4:B7'='TP-Link';'70:4F:57'='TP-Link';'74:DA:38'='TP-Link';'78:8C:54'='TP-Link'
        '80:35:C1'='TP-Link';'84:16:F9'='TP-Link';'90:F6:52'='TP-Link';'94:0A:1C'='TP-Link'
        'A0:F3:C1'='TP-Link';'AC:15:18'='TP-Link';'AC:84:C6'='TP-Link';'B0:48:7A'='TP-Link'
        'B0:95:75'='TP-Link';'C0:25:06'='TP-Link';'C4:E9:84'='TP-Link';'D8:0D:17'='TP-Link'
        'DC:FE:18'='TP-Link';'E0:28:6D'='TP-Link';'E8:94:F6'='TP-Link';'EC:08:6B'='TP-Link'
        'F0:F3:26'='TP-Link';'F4:F2:6D'='TP-Link';'F8:1A:67'='TP-Link'
        # -- D-Link --
        '00:05:5D'='D-Link';'00:0D:88'='D-Link';'00:0F:3D'='D-Link';'00:11:95'='D-Link'
        '00:13:46'='D-Link';'00:15:E9'='D-Link';'00:17:9A'='D-Link';'00:19:5B'='D-Link'
        '00:1B:11'='D-Link';'00:1C:F0'='D-Link';'00:1E:58'='D-Link';'00:21:91'='D-Link'
        '00:22:B0'='D-Link';'00:24:01'='D-Link';'00:26:5A'='D-Link';'14:D6:4D'='D-Link'
        '1C:BD:B9'='D-Link';'28:10:7B'='D-Link';'34:08:04'='D-Link';'40:F3:08'='D-Link'
        '50:46:5D'='D-Link';'5C:D9:98'='D-Link';'78:54:2E'='D-Link';'84:C9:B2'='D-Link'
        '90:94:E4'='D-Link';'A0:AB:1B'='D-Link';'BC:F6:85'='D-Link';'C8:BE:19'='D-Link'
        'CC:B2:55'='D-Link'
        # -- ASUS --
        '00:01:24'='Asus';'00:0C:6E'='Asus';'00:11:2F'='Asus';'00:13:D4'='Asus'
        '00:15:F2'='Asus';'00:17:31'='Asus';'00:1A:92'='Asus';'00:1D:60'='Asus'
        '00:1E:8C'='Asus';'00:22:15'='Asus';'00:23:54'='Asus';'00:24:8C'='Asus'
        '00:26:18'='Asus';'04:92:26'='Asus';'08:60:6E'='Asus';'10:BF:48'='Asus'
        '14:DA:E9'='Asus';'18:31:BF'='Asus';'1C:87:2C'='Asus';'20:CF:30'='Asus'
        '2C:56:DC'='Asus';'30:5A:3A'='Asus';'3C:97:0E'='Asus';'40:16:7E'='Asus'
        '40:B0:76'='Asus';'4C:ED:FB'='Asus';'50:EB:71'='Asus';'54:04:A6'='Asus'
        '60:45:CB'='Asus';'74:D0:2B'='Asus';'80:1F:02'='Asus';'84:A9:C4'='Asus'
        '88:D7:F6'='Asus';'90:E6:BA'='Asus';'AC:22:0B'='Asus';'B0:6E:BF'='Asus'
        'BC:AE:C5'='Asus';'C8:60:00'='Asus';'E0:3F:49'='Asus';'F4:6D:04'='Asus'
        'FC:AA:14'='Asus'
        # -- Aruba Networks (HPE) --
        '00:0B:86'='Aruba Networks';'00:1A:1E'='Aruba Networks';'24:DE:C6'='Aruba Networks'
        '40:E3:D6'='Aruba Networks';'70:3A:0E'='Aruba Networks';'84:D4:7E'='Aruba Networks'
        '94:B4:0F'='Aruba Networks';'9C:1C:12'='Aruba Networks';'AC:A3:1E'='Aruba Networks'
        'D8:C7:C8'='Aruba Networks';'F0:5C:19'='Aruba Networks'
        # -- Juniper --
        '00:05:85'='Juniper';'00:10:DB'='Juniper';'00:12:1E'='Juniper';'00:19:E2'='Juniper'
        '00:1F:12'='Juniper';'00:21:59'='Juniper';'00:23:9C'='Juniper';'00:24:DC'='Juniper'
        '00:26:88'='Juniper';'2C:21:72'='Juniper';'28:8A:1C'='Juniper';'3C:61:04'='Juniper'
        '40:B4:F0'='Juniper';'44:F4:77'='Juniper';'54:E0:32'='Juniper';'5C:5E:AB'='Juniper'
        '60:9C:9F'='Juniper';'6C:B2:AE'='Juniper';'94:BF:94'='Juniper'
        'A8:D0:E5'='Juniper';'AC:4B:C8'='Juniper';'B0:C6:9A'='Juniper'
        # -- Mikrotik --
        '00:0C:42'='Mikrotik';'2C:C8:1B'='Mikrotik';'48:8F:5A'='Mikrotik';'4C:5E:0C'='Mikrotik'
        '64:D1:54'='Mikrotik';'6C:3B:6B'='Mikrotik';'74:4D:28'='Mikrotik';'8C:59:03'='Mikrotik'
        'B8:69:F4'='Mikrotik';'C4:AD:34'='Mikrotik';'CC:2D:E0'='Mikrotik';'D4:01:C3'='Mikrotik'
        'D4:CA:6D'='Mikrotik';'E4:8D:8C'='Mikrotik'
        # -- Fortinet --
        '00:09:0F'='Fortinet';'08:5B:0E'='Fortinet';'1C:F6:BB'='Fortinet';'50:3D:E5'='Fortinet'
        '70:4C:A5'='Fortinet';'80:8F:1D'='Fortinet';'90:6C:AC'='Fortinet';'D4:76:EA'='Fortinet'
        # -- Supermicro --
        '00:30:48'='Supermicro';'00:25:90'='Supermicro';'0C:C4:7A'='Supermicro'
        '3C:EC:EF'='Supermicro';'AC:1F:6B'='Supermicro';'B4:2E:99'='Supermicro'
        # -- Synology --
        '00:11:32'='Synology';'00:1B:C5'='Synology'
        # -- QNAP --
        '00:08:9B'='QNAP';'24:5E:BE'='QNAP'
        # -- Amazon --
        '00:FC:8B'='Amazon';'10:AE:60'='Amazon';'18:74:2E'='Amazon';'2C:F0:EE'='Amazon'
        '34:D2:70'='Amazon';'40:B4:CD'='Amazon';'44:65:0D'='Amazon';'50:DC:E7'='Amazon'
        '68:37:E9'='Amazon';'74:75:48'='Amazon';'84:D6:D0'='Amazon';'8C:49:62'='Amazon'
        'A0:02:DC'='Amazon';'A4:08:EA'='Amazon';'B4:7C:9C'='Amazon';'CC:9E:A2'='Amazon'
        'F0:27:65'='Amazon';'FC:A6:67'='Amazon'
        # -- Google --
        '00:1A:11'='Google';'08:9E:08'='Google';'1C:F2:9A'='Google';'20:DF:B9'='Google'
        '3C:5A:B4'='Google';'48:D6:D5'='Google';'54:60:09'='Google';'6C:AD:F8'='Google'
        '94:EB:2C'='Google';'A4:77:33'='Google';'D4:F5:47'='Google';'F4:F5:D8'='Google'
        # -- Realtek --
        '00:E0:4C'='Realtek'
        # -- IBM --
        '00:06:29'='IBM';'00:09:6B'='IBM';'00:0C:76'='IBM';'00:11:25'='IBM'
        '00:14:5E'='IBM';'00:17:EF'='IBM';'00:1A:64'='IBM';'00:21:5E'='IBM'
        # -- Qualcomm Atheros --
        '00:03:7F'='Qualcomm/Atheros';'20:AA:4B'='Qualcomm/Atheros';'28:C6:3F'='Qualcomm/Atheros'
        '4C:BC:98'='Qualcomm/Atheros';'60:02:B4'='Qualcomm/Atheros';'7C:C7:09'='Qualcomm/Atheros'
        'A4:C6:4F'='Qualcomm/Atheros';'E4:CE:8F'='Qualcomm/Atheros'
        # -- Xiaomi --
        '00:9E:C8'='Xiaomi';'04:CF:8C'='Xiaomi';'0C:1D:AF'='Xiaomi';'14:F6:5A'='Xiaomi'
        '18:59:36'='Xiaomi';'28:6C:07'='Xiaomi';'34:CE:00'='Xiaomi';'3C:BD:3E'='Xiaomi'
        '50:64:2B'='Xiaomi';'58:44:98'='Xiaomi';'64:B4:73'='Xiaomi';'68:DF:DD'='Xiaomi'
        '74:51:BA'='Xiaomi';'78:11:DC'='Xiaomi';'7C:1D:D9'='Xiaomi';'8C:BE:BE'='Xiaomi'
        '98:FA:E3'='Xiaomi';'A0:86:C6'='Xiaomi';'AC:F7:F3'='Xiaomi';'F0:B4:29'='Xiaomi'
        'FC:64:BA'='Xiaomi'
    }

    function Get-OuiVendor([string]$Mac) {
        if ([string]::IsNullOrWhiteSpace($Mac)) { return '' }
        $oui = $Mac.Substring(0, 8).ToUpper()
        if ($OuiTable.ContainsKey($oui)) { return $OuiTable[$oui] }
        return ''
    }
    #endregion

    #region -- Service name table -----------------------------------------------
    $ServiceNames = @{
        21='FTP';22='SSH';23='Telnet';25='SMTP';53='DNS';80='HTTP';110='POP3'
        135='MS-RPC';137='NetBIOS-NS';139='NetBIOS-SSN';143='IMAP';443='HTTPS'
        445='SMB';993='IMAPS';995='POP3S';1433='MSSQL';1521='Oracle'
        3306='MySQL';3389='RDP';5432='PostgreSQL';5900='VNC';6379='Redis'
        8080='HTTP-Alt';8443='HTTPS-Alt';27017='MongoDB'
    }
    #endregion

    #region -- Helpers ----------------------------------------------------------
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
        if ($Tgt -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})$') {
            $ipBytes = [System.Net.IPAddress]::Parse($Matches[1]).GetAddressBytes()
            [Array]::Reverse($ipBytes)
            $ipInt = [BitConverter]::ToUInt32($ipBytes, 0)
            $prefix = [int]$Matches[2]
            $mask   = if ($prefix -eq 0) { 0u } else { [uint32](0xFFFFFFFF) -shl (32 - $prefix) }
            $net    = $ipInt -band $mask
            $bcast  = $net -bor (-bnot $mask -band 0xFFFFFFFF)
            $start  = if ($prefix -ge 31) { $net } else { $net + 1 }
            $end    = if ($prefix -ge 31) { $bcast } else { $bcast - 1 }
            for ([uint32]$n = $start; $n -le $end; $n++) {
                $b = [BitConverter]::GetBytes($n); [Array]::Reverse($b)
                $list.Add([System.Net.IPAddress]::new($b).ToString())
            }
            return $list
        }
        if ($Tgt -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$') {
            $base = $Matches[1]; $s = [int]$Matches[2]; $e = [int]$Matches[3]
            for ($i = $s; $i -le $e; $i++) { $list.Add("$base$i") }
            return $list
        }
        if ($Tgt -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})-(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$') {
            $s = IP-ToLong $Matches[1]; $e = IP-ToLong $Matches[2]
            for ([long]$n = $s; $n -le $e; $n++) {
                $b = [BitConverter]::GetBytes([uint32]$n); [Array]::Reverse($b)
                $list.Add([System.Net.IPAddress]::new($b).ToString())
            }
            return $list
        }
        if ($Tgt -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') { $list.Add($Tgt) }
        return $list
    }
    #endregion

    #region -- Runspace scan block ----------------------------------------------
    # $PSIPScanQueue injected as shared ConcurrentQueue via InitialSessionState.
    $ScanBlock = {
        param([string]$IPAddress, [int[]]$ScanPorts, [int]$PingMs, [int]$PortMs)

        $result = [PSCustomObject]@{
            IP         = $IPAddress
            Status     = 'Down'
            Latency    = -1L
            Hostname   = ''
            MacAddress = ''
            OpenPorts  = [System.Collections.Generic.List[int]]::new()
            Error      = $false
        }

        # -- ICMP Ping ------------------------------------------------------------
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

        # -- TCP Port Scan --------------------------------------------------------
        foreach ($port in $ScanPorts) {
            $tcp = $null
            try {
                $tcp = [System.Net.Sockets.TcpClient]::new()
                $ar  = $tcp.BeginConnect($IPAddress, $port, $null, $null)
                if ($ar.AsyncWaitHandle.WaitOne($PortMs) -and $tcp.Connected) {
                    [void]$result.OpenPorts.Add($port)
                    $result.Status = 'Up'
                }
            } catch {} finally { if ($tcp) { try { $tcp.Close() } catch {} } }
        }

        # -- MAC from ARP cache (populated by ping above) -------------------------
        if ($result.Status -eq 'Up') {
            try {
                # Prefer Get-NetNeighbor (PS 4+ / Win 8+), fall back to arp -a
                $mac = ''
                try {
                    $nb = Get-NetNeighbor -IPAddress $IPAddress -ErrorAction Stop |
                          Where-Object { $_.State -notin 'Unreachable','Incomplete' } |
                          Select-Object -First 1
                    if ($nb -and $nb.LinkLayerAddress -match '^[0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5}$') {
                        $mac = $nb.LinkLayerAddress.ToUpper().Replace('-',':')
                    }
                } catch {}

                if (-not $mac) {
                    $arpOut = & arp -a $IPAddress 2>&1
                    foreach ($line in $arpOut) {
                        if ($line -match [regex]::Escape($IPAddress) +
                            '\s+([\da-fA-F]{2}-[\da-fA-F]{2}-[\da-fA-F]{2}-[\da-fA-F]{2}-[\da-fA-F]{2}-[\da-fA-F]{2})') {
                            $candidate = $Matches[1].ToUpper().Replace('-',':')
                            if ($candidate -ne 'FF:FF:FF:FF:FF:FF') { $mac = $candidate; break }
                        }
                    }
                }
                $result.MacAddress = $mac
            } catch {}
        }

        # -- Reverse DNS ----------------------------------------------------------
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

    #region -- Build host table -------------------------------------------------
    $IPList = Get-IPList $Target
    if ($IPList.Count -eq 0) {
        Write-Error "Could not parse '$Target'. Use CIDR (192.168.1.0/24), range (192.168.1.1-254), or single IP."
        return
    }

    Write-Host ("  Preparing to scan " + $IPList.Count + " addresses...") -ForegroundColor $C.Help

    $HostTable = [System.Collections.Generic.Dictionary[string,object]]::new()
    foreach ($ip in $IPList) {
        $HostTable[$ip] = [PSCustomObject]@{
            IP           = $ip
            IPNum        = (IP-ToLong $ip)
            Status       = 'Scanning'
            Latency      = -1L
            Hostname     = ''
            MacAddress   = ''
            Manufacturer = ''
            OpenPorts    = [System.Collections.Generic.List[int]]::new()
            ScanPorts    = $Ports
            Error        = $false
        }
    }
    #endregion

    #region -- Runspace pool ----------------------------------------------------
    $ResultQueue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $iss.Variables.Add(
        [System.Management.Automation.Runspaces.SessionStateVariableEntry]::new(
            'PSIPScanQueue', $ResultQueue, 'PSIPScan result queue'))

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

    #region -- Queue drain ------------------------------------------------------
    function Update-FromQueue {
        $item = $null
        while ($ResultQueue.TryDequeue([ref]$item)) {
            if ($HostTable.ContainsKey($item.IP)) {
                $h              = $HostTable[$item.IP]
                $h.Status       = $item.Status
                $h.Latency      = $item.Latency
                $h.Hostname     = $item.Hostname
                $h.MacAddress   = $item.MacAddress
                $h.OpenPorts    = $item.OpenPorts
                $h.Error        = $item.Error
                $h.Manufacturer = Get-OuiVendor $item.MacAddress
            }
            $job = $ActiveJobs | Where-Object { $_.IP -eq $item.IP } | Select-Object -First 1
            if ($job) {
                try { $job.PS.Dispose() } catch {}
                [void]$ActiveJobs.Remove($job)
            }
        }
    }
    #endregion

    #region -- Interactive TUI --------------------------------------------------
    $view       = 'list'
    $selected   = 0
    $scrollTop  = 0
    $detailHost = $null
    $detailSel  = 0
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
            $pageSize  = [System.Console]::WindowHeight - 12
            $W         = [System.Console]::WindowWidth
            $divider   = "=" * $W

            if ($count -eq 0) { $selected = 0 }
            else {
                if ($selected -ge $count)                   { $selected  = $count - 1 }
                if ($selected -lt $scrollTop)               { $scrollTop = $selected }
                if ($selected -ge ($scrollTop + $pageSize)) { $scrollTop = $selected - $pageSize + 1 }
                if ($scrollTop -lt 0)                       { $scrollTop = 0 }
            }

            [System.Console]::SetCursorPosition(0, 0)

            # -- Header ----------------------------------------------------------
            Write-Host $divider -ForegroundColor $C.Header
            if ($pending -gt 0) {
                $spin = "  [" + $spinChars[$spinIdx % 4] + "  $pending scanning...]"
                $spinIdx++
            } else { $spin = "  [** Scan complete]" }
            Write-Host ("  PScan  --  Network Scanner" + $spin) -ForegroundColor $C.Header
            Write-Host ("  Target: $Target    Total: $count    Up: $upCount    Done: $doneCount / $count") `
                -ForegroundColor $C.Info
            Write-Host $divider -ForegroundColor $C.Header

            # -- List View -------------------------------------------------------
            if ($view -eq 'list') {

                # Column widths - vendor shown only if terminal is wide enough
                $ipW   = 17
                $stW   = 10
                $latW  = 10
                $macW  = 20
                $vendW = if ($W -ge 140) { 22 } else { 0 }
                $portW = 22
                $nameW = [math]::Max(8, $W - $ipW - $stW - $latW - $macW - $vendW - $portW - 4)

                # Column header line
                $hdrLine = "  " + "IP Address".PadRight($ipW) + "Status".PadRight($stW) +
                           "Latency".PadRight($latW) + "MAC Address".PadRight($macW)
                if ($vendW -gt 0) { $hdrLine += "Manufacturer".PadRight($vendW) }
                $hdrLine += "Hostname".PadRight($nameW) + "Open Ports"
                Write-Host $hdrLine -ForegroundColor $C.ColHdr
                Write-Host ("-" * $W) -ForegroundColor $C.Header

                $visEnd = [math]::Min($scrollTop + $pageSize, $count)
                for ($i = $scrollTop; $i -lt $visEnd; $i++) {
                    $h = $hosts[$i]

                    $statusStr = switch ($h.Status) {
                        'Up'       { "(+) UP     " }
                        'Down'     { "(-) DOWN   " }
                        'Scanning' { "... ...    " }
                        default    { "(?) ????   " }
                    }
                    $latStr   = Format-Latency $h.Latency
                    $macStr   = if ($h.MacAddress) { $h.MacAddress } else {
                                    if ($h.Status -eq 'Scanning') { "..." } else { "-" } }
                    $name     = if ($h.Hostname) { $h.Hostname } else { "-" }
                    if ($name.Length -gt ($nameW - 1)) { $name = $name.Substring(0, $nameW - 2) + "~" }
                    $portsStr = if ($h.OpenPorts.Count -gt 0) { $h.OpenPorts -join ',' } `
                                elseif ($h.Status -eq 'Scanning') { "..." } else { "-" }
                    if ($portsStr.Length -gt ($portW - 1)) { $portsStr = $portsStr.Substring(0, $portW - 2) + "~" }

                    $line = "  " + $h.IP.PadRight($ipW) + $statusStr.PadRight($stW) +
                            $latStr.PadRight($latW) + $macStr.PadRight($macW)
                    if ($vendW -gt 0) {
                        $vend = if ($h.Manufacturer) { $h.Manufacturer } else { "-" }
                        if ($vend.Length -gt ($vendW - 1)) { $vend = $vend.Substring(0, $vendW - 2) + "~" }
                        $line += $vend.PadRight($vendW)
                    }
                    $line += $name.PadRight($nameW) + $portsStr
                    if ($line.Length -gt $W) { $line = $line.Substring(0, $W) }

                    if ($i -eq $selected) {
                        Write-Host $line -ForegroundColor $C.Selected -BackgroundColor DarkGray
                    } else {
                        $col = switch ($h.Status) {
                            'Up'       { $C.Up }; 'Down' { $C.Down }
                            'Scanning' { $C.Scanning }; default { $C.Info }
                        }
                        Write-Host $line -ForegroundColor $col
                    }
                }

                for ($p = ($visEnd - $scrollTop); $p -lt $pageSize; $p++) {
                    Write-Host ("".PadRight($W))
                }

                Write-Host $divider -ForegroundColor $C.Header
                if ($exportMsg -and [DateTime]::UtcNow -lt $exportExp) {
                    Write-Host ("  " + $exportMsg) -ForegroundColor $C.Up
                } else {
                    Write-Host ("  [Up/Dn/PgUp/PgDn] Navigate  [Enter/Right] Details  [r] Rescan  [e] Export CSV  [q] Quit") `
                        -ForegroundColor $C.Help
                }
            }

            # -- Host Detail View ------------------------------------------------
            elseif ($view -eq 'host' -and $null -ne $detailHost) {

                $h     = $detailHost
                $stCol = if ($h.Status -eq 'Up') { $C.Up } else { $C.Down }
                $stLabel = if ($h.Status -eq 'Scanning') { 'Scanning...' } else { $h.Status.ToUpper() }

                Write-Host ("  IP Address   : " + $h.IP) -ForegroundColor $C.Info
                Write-Host ("  MAC Address  : " + $(if ($h.MacAddress) { $h.MacAddress } else { '(unknown)' })) `
                    -ForegroundColor $C.Mac
                Write-Host ("  Manufacturer : " + $(if ($h.Manufacturer) { $h.Manufacturer } else { '(unknown)' })) `
                    -ForegroundColor $C.Vendor
                Write-Host ("  Hostname     : " + $(if ($h.Hostname) { $h.Hostname } else { '(none)' })) `
                    -ForegroundColor $C.Info
                Write-Host ("  Status       : $stLabel   Latency: " + (Format-Latency $h.Latency).Trim()) `
                    -ForegroundColor $stCol
                Write-Host ("-" * $W) -ForegroundColor $C.Header

                $portPageSize = [System.Console]::WindowHeight - 18
                $portList     = @($h.ScanPorts | Sort-Object)
                $pCount       = $portList.Count

                if ($detailSel -ge $pCount -and $pCount -gt 0) { $detailSel = $pCount - 1 }
                $pScrollTop = [math]::Max(0, $detailSel - $portPageSize + 1)
                $pVisEnd    = [math]::Min($pScrollTop + $portPageSize, $pCount)

                Write-Host ("  " + "Port".PadRight(8) + "Service".PadRight(18) + "Status") `
                    -ForegroundColor $C.ColHdr
                Write-Host ("-" * $W) -ForegroundColor $C.Header

                for ($i = $pScrollTop; $i -lt $pVisEnd; $i++) {
                    $port = $portList[$i]
                    $svc  = if ($ServiceNames.ContainsKey($port)) { $ServiceNames[$port] } else { 'Unknown' }
                    $open = $h.OpenPorts -contains $port
                    $st   = if ($open) { '[OPEN]  ' } else { 'closed  ' }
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

            # -- Key polling (200 ms refresh, breaks early on new data) ----------
            $deadline = [DateTime]::UtcNow.AddMilliseconds(200)
            while (-not [System.Console]::KeyAvailable) {
                if ([DateTime]::UtcNow -ge $deadline) { break }
                if ($ResultQueue.Count -gt 0)          { break }
                [System.Threading.Thread]::Sleep(30)
            }
            if (-not [System.Console]::KeyAvailable) { continue }
            $key = [System.Console]::ReadKey($true)

            # -- List view keys --------------------------------------------------
            if ($view -eq 'list') {
                switch ($key.Key) {
                    'UpArrow'   { if ($selected -gt 0)            { $selected-- } }
                    'DownArrow' { if ($selected -lt ($count - 1)) { $selected++ } }
                    'PageUp'    { $selected = [math]::Max(0, $selected - $pageSize) }
                    'PageDown'  { $selected = [math]::Min([math]::Max(0,$count-1), $selected + $pageSize) }
                    'Home'      { $selected = 0 }
                    'End'       { $selected = [math]::Max(0, $count - 1) }

                    { $_ -in 'Enter','RightArrow' } {
                        if ($count -gt 0) { $detailHost = $hosts[$selected]; $detailSel = 0; $view = 'host' }
                    }

                    'R' {
                        if ($count -gt 0) {
                            $t = $hosts[$selected]
                            if ($t.Status -ne 'Scanning') {
                                $t.Status = 'Scanning'; $t.OpenPorts = [System.Collections.Generic.List[int]]::new()
                                $t.Latency = -1L; $t.Hostname = ''; $t.MacAddress = ''; $t.Manufacturer = ''; $t.Error = $false
                                Start-HostScan $t.IP
                            }
                        }
                    }

                    'E' {
                        $ts      = Get-Date -Format 'yyyyMMdd-HHmmss'
                        $csvPath = Join-Path ([Environment]::GetFolderPath('Desktop')) "PScan-$ts.csv"
                        try {
                            $hosts | Select-Object IP, Status, Latency, MacAddress, Manufacturer, Hostname,
                                @{ N='OpenPorts'; E={ $_.OpenPorts -join ',' } } |
                                Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
                            $exportMsg = "Exported -> $csvPath"
                        } catch { $exportMsg = "Export failed: $_" }
                        $exportExp = [DateTime]::UtcNow.AddSeconds(4)
                    }

                    'Q' {
                        [System.Console]::CursorVisible = $true; Clear-Host
                        Write-Host "  PScan complete.  Up: $upCount / $count hosts." -ForegroundColor $C.Help
                        return
                    }
                }
            }

            # -- Host detail keys ------------------------------------------------
            elseif ($view -eq 'host') {
                $pCount = $detailHost.ScanPorts.Count
                switch ($key.Key) {
                    'UpArrow'   { if ($detailSel -gt 0)              { $detailSel-- } }
                    'DownArrow' { if ($detailSel -lt ($pCount - 1))  { $detailSel++ } }

                    { $_ -in 'Backspace','LeftArrow' } { $view = 'list'; $detailHost = $null }

                    'R' {
                        $t = $detailHost
                        if ($t.Status -ne 'Scanning') {
                            $t.Status = 'Scanning'; $t.OpenPorts = [System.Collections.Generic.List[int]]::new()
                            $t.Latency = -1L; $t.Hostname = ''; $t.MacAddress = ''; $t.Manufacturer = ''; $t.Error = $false
                            Start-HostScan $t.IP
                        }
                    }

                    'Q' {
                        [System.Console]::CursorVisible = $true; Clear-Host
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
        $RSPool.Close(); $RSPool.Dispose()
        [System.Console]::CursorVisible = $true
    }
    #endregion
}
