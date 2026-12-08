#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
  Enabled AD user accounts that have not logged on in the last $Days days.

.NOTES
  lastLogonTimestamp is replicated, but it can trail the real last logon by up to ~14 days
  (ms-DS-Logon-Time-Sync-Interval). Use -Accurate to check the non-replicated lastLogon on
  every DC and remove anyone who did log on recently. This is slower but exact.

.EXAMPLE
  .\Get-DormantADUsers.ps1 -Days 40 -Accurate -ExportPath .\dormant.csv
  .\Get-DormantADUsers.ps1 -Days 40 -Accurate -DomainControllers 'DC.DOMAIN.co.za','DC2.DOMAIN.co.za'
#>
param(
    [int]$Days = 40,
    [string]$SearchBase = "DC=DOMAIN,DC=co,DC=za",
    [switch]$Accurate,              # query lastLogon on DCs (all, or only -DomainControllers)
    [string[]]$DomainControllers = @('DC1','DC2','DC3','DC4','DC15','DC18','DC21'),
                                    # pass -DomainControllers @() to query ALL DCs instead
    [switch]$ExcludeNeverLoggedOn,  # drop accounts that have never logged on
    [string]$ExportPath             # optional CSV output
)

$now      = Get-Date
$cutoff   = $now.AddDays(-$Days)
$cutoffFT = $cutoff.ToFileTime()
Write-Host "Cutoff date: $cutoff ($Days days)"

$props = 'lastLogonTimestamp','pwdLastSet','whenCreated','Description',
         'PasswordNeverExpires','servicePrincipalName','adminCount'

# Enabled users (UAC bit 2 not set) whose lastLogonTimestamp is older than the cutoff OR never set.
# Use the raw FILETIME value. Comparing lastLogonTimestamp to a [datetime] in -Filter is unreliable.
$ldap = "(&(objectCategory=person)(objectClass=user)" +
        "(!(userAccountControl:1.2.840.113556.1.4.803:=2))" +
        "(|(lastLogonTimestamp<=$cutoffFT)(!(lastLogonTimestamp=*))))"

$users = Get-ADUser -LDAPFilter $ldap -SearchBase $SearchBase -Properties $props -ResultPageSize 1000

if ($ExcludeNeverLoggedOn) {
    $users = $users | Where-Object { $_.lastLogonTimestamp }
}

# A never-logged-on account created inside the window is new, not dormant.
$users = $users | Where-Object { $_.lastLogonTimestamp -or $_.whenCreated -lt $cutoff }

# --- lastLogon (NOT replicated) - newest value across every DC -------------------------
# lastLogonTimestamp is replicated, so every DC returns the same candidate set for $ldap.
# Ask each DC for those users' lastLogon and keep the newest value plus the DC it came from.
$maxLastLogon = @{}   # SID -> [pscustomobject]@{ FT = <filetime>; DC = <dc> }
$failedDCs    = @()

if ($Accurate) {
    $dcs = if ($DomainControllers) { $DomainControllers } else { (Get-ADDomainController -Filter *).HostName }
    Write-Host "Querying lastLogon on $($dcs.Count) DC(s): $($dcs -join ', ')"
    foreach ($dc in $dcs) {
        Write-Host "Reading lastLogon from $dc ..."
        try {
            Get-ADUser -LDAPFilter $ldap -SearchBase $SearchBase -Server $dc -Properties lastLogon -ResultPageSize 1000 -ErrorAction Stop |
                ForEach-Object {
                    $sid = $_.SID.Value
                    $ft  = [int64]$_.lastLogon
                    if ($ft -gt 0 -and (-not $maxLastLogon.ContainsKey($sid) -or $ft -gt $maxLastLogon[$sid].FT)) {
                        $maxLastLogon[$sid] = [pscustomobject]@{ FT = $ft; DC = $dc }
                    }
                }
        } catch {
            $failedDCs += $dc
            Write-Warning "Could not query $dc : $($_.Exception.Message)"
        }
    }
    if ($failedDCs) {
        Write-Warning ("{0} of {1} DCs unreachable ({2}). A recent logon held only on those DCs will be missed, so some accounts may be false positives." -f
            $failedDCs.Count, $dcs.Count, ($failedDCs -join ', '))
    }
}

$DormantLogons = $users | ForEach-Object {
    $sid  = $_.SID.Value
    $llts = if ($_.lastLogonTimestamp) { [datetime]::FromFileTime($_.lastLogonTimestamp) } else { $null }
    $ll   = $null; $llDC = $null
    if ($maxLastLogon.ContainsKey($sid)) {
        $ll   = [datetime]::FromFileTime($maxLastLogon[$sid].FT)
        $llDC = $maxLastLogon[$sid].DC
    }

    # Effective last logon = the most recent of the two attributes
    $lastLogon = $llts; $source = if ($llts) { 'lastLogonTimestamp' } else { $null }
    if ($ll -and (-not $lastLogon -or $ll -gt $lastLogon)) { $lastLogon = $ll; $source = "lastLogon ($llDC)" }

    $pwdSet = if ($_.pwdLastSet -gt 0) { [datetime]::FromFileTime($_.pwdLastSet) } else { $null }

    [pscustomobject]@{
        Name               = $_.Name
        SamAccountName     = $_.SamAccountName
        LastLogonDate      = $lastLogon          # most recent of lastLogon / lastLogonTimestamp
        LastLogonSource    = $source
        LastLogonTimestamp = $llts               # replicated value
        LastLogon_MaxDC    = $ll                 # newest non-replicated value across DCs (-Accurate only)
        LastLogon_DC       = $llDC
        DaysSinceLogon     = if ($lastLogon) { [int]($now - $lastLogon).TotalDays } else { 'Never' }
        PasswordLastSet   = $pwdSet      # $null = never set / must change at next logon
        PwdNeverExpires   = $_.PasswordNeverExpires
        HasSPN            = [bool]$_.servicePrincipalName
        AdminCount        = ($_.adminCount -eq 1)
        Created           = $_.whenCreated
        Description       = $_.Description
        DistinguishedName = $_.DistinguishedName
    }
} | Where-Object { -not $_.LastLogonDate -or $_.LastLogonDate -lt $cutoff } |   # drop anyone whose newest logon is inside the window
    Sort-Object LastLogonDate

# Dormant accounts whose password is also older than the cutoff (and was actually set)
$NotableAccounts = $DormantLogons | Where-Object { $_.PasswordLastSet -and $_.PasswordLastSet -lt $cutoff }

Write-Host ""
Write-Host "Enabled accounts with no logon in $Days days : $(@($DormantLogons).Count)"
Write-Host "  ...of which never logged on              : $(@($DormantLogons | Where-Object { -not $_.LastLogonDate }).Count)"
Write-Host "  ...of which password also older than $Days d: $(@($NotableAccounts).Count)"
Write-Host "  ...of which AdminCount=1 (privileged)    : $(@($DormantLogons | Where-Object AdminCount).Count)"
Write-Host "  ...of which have an SPN (kerberoastable) : $(@($DormantLogons | Where-Object HasSPN).Count)"

if ($ExportPath) {
    $DormantLogons | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8
    Write-Host "Exported to $ExportPath"
}

$DormantLogons | Format-Table Name, SamAccountName, LastLogonDate, LastLogonSource, LastLogonTimestamp, LastLogon_MaxDC, DaysSinceLogon, PasswordLastSet -AutoSize
$DormantLogons.count
