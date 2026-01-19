$verbosepreference = "continue"  
  
$searchdate = "2020-02-02" #yyyy-MM-dd format  
$searchbase = "DC=AD,DC=DOMAIN,DC=co,DC=uk"  
  
$passwordsNotChangedSince = $([datetime]::parseexact($searchdate,'yyyy-MM-dd',$null)).ToFileTime()  
write-verbose "Finding users whose passwords have not changed since $([datetime]::fromfiletimeUTC($passwordsNotChangedSince))"  
  
$AccountsNoPasswordChangeSinceDate = Get-ADUser -filter { Enabled -eq $True } -Properties name,whenCreated,sAMAccountName,Description,pwdLastSet,lastLogon,lastLogonTimeStamp,Enabled -searchbase $searchbase | 
    where { $_.pwdLastSet -lt $passwordsNotChangedSince -and $_.pwdLastSet -ne 0 } |
    Select-Object name,whenCreated,sAMAccountName,@{Name="PasswordLastSet";Expression={[datetime]::FromFileTimeUTC($_.pwdLastSet) } }, `
        @{Name="lastLogon";Expression={[datetime]::FromFileTime($_.'lastLogon')}}, `
        @{Name="lastLogonTimeStamp";Expression={[datetime]::FromFileTime($_.'lastLogonTimeStamp')}}, `
        @{Name="DaysSinceLastLogon";Expression={ ([timespan]((Get-Date) - ([datetime]$_.lastLogonTimeStamp).AddYears(1600))).Days; }}, `
        Description,Enabled

$AccountsNoPasswordChangeSinceDate.count
$AccountsNoPasswordChangeSinceDate | Export-Csv -NoTypeInformation -Path C:\temp\Accounts-NoPassword-Change-SinceDate2020.csv
$AccountsNoPasswordChangeSinceDate | FT sAMAccountName,PasswordLastSet,Enabled,Description
