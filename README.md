# Find-DangerousACLs

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue.svg)](https://github.com/PowerShell/PowerShell)
[![Version](https://img.shields.io/badge/version-2.0.0-orange.svg)](#development-status)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)](https://www.microsoft.com/windows)

> A single-file Windows PowerShell tool that, from a plain domain-user foothold, reports every Active Directory privilege-escalation edge you hold, the shortest path those edges open to Domain Admins, and the command to use each one. It talks LDAP to one domain controller and nothing else.

**Status of v2.0.0:** a complete rewrite. It has **not yet been tested against a live directory**. If it errors or reports something wrong, please open an issue with the error text (no credentials or hostnames).

## Table of contents

- [The question it answers](#the-question-it-answers)
- [Quick start](#quick-start)
- [Modes](#modes)
- [Parameters](#parameters)
- [What a run reports](#what-a-run-reports)
- [Edges it detects](#edges-it-detects)
- [What it does on the wire, on the host and on the DC](#what-it-does-on-the-wire-on-the-host-and-on-the-dc)
- [v1 flags](#v1-flags)
- [Limits](#limits)
- [Development status](#development-status)
- [References and acknowledgments](#references-and-acknowledgments)
- [License and disclaimer](#license-and-disclaimer)

## The question it answers

You have just landed as a plain domain user. Before reaching for SharpHound (SMB, RPC, well-known process signatures), you want to know: **what can I escalate through from here?**

The tool answers that directly. Starting from the foothold (you, by default) it:

1. expands your group SIDs, including nested groups and SID history;
2. reads the security descriptor of every user, computer, group, gMSA, OU, GPO and container in the domain, in one paged LDAP search;
3. decodes each access-control entry down to the attribute or extended right it really covers;
4. lists every escalation edge your SIDs hold, walks those edges to Domain Admins and other goals, and prints the command for each one.

It is accurate where a name-only reading is not. `WriteProperty` on the `member` attribute of a group is "can add myself to the group"; `WriteProperty` on an unrelated attribute is not reported as one. ACEs that exist by default are not promoted to findings, and they are never deleted either: `-ShowAll` prints everything that was recorded.

## Quick start

On a domain-joined host, as the user you landed with:

```powershell
. .\Find-DangerousACLs.ps1
Find-DangerousACLs
```

In memory, without touching disk:

```powershell
IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/aazamil/Find-DangerousACLs/main/Find-DangerousACLs.ps1')
Find-DangerousACLs -As 'CORP\jsmith' -Toolkit Impacket -OutFile .\jsmith.json
```

From a host that is not domain-joined:

```powershell
Find-DangerousACLs -Server dc01.corp.local -Domain corp.local -Credential (Get-Credential) -As jsmith
```

Run as a file, or ask for the catalog without touching LDAP:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Find-DangerousACLs.ps1 -ListEdges
```

Requirements: Windows PowerShell 5.1 and line of sight to a domain controller on 389 or 636. No modules, no downloads, no compilation.

## Modes

| Mode | How | Question |
|---|---|---|
| **Outbound** (default) | `Find-DangerousACLs [-As <user>]` | What can the foothold escalate through? |
| **Inbound** | `Find-DangerousACLs -Targets 'Domain Admins'` | Who can do what to these objects? |
| **Catalog** | `Find-DangerousACLs -ListEdges` | Which edges does the tool detect? No LDAP |

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-As` | current identity | The foothold: `DOM\name`, `user@domain`, a bare sAMAccountName, a SID or a DN. Outbound only |
| `-Targets` | required in Inbound | Objects to analyse. Same identity forms. Alias: `-TargetGroup` |
| `-Goals` | built-in set | Overrides the path-search goals. Default: Domain Admins, Enterprise Admins, Administrator, krbtgt, the domain object, every domain controller |
| `-SearchBase` | domain naming context | DN of the subtree to scan |
| `-Server` | see below | Domain controller to query. Falls back to `$env:LOGONSERVER`, then to the domain locator |
| `-Domain` | the computer's domain | DNS name of the domain |
| `-Credential` | current logon | LDAP bind credentials |
| `-Ldaps` | off | Connect on 636 |
| `-SkipCertificateCheck` | off | Accept any LDAPS certificate. Only with `-Ldaps` |
| `-NoSeal` | off | Do not request LDAP signing and sealing |
| `-NoPaths` | off | Skip the path search. Outbound only |
| `-MaxDepth` | 10 | Maximum hops per path. Outbound only |
| `-Delay` | 0 | Milliseconds to pause between paged search requests |
| `-Toolkit` | `Native` | Which abuse commands to print: `Native`, `PowerView`, `Impacket`, `All` |
| `-ShowAll` | off | Also print the ACEs that carry no escalation edge |
| `-OutFile` | none | Export by extension: `.json`, `.csv` or `.md` |
| `-NoColor` | off | Plain output (automatic when output is redirected) |
| `-ListEdges` | off | Print the edge catalog and exit |

Exit code 0 on success (including when nothing is found), 1 on an error.

## What a run reports

The layout below shows the sections and columns with field names, not real findings. Genuine sample output will be added after the first run against a directory.

```
Find-DangerousACLs v2.0.0
Mode      : Outbound
Domain    : <domain DNS name> (<domain DN>)
Server    : <domain controller> over LDAP 389, signed and sealed
Foothold  : <NETBIOS>\<user> (<SID>), holding <n> SIDs
Scope     : <n> objects in <n> page(s) under <search base>, <seconds> s
Quota     : ms-DS-MachineAccountQuota is <n>
Goals     : <goal>, <goal>, ...

== Direct escalation edges (<n>) ==
Severity   Edge                   Trustee                   Target                                         Inh  Notes
Critical   AddMember              <NETBIOS>\<group or user>  <NETBIOS>\<group> (group)                      no   write on 'member'

== Paths (<n>) ==
[1] <goal>  (<n> hop(s))
    1. <holder> (as <account>) --<edge>--> <target>

== Abuse (<toolkit>) ==
[1] <edge> on <target>
    <command>

== Summary ==
Critical <n>   High <n>   Medium <n>   Low <n>   |   Paths: <n>   |   Deny ACEs skipped: <n>
```

1. **Header.** Domain, DC and transport, the foothold and how many SIDs it holds, the scope, `ms-DS-MachineAccountQuota`, and the goals.
2. **Direct escalation edges.** Severity, edge, trustee, target, whether the ACE is inherited, and what it means. Sorted by severity.
3. **Paths.** One shortest path per reached goal, hop by hop. A hop names the account that acts and, in brackets, the group through which the edge is held.
4. **Abuse.** The commands for every reported edge, in the toolkit you chose. `{}` placeholders are filled in; `<Token>` placeholders are yours to supply.
5. **Summary.** Counts per severity, paths found, Deny ACEs skipped.

`-ShowAll` adds a table of the **Other ACEs**: every ACE the tool read that produces no escalation edge, with the decoded rights and the attribute or extended-right name.

Exports: `.json` is the full result, `.csv` is one row per edge (its first five columns are `Account, RiskLevel, Permissions, Impact, TargetGroup`, as in v1), `.md` is the report as Markdown.

## Edges it detects

| Edge | On | Meaning | Base severity |
|---|---|---|---|
| GenericAll | anything | Full control | High |
| WriteDacl | anything | Can rewrite the object's permissions | High |
| WriteOwner | anything | Can take ownership | Medium |
| Owns | anything | Is the owner; an owner can always rewrite permissions | Medium |
| GenericWrite | user, computer, group, gMSA | Can write any attribute | Medium |
| AddMember | group | Can add or remove members | High |
| ForceChangePassword | user | Can reset the password | High |
| WriteSPN | user | Can set an SPN: targeted Kerberoasting | Low |
| AddKeyCredential | user, computer | Shadow credentials | High |
| AddAllowedToAct | computer | Resource-based constrained delegation | High |
| DCSync | domain | Can replicate directory changes | Critical |
| DS-Replication-Get-Changes (or `-All`) | domain | Half of DCSync | High |
| ReadLAPSPassword | computer | Can read the LAPS password (legacy and Windows LAPS) | Medium |
| ReadGMSAPassword | gMSA | Can read the managed password | High |
| WriteGPLink | OU, domain | Can link a GPO | High |
| WriteGPCFileSysPath | GPO | Can repoint the GPO folder | High |

Rules the decoding follows:

- Only Allow ACEs are evaluated. Deny ACEs are counted and skipped.
- An inherit-only ACE on an OU is a rule for the OU's children; it is not a right on the OU.
- A `SELF` trustee becomes the object's own SID. A right an object holds on itself is kept as an Other ACE, not reported as an edge.
- `GenericAll` absorbs the trustee's other edges on the same target, except `DCSync`.
- **Severity:** one level higher on a Protected target (the domain object, a domain controller, `adminCount = 1`, or a well-known privileged RID).

Paths are walked breadth-first. Controlling a group gives its SID and its groups. Controlling a user, computer or gMSA gives that principal, its groups and its SID history. Edges that only lead to credentials (`WriteSPN`, LAPS, gMSA password, RBCD) and edges on OUs, GPOs and containers are reported but not walked.

## What it does on the wire, on the host and on the DC

These are design facts, not measurements.

- **Network:** one LDAP or LDAPS connection to one DC, Negotiate authentication, signing and sealing on by default, paged searches. No SMB, RPC, HTTP, global catalog, port scans or SYSVOL access.
- **Host:** loads only framework assemblies that ship with Windows (`System.DirectoryServices.Protocols`). No module imports, no compilation, no disk or registry writes unless `-OutFile` is given.
- **What it does not hide:** it is a `.ps1`, so AMSI and script-block logging see it like any other script, and `wldap32.dll` is loaded into the host process as by any AD query. The DC logs the bind. The tool ships no evasion features.

## v1 flags

| Flag | In v2 |
|---|---|
| `-TargetGroup "Domain Admins"` | Alias of `-Targets`. Same call, same question |
| `-ExportCsv <path>` | Same as `-OutFile <path>` |
| `-Delay <ms>` | Kept. Pauses between paged search requests |
| `-UseNativeMethods` | Accepted and ignored: everything is native now |
| `-ExcludeExpectedAccounts` | Accepted and ignored: edge rules replaced the account filter, and nothing real is ever dropped |
| `-Obfuscate` | Accepted and ignored: v2 has no obfuscation or logging-evasion features |

One behaviour changed on purpose: with no arguments, v1 audited Domain Admins and v2 runs the outbound audit. Use `-Targets 'Domain Admins'` for the v1 behaviour.

## Limits

- **One domain per run.** Principals from other domains appear as foreign SIDs and are never followed.
- **Not modelled in v2:** certificate-services (ADCS) edges, delegated MSAs, which GPO applies to which host, Kerberos delegation, SID-history exploitation.
- **Read only.** The tool never writes to Active Directory.
- **Large domains.** The whole domain is read in Outbound mode. Scope with `-SearchBase`, or use Inbound mode for a few objects.
- **Inbound mode lists every trustee**, including the expected ones such as Domain Admins, SYSTEM and the object's owner.
- **Abuse commands are documentation.** They are printed from templates; only you decide what to run, and only in an environment you are authorised to test.

To remove an edge you confirmed, take the ACE away with the tool of your choice, for example PowerView:

```powershell
Remove-DomainObjectAcl -TargetIdentity 'Domain Admins' -PrincipalIdentity 'svc_backup' -Rights All
```

## Development status

- v2.0.0 is one file, `Find-DangerousACLs.ps1`, with no build step.
- It targets Windows PowerShell 5.1. It has not yet been tested against a live directory; reports from real environments are welcome.
- Once the first runs are in: real sample output in this README, and a detection section measured rather than assumed.

Contributions are welcome. Keep the tool a single file with no dependencies, and update this README with any change in behaviour.

## References and acknowledgments

- **PowerView** by Will Schroeder (@harmj0y) and the PowerSploit contributors.
- **BloodHound** by the BloodHound team. The edge names and the path model follow its vocabulary.
- **Sean Metcalf** (@PyroTek3) of ADsecurity.org, for the work on Active Directory ACL attacks.
- **SpecterOps**, "An ACE Up The Sleeve", for the research on DACL backdoors.

## License and disclaimer

MIT. See [LICENSE](LICENSE).

**For authorised security testing only.** Use it only on systems you own or have written permission to test. The authors assume no liability for misuse.
