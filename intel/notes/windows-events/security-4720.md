---
title: Security 4720 — A user account was created
type: windows-event
tags:
- windows-event
- security
aliases:
- '4720'
- Security 4720
- event 4720
- event id 4720
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4720 — A user account was created

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time a new user object is created. This event generates on domain controllers, member servers, and workstations.

**What Windows writes:**

> A user account was created.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> New Account:
>  Security ID: {TargetSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
> Attributes:
>  SAM Account Name: {SamAccountName}
>  Display Name: {DisplayName}
>  User Principal Name: {UserPrincipalName}
>  Home Directory: {HomeDirectory}
>  Home Drive: {HomePath}
>  Script Path: {ScriptPath}
>  Profile Path: {ProfilePath}
>  User Workstations: {UserWorkstations}
>  Password Last Set: {PasswordLastSet}
>  Account Expires: {AccountExpires}
>  Primary Group ID: {PrimaryGroupId}
>  Allowed To Delegate To: {AllowedToDelegateTo}
>  Old UAC Value: {OldUacValue}
>  New UAC Value: {NewUacValue}
>  User Account Control: {UserAccountControl}
>  User Parameters: {UserParameters}
>  SID History: {SidHistory}
>  Logon Hours: {LogonHours}
> Additional Information:
>  Privileges {PrivilegeList}

| Field | Meaning |
|---|---|
| `TargetUserName` | the name of the user account that was created |
| `TargetDomainName` | domain name of created user account |
| `TargetSid` | SID of created user account. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be resolved, you will see the… |
| `SubjectUserSid` | SID of account that requested the "create user account" operation. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID… |
| `SubjectUserName` | the name of the account that requested the "create user account" operation |
| `SubjectDomainName` | subject's domain or computer name |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `PrivilegeList` | the list of user privileges which were used during the operation, for example, SeBackupPrivilege. This parameter might not be captured in the event, and in… |
| `SamAccountName` | logon name for account used to support clients and servers from previous versions of Windows (pre-Windows 2000 logon name). The value of sAMAccountName… |
| `DisplayName` | the value of displayName attribute of new user object. It is a name displayed in the address book for a particular account .This is usually the combination of… |
| `UserPrincipalName` | internet-style login name for the account, based on the Internet standard RFC 822. By convention this should map to the account's email name. This parameter… |
| `HomeDirectory` | user's home directory. If homeDrive attribute is set and specifies a drive letter, homeDirectory should be a UNC path. The path must be a network UNC of the… |
| `HomePath` | specifies the drive letter to which to map the UNC path specified by homeDirectory account's attribute. The drive letter must be specified in the form… |
| `ScriptPath` | specifies the path of the account's logon script. This parameter contains the value of scriptPath attribute of new user object. You can change this attribute… |
| `ProfilePath` | specifies a path to the account's profile. This value can be a null string, a local absolute path, or a UNC path. This parameter contains the value of… |
| `UserWorkstations` | contains the list of NetBIOS or DNS names of the computers from which the user can logon. Each computer name is separated by a comma. The name of a computer… |
| `PasswordLastSet` | last time the account's password was modified. For manually created user account, using Active Directory Users and Computers snap-in, this field typically has… |
| `AccountExpires` | he date when the account expires. This parameter contains the value of accountExpires attribute of new user object. You can change this attribute by using… |
| `PrimaryGroupId` | "Relative Identifier (RID) of user's object primary group. Typically, Primary Group field for new user accounts has the following values: 513 (Domain Users.… |
| `AllowedToDelegateTo` | the list of SPNs to which this account can present delegated credentials. Can be changed using Active Directory Users and Computers management console in… |
| `OldUacValue` | specifies flags that control password, lockout, disable/enable, script, and other behavior for the user account. Old UAC value always "0x0" for new user… |
| `NewUacValue` | specifies flags that control password, lockout, disable/enable, script, and other behavior for the user account. This parameter contains the value of… |
| `UserAccountControl` | shows the list of changes in userAccountControl attribute. You will see a line of text for each change. For new user accounts, when the object for this… |
| `UserParameters` | if you change any setting using Active Directory Users and Computers management console in Dial-in tab of user's account properties, then you will see \ in… |
| `SidHistory` | contains previous SIDs used for the object if the object was moved from another domain. Whenever an object is moved from one domain to another, a new SID is… |
| `LogonHours` | hours that the account is allowed to logon to the domain. The value of logonHours attribute of new user object. You can change this attribute by using Active… |

**Rules that use it:** 4 SigmaHQ and 2 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
