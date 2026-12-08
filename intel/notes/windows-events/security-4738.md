---
title: Security 4738 — A user account was changed
type: windows-event
tags:
- windows-event
- security
aliases:
- '4738'
- Security 4738
- event 4738
- event id 4738
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4738 — A user account was changed

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time user object is changed.

**What Windows writes:**

> A user account was changed.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Target Account:
>  Security ID: {TargetSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
> Changed Attributes:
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
>  AllowedToDelegateTo: {AllowedToDelegateTo}
>  Old UAC Value: {OldUacValue}
>  New UAC Value: {NewUacValue}
>  User Account Control: {UserAccountControl}
>  User Parameters: {UserParameters}
>  SID History: {SidHistory}
>  Logon Hours: {LogonHours}
> Additional Information:
>  Privileges: {PrivilegeList}

| Field | Meaning |
|---|---|
| `Dummy` |  |
| `TargetUserName` | the name of the account that was changed. |
| `TargetDomainName` | target account's domain or computer name. |
| `TargetSid` | SID of account that was changed. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be resolved, you will see the… |
| `SubjectUserSid` | SID of account that requested the "change user account" operation. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID… |
| `SubjectUserName` | the name of the account that requested the "change user account" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |
| `PrivilegeList` | the list of user privileges which were used during the operation, for example, SeBackupPrivilege. This parameter might not be captured in the event, and in… |
| `SamAccountName` | logon name for account used to support clients and servers from previous versions of Windows (pre-Windows 2000 logon name). If the value of sAMAccountName… |
| `DisplayName` | it is a name, displayed in the address book for a particular account. This is usually the combination of the user's first name, middle initial, and last name.… |
| `UserPrincipalName` | internet-style login name for the account, based on the Internet standard RFC 822. By convention this should map to the account's email name. If the value of… |
| `HomeDirectory` | user's home directory. If homeDrive attribute is set and specifies a drive letter, homeDirectory should be a UNC path. The path must be a network UNC of the… |
| `HomePath` | specifies the drive letter to which to map the UNC path specified by homeDirectory account's attribute. The drive letter must be specified in the form… |
| `ScriptPath` | specifies the path of the account's logon script. If the value of scriptPath attribute of user object was changed, you will see the new value here. You can… |
| `ProfilePath` | specifies a path to the account's profile. This value can be a null string, a local absolute path, or a UNC path. If the value of profilePath attribute of… |
| `UserWorkstations` | contains the list of NetBIOS or DNS names of the computers from which the user can logon. Each computer name is separated by a comma. The name of a computer… |
| `PasswordLastSet` | last time the account's password was modified. If the value of pwdLastSet attribute of user object was changed, you will see the new value here. For example:… |
| `AccountExpires` | the date when the account expires. If the value of accountExpires attribute of user object was changed, you will see the new value here. . For example,… |
| `PrimaryGroupId` | Relative Identifier (RID) of user's object primary group. |
| `AllowedToDelegateTo` | the list of SPNs to which this account can present delegated credentials. Can be changed using Active Directory Users and Computers management console in… |
| `OldUacValue` | specifies flags that control password, lockout, disable/enable, script, and other behavior for the user account. This parameter contains the previous value of… |
| `NewUacValue` | specifies flags that control password, lockout, disable/enable, script, and other behavior for the user account. If the value of userAccountControl attribute… |
| `UserAccountControl` | shows the list of changes in userAccountControl attribute. You will see a line of text for each change. See possible values in here: "Table 7. User's or… |
| `UserParameters` | if you change any setting using Active Directory Users and Computers management console in Dial-in tab of user's account properties, then you will see \ in… |
| `SidHistory` | contains previous SIDs used for the object if the object was moved from another domain. Whenever an object is moved from one domain to another, a new SID is… |
| `LogonHours` | hours that the account is allowed to logon to the domain. If the value of logonHours attribute of user object was changed, you will see the new value here.… |

**Rules that use it:** 3 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
