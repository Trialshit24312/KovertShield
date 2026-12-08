---
title: Windows event IDs that matter
type: guide
tags: [windows-event, event-log, sysmon]
aliases: [event ids, windows events, event log, sysmon events]
---
# Windows event IDs that matter

The events Kovert Shield's event-log hunt and its Sigma rules use. Open one to see what it records, its fields and how to turn it on.


## Security

- [[security-4616]] — The system time was changed
- [[security-4624]] — An account was successfully logged on
- [[security-4625]] — An account failed to log on
- [[security-4634]] — An account was logged off
- [[security-4647]] — User initiated logoff
- [[security-4648]] — A logon was attempted using explicit credentials
- [[security-4656]] — A handle to an object was requested
- [[security-4657]] — Event ID 4657 A registry value was modified
- [[security-4663]] — An attempt was made to access an object
- [[security-4672]] — Special privileges assigned to new logon
- [[security-4688]] — A new process has been created
- [[security-4689]] — A process has exited
- [[security-4697]] — A service was installed in the system
- [[security-4698]] — A scheduled task was created
- [[security-4699]] — A scheduled task was deleted
- [[security-4700]] — A scheduled task was enabled
- [[security-4701]] — A scheduled task was disabled
- [[security-4702]] — A scheduled task was updated
- [[security-4719]] — System audit policy was changed.
- [[security-4720]] — A user account was created
- [[security-4722]] — A user account was enabled
- [[security-4724]] — An attempt was made to reset an account's password
- [[security-4725]] — A user account was disabled
- [[security-4726]] — A user account was deleted
- [[security-4728]] — A member was added to a security-enabled global group.
- [[security-4732]] — A member was added to a security-enabled local group
- [[security-4738]] — A user account was changed
- [[security-4740]] — A user account was locked out
- [[security-4756]] — A member was added to a security-enabled universal group
- [[security-4768]] — A Kerberos authentication ticket (TGT) was requested
- [[security-4769]] — A Kerberos service ticket was requested
- [[security-4771]] — Kerberos pre-authentication failed
- [[security-4776]] — The computer attempted to validate the credentials for an account
- [[security-4798]] — A user's local group membership was enumerated
- [[security-4799]] — A security-enabled local group membership was enumerated
- [[security-4946]] — A change has been made to Windows Firewall exception list. A rule was added.
- [[security-4947]] — A change has been made to Windows Firewall exception list. A rule was modified.
- [[security-4948]] — A change has been made to Windows Firewall exception list. A rule was deleted.
- [[security-5140]] — A network share object was accessed
- [[security-5145]] — A network share object was checked to see whether client can be granted desired access.
- [[security-5156]] — The Windows Filtering Platform has permitted a connection
- [[security-5379]] — Credential Manager credentials were read

## Eventlog

- [[eventlog-104]] — A log file was cleared
- [[eventlog-1100]] — Windows Event Log service has shut down
- [[eventlog-1102]] — The audit log was cleared

## Sysmon

- [[sysmon-1]] — Process creation
- [[sysmon-2]] — A process changed a file creation time
- [[sysmon-3]] — Network connection
- [[sysmon-4]] — Sysmon service state changed
- [[sysmon-5]] — Process terminated
- [[sysmon-6]] — Driver loaded
- [[sysmon-7]] — Image loaded
- [[sysmon-8]] — CreateRemoteThread
- [[sysmon-9]] — RawAccessRead
- [[sysmon-10]] — ProcessAccess
- [[sysmon-11]] — FileCreate
- [[sysmon-12]] — RegistryEvent (Object create and delete)
- [[sysmon-13]] — RegistryEvent (Value Set)
- [[sysmon-14]] — RegistryEvent (Key and Value Rename)
- [[sysmon-15]] — FileCreateStreamHash
- [[sysmon-16]] — Sysmon Config State Changed
- [[sysmon-17]] — PipeEvent (Pipe Created)
- [[sysmon-18]] — PipeEvent (Pipe Connected)
- [[sysmon-19]] — WmiEvent (WmiEventFilter activity detected)
- [[sysmon-20]] — WmiEvent (WmiEventConsumer activity detected)
- [[sysmon-21]] — WmiEvent (WmiEventConsumerToFilter activity detected)
- [[sysmon-22]] — DNSEvent (DNS query)
- [[sysmon-23]] — FileDelete (A file delete was detected)
- [[sysmon-24]] — Clipboard changed
- [[sysmon-25]] — Process Tampering
- [[sysmon-26]] — FileDeleteDetected (File Delete logged)
- [[sysmon-27]] — File Block Executable
- [[sysmon-28]] — File Block Shredding
- [[sysmon-29]] — File Executable Detected
- [[sysmon-255]] — Error Report

## PowerShell

- [[powershell-4100]] — Event 4100
- [[powershell-4103]] — Event 4103
- [[powershell-4104]] — Creating Scriptblock text (
- [[powershell-4105]] — Started invocation of ScriptBlock ID
- [[powershell-4106]] — Completed invocation of ScriptBlock ID
- [[powershell-40961]] — PowerShell console is starting up
- [[powershell-40962]] — PowerShell console is ready for user input
- [[powershell-53504]] — Windows PowerShell has started an IPC listening thread on process

## Defender

- [[defender-1006]] — Event 1006
- [[defender-1007]] — Event 1007
- [[defender-1008]] — Event 1008
- [[defender-1009]] — Event 1009
- [[defender-1015]] — Event 1015
- [[defender-1116]] — Event 1116
- [[defender-1117]] — Event 1117
- [[defender-1118]] — Event 1118
- [[defender-1119]] — Event 1119
- [[defender-5001]] — Event 5001
- [[defender-5004]] — Event 5004
- [[defender-5007]] — Event 5007
- [[defender-5010]] — Event 5010
- [[defender-5012]] — Event 5012
- [[defender-5013]] — Tamper Protection

## TaskScheduler

- [[taskscheduler-106]] — Taskregistered
- [[taskscheduler-129]] — CreatedTaskProcess
- [[taskscheduler-140]] — Taskregistrationupdated
- [[taskscheduler-141]] — Taskregistrationdeleted
- [[taskscheduler-200]] — Actionstarted
- [[taskscheduler-201]] — Actioncompleted

## WMI

- [[wmi-5857]] — Event 5857
- [[wmi-5858]] — Event 5858
- [[wmi-5860]] — Namespace =
- [[wmi-5861]] — Namespace =

## BITS

- [[bits-3]] — The BITS service created a new job
- [[bits-59]] — BITS started the
- [[bits-60]] — BITS stopped transferring the

## CodeIntegrity

- [[codeintegrity-3033]] — CreateSection
- [[codeintegrity-3063]] — CreateSection
- [[codeintegrity-3077]] — ValidateSIPolicy
- [[codeintegrity-3089]] — CreateSection

## DNS-Client

- [[dns-client-3008]] — DNS query is completed for the name
- [[dns-client-3020]] — Query response for name

## TS-RCM

- [[ts-rcm-1149]] — Remote Desktop Services

## TS-LSM

- [[ts-lsm-21]] — Remote Desktop Services
- [[ts-lsm-22]] — Remote Desktop Services
- [[ts-lsm-24]] — Remote Desktop Services
- [[ts-lsm-25]] — Remote Desktop Services
