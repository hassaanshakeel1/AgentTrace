# What the lab configuration of Sysmon still leaves out

A missing event of a kind in this list proves nothing.

| Event | Left out | Why | Other trace |
|---|---|---|---|
| none | **Reading a file** | Sysmon has no event for it | Security 4663, see `Enable-FileAudit.ps1` |
| 4, 16, 255 | nothing, they cannot be filtered | start, new configuration, errors of Sysmon | - |
| 7 Library loaded | all programs except `node.exe`, unless the library lies in `C:\Users` or `C:\Windows\Temp` | hundreds of events per program | - |
| 10 Process access | all targets except `lsass.exe` and `node.exe` | thousands of events per minute | - |
| 11 File created, 26 File deleted | `C:\Windows\SoftwareDistribution`, `C:\ProgramData\Microsoft\Windows Defender` | Windows Update and Defender write all the time | `$MFT`, `$UsnJrnl` |
| 11 File created | writing into a file that exists already, if it is not replaced | Sysmon reports only new or overwritten files | Security 4663 (WriteData) |
| 12, 13, 14 Registry | everything except places that start programs, hold accounts, or control logging, firewall and Defender | Windows changes thousands of values per minute | time stamps of the registry keys |
| 23 File deleted with a copy | all | the copies would fill the disk | 26 records the deletion |
| 24 Clipboard | all | private content, no use for this lab | - |
| 27, 28 Blocked files | all | they change how the system behaves | 29 records new program files |

Sysmon can also lose events when it is overloaded (event 255), and an administrator can stop it (event 4) or load another configuration (event 16).
