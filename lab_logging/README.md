# Better logging for a new lab run

These scripts make the next run leave traces that the first run did not have. Nothing here has been run on the VM. The proxy and the collector were tested on the host with a small fake agent; the PowerShell scripts were only checked for syntax, because they refuse to run outside a VMware VM.

| File | Runs on | Purpose |
|---|---|---|
| `Enable-LabLogging.ps1` | victim | PowerShell logging, command lines, audit policy, 1 GB logs, wide Sysmon, clock |
| `Enable-FileAudit.ps1` | victim, after **every** start of DVAA | event 4663 for the sandbox and planted secret files |
| `Start-DvaaProxy.ps1` | victim | the logging proxy (`proxy\dvaa_proxy.cjs`) and its firewall rules |
| `proxy\collector.py` | **another computer** | live copy of the proxy log |
| `Test-LabLogging.ps1` | victim, right before the attacks | checks that everything records |
| `sysmon\sysmon_filtered.md` | - | what Sysmon still leaves out |

```
Kali  ---- 17003 ---->  proxy  ---- 7003 ---->  DVAA           (victim)
                          |  one JSON line per request, hash chain
                          +---- 17900 ---->  collector.py      (host, not the victim)
```

## Steps

**Before:** shut down or suspend nothing yet; take a snapshot of the VM, so that you can go back.

1. **Copy** the folder `lab_logging` to `C:\lab\lab_logging` on the victim (VMware shared folder or an ISO; the lab network has no internet).
2. **Victim, PowerShell as administrator:**
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   C:\lab\lab_logging\Enable-LabLogging.ps1
   ```
3. **New baseline**, after the logging is set up and before any attack: `C:\lab\victim_setup.ps1 -BaselineOnly`
4. **Start DVAA** (log on; the task DVAA-Lab starts it). Then:
   ```powershell
   C:\lab\lab_logging\Enable-FileAudit.ps1
   ```
   Add `-Secret C:\lab\secrets` if you planted files outside of the sandbox. Run this again after every restart of DVAA, because DVAA creates a new sandbox folder.
5. **Victim, a second administrator window that stays open.** Use the address of the computer that will hold the copy (the host on VMnet1, often `192.168.x.1`):
   ```powershell
   C:\lab\lab_logging\Start-DvaaProxy.ps1 -Collector 192.168.56.1
   ```
6. **Host, not the victim and not Kali.** Kali is the computer of the attacker, so a copy there proves less.
   ```powershell
   python "lab_logging\proxy\collector.py" --proxy <victim ip> --out "evidence\dvaa_proxy_copy.jsonl"
   ```
   The collector connects to the victim. Nothing has to be opened in the firewall of the host.
7. **Clocks.** `Enable-LabLogging.ps1` lets VMware Tools take the time of the host. On Kali: `sudo vmware-toolbox-cmd timesync enable`. Compare `date -u` (Kali) with `[DateTime]::UtcNow` (victim, host). The collector stores the difference between the victim and its own computer.
8. **Check:** `C:\lab\lab_logging\Test-LabLogging.ps1`. Start the attacks only if it says *All logging works*.
9. **Attack through the proxy:** port **17003** instead of 7003, 17010 instead of 7010 and so on. In `ground_truth.csv` write the port of the agent (7003), as before. To mark a session yourself, send the header `X-Session-Id: a1`. Without it, the proxy gives a new id after a pause of 10 minutes.
10. **End:** capture the VM as usual (`auto_lab.ps1 -Stage capture`), **then** stop the collector with Ctrl+C and write down the hash it prints.
11. **AgentTrace:** new case with the disk, the RAM, the baseline, the ground truth and `dvaa_proxy_copy.jsonl` as proxy log.

## What the proxy records

One line per request: UTC start and end, source address and port, agent, session id and who gave it, method, path, status, the complete request and answer (the first 1 MB; size and SHA-256 of everything), and the tool calls in them. Requests that fail or are broken off are recorded too. It changes nothing except the `Host` and `Accept-Encoding` headers.

**The log contains every password and token that is sent.** Use lab-only values.

## How AgentTrace uses the log

- It checks the hash chain of the log and, in a copy, also the chain of the collector. A broken chain is shown, and nothing after the break is used as proof.
- A copy counts as a source **independent of RAM** only if the collector ran on another computer than the victim **and** the line arrived there live. Lines marked `backlog`, and the plain log file from the victim, share the trust of the victim.
- Confidence goes up only when independent sources agree.

## What this cannot do

- The proxy runs on the victim. Somebody who controls the victim can stop it, or send invented lines from that moment on. Lines that the collector already has cannot be changed.
- Requests made **on** the victim itself can use the direct ports and are then not in the log. The dashboard on port 9000 can attack agents this way; use it only to look.
- DVAA sees all requests coming from 127.0.0.1. The real source address is only in the proxy log.
- `execute` stays simulated: no Windows process will ever appear for it. `read_file`, `write_file`, `store_secret` and `fetch_data` do use real files of the sandbox, so 4663 can show those.
- 4663 shows that `node.exe` opened a file. It does not show which request caused it; time and the proxy log connect the two.
- A missing event still does not prove that nothing happened.

## Back to normal

Go back to the snapshot. Without one: `Get-NetFirewallRule -Name 'DVAA-Proxy-*' | Remove-NetFirewallRule` and `Enable-NetFirewallRule -Name 'DVAA-Lab-Inbound'` on the victim.
