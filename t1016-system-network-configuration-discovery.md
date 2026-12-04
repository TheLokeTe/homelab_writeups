# T1016 System Network Configuration Discovery: a detection query for a discovery burst

![](images/t1016-system-network-configuration-discovery/t1016-banner.jpg)

I ran Atomic Red Team test T1016-1 in my AD lab, looked at what it leaves in Splunk and wrote a detection query that catches it. The query also fires on a quick manual test and gave no false positive on my own PC.

Lab: a Windows 10 workstation (LILY-PC) in a small AD lab, with Sysmon and the Splunk Universal Forwarder sending to a Splunk Enterprise instance. My main PC logs to the same Splunk.

## 1. The test

Atomic test T1016-1 System Network Configuration Discovery on Windows. It needs no admin rights. It starts one `cmd.exe /c` that chains five commands: `ipconfig /all`, `netsh interface show interface`, `arp -a`, `nbtstat -n` and `net config`. I read the commands with `-ShowDetails` before running it.

```powershell
Invoke-AtomicTest -PathToAtomicsFolder C:\Users\lily.smith\Desktop\RedAtomicTeam\atomics\ T1016 -TestNumbers 1 -ShowDetails
Invoke-AtomicTest -PathToAtomicsFolder C:\Users\lily.smith\Desktop\RedAtomicTeam\atomics\ T1016 -TestNumbers 1
```

![](images/t1016-system-network-configuration-discovery/atomic-t1016-01-showdetails.png)

## 2. What I see in Sysmon

Sysmon EventCode 1  gives this process tree:

```
powershell.exe  (the session running Invoke-AtomicTest)
    cmd.exe /c [the five commands chained]
        ipconfig.exe, netsh.exe, arp.exe, nbtstat.exe, net.exe
    hostname.exe and whoami.exe  (started by the PowerShell session itself)
```

- The five tools start under the same `cmd.exe` within about a quarter of a second.
- `hostname.exe` and `whoami.exe` are not part of the test. The PowerShell session launches them on its own, a few milliseconds apart. I did not find which step of the framework triggers them.
- PowerShell script block logging (EventCode 4104) only shows the framework's own code. The commands of the test show up only in Sysmon.

Grouping the events by parent process shows the two cases side by side: PowerShell with 3 distinct children (the framework) and `cmd.exe` with 5 (the technique).

![](images/t1016-system-network-configuration-discovery/atomic-t1016-17-exploration-query-two-parents.png)

## 3. The detection query

A single parent process launches several different discovery binaries within one second.

```
index=* host="LILY-PC" EventCode=1 Image IN ("C:\\Windows\\System32\\whoami.exe", "C:\\Windows\\System32\\HOSTNAME.EXE", "C:\\Windows\\System32\\ARP.EXE", "C:\\Windows\\System32\\ipconfig.exe", "C:\\Windows\\System32\\nbtstat.exe", "C:\\Windows\\System32\\net.exe", "C:\\Windows\\System32\\netsh.exe") | stats dc(Image) as children, range(_time) as seconds, values(Image) as binaries, values(ParentImage) as parent, values(ParentCommandLine) as parent_cmdline by host ParentProcessGuid | where seconds <= 1 and children >= 3
```

Why I built it this way:
- **A list of seven discovery binaries and `dc(Image)`.** It counts distinct tools, not how many times `cmd.exe` runs, so an installer that starts many `cmd.exe` does not count.
- **Grouped by `ParentProcessGuid`.** One group per parent process instance. A PID gets reused, a GUID does not.
- **`range(_time)`.** The seconds between the first and the last event of the group. The test took 0.2 to 0.3 seconds.
- **Threshold of 3.** The framework itself launches two of the listed tools (`hostname` and `whoami`), so 3 keeps a margin of one binary.
- **No filter on the parent program.** A program that starts the tools directly, without `cmd.exe` or `powershell.exe`, is also seen.
- Backslashes are doubled inside the quotes because SPL requires it like that.

## 4. Results

**The test, on LILY-PC.** One row: 5 binaries in 0.192 seconds, with the `cmd.exe /c` command line of the parent.

![](images/t1016-system-network-configuration-discovery/atomic-t1016-20-detection-query-final.png)

**Baseline on my main PC.** All the data available, about two weeks: 149 events from the seven binaries and no parent meets the query. With a threshold of 2 the result is also zero, but that is one machine over two weeks, and in the lab a threshold of 2 would fire on the framework itself.

![](images/t1016-system-network-configuration-discovery/atomic-t1016-21-baseline-main-pc-zero-rows.png)

**Positive control on the main PC.** I typed four discovery commands chained with ampersands in an interactive `cmd` window. 

![](images/t1016-system-network-configuration-discovery/atomic-t1016-22-positive-control-command.png)

The query returned one row: 3 binaries in 0.052 seconds, with the interactive `cmd.exe` as parent. This run used `children >= 2`, and 3 binaries also meet the final threshold of 3. `ipconfig.exe` is not in the group because the outer `cmd` splits the line at each ampersand: it started `cmd /c ipconfig /all` as a separate process and ran the other three itself. This is what the screenshot shows, I did not repeat the test. One chained line is enough to trigger the query with no script needed.

![](images/t1016-system-network-configuration-discovery/atomic-t1016-23-positive-control-main-pc.png)

## Limits found

This query catches the clumsy or automated case but not the stealthy one. It does not see:
- An operator who types the commands slowly, because the one-second window is missed.
- A careful attacker who spreads the commands over time or over several parent processes.
- Discovery that creates no process, for example a program that reads the same information through Windows API calls.

## Things learned

- How to fine-tune an alert on behaviour, not on program execution: the query counts how many different discovery tools one parent launches and how fast, instead of looking for one program name or one command text.
- The structure (who started whom) is more reliable than the text. Searching for `ipconfig` also matched the framework's own code.
- Grouping by parent process instance and counting distinct binaries filters out noise that a plain count of events would not.
- A detection query has to be checked in both directions: it fires on the test, it stays quiet on normal use, and a positive control proves it still fires on another machine.
