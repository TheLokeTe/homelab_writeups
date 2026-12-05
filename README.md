# Homelab Write-ups

Short write-ups from my personal SOC homelab built while working toward a SOC analyst role. Each one covers the goal, the architecture, and one real problem I ran into and how I diagnosed it!

## Projects

- [Splunk AD Lab Deployment](./splunk-ad-lab-deployment.md) — deploying Sysmon and the Splunk Universal Forwarder across a small Active Directory lab via GPO, and a silent log-subscription failure caused by the Forwarder's virtual service account.
- [Atomic Red Team: T1053.005 Scheduled Task](./red-atomic-team.md) — running an Atomic Red Team test against my own lab, and building a Splunk detection for the created scheduled task that does not fire on legitimate Windows tasks.
- [Atomic Red Team: T1003.001 LSASS Credential Dumping](./t1003-001-lsass-credential-dumping.md) — dumping LSASS memory with Task Manager, parsing it offline with Mimikatz, fighting through two separate Windows Defender layers, and finding the exact point where a Sysmon detection can and can't see the technique.
- [Privilege Escalation Chain](./privilege-escalation-chain.md) — chaining credential theft, Pass the Hash and WMI across the AD lab, from a standard user on one workstation to a full domain compromise with DCSync, with the Splunk detection I built after each phase.
- [Atomic Red Team: T1016 System Network Configuration Discovery](./t1016-system-network-configuration-discovery.md) — running Atomic test T1016-1 in my AD lab and writing a Splunk detection query for the burst of discovery tools it starts, checked against two weeks of my main PC and a positive control.
- [Phishing Analysis: an unsolicited casino email](./phishing-analysis-unsolicited-casino-email.md) — analysing a real suspicious email in an isolated Kali VM with no network: headers and links read as text, reputation checks on every indicator, and a verdict with what to block and what not to, like a shared Google relay IP.
