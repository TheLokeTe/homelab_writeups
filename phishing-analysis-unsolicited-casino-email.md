# Phishing Analysis: unsolicited casino email ("Flash Alert")

![](images/phishing-analysis-unsolicited-casino-email/phishing-banner.jpg)

## Handling

- The email was saved as an .eml file without opening it on the main PC. Its SHA-256 was recorded on the PC and checked on the analysis VM: both match.
- Analysis VM: Kali on Proxmox (VM 102). A clean snapshot and a pre-analysis snapshot were taken first.
- Both virtual NICs were set to disconnected in Proxmox (link_down=1) before the email was opened for securing and isolating in case of any misclicks in the email.
- The email was opened in Thunderbird with remote content blocked. Headers and links were read as text from Message Source.
- This email was sent to my email as most of us receive these daily and just ignore it so for this reason I'm censoring my email and name.

![](images/phishing-analysis-unsolicited-casino-email/phishing-01-proxmox-snapshot-clean.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-02-get-filehash-pc.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-03-get-filehash-pc-path.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-04-scp-to-kali.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-05-sha256sum-kali.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-06-proxmox-snapshot-pre-analysis.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-07-proxmox-nic-disconnect.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-08-proxmox-nics-link-down.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-09-kali-network-disconnected.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-10-kali-network-menu.png)

## Section 1: Email Description and Artefacts Collected

I got this on the junk folder email for an online casino ("Legends Palace") received on 26 Nov 2026. The subject uses urgency ("Ending soon!") and an offer of £120 for a £20 deposit. The body promotes a 500% welcome bonus up to £500 plus 200 free spins, with SIGN UP and CLAIM BONUS buttons. The display name is built from the recipient's own alias. The message has an HTML part and a plain text part.

Artefacts Retrieved

| Field             | Value                                                                                       |
| ----------------- | ------------------------------------------------------------------------------------------- |
| Sender            | frances[.]jones@ewq[.]shadowduel[.]com                                                      |
| Reply-to          | frances[.]jones@ewq[.]shadowduel[.]com                                                      |
| Date              | Thu, 26 Nov 2026 18:02 UTC                                                                  |
| Sending Server IP | 209[.]85[.]161[.]46                                                                         |
| Reverse DNS       | mail-oo1-f46[.]google[.]com                                                                 |
| Recipients        | My email                                                                                    |
| Subject           | Flash Alert: Deposit £20, play with £120 (Ending soon!)                                     |
| URL               | hxxps[://]casinosbonuss[.]com/ (path and query removed; every button points to this domain) |
| Attachments       | None.                                                                                       |

![](images/phishing-analysis-unsolicited-casino-email/phishing-11-thunderbird-list.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-12-date.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-13-thunderbird-remote-content-blocked.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-14-email-body.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-15-thunderbird-view-source.png)

## Section 2: Artifact Analysis

Email artefacts

- Authentication-Results from the receiving server: spf=pass (the sending IP is permitted by the sender domain), dkim=pass (signature verified for the sender domain) and dmarc=bestguesspass. The email is not spoofed: the sender controls the domain or is authorised to send for it. Even if it isn't a spoofed sender, it doesn't mean it's not malicious!
- Delivery path: Google mail relay, then Microsoft Exchange Online Protection, then the mailbox.
- Return-Path matches the sender address.
- The plain text part shows that every link goes to casinosbonuss[.]com. Each link carries a different long token, consistent with per-recipient click tracking.

![](images/phishing-analysis-unsolicited-casino-email/phishing-16-message-source-auth-headers.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-17-return-path.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-18-display-name-contact.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-19-plain-text-links.png)

Network artefacts

- 209[.]85[.]161[.]46 (sending IP): AbuseIPDB 0% and listed as a whitelisted Google subnet. VirusTotal 1 of 92. It is shared Google mail infrastructure.
- 185[.]176[.]220[.]188 (hosts the link domain): AS39845, 2 Cloud Ltd, Riga, Latvia. AbuseIPDB 2% with 16 reports from 3 reporters. VirusTotal 2 of 92 (Criminal IP and Webroot malicious, Abusix and alphaMountain spam). Weak reputation compared with the domain.

![](images/phishing-analysis-unsolicited-casino-email/phishing-20-virustotal-sending-ip.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-21-abuseipdb-sending-ip.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-22-abuseipdb-link-ip.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-23-virustotal-link-ip.png)

Domain artefacts (DomainTools)

| Domain                     | Registrar | Created               |
| -------------------------- | --------- | --------------------- |
| shadowduel[.]com (sender)  | NameCheap | 2025-03-27 (618 days) |
| casinosbonuss[.]com (link) | GoDaddy   | 2026-08-10 (117 days) |

- Both use Cloudflare nameservers and both are listed as "Registered And No Website".
- shadowduel[.]com resolves to a Linode server in Atlanta. casinosbonuss[.]com resolves to 185[.]176[.]220[.]188.
- Different registrars and different hosting: there is no evidence that the same party owns both domains.

![](images/phishing-analysis-unsolicited-casino-email/phishing-24-domaintools-shadowduel.png)

![](images/phishing-analysis-unsolicited-casino-email/phishing-25-domaintools-casinosbonuss.png)

Web artefacts

- VirusTotal URL reports for casinosbonuss[.]com: 13 of 93 (http) and 15 of 93 (https). BitDefender, ESET, Fortinet, Kaspersky, Sophos and others report phishing, Webroot reports malicious.
- VirusTotal recorded HTTP 200 with text/html, while DomainTools lists no website. The two sources conflict and the page content was not seen.
- A screenshot attempt with URL2PNG returned an error, so the landing page was not observed.
- The URL was defanged with CyberChef.

![](images/phishing-analysis-unsolicited-casino-email/phishing-26-virustotal-url-http.png)
![](images/phishing-analysis-unsolicited-casino-email/phishing-27-virustotal-url-https.png)

![](images/phishing-analysis-unsolicited-casino-email/phishing-28-url2png-error.png)

Limits

- The landing page was not analysed, so credential theft or payment fraud is not confirmed.
- Ownership of the sender domain and the link domain was not linked.
- Most of the reputation data comes from third parties.

## Section 3: Suggested Defensive Measures

- Not requesting a block for 209[.]85[.]161[.]46: it is shared Google mail infrastructure and blocking it would drop legitimate email.
- Requesting a web proxy and DNS block for casinosbonuss[.]com.
- Requesting an email gateway block for the sender address frances[.]jones@ewq[.]shadowduel[.]com.
- Not requesting a block for the whole shadowduel[.]com domain: its ownership and other uses are unknown.
- Searching mail, proxy and DNS logs for other recipients of the same sender or subject and for any visit to casinosbonuss[.]com.
- Advising the recipient not to click and to delete the email.

## IoCs (defanged)

| Type | Value | Note |
|---|---|---|
| Domain | casinosbonuss[.]com | link destination, 117 days old |
| IP | 185[.]176[.]220[.]188 | hosts the link domain |
| Email | frances[.]jones@ewq[.]shadowduel[.]com | sender |
| Domain | shadowduel[.]com | sender domain |
| SHA-256 | 40e6e7860518c3d2491c5a0c62d1df4ffcc6b98cefc9c32c7a0f30ed3a139b0f | the .eml file |

## Conclusion

Verdict: malicious, probable phishing or scam. Confidence: medium.

The email is authenticated (SPF, DKIM and DMARC pass), so it is not spoofed. It is judged malicious because every link goes to casinosbonuss[.]com, a 117-day-old domain unrelated to the sender and flagged as phishing by 13 to 15 of 93 vendors on VirusTotal. The landing page was not observed.

With this I learned how to analyse a malicious/spam email with all the cautions and procedures to rightly check this as a true positive if it was sent as an alert on a SOC environment without escalating as this doesn't need it!
