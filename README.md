# Splunk Investigation: Cerber-Related Activity (BOTS v1)

## 1. Overview

This investigation uses the **Boss of the SOC (BOTS) v1 attack-only dataset** to practise analysing security telemetry in Splunk. The dataset represents activity in a simulated enterprise environment; it is not telemetry from my personal computer or network.

The investigation focused on the internal IP address `192.168.250.100` after searches revealed suspicious SMB activity and multiple Suricata detections associated with Cerber ransomware.

**Assessment:** The available evidence supports a **true positive for Cerber-related suspicious activity**. However, the evidence reviewed does **not** independently confirm that the endpoint was fully compromised, that files were successfully encrypted, or that the observed network communications completed successfully.

## 2. Investigation objectives

- Explore the available telemetry and identify useful data sources.
- Examine Windows Security events related to network-share activity.
- Review Suricata alerts associated with the suspected endpoint.
- Correlate the available evidence without treating an alert or access check as proof of a successful action.
- Record a cautious assessment and recommend appropriate next steps.

## 3. Dataset and scope

- **Dataset:** Splunk BOTS v1 — attack-only
- **Environment represented:** Simulated WayneCorp enterprise
- **Primary search focus:** `192.168.250.100`
- **Relevant server observed:** `we9041srv`
- **Account observed in SMB events:** `bob.smith`

All findings below are limited to the events and fields examined during this exercise. The investigation did not establish the full initial-access vector or reconstruct every stage of the incident.

## 4. Data exploration

To understand which data sources were available, I counted events by sourcetype:

```spl
index=botsv1 earliest=0
| stats count by sourcetype
| sort - count
```

The dataset included Windows Security logs, Sysmon telemetry, Suricata events, and network-related sources such as SMB, DNS, IP, HTTP and TCP streams.

I also reviewed the distribution of Windows Security event codes:

```spl
index=botsv1 sourcetype="WinEventLog:Security" earliest=0
| stats count by EventCode
| sort - count
```

The results included a substantial number of Event ID `4624` successful logon records. The search did not return Event ID `4625` failed logon records in the scope examined. This alone does not establish whether failed authentication activity occurred elsewhere in the dataset.

## 5. SMB and Windows Security investigation

Searching Windows Security events for the suspected IP revealed network-share activity involving `we9041srv` and `we8105desk`.

The relevant event types included:

- **5140:** A network share was accessed.
- **5145:** A detailed network-share access check was performed.

A search used to review the relevant records was:

```spl
index=botsv1 sourcetype="WinEventLog:Security" "192.168.250.100" earliest=0
| stats count by EventCode, host
| sort - count
```

The Event ID `5145` records included activity on `we9041srv` with:

- Account: `bob.smith`
- Share: `\\*\\fileshare`
- Source address: `192.168.250.100`
- Relative target names containing files such as `# DECRYPT MY FILES #.vbs`, `.url`, `.txt`, `.html`, and a Cerber-related `.cerber` file.

These filenames are suspicious in the context of ransomware-related activity. However, **Event ID 5145 records an access check; it does not by itself prove that a file was successfully written, modified, or encrypted.**

The account `bob.smith` is the account recorded in these events. The evidence does not establish who was physically operating the source machine or whether the account owner initiated the activity.

## 6. Suricata investigation

I reviewed Suricata events containing the suspected IP and grouped them by event type:

```spl
index=botsv1 sourcetype=suricata "192.168.250.100" earliest=0
| stats count by event_type
| sort - count
```

The results included flow, DNS, alert, HTTP, file-information and TLS events. This helped distinguish ordinary network-flow records from actual Suricata alert records.

I then examined alert events:

```spl
index=botsv1 sourcetype=suricata event_type=alert "192.168.250.100" earliest=0
| stats count by src_ip dest_ip alert.signature alert.severity
| sort - count
```

Notable detections included:

| Source | Destination | Suricata signature | Severity |
|---|---|---|---:|
| `192.168.250.100` | `85.93.0.0` | `ETPRO TROJAN Ransomware/Cerber Checkin 2` | 1 |
| `192.168.250.100` | `192.168.250.20` | `ETPRO TROJAN Ransomware/Cerber Onion Domain Lookup` | 1 |
| `192.168.250.100` | `54.148.194.58` | `ET POLICY Possible External IP Lookup ipinfo.io` | 1 |
| `85.93.4.54` | `192.168.250.100` | `ETPRO TROJAN Ransomware/Cerber Checkin Error ICMP Response` | 1 |
| `85.93.43.236` | `192.168.250.100` | `ETPRO TROJAN Ransomware/Cerber Checkin Error ICMP 1 Response` | 1 |
| `85.93.16.47` | `192.168.250.100` | `ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 582` | 2 |
| `192.168.2.50` | `192.168.250.100` | `ET SCAN Behavioral Unusual Port 445 traffic, Potential Scan or Infection` | 3 |

Suricata severity `1` is the highest-priority severity level in the convention used by these alerts. These are **detection signatures**, not proof by themselves that the associated activity succeeded.

The `85.93.0.0` destination should be treated cautiously; the available result does not establish that it represents a specific individual host. Similarly, the Tor-relay signature does not prove that a user intentionally used Tor or that Cerber used Tor.

The alert records showed `action=allowed` where inspected. This means the traffic was not shown as blocked by that Suricata action field.

## 7. DNS event review

I inspected the Suricata event associated with the Cerber-related DNS alert. The event showed:

- Source: `192.168.250.100`
- Destination: `192.168.250.20`
- Destination port: `53` (DNS)
- Queried name: `cerberhhyed5frqa.xmfir0.win`
- Suricata signature: `ETPRO TROJAN Ransomware/Cerber Onion Domain Lookup`
- Alert severity: `1`

The DNS response included `NXDOMAIN`, meaning the queried name was reported as non-existent or not resolvable by the DNS response. This does not prove that all malware communication failed or that the endpoint was safe.

Although the Suricata signature contains the word “Onion,” the queried name observed in this event was a `.win` domain, not a literal `.onion` domain. The finding should therefore be described as a **Cerber-associated DNS detection**, not as proof of a successful onion-service connection.

## 8. Other observations and limitations

- A successful Event ID `4624` network logon was observed from `192.168.2.50` to `we8105desk` using the `Administrator` account and NTLM. The evidence reviewed did not establish a connection between this event and the Cerber-related activity, so it is not treated as part of the confirmed attack chain.
- The investigation identified Sysmon as an available telemetry source, but did not complete a detailed Sysmon process-tree investigation. No conclusion about the initial execution process is made here.
- Splunk `_time` and the raw Suricata timestamp showed a timezone difference in the records inspected. A precise cross-source timeline should not be asserted without normalising timestamps first.
- Event counts can vary with search terms, filters and time-range settings. Counts from different searches should not be treated as directly comparable unless their conditions are identical.
- The reviewed evidence does not establish the initial infection vector, successful encryption, total impact, or the identity of the person operating the suspected endpoint.

## 9. SOC assessment

| Item | Assessment |
|---|---|
| Classification | **True positive for Cerber-related suspicious activity** |
| Suspected endpoint | `192.168.250.100` |
| Potentially affected server | `we9041srv` |
| Account observed | `bob.smith` |
| Priority | **High** |
| Confirmed encryption | Not established |
| Confirmed full endpoint compromise | Not established |

The combination of Cerber-specific Suricata detections and suspicious ransomware-related filenames in SMB access-check records makes this more than an isolated generic alert. The activity warrants escalation. The assessment is limited to the suspicious activity observed; it does not claim that successful encryption or the full compromise of the endpoint has been proven.

## 10. Recommended next steps

If this were an active enterprise incident, the next steps would be:

1. Escalate the case to the incident-response team for validation and coordinated handling.
2. Assess whether `192.168.250.100` should be isolated, following the organisation's containment procedures and business-impact considerations.
3. Examine endpoint telemetry from `192.168.250.100` to identify the process responsible for the suspicious activity and establish its execution chain.
4. Investigate `we9041srv` for actual file creation, modification, rename activity, encryption indicators and the scope of affected shares.
5. Correlate authentication, SMB, endpoint and network records after normalising timestamps.
6. Review other hosts and shared folders for similar indicators.
7. Preserve relevant logs and forensic evidence before making changes that could destroy evidence.

## 11. Skills practised

- Navigating and exploring a multi-source Splunk dataset.
- Using SPL commands such as `stats`, `sort`, `table` and search filters.
- Distinguishing Windows Security event types relevant to network-share activity.
- Separating Suricata flow records from alert records.
- Interpreting IDS signatures, severity and action fields cautiously.
- Reviewing DNS telemetry and interpreting `NXDOMAIN`.
- Correlating endpoint, account, server and network evidence without treating them as interchangeable.
- Writing an evidence-based SOC assessment and identifying investigation gaps.

## 12. Conclusion

This exercise identified multiple indicators associated with Cerber ransomware activity around `192.168.250.100`, alongside suspicious SMB-related filenames observed on `we9041srv`. The evidence supports escalation as a high-priority true positive for Cerber-related suspicious activity.

The investigation deliberately distinguishes suspicious indicators from confirmed impact: successful file encryption, full endpoint compromise, the initial infection vector and the identity of the operator were not established by the records examined.

---

**Dataset note:** This report analyses the historical Splunk BOTS v1 attack-only training dataset and describes the simulated environment represented in that dataset. It does not describe an incident on my personal device or network.
