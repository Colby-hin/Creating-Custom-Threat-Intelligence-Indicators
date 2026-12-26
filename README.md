# Creating Custom Threat Intelligence Indicators

**Colby Hinchy** · Log(N) Pacific Cyber Range · December 25, 2026

My goal was to save IPs from failed logons as custom indicators in Microsoft Sentinel. I could then check other logs for the same addresses without retyping them in each query.

## Choosing the IP addresses

I first went to **Advanced Hunting** in the Microsoft Defender portal and set the time range to **Last 24 hours**. I grouped the events in `DeviceLogonEvents` by public IP address and action type.

<details>
<summary>Public logon query</summary>

[`01-public-logons.kql`](queries/01-public-logons.kql)

```kql
DeviceLogonEvents
| where RemoteIPType == "Public"
| summarize Count = count() by RemoteIP, ActionType
| order by Count desc
```

</details>

[![Advanced Hunting query and all the public logon rows visible in my 24-hour results](screenshots/01-public-logons.png)](screenshots/01-public-logons.png)

I chose **216.225.206.228** (57 failed logons) and **94.26.68.60** (42). The repeated failures caught my attention, but they didn’t prove either IP was malicious.

## Creating the indicators in Intel explorer

I then went to **Threat intelligence → Intel explorer → Indicators** and selected **New**. In the **New TI object** panel, I chose **Indicator** as the object type.

<details>
<summary>Intel explorer and the New TI object menu</summary>

[![Threat intelligence in the Defender navigation panel and New under the Indicators tab](screenshots/02-intel-explorer.png)](screenshots/02-intel-explorer.png)

[![Indicator selected in the New TI object menu](screenshots/03-new-ti-object.png)](screenshots/03-new-ti-object.png)

</details>

I created a separate IPv4 indicator for each address and named both `Malicious Behavior` so I could look them up together. I used `Custom` and `CustomH` as the sources. I gave the indicators different confidence scores and expiration dates so I could see how those settings appeared in the logs.

I selected `InitialAccess` as the kill chain phase for both indicators because I was looking at repeated attempts to sign in.

| IPv4 address | Indicator type | Source | Confidence | TLP | Severity | Valid until |
|---|---|---|---:|---|---:|---|
| `216.225.206.228` | Anomalous activity, malicious activity | `Custom` | 97 | Amber | 3 | Feb 25, 2027 |
| `94.26.68.60` | Anomalous activity | `CustomH` | 90 | White | 4 | Mar 1, 2027 |

<details>
<summary>216.225.206.228 · Custom · Both screenshots of the indicator form</summary>

[![The complete first capture for 216.225.206.228 showing the pattern, activity types, dates and Custom source](screenshots/04-custom-indicator.png)](screenshots/04-custom-indicator.png)

[![Description, confidence 97, Amber, severity 3 and Add for the first IP](screenshots/05-custom-settings.png)](screenshots/05-custom-settings.png)

</details>

<details>
<summary>94.26.68.60 · CustomH · Both screenshots of the indicator form</summary>

[![The complete first capture for 94.26.68.60 showing the pattern, activity type, dates and CustomH source](screenshots/06-customh-indicator.png)](screenshots/06-customh-indicator.png)

[![Confidence 90, White, severity 4 and Add for the second IP](screenshots/07-customh-settings.png)](screenshots/07-customh-settings.png)

</details>

<details>
<summary>First indicator in Intel explorer and Advanced Hunting</summary>

I filtered Intel explorer by the source `Custom` to confirm that **216.225.206.228** appeared in the list.

[![Intel explorer filtered to Custom with 216.225.206.228 highlighted](screenshots/08-first-saved.png)](screenshots/08-first-saved.png)

I expanded the record in Advanced Hunting. `ObservableValue` showed **216.225.206.228**, and the confidence score and expiration date matched what I entered.

[![Expanded first indicator with the observable value, dates and confidence score](screenshots/09-expanded-indicator.png)](screenshots/09-expanded-indicator.png)

</details>

## Finding my indicators in the shared workspace

After adding the second IP, I checked both addresses and their sources in Intel explorer.

[![Both IPv4 indicators listed together in Intel explorer](screenshots/10-both-saved.png)](screenshots/10-both-saved.png)

Back in **Advanced Hunting**, I searched `ThreatIntelIndicators` for `Malicious Behavior`. The name alone returned four records, even though I had only created two. Filtering by source and creation date narrowed the results to my two entries from December 25.

<details>
<summary>Search by name and results after filtering by source and date</summary>

[![Four records with the same name, including my two highlighted records](screenshots/11-name-query.png)](screenshots/11-name-query.png)

[`02-verify-indicators.kql`](queries/02-verify-indicators.kql)

```kql
ThreatIntelIndicators
| where Data.name == "Malicious Behavior"
| where SourceSystem in ("Custom", "CustomH")
| where startofday(Created) == datetime(2026-12-25)
```

[![My query and both records after filtering by source and date](screenshots/12-filtered-indicators.png)](screenshots/12-filtered-indicators.png)

</details>

## Building a reusable IP list

Each indicator had its own row. I used `make_set()` to collect the IPs from `ObservableValue` into one list without duplicates. I used `toscalar()` to pull that list out of the result table and `let` to name it `BadIPs` for the rest of the query.

<details>
<summary>KQL for the BadIPs list</summary>

[`03-build-ip-list.kql`](queries/03-build-ip-list.kql)

```kql
let BadIPs = toscalar(
    ThreatIntelIndicators
    | where TimeGenerated > ago(365d)
    | where Data.name == "Malicious Behavior"
    | where SourceSystem in ("Custom", "CustomH")
    | where startofday(Created) == datetime(2026-12-25)
    | summarize make_set(ObservableValue)
);
print(BadIPs);
```

</details>

I ran `print(BadIPs)` and confirmed that the list contained just **94.26.68.60** and **216.225.206.228**.

[![My full KQL query and the expanded BadIPs array with both IPs](screenshots/13-badips.png)](screenshots/13-badips.png)

## Checking logon events against my indicators

I kept the `let BadIPs` block and replaced `print(BadIPs);` with a search of `DeviceLogonEvents`. I ran both parts together so `where RemoteIP in (BadIPs)` could check each logon against my two indicators.

<details>
<summary>Full KQL query for matching logons</summary>

[`04-check-logons.kql`](queries/04-check-logons.kql)

```kql
let BadIPs = toscalar(
    ThreatIntelIndicators
    | where TimeGenerated > ago(365d)
    | where Data.name == "Malicious Behavior"
    | where SourceSystem in ("Custom", "CustomH")
    | where startofday(Created) == datetime(2026-12-25)
    | summarize make_set(ObservableValue)
);
DeviceLogonEvents
| where RemoteIP in (BadIPs)
| project TimeGenerated, AccountName, DeviceName, RemoteIP, ActionType
```

</details>

[![The full compound query and 17 visible failed logons from 94.26.68.60 on December 12](screenshots/14-matching-logons.png)](screenshots/14-matching-logons.png)

All 17 rows in the screenshot show failed logons from **94.26.68.60** on `corp-sa01-1012`. In the first 35 seconds, I counted 10 attempts across five account names (`administrator`, `hp`, `admin`, `user` and `pc`).

## Summary

I created two custom IPv4 indicators in Microsoft Sentinel on December 25. Using that list, I found logon attempts from December 12. This showed me how I could use a new indicator to look back through earlier activity without typing the IP address into each query.
