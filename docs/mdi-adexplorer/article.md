# Both MDI sensors were healthy. Where did my ADExplorer query go?

“Did you see me take a snapshot of Active Directory?”

Sometimes at a red team debrief, the defenders tell me the alert they expected never fired.

If they use Microsoft Defender for Identity (MDI), I start with the domain controller (DC) I connected to. Did it have a sensor, and was Windows auditing enabled on it?

“We have a GPO for that.” What if the Group Policy Object missed the one DC I used? Events still come in from the others, and MDI still raises alerts.

In my lab I could see LDAP queries against the right DC in Advanced Hunting. What I couldn’t find was the one I’d just run.

I set up two Active Directory (AD) domains, one with the MDI v2.x sensor and the other with v3.x, and took a snapshot of each with ADExplorer.

Both sensors showed Healthy. I was looking for ADExplorer’s initial search from the domain root, `(objectGUID=*)`. **I found it in `IdentityQueryEvents` only in the v2.x lab.**

I wanted to know what that meant for a rule I already had. First I had to sort out a mistake I’d made with Windows auditing.

## 1. “We’ve configured auditing.” What did you check?

### I meant to audit writes. I granted them instead.

I start on the DC that handled the request.

```powershell
# Check the effective audit policy on this server.
auditpol /get /category:*

# If it differs from what you expected, check which GPOs applied.
New-Item -ItemType Directory -Path C:\Temp -Force | Out-Null
gpresult /h C:\Temp\rsop.html /scope computer
```

`auditpol` tells me which audit policies are in effect on that server right now. If the output looks wrong, I use `gpresult` to check which GPOs actually applied to the computer. Did my audit GPO make it onto this DC? Are we configuring both the old category-level policies and the advanced subcategories?

I could have stared at that `auditpol` output all day and still missed my mistake.

Say I want to see a particular operation on an AD object in event 4662. Enabling **Audit Directory Service Access** is only part of it. I also need an entry in the object’s system access control list (SACL) that covers that operation.

I opened the domain’s properties, went to **Security → Advanced**, added an entry for **Everyone** and went ahead with the tests.

I only noticed what I’d done when I went back through the screenshots for this article.

**I’d added an Allow entry for Everyone on the Permissions tab.** I’d meant to use the Auditing tab.

I’d given Everyone permission to perform the very writes I wanted to audit. I’m glad this was my lab.

Here’s what I’d check in **Active Directory Users and Computers**. Turn on **View → Advanced Features**, open the domain’s properties, then go to **Security → Advanced**.

| Tab | What I check |
|---|---|
| **Auditing** (SACL) | Principal, type (success or failure), **Applies to** and the specific operations to audit |
| **Permissions** (DACL) | What I actually allowed or denied, which object classes it applies to and which child objects inherit it |

If you make the same mistake, adding the right audit entry leaves the original permission in place. Check where it propagated and remove the permission you granted by mistake.

### What does v3.x configure for you?

With v2.x I configured Advanced Audit Policy, NTLM auditing and the domain root SACL myself. For v3.x, open **Settings → Identities → General → Advanced features** in the Defender portal. There are two switches here.

![Automatic Windows auditing configuration and automatic sensor activation are separate settings.](img/advanced-features.png)

- **Automatic sensor v3.x activation** activates the sensor on eligible servers.
- **Automatic Windows auditing configuration** checks the supported Windows audit settings every 24 hours and configures what’s missing.

If someone tells me the sensor came on automatically, I still check the other switch. A domain GPO can conflict with audit settings applied locally. The domain root SACL lives on an AD object, so replication and inheritance also matter.

It works the other way around, too. Microsoft lists a [known issue](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection) where a v3.x health warning can persist even when auditing has been configured correctly by hand. Either way, I end up back on the DC.

### Did you set up a DSA after installing v2.x?

There’s another setting that’s easy to miss. Try following Microsoft’s [v2.x installation instructions](https://learn.microsoft.com/en-us/defender-for-identity/deploy/install-sensor) from start to finish. You won’t come across a step to configure a Directory Service Account (DSA).

Now open the [full deployment guide](https://learn.microsoft.com/en-us/defender-for-identity/deploy/deploy-defender-identity). For v2.x, Windows event auditing is step 6. The DSA is step 7.

I hadn’t configured a dedicated DSA in my v2.x lab either. The sensor was healthy. I could see LDAP queries. I even had MDI alerts. So what was I missing?

The sensor itself queries AD, for example to look up an account it’s seen in traffic or in an event. Without a dedicated DSA, a v2.x sensor can still make LDAP lookups within its own domain. It [needs a DSA](https://learn.microsoft.com/en-us/defender-for-identity/deploy/directory-service-accounts) for things like looking up entities in another domain or using SAM-R to retrieve the membership of a machine’s local Administrators group. [The v3.x sensor uses LocalSystem for AD lookups](https://learn.microsoft.com/en-us/defender-for-identity/deploy/deploy-sensor-v3).

So far I’ve been checking settings. Let’s change something in AD and see if I can piece it back together afterwards.

### Add a user to a group. Now take them out again.

Imagine getting an alert that someone added a user to Domain Admins. You open the group, and the user is already gone.

You already know the user was added. What if you want to flag accounts that get added and removed within minutes? That’s why I checked whether MDI would show me both changes.

To try this in your lab, pick one writable DC and a test global security group that grants no privileges. Add a test user, confirm the change, then remove the user through the same DC.

I check the Security log on that DC first. With success auditing for **Audit Security Group Management**, I’m looking for event 4728 for the addition and 4729 for the removal. For each, I check who made the change, the group and the member. The audit requirements here differ from those for 4662.

Then I open [`IdentityDirectoryEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identitydirectoryevents-table) in Advanced Hunting for the same time window. I start without filtering on `ActionType` or guessing which column holds the group name.

```kusto
// In Advanced Hunting, include time on either side of the test.
IdentityDirectoryEvents
| project Timestamp, ActionType, DestinationDeviceName,
          AccountUpn, AccountName, AccountSid, TargetAccountUpn,
          AdditionalFields, ReportId
| order by Timestamp asc
```

I don’t assume there’s a one-to-one mapping between Windows events and rows in Advanced Hunting.

I ran the test in both labs. I added and removed a user once in the v2.x lab, after fixing the audit configuration. In the v3.x lab I did it three times, changing groups along the way.

| Operation | DC Security event | Found in `IdentityDirectoryEvents` on v2.x | Found on v3.x |
|---|---:|---:|---:|
| Add member | 4728 | 1 of 1 | 3 of 3 |
| Remove member | 4729 | 1 of 1 | **0 of 3** |

On the v3.x DC I had a 4729 for each removal. In `IdentityDirectoryEvents` all I could see were the three additions.

My first thought was ingestion delay. Even the additions had taken about 8–12 minutes to show up.

I checked again the next day, this time looking at every row for that DC in the same window, with no filter on `ActionType`. **Still no removals.**

I don’t know why. Three attempts in one lab tell me very little about v3.x elsewhere. A rule looking for both changes in `IdentityDirectoryEvents` would have missed all three in this lab.

If I’d stopped at “the addition showed up, so the test passed,” I’d never have noticed.

Here’s what I’d use to put the two changes together on v2.x.

- **Who made the change?** Both `AccountUpn` and `AccountName` were empty. The actor’s SID was in `AccountSid` and their name was in `AdditionalFields["ACTOR.ACCOUNT"]`. The member’s UPN was in `TargetAccountUpn`.
- **Which group?** I found it under `TO.GROUP` in `AdditionalFields` for additions and `FROM.GROUP` for the removal I could see on v2.x.
- **Add or remove?** Both actions had the same `ActionType`, `Group Membership changed`. The field that told me was `MembershipChange` in `AdditionalFields`, with the value `added` or `removed`.

What if all I did was look up who was in Domain Admins?

## 2. What does an ADExplorer snapshot leave behind?

Once I have an ordinary domain user’s credentials on an engagement, I often use [Active Directory Explorer (ADExplorer)](https://learn.microsoft.com/en-us/sysinternals/downloads/adexplorer) to take a snapshot of AD.

Say I can change the membership of a group that has admin rights on another server. I can look for relationships like that offline. The snapshot contains the objects and attributes my account can read over LDAP. It doesn’t give me a copy of the DC’s password database.

![Taking a snapshot in ADExplorer against one of the lab DCs.](img/adexplorer-snapshot.png)

I can spend the rest of the afternoon going through the snapshot without sending another LDAP query to your DC. That leaves the initial collection as the part I’d want to catch.

On past engagements I’ve taken snapshots without triggering a built-in MDI alert. At one client running the v2.x sensor, I could still find ADExplorer’s initial search in [`IdentityQueryEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identityqueryevents-table).

In my tests, ADExplorer first enumerated objects with a whole-subtree search for `(objectGUID=*)` from the domain root. It then read individual objects with `base` scope. I was hunting for that first search.

```kusto
IdentityQueryEvents
| where ActionType =~ "LDAP query"
| extend P = todynamic(AdditionalFields)
| extend BaseObject   = replace_regex(tolower(tostring(P.BaseObject)), @"\s+", ""),
         SearchScope  = tostring(P.LdapSearchScope),
         SearchFilter = replace_regex(tolower(tostring(P.SearchFilter)), @"\s+", "")
| where SearchScope =~ "WholeSubtree"
| where SearchFilter == "(objectguid=*)"
| where BaseObject matches regex @"^dc=[^,]+(,dc=[^,]+)+$"
| project Timestamp, QueryType, DeviceName, IPAddress, AccountUpn, DestinationDeviceName, BaseObject
```

`WholeSubtree` includes the starting object and everything below it. The last regex looks for a base with at least two `DC=` components, such as `DC=example,DC=local`. That fit my labs. Check your actual base DNs before using it.

I kept the output narrow for the screenshot. For a custom detection, keep the original `Timestamp` and `ReportId` and include the entities your [rule requires](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules).

I can send that exact search from a script. A matching row tells me the search was recorded. I still need evidence for which tool ran, whether the snapshot finished writing to disk and whether anyone was doing anything suspicious.

### Two DCs, both healthy

Both DCs ran Windows Server 2022. I could see both in the same Defender tenant.

![Both DCs show Healthy in the Defender portal.](img/sensor-list.png)

| Lab setup before I corrected the v2.x permissions | v2.x | v3.x |
|---|---|---|
| Sensor build | `2.255.19404.1655` | `3.0.10.445` |
| Portal | Healthy, no open health issues | Healthy, no open health issues |
| Auditing | Advanced Audit Policy and NTLM auditing via GPO, with the domain root mistake above | Automatic configuration enabled |
| Sensor access to AD | No dedicated DSA | LocalSystem |

I’d already taken the snapshots and run the LDAP searches when I spotted my mistake with the two tabs. That Allow entry for Everyone could have changed what my test account was able to do. I removed the Allow entry, set up auditing and went back to the same Windows machine. I took another snapshot in each lab and ran all eight searches again.

These were two separate domains. I didn’t migrate a single DC and test it before and after. I can tell you what differed between the labs. I can’t attribute every difference to the sensor version.

### Four snapshots in each lab

I started on a Windows machine joined to neither domain, with no Microsoft Defender for Endpoint (MDE). I picked the target DC explicitly and authenticated over NTLM as an ordinary user in each domain.

I took two snapshots per lab, then came back another day and took a third. I took the fourth after fixing the v2.x permissions. The table leaves out the separate connection tests in section 4.

| ADExplorer run | v2.x | v3.x |
|---|---|---|
| First | 1 `AllObjectGuid` row | No match |
| Second | 1 `AllObjectGuid` row | No match |
| Third | 1 `AllObjectGuid` row | No match |
| Fourth, after the fix | 1 `AllObjectGuid` row | No match |

On v2.x I saw the initial search from the domain root. I didn’t get a row for every object ADExplorer went on to read. On v3.x I couldn’t find even that first row.

Here’s the hunt across both DCs from my first round of testing. Look at `DestinationDeviceName`.

![All three AllObjectGuid rows in this window point to the v2.x DC.](img/rule-objectguid-v2.png)

The screenshot covers the first two snapshots. **One of those three rows came from my script.** I took the other two snapshots outside that time window.

So did I filter out the v3.x row with my own KQL?

## 3. Two searches against the same v3.x DC

If I start by looking for the literal string `(objectGUID=*)`, I’m assuming I know how the filter will appear in the table. So I pulled all the LDAP queries for the test window, with no restrictions on the search filter or source.

```kusto
// Set the time range from before the connection to after the test.
// Replace the sample DC names with your own.
// For all events on one DC, keep only its FQDN and remove the entire "where Protocol" line.
IdentityQueryEvents
| where DestinationDeviceName in~ ("dc01.example.local", "dc02.example.local")
| where Protocol =~ "Ldap" or ActionType =~ "LDAP query"
| extend P = todynamic(AdditionalFields)
| project Timestamp, IngestedAt = ingestion_time(), ReportId,
          DestinationDeviceName, DeviceName, IPAddress, AccountUpn, AccountSid,
          QueryType, InnerAction = tostring(P.ActionTypeInner),
          BaseObject = tostring(P.BaseObject),
          Scope = tostring(P.LdapSearchScope), Filter = tostring(P.SearchFilter),
          Query, AdditionalFields
| order by DestinationDeviceName asc, Timestamp asc
```

I’d already made this mistake once. One of my tests looked for users with a service principal name (SPN). Here’s the filter I sent.

```text
(&(objectCategory=user)(servicePrincipalName=*))
```

I’d marked it as a filter mismatch. When I opened the row, `SearchFilter` in `AdditionalFields` had a distinguished name (DN) where I’d expected `objectCategory=user`. It read `objectCategory=CN=Person,CN=Schema,CN=Configuration,...`, with extra spaces between the filter clauses.

In section 2 I used `tolower()` and stripped whitespace to match `(objectGUID=*)`. Do that to `(cn=Domain Admins)` and you get `(cn=domainadmins)`. That space was part of the group name.

I also checked the timing. Comparing `Timestamp` with `ingestion_time()` in my export gave me a gap of roughly five to nine minutes. In an earlier lab the gap was longer. I’d nearly convinced myself that hardly anything was being logged.

This time I waited and exported the same window again. I still couldn’t find the `(objectGUID=*)` row on v3.x.

### Both searches returned 249 objects. Only one showed up in Advanced Hunting.

“I ran the tool and got nothing in Advanced Hunting” leaves a fairly important question unanswered. What did the DC actually process?

Here’s how I checked. I used a script on that same Windows machine to run eight LDAP searches against each DC. For every search I recorded start and end times, how many objects the client got back and any errors.

Start with two searches from the run before I fixed the v2.x permissions. I sent them to the same v3.x DC. Both started at the domain root, searched the whole subtree and requested only `distinguishedName`. For this run I set [`DirectorySearcher.PageSize`](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.directorysearcher.pagesize) to zero, with no paging.

| Search | LDAP filter | Objects returned to the client | `IdentityQueryEvents` |
|---:|---|---:|---|
| 3 | `(objectClass=*)` | 249 | 1 row, `AllObjects` |
| 6 | `(objectGUID=*)` | 249 | 0 rows |

Same machine, about 30 seconds apart. My ADExplorer hunt used the filter from search 6, `(objectGUID=*)`.

Switch the KQL to `(objectClass=*)` and I get a hit. **I’ve just detected my own test script.**

Here are all eight from that run. “Returned” is the client’s object count. The last two columns count rows I could match by time window and search criteria. Search 1 started in the Configuration partition. The rest started at the domain root.

| # | LDAP filter | Scope | Returned (v2 / v3) | v2.x rows | v3.x rows |
|---|---|---|---:|---:|---:|
| 1 | `(objectClass=pKIEnrollmentService)` | subtree | 0 / 0 | 1 | 2 |
| 2 | `(&(objectCategory=user)(servicePrincipalName=*))` | subtree | 1 / 1 | 1 | 2 |
| 3 | `(objectClass=*)` | subtree | 261 / 249 | 1 | 1 |
| 4 | `(adminCount=1)` | subtree | 16 / 16 | 1 | **0** |
| 5 | `(&(objectClass=group)(cn=Domain Admins))` | subtree | 1 / 1 | 1 | **0** |
| 6 | `(objectGUID=*)` | subtree | 261 / 249 | 1 | **0** |
| 7 | `(objectGUID=*)` | base | 1 / 1 | 0 | 0 |
| 8 | `(objectClass=*)` | base | 1 / 1 | 0 | 0 |

![Advanced Hunting results for the eight searches. The two right-hand columns count matching rows per lab.](img/matrix-8x2.png)

All 16 searches completed without errors. Even search 1, which returned zero objects, showed up in both labs.

I use searches 4 and 5 on red team engagements. In search 4, `adminCount=1` helps me find objects that may be, or may once have been, members of a protected group. [That attribute](https://learn.microsoft.com/en-us/windows/win32/adschema/a-admincount) alone won’t tell me what rights an account has today. Search 5 looks up the Domain Admins group by name.

Six rows on v2.x, five on v3.x. If I’d been checking the health of my LDAP data source by event volume alone, I probably wouldn’t have noticed anything unusual. When I checked which subtree searches those rows covered, **I had all six on v2.x and only three on v3.x.**

### Five rows for three searches

Searches 1 and 2 each had two rows on v3.x. I counted distinct `ReportId` values across all three searches. Still five.

Then I opened `AdditionalFields` and looked at `ActionTypeInner`. That’s the `InnerAction` column in the query above.

| Search on v3.x | `ldapquery` | `ldapqueryextended` |
|---|---:|---:|
| 1. PKI enrollment services | 1 | 1 |
| 2. Users with an SPN | 1 | 1 |
| 3. `(objectClass=*)` | 0 | 1 |

All six rows on v2.x had `ldapquery`. I don’t know why the two labs differed here. Say I tried to get one row each for searches 1 and 2 on v3.x by adding `| where InnerAction == "ldapquery"`. I’d have thrown away the only row I had for search 3. That was the one I’d just used to check that I could see a domain-wide search at all.

### What changed after I fixed the permissions

This time I kept the snapshots and the scripted searches apart. On v2.x, the first `AllObjectGuid` row lined up with the moment I started the snapshot. The next one came about ten minutes later, when the script got to search 6. Counting by filter alone would have given me two hits for search 6.

After taking the v3.x snapshot I waited about 20 minutes and went back to Advanced Hunting. I kept just that DC in the query above and removed the entire `where Protocol` line. I wanted every row in `IdentityQueryEvents` for that DC in a window just under six minutes long, starting about 40 seconds before I clicked to take the snapshot.

**Zero rows.**

| What I ran | v2.x rows | v3.x rows |
|---|---:|---:|
| ADExplorer snapshot window | 1 | 0 |
| Script, all eight searches combined | 6 | 5 |

All 16 searches completed without errors again. **The row counts matched the earlier run for every single search.** Even the split between `ldapquery` and `ldapqueryextended` was the same. I still had all six subtree searches on v2.x and the same three on v3.x.

<details><summary>How I repeated the tests and counted the snapshots</summary>

| Round | What I ran | What I found |
|---|---|---|
| Initial | Two snapshots per lab, plus the eight scripted searches | Six distinct subtree filters on v2.x, three on v3.x |
| Diagnostics | Enabled event 1644 on the v3.x DC and repeated the eight searches | The same three subtree filters in Advanced Hunting |
| Before the fix | Set `15 Field Engineering` to 0 on both DCs with no additional search thresholds configured. Ran the eight searches and took another snapshot in each lab. | I exported the same window again later and found the same rows. |
| After the fix | One more snapshot and the same eight searches in each lab, in separate time windows. | The row count for each search matched the earlier run in both labs. |

I grouped the data from the screenshot in section 2 by `QueryType`. Three `AllObjectGuid` rows on v2.x, zero on v3.x.

![Initial window grouped by QueryType. Two snapshots and one scripted search account for all three AllObjectGuid rows.](img/querytype-pivot.png)

The third snapshot in the v3.x lab overlapped with search 8. Search 6 had already finished before I started the snapshot. The connection paths in section 4 were a separate round of tests. I counted executions once, however many times I exported the results.

</details>

### What did the DC see?

I knew the client had received the objects. Now I wanted to see what the DC itself could tell me about the search.

I used **event 1644 in the Directory Service log**. The DC records LDAP searches that meet its diagnostic criteria. The event can give you the client IP and port, account, base DN, scope, filter, requested attributes and two counts I find particularly useful, `Entries Visited` and `Entries Returned`.

In a separate run, I enabled diagnostics only on the v3.x DC. Three of the eight searches showed up in 1644.

| Search | DC event 1644 | `IdentityQueryEvents` in the same run |
|---|---|---|
| 3. `(objectClass=*)` | Yes | Yes |
| 4. `(adminCount=1)` | Yes | No |
| 6. `(objectGUID=*)` | Yes | No |

Search 6 was my script matching the base, scope and filter of ADExplorer’s initial search. I didn’t replicate its full attribute list or the individual reads that follow.

What about ADExplorer itself? In another domain I’d set up earlier, running sensor `3.0.11.485`, I took real snapshots from a domain-joined machine and from a machine outside the domain. In both cases I found the initial `(objectGUID=*)` search in 1644. I couldn’t find it in `IdentityQueryEvents`.

If I’d written “the search never happened” in an investigation report based on that table alone, I’d have been wrong.

### How I got event 1644 in this lab

My test domain had about 250 objects. I temporarily changed two values under `HKLM\SYSTEM\CurrentControlSet\Services` on the DC.

| Registry value | Lab setting |
|---|---:|
| `NTDS\Diagnostics\15 Field Engineering` | 5 |
| `NTDS\Parameters\Expensive Search Results Threshold` | 100 |

It’s tempting to read 100 as “log queries that return at least 100 objects.” Look at search 4. `(adminCount=1)` returned **16**.

Compare how many entries the DC visited with how many it returned. Inefficiency and execution time can also trigger logging. The result count alone won’t tell you why a particular search made it into 1644.

When I set the threshold to 1, the DC’s own background searches started generating a flood of 1644 events within seconds. Setting `15 Field Engineering` to 5 also increases the volume of events other than 1644. [Microsoft recommends](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/event1644reader-analyze-ldap-query-performance) returning Field Engineering to its default of 0 outside the capture window.

You won’t find 1644 in [MDI’s Windows auditing requirements](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection). I enabled it because I wanted an independent record of what the DC had processed.

<details><summary>Check, change and restore the diagnostic settings on a lab DC</summary>

These commands overwrite existing settings. Record the original values, including which ones don’t exist. Use a lab where you can watch DC load, log size and how quickly old events get overwritten.

```powershell
$diag = 'HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics'
$params = 'HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'

# Record the original settings and note any values that do not exist.
reg.exe query $diag /v "15 Field Engineering"
reg.exe query $params /v "Expensive Search Results Threshold"
reg.exe query $params /v "Inefficient Search Results Threshold"
reg.exe query $params /v "Search Time Threshold (msecs)"
```

```powershell
# Only during the capture on the lab DC.
reg.exe add $params /v "Expensive Search Results Threshold" /t REG_DWORD /d 100 /f
reg.exe add $diag /v "15 Field Engineering" /t REG_DWORD /d 5 /f
```

Restore both settings when you’re done, even if you stop the test halfway through. This rollback example applies **only** if `15 Field Engineering` was originally 0 and `Expensive Search Results Threshold` didn’t exist.

```powershell
reg.exe add $diag /v "15 Field Engineering" /t REG_DWORD /d 0 /f
reg.exe delete $params /v "Expensive Search Results Threshold" /f
```

</details>

## 4. Who caught ADExplorer, MDI or MDE?

At this point you might be thinking, “Hang on. We get an alert when we run ADExplorer.”

So did I. Two of them.

The detail I’d ask for next is where you ran it.

On an engagement I might run a tool on a machine I’ve compromised. I might also run it on my own machine and use the compromised one just to relay traffic. Sometimes I can reach a DC from a machine that’s never joined the domain.

![Three paths to the DC. For the initial search I found one matching row per path in the v2.x lab and none in the v3.x lab.](img/ldap-paths.svg)

I used ADExplorer for paths 1 and 3. For path 2, I ran a script on an external machine and sent the same initial search through a SOCKS proxy relayed by `ssh.exe` on a domain-joined machine.

The two counts below are matching `IdentityQueryEvents` rows for the domain-root `(objectGUID=*)` subtree search.

| Path | Authentication | v2.x | v3.x | Alerts during this test |
|---|---|---:|---:|---|
| 1. ADExplorer on a domain-joined machine with MDE | Kerberos | 1 | 0 | Two MDE alerts per lab |
| 2. Script through SOCKS | NTLM | 1 | 0 | None in either lab |
| 3. ADExplorer directly from an unmanaged machine | NTLM | 1 | 0 | None in either lab |

### Path 1. I ran the tool on the endpoint

I opened both alerts. In [`AlertInfo`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertinfo-table), `ServiceSource` was `Microsoft Defender for Endpoint` for both. The alerts came from the machine where I took the snapshot. The column called `DetectionSource` said `EDR`. Keep those two columns in mind for the next test.

- Suspicious LDAP query
- ADExplorer collecting Active Directory information

In `DeviceEvents` I found 19 `LdapSearch` events from `ADExplorer64.exe` in each lab. One of the filters was `(objectGUID=*)`. Here’s how I looked for that filter.

```kusto
DeviceEvents
| where Timestamp > ago(1d)
| where ActionType =~ "LdapSearch"
| extend A = todynamic(AdditionalFields)
| where tostring(A.SearchFilter) contains "objectGUID=*"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName,
          SearchFilter = tostring(A.SearchFilter)
```

The 19 events cover all the filters I saw from that process. The KQL above picks out just one. In both labs, **all 19 events predated the click to take the snapshot**. I had to go back to when ADExplorer connected.

So on the v3.x endpoint I could see ADExplorer itself issue a search with that filter. I couldn’t find the domain-root search in `IdentityQueryEvents`. The filter alone can’t tie an endpoint event to that particular snapshot search.

### Path 2. I only sent the traffic through the endpoint

The relay had MDE, just like the machine in path 1. The process running on the relay was `ssh.exe`. Looking for an ADExplorer process on that box would get me nowhere. I couldn’t find an `LdapSearch` event corresponding to the relayed search there either.

I could see `ssh.exe` starting with `-R` on its command line. Of three tunnel tests, the first was the one where I could see `ssh.exe` connecting to TCP 389 on the DC in `DeviceNetworkEvents`. During the third, when I ran BloodHound, MDE raised a tunnel alert in each lab. That was a different run from the scripted search in the table.

If the DC names a machine as the source of an LDAP query, I want to know which process opened the connection to the DC and what else that process was talking to. The tool that generated the query could be somewhere else entirely.

### Path 3. I ran ADExplorer on an unmanaged machine

I took another snapshot with the same copy of ADExplorer I’d used in path 1. This time I had no MDE on the machine doing the work.

In the v2.x lab the hunt still picked up the initial search, even though I got no built-in alert. In the v3.x lab I found no MDI alert for this activity and no matching row in `IdentityQueryEvents`. I’d turned off 1644 again for this run.

One place you might see a path like this is a VPN that allows an unmanaged machine to reach an internal DC. I discussed attacks that carry device trust over to another machine in my CODE BLUE 2026 talk, [Pass-the-Device](https://codeblue.jp/en/program/time-table/day1-t1-09-pass-the-device/). The [slides and tools are on GitHub](https://github.com/crypt0p3g/pass-the-device). For this test I used a lab network behind a gateway. I didn’t test a VPN.

**If I’d stopped at the two MDE alerts in path 1, I’d have missed what happened in path 3.**

### Would I get the same result with BloodHound?

So far you could easily come away thinking the v2.x lab always gave me more to work with. Then I ran BloodHound.

From Linux I ran the Python collector for BloodHound CE (`bloodhound-ce 1.9.1`, `-c DCOnly`) twice against each domain over LDAP. I used NTLM for all four runs. This time I counted distinct search filters in `IdentityQueryEvents`.

| Direct collection | v2.x | v3.x |
|---|---|---|
| First run | No LDAP query rows. NTLM authentication was visible. | 11 filters |
| Second run | 13 filters | The same 11 filters |
| Built-in alerts I found | None | None |

I went back and checked that first v2.x run later. Still no LDAP query rows. I don’t know why.

During the separate path comparison I also ran BloodHound over paths 2 and 3.

| Path | Authentication | v2.x filters | v3.x filters | Alerts |
|---|---|---:|---:|---|
| 2. SOCKS | Kerberos | 13 | 11 | One MDE and two MDI alerts per lab |
| 3. Direct | NTLM | 13 | 11 | None in either lab |

These were the alerts for path 2.

| Product (`ServiceSource`) | Alert title |
|---|---|
| MDE on the relay | Suspicious network traffic over an SSH reverse tunnel |
| MDI | Suspicious Kerberos authentication (AS-REQ) |
| MDI | Suspicious Kerberos authentication (TGS-REQ) |

I went back to those two columns. All three alerts in each lab had the same `DetectionSource`, `Microsoft 365 Defender`. Only `ServiceSource` told me which came from MDE and which came from MDI.

Both [MDI alerts concerned Kerberos ticket requests](https://learn.microsoft.com/en-us/defender-for-identity/alerts-xdr). Imagine I write “We detected BloodHound’s LDAP collection” in my report. What should you expect the next time I run the same collection over NTLM?

On the direct connection the collector actually failed to get a ticket-granting ticket (TGT) because of a DC name resolution issue and fell back to NTLM. I’d changed two things at once, the network path and the authentication protocol. I can’t put the alert difference down to the path alone.

<details><summary>Collector output and a closer look at the two missing filters</summary>

Here’s the output when the collector got a TGT over SOCKS and when it fell back to NTLM on the direct path.

![BloodHound over SOCKS in the v2.x lab.](img/bloodhound-socks-v2.png)

![BloodHound over SOCKS in the v3.x lab.](img/bloodhound-socks-v3.png)

![Direct connection with NTLM fallback in the v2.x lab.](img/bloodhound-direct-v2.png)

![Direct connection with NTLM fallback in the v3.x lab.](img/bloodhound-direct-v3.png)

I wanted to know which two filters accounted for the difference between 13 and 11. From Windows I scripted the 12 subtree searches I’d seen on v2.x. I started at each domain’s root and used the same filters. I didn’t try to replicate all the collector’s attributes or paging settings.

I also tried a RootDSE read. That’s number 6 in this screenshot.

![The 12 subtree searches and one failed RootDSE test. Exclude row 6 from the comparison.](img/matrix-13x2.png)

Those two red crosses on row 6 were my mistake. I checked the client logs and found that `FindAll()` had failed in both labs, so I left that test out.

I found all 12 subtree filters on v2.x and 10 on v3.x. The two missing on v3.x were the same ones I’d missed with BloodHound, the searches for Group Policy Objects and containers.

```text
(objectCategory=groupPolicyContainer)
(&(objectCategory=container)(objectClass=container))
```

I did have a successful RootDSE read to check. I’d run `ldapsearch` anonymously through SOCKS and got one entry back from each DC. I couldn’t find a matching row in either lab. Same for the two `base` reads of the domain root in section 3, searches 7 and 8.

Then I looked at the five groups BloodHound had read individually with `base` scope, including Domain Admins. At first glance I had one row per group on v2.x and two on v3.x.

![Five group DNs. The v2.x rows at the top cover one visible run. The v3.x rows below include two runs.](img/base-groups-rows.png)

I’d made the same mistake I warned you about with the two `AllObjectGuid` rows. **I’d counted two BloodHound runs together on v3.x.** The ten rows split neatly into two sets of five.

So I went back to the raw results from the later SOCKS and direct tests. This time I counted by run and by group DN. One row per group in both labs, on both paths.

That also explains the 25 rows you’ll see in the next section. In one v3.x run I had 20 subtree rows and five individual group reads. Those five reads all used `(objectClass=*)`. Five different DNs, one filter.

I also ran `net group "Domain Admins" /domain` on a domain-joined machine. Both labs recorded the device and account in a `SAMR query` row with `QueryType` set to `QueryGroup`. Same group. The protocol and the way I asked the question changed what I could investigate.

![The SAMR QueryGroup rows include the device name and account in both labs.](img/samr-querygroup.png)

</details>

I ended up with five alert types in each lab. Two for ADExplorer on the endpoint, one for the SSH reverse tunnel and two for Kerberos ticket requests. Ten alerts across the two labs. Any one of them could start an investigation. To work out which of those leads you’ll still have next time, check which product alerted, and on what.

## 5. Which machine actually ran the tool?

I went back to the eight searches in section 3 to see whether I could identify the machine I’d run them from. It was the same unmanaged Windows machine I used for path 3.

![DeviceName, IPAddress, account fields and row counts for the same Windows client in both labs.](img/source-name-v2-v3.png)

| `IdentityQueryEvents` field | v2.x | v3.x |
|---|---|---|
| `DeviceName` | Workstation name | `192.168.0.1` |
| `IPAddress` | `192.168.0.1` | `192.168.0.1` |
| `AccountUpn`, `AccountName`, `AccountSid` | Empty | The account I used |

Both connections went through the same gateway, `192.168.0.1`.

On v2.x I had the machine’s name and no account. On v3.x I had the account, and the machine’s “name” was the IP of my gateway.

I saw the same three empty account fields on v2.x when I ran ADExplorer over Kerberos on the domain-joined machine in path 1. “You used NTLM” doesn’t explain both cases. I haven’t repeated the v2.x searches with a dedicated DSA, so I don’t know whether that would change any of those fields either.

### How much do you trust an NTLM workstation name?

I went back to the v3.x test with the same Windows client and opened `IdentityLogonEvents`.

| Table | Activity | `DeviceName` | `IPAddress` |
|---|---|---|---|
| `IdentityLogonEvents` | NTLM / Credentials validation | Workstation name | Empty |
| `IdentityLogonEvents` | LDAP / LDAP bind | `192.168.0.1` | `192.168.0.1` |
| `IdentityQueryEvents` | LDAP query | `192.168.0.1` | `192.168.0.1` |

The name was right there in the NTLM row. Neither LDAP row had it. Here’s a separate run from Linux, behind a different gateway.

![The NTLM row has DEFAULT-HOST. The LDAP bind has 192.168.128.2.](img/logon-events-ntlm-ldap.png)

I tried supplying a workstation name of my choosing in NTLM. When I went through SOCKS, the string I’d supplied appeared verbatim in `IdentityLogonEvents` in both labs. In the v2.x lab, the `DeviceName` on the LDAP query from that same run was the name of the relay.

If I’d used the name of an existing workstation, you could end up investigating a machine I’d never touched.

If all I have is an IP address, I’d still like to know which names showed up for the same account. Here’s a query I used to list **candidates**. It takes LDAP rows where the device name looks just like the IP and pairs them with NTLM events for the same account and DC within 120 seconds either side.

```kusto
let Queries = IdentityQueryEvents
    | where Timestamp > ago(1d)
    | where ActionType =~ "LDAP query"
    | where isnotempty(IPAddress) and DeviceName == IPAddress
    | where isnotempty(AccountUpn) and isnotempty(DestinationDeviceName)
    | project QueryTime = Timestamp, ReportId, IPAddress,
              UPN = tolower(AccountUpn), DC = tolower(DestinationDeviceName);
IdentityLogonEvents
| where Timestamp > ago(1d)
| where Protocol =~ "Ntlm" and isnotempty(DeviceName)
| where isnotempty(AccountUpn) and isnotempty(DestinationDeviceName)
| project LogonTime = Timestamp, NtlmDeviceName = DeviceName,
          UPN = tolower(AccountUpn), DC = tolower(DestinationDeviceName)
| join kind=inner Queries on UPN, DC
| where LogonTime between ((QueryTime - 120s) .. (QueryTime + 120s))
| summarize DistinctQueryReports = dcount(ReportId),
            FirstQuery = min(QueryTime), LastQuery = max(QueryTime)
    by NtlmDeviceName, IPAddress, UPN, DC
```

I got three rows. The account and destination DC were the same in all three. I’ve labeled the time windows using my test notes.

| LDAP query window | LDAP `IPAddress` | NTLM `NtlmDeviceName` | `DistinctQueryReports` |
|---|---|---|---:|
| Eight searches from Windows | `192.168.0.1` | `FIREGUN` | 5 |
| Direct BloodHound run from Linux | `192.168.128.2` | `DEFAULT-HOST` | 25 |
| Same run | `192.168.128.2` | `FIREGUN` | 25 |

`FIREGUN` in the first row really was my Windows machine. Five also matches the two plus two plus one rows in the v3.x column in section 3.

Now look at the last two rows. I ran BloodHound on one Linux machine. What’s my Windows machine doing there?

About 47 seconds before starting BloodHound, I’d run ADExplorer from Windows against the same DC with the same account. I gave my query a window of two minutes in either direction. That’s plenty of room to pick up authentication from another test.

My KQL paired the IP from the LDAP row with a name from the NTLM row. Both machines matched my join conditions. That tells me nothing about how the sensor resolved the IP.

`DistinctQueryReports` is an approximate distinct count of `ReportId` per candidate. For the last two rows, all the displayed `FirstQuery` and `LastQuery` times were identical. The same LDAP reports can contribute to both candidates. Don’t add 25 and 25 and report 50 searches. Go back to the rows before the aggregation and check which events actually paired up.

There’s another catch. LDAP rows with an empty `AccountUpn`, like the ones I showed for v2.x, drop out of this query entirely.

In an investigation I’d compare timestamps, pre- and post-NAT IPs and ports, VPN session records, endpoint processes and network connections. And if the client used Kerberos, this particular NTLM join won’t help.

### Do I still need the ports I opened for NNR?

If you’ve restricted traffic from DCs to client machines, you’ve probably had the conversation about which holes to open for MDI’s Network Name Resolution (NNR).

The primary methods for v2.x are NTLM over RPC (TCP 135), NetBIOS (UDP 137) and RDP (TCP 3389, just the first Client Hello packet). Microsoft recommends having at least one primary method available. Reverse DNS can help when responses are missing or disagree.

Having gone to the trouble of segmenting a network, I’d be reluctant to open RPC or RDP from every DC to every workstation just to get a name in a table. I’d first check how narrowly I could scope it and what other evidence I’d have during an incident.

The [v3.x sensor uses the Defender device inventory and collected events](https://learn.microsoft.com/en-us/defender-for-identity/nnr-policy). **It doesn’t need additional DC-to-client ports for NNR.** Before removing an exception, check for remaining v2.x sensors and other dependencies on that traffic.

Even a machine without MDE can turn up in the inventory through [device discovery](https://learn.microsoft.com/en-us/defender-endpoint/device-discovery). The rows above don’t tell me precisely which source either sensor used for any given name.

<details><summary>How often do your logon rows give you an IP and no usable name?</summary>

Of the rows with an IP, I count those where `DeviceName` is empty or resembles an IP address. Replace the DC names with your own. Other servers can appear in `DestinationDeviceName`, and fields vary by protocol and logon type.

```kusto
IdentityLogonEvents
| where Timestamp > ago(7d)
| where DestinationDeviceName in~ ("dc01.example.local", "dc02.example.local")
| where isnotempty(IPAddress)
| extend NameIsAddress = DeviceName matches regex @"^\d{1,3}(\.\d{1,3}){3}$"
                         or DeviceName contains ":"
| summarize Total = count(), NoName = countif(isempty(DeviceName) or NameIsAddress)
    by DC = DestinationDeviceName, Protocol, LogonType
| extend NoNamePct = round(100.0 * NoName / Total, 1)
| order by Protocol asc, LogonType asc, NoNamePct desc
```

Rows like my NTLM example with an empty IP are outside the denominator. This is a rough check on how often I have a name to investigate. I wouldn’t call it an NNR success rate or open firewall ports on the strength of this number.

</details>

## 6. Pick a rule you already have

Let’s say you haven’t had an alert for ADExplorer collecting data in the last 30 days.

My question is, **when did you last take a snapshot yourself and see that rule fire?**

My v2.x hunt ran just fine against the v3.x lab. No error. Zero results. On screen, that zero looks exactly like the zero you get when nobody has taken a snapshot.

### You can do this with one DC

You don’t need two sensor versions. I’d take one detection you already rely on and do the following.

1. **Write down the exact action.** In my case, an ordinary user takes a snapshot with ADExplorer. Record the source machine, account, DC, OS, sensor build, authentication method, audit settings and whether 1644 is on. Do this in a test domain or within an authorized scope. Decide where the snapshot can be stored and when you’ll delete it.
2. **Run a control search.** From the same machine against the same DC, send a query you know you can usually find. Search 3, `(objectClass=*)`, worked in this lab. There’s no need to enumerate a huge production domain just to get a control.
3. **Give the actual test its own time window.** Point ADExplorer at that DC. Record UTC times before connecting, when you start the snapshot and when the file finishes saving. Keep the control and any scripted reproductions out of that window.
4. **Save the rows before applying your detection logic.** Note the start and end times on the client. Allow for ingestion, run the broad query from section 3, then check the same window again later. If it’s empty, keep only the target DC and drop the whole `where Protocol` line so you can see what else came in. I waited about 20 minutes for my last v3.x snapshot check. Your delay may be different. Watch the [Advanced Hunting result limits](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview) and split by time or DC if needed.
5. **Run the real KQL.** For the hunt in section 2 I’d look for the initial search. If it’s a custom detection, open the rule run and the alert. Does the analyst actually get the account or device you expected them to investigate?

Here’s where I’d look next.

| What I found | What I’d check |
|---|---|
| I can’t confirm the client finished | Target DC, authentication, search errors and the saved file |
| Neither the control nor the target query is there | Sensor, hunting permissions, DC, time range, ingestion delay and result limits |
| The control is there, but the target query is missing from the raw rows | Independent evidence on the DC or client. Can I see the operation anywhere else? |
| The raw row is there, but my hunt returns zero | Base DN, scope, filter representation, empty fields and join conditions |
| The KQL matches, but the deployed rule stays quiet | [Custom detection settings](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules), schedule, lookback, entities and run history |
| I got an alert | What triggered it? The tool, the LDAP query, the authentication or the tunnel? |

That last row is easy to skip. Open the alert before you mark the test as passed.

### How I’d look for bulk enumeration from an unmanaged machine

“Can you write us a rule for ADExplorer?”

Sure. I could match the executable name and probably catch my run on the managed endpoint in path 1. What would I catch in path 3?

I’d write down the activity I actually want to find. **Someone with an ordinary user’s credentials enumerates objects across the domain from an unmanaged machine.** Now I have to account for the fact that I may get no logs at all from the machine running the tool.

For this scenario, I’d forward event 1644 from the DC’s Directory Service log to the SIEM and build a rule for broad LDAP searches. In a lab the size of mine, here’s where I’d start.

1. Select incoming 1644 events with **`Entries Visited` of 100 or more**.
2. Prioritize whole-subtree searches from the domain root with filters that do very little to narrow the results, such as `(objectGUID=*)` and `(objectClass=*)`.
3. Compare the activity with what’s normal for that source IP and account. Keep the DC, timestamp, source port, filter, requested attributes, `Entries Visited` and `Entries Returned` for investigation.

That gets me a broad search. Was the machine unmanaged? Remember the gateway IP in section 5? I’d trace that session through the gateway logs by IP, port and time, then check the client against our device inventory. If I can only trace it as far as the gateway, I don’t know whether the client was managed.

I’ve used 100 twice. In section 3 it was a diagnostic threshold on the DC. Here I’m picking **which events already in the SIEM** to investigate. Lowering the second threshold won’t bring back a query the DC never logged.

Before leaving this on in production, I’d collect for a limited period on the target DC. Measure normal event volume, load on the DC and how quickly the log rolls over. Check that the searches you care about are actually present. Tune collection and detection separately.

Suppose your Entra Connect server runs a broad query every few minutes. Before excluding its IP, I’d check the account, interval and requested attributes. If I compromise that server on an engagement, I can query from exactly the same IP with a different account.

I can also collect a lot through smaller searches that never qualify for 1644. Search 5, looking up Domain Admins by name, didn’t make it into my 1644 events either. I haven’t measured how much of a BloodHound collection I could see this way.

Finally, I’d go back to the unmanaged machine in path 3 and take another snapshot. Check the DC’s 1644, the event that reached the SIEM and the alert that came out of the rule. Then run a legitimate collection job and see if the rule can tell them apart.

### What I can say from these tests

On the same v3.x DC, `(objectClass=*)` and `(objectGUID=*)` returned the same number of objects. Even after I repeated the test, I found only `(objectClass=*)` in `IdentityQueryEvents`. My ADExplorer hunt depended on `(objectGUID=*)`.

Will that happen to your rule if you migrate tomorrow? I can’t tell you that from these tests.

- I compared separate domains with different audit and DSA configurations. I didn’t test a single DC before and after migration.
- An absent row in Advanced Hunting tells me very little about what the sensor processed internally. I didn’t measure the detection rate of built-in alerts.
- I verified 1644 on the DC. The SIEM rule is a design I’d test next. I haven’t measured its detection or false positive rates or the overhead of continuous collection at production scale.
- I didn’t test a large domain.

### One last question

At a debrief I might tell you, “You didn’t detect this operation.” If the next red team engagement is a year away, that’s a long time to wait to find out whether your fix worked.

For each scenario, I’d start with the record I expect to find. If I take a snapshot from an unmanaged machine tomorrow, where will your team see it?

If you investigate in a SIEM, I’d check that I can find the same event there with the fields my rule needs.

If the data I need is missing, I’d look for another source on the DC or endpoint, as I did with event 1644. I’d forward those events to the SIEM, write a rule for that specific activity and take the snapshot again. This time I’d follow it all the way to the alert.

Once your team can rerun the test, you can work through the findings one by one and verify each fix long before I come back.

And if you tell me, “We tried it. We caught ADExplorer,” check `ServiceSource` in `AlertInfo`. If it says Microsoft Defender for Endpoint, I have one more question.

**If the machine I ran it on didn’t have MDE, what would have made you start investigating?**

## Appendix. What I’d check before deploying or migrating MDI

These are the licensing, deployment and auditing details behind the tests. Product requirements and portal labels reflect the December 2026 version of this article. Check the linked documentation when planning a rollout, especially for preview features.

### You might already be paying for MDI

I’ve been in environments where MDE was deployed and nobody was using MDI, even though the organization already had both in the same subscription. Before putting in a purchase request, I’d check the licenses you have.

| Example subscription | MDE for clients | MDI included? |
|---|---|---|
| Microsoft 365 E3 | Plan 1 | No |
| Microsoft 365 E3 + Enterprise Mobility + Security E5 | Plan 1 | Yes |
| Microsoft 365 E3 + Microsoft Defender Suite (formerly E5 Security) | Plan 2 | Yes |
| Microsoft 365 E5 | Plan 2 | Yes |

MDI is also available standalone. It’s licensed per user, so counting DCs won’t tell you how many licenses you need. Check [Microsoft’s service description](https://learn.microsoft.com/en-us/office365/servicedescriptions/microsoft-365-service-descriptions/microsoft-365-tenantlevel-services-licensing-guidance/microsoft-defender-service-description) before drawing conclusions from an Entra ID P1 or P2 subscription.

Onboarding the DC itself to full MDE is a separate licensing question. MDE Plan 1 or Plan 2 for clients doesn’t include server licensing. Check the [server licensing options](https://learn.microsoft.com/en-us/defender-endpoint/minimum-requirements), such as Defender for Servers Plan 1 or 2, Defender for Endpoint for servers, or Defender for Business servers where eligible.

### Which sensor is on which server?

I start with the list of DCs in AD and compare it with the sensor inventory in Defender. Include read-only DCs and disaster recovery sites. The portal can show discovered servers too. I still want to know which DCs are missing from that list altogether.

Check AD Certificate Services (AD CS), AD Federation Services (AD FS) and Microsoft Entra Connect too. If I’m investigating certificate issuance, some of the events I need are on the certification authority (CA) that issued the certificate. A healthy sensor on a DC won’t tell me whether auditing is configured on that CA.

| Check | v2.x | v3.x |
|---|---|---|
| DC operating system | Check [v2.x support](https://learn.microsoft.com/en-us/defender-for-identity/deploy/prerequisites-sensor-version-2), particularly for Server 2016 | Windows Server 2019 or later with the September 2026 cumulative update or later |
| Windows auditing | Manual | Automatic configuration available, otherwise manual |
| NNR | Active queries from the sensor, with reverse DNS as a secondary method | Inventory and collected events |
| Access to AD | A DSA is required for certain roles and features | LocalSystem |
| AD FS, AD CS or Entra Connect on a non-DC | Supported | Manual activation in preview for eligible servers without an existing sensor. At least one DC in the same AD domain must run v3.x. |

You might have v2.x on a Server 2016 DC and v3.x everywhere else. Write down which DC actually processed each request before comparing results across a migration.

There’s another wrinkle if you want to build these labs from scratch. Microsoft [announced a preview restriction](https://learn.microsoft.com/en-us/defender-for-identity/whats-new) on new v2.x installations in new workspaces for Windows Server 2019 and later, starting in October 2026. You might not be able to recreate my exact setup.

### A new v3.x deployment versus migrating an existing sensor

I onboarded my v3.x DC to MDE normally, activated MDI manually in the portal and used automatic Windows audit configuration.

For an eligible server without an existing sensor, Microsoft also documents a [fresh installation path](https://learn.microsoft.com/en-us/defender-for-identity/deploy/activate-sensor) using `DefenderForIdentityV3StandaloneOnboardingScript.cmd` from the portal package. Sense runs in a limited identity-only mode. You still need connectivity to MDE cloud services. This gives you neither the full MDE feature set nor a license for it.

If another vendor’s EDR is on the DC, one alternative is regular MDE onboarding with Defender Antivirus in passive mode. I didn’t test product coexistence. Check the [v3.x prerequisites](https://learn.microsoft.com/en-us/defender-for-identity/deploy/deploy-sensor-v3) and both vendors’ support conditions.

For an in-place migration through the portal, the target must be a DC, which can also host supported identity roles. The [migration prerequisites](https://learn.microsoft.com/en-us/defender-for-identity/deploy/migrate-to-sensor-v3#prerequisites) include sensor v2.x build `2.254.19112.470` or later, MDE deployment and a supported Windows build. Check for dependencies on VPN integration and syslog notifications first. The v3.x sensor doesn’t support those features.

Here’s the order I’d use.

1. Inventory saved hunts, custom detections and SIEM rules that use `IdentityQueryEvents`, `IdentityLogonEvents` or `IdentityDirectoryEvents`. Run them before migration. Save both the counts and the underlying rows.
2. Compare your audit GPOs with the settings automatic configuration covers. Keep track of any custom auditing you still need.
3. Check that **Automatically use the sensor’s local system account** is selected for the action account. In **Sensor Management**, pick a DC marked **Ready for migration**. Leave v2.x in place. It continues running until v3.x is ready.
4. Recheck sensor health and auditing. Repeat the operation against the same DC from the same device, using the same account and authentication method. Compare missing and present rows, counts, filters, device names, accounts and the alerts an analyst actually gets.
5. Before retiring a DSA or removing firewall exceptions for NNR, check the v2.x sensors that remain and any other uses of those accounts and connections.

The v3.x sensor gets updates through Windows Update. I’d keep these tests around and rerun them after DC updates, too. See [Microsoft’s migration guide](https://learn.microsoft.com/en-us/defender-for-identity/deploy/migrate-to-sensor-v3).

### The GPO settings I used in the v2.x lab

If you want to follow along on an English Windows Server, these are the policy names you can search for. I’ve separated what I configured in Group Policy from what `auditpol` reported on the DCs.

In Group Policy Management Editor, start at **Computer Configuration → Policies → Windows Settings → Security Settings**.

For the first table, continue to **Advanced Audit Policy Configuration → Audit Policies**. In my lab I selected **Success** and **Failure** for the following subcategories. Some of these subcategories only generate success events. See the [role-specific auditing instructions](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection) for the event IDs and caveats.

| Category | Subcategory in Group Policy |
|---|---|
| Account Logon | Audit Credential Validation |
| Account Management | Audit Computer Account Management |
| Account Management | Audit Distribution Group Management |
| Account Management | Audit Security Group Management |
| Account Management | Audit User Account Management |
| DS Access | Audit Directory Service Access |
| DS Access | Audit Directory Service Changes |
| System | Audit Security System Extension |

For NTLM, go back to **Security Settings → Local Policies → Security Options**.

| Security option | Lab setting |
|---|---|
| Network security: Restrict NTLM: Audit Incoming NTLM Traffic | Enable auditing for all accounts |
| Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers | Audit all |
| Network security: Restrict NTLM: Audit NTLM authentication in this domain | Enable all |

The object-level audit entry is still a separate check. That’s the **Auditing** tab I managed to miss in section 1.

On AD CS, automatic configuration can modify an existing audit filter but won’t create one from scratch. Restart Certificate Services (`certsvc`) for changes to take effect. Check the manual steps for AD FS as well, including event auditing and verbose logging.

### What the two DCs actually reported

I ran `auditpol /get /category:*` on both DCs. Here’s a selection from the Japanese output, using English subcategory names. These are the effective settings in my lab at the time of testing.

| Audit subcategory | v2.x DC | v3.x DC |
|---|---|---|
| Credential Validation | Success and Failure | Success and Failure |
| Security Group Management | Success and Failure | Success and Failure |
| Directory Service Access | Success and Failure | Success and Failure |
| Directory Service Changes | Success and Failure | Success and Failure |
| Logon | No Auditing | Success and Failure |
| Logoff | No Auditing | Success |
| Special Logon | No Auditing | Success |
| Kerberos Authentication Service | No Auditing | Success |
| Kerberos Service Ticket Operations | No Auditing | Success |
| RPC Events | No Auditing | Success and Failure |
| Other Account Management Events | No Auditing | Success and Failure |

Look at **Security Group Management**. Same setting on both DCs. I had all three 4729s on the v3.x DC. I still couldn’t find the corresponding removals in Advanced Hunting the next day.

I wouldn’t copy either column into a production baseline. Several logon and Kerberos subcategories were off on my v2.x DC. And while more were enabled on the v3.x DC, `auditpol` alone won’t tell you which ones MDI configured.

For a closer look at NNR and the two sensor generations, I’d also recommend cirosec’s *Microsoft Defender for Identity evasions in 2026*, [Part I](https://cirosec.de/en/news/microsoft-defender-for-identity-evasions-in-2026-part-i/) and [Part II](https://cirosec.de/en/news/microsoft-defender-for-identity-evasions-in-2026-part-ii/).
