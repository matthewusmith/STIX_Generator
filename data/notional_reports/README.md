# Notional test reports

Five fictional threat reports for exercising the STIX Generator. Everything in them is invented:
actors, malware, victims, publishers, sponsor nations and CVEs (all `CVE-2099-*`). Every indicator uses
reserved ranges, so none can point at a real system:

- domains under `.example` and `.test` (RFC 2606 / 6761), plus one made-up `.onion` name
- IPv4 from the documentation blocks `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737)
- IPv6 from `2001:db8::/32` (RFC 3849)

The only real names are generic legitimate utilities (PowerShell, rclone, AnyDesk, Advanced IP
Scanner). They're there on purpose, to test the tool-vs-malware rule.

Run one with the CLI or upload it in the Workbench:

```
.venv\Scripts\python.exe -m stix_generator.pipeline data\notional_reports\01-glass-heron-maritime-espionage.txt
```

## What each report tests

Each report has deliberate traps. The **correct behaviour** is listed so you can check an extraction
by eye, or use it when reviewing in the Workbench to build a gold file.

### 01 — Operation GLASS HERON (maritime espionage)
A full-length APT report. It touches every entity type.
- **Intrusion-set vs threat-actor:** BRINE LANTERN = Cobalt Gull = TA-417 is **one intrusion-set** with
  aliases (a tracked group name). The "intelligence services of the Republic of Kestrava" are the
  threat-actor behind it: intrusion-set `attributed-to` threat-actor. The report hedges this as
  "moderate confidence"; the description should keep that.
- **Malware vs tool:** SALTREED, HERONSPOOL and PIERGATE are malware. PowerShell and rclone are tools.
- **Exploits verb:** PIERGATE is uploaded *through* CVE-2099-21455. The actor `targets` the CVE; only
  malware can `exploits`.
- **Vulnerability properties:** CVSS 9.8, patched in 7.4.2.
- **Refanging:** `portal-sync.harbornet[.]example`, `hxxps://cdn-updates.tidewater-cdn[.]test/...`.
- **Infrastructure routing:** SALTREED → C2 infrastructure → `203.0.113.47` / `198.51.100.12`.
- **Victim observable trap:** `portal.meridianports.example` belongs to the victim and should **not**
  be extracted.
- **Publisher trap:** Quillmere Threat Research and its "Quillmere Sentinel platform" are not threat entities.
- **Location without a country code:** the fictional Republic of Kestrava should come out as a
  location with `region`, not an invented ISO code. Singapore (SG), the Netherlands (NL) and Panama (PA)
  are real country codes.

### 02 — KILNLOCK ransomware at a hospital network (incident response)
A timeline-style DFIR report.
- **Two groups:** VELVET MOTH (ransomware-as-a-service operator, authors KILNLOCK) and HOLLOW FINCH
  (affiliate, runs the intrusion). Both are tracked group names, so both are intrusion-sets. Don't
  merge them. KILNLOCK `authored-by` VELVET MOTH.
- **Negation trap:** CVE-2099-30871 was **not** exploited. A `targets`/`exploits` relationship to it is
  wrong. The vulnerability itself is mentioned, so extracting it as an entity is defensible.
- **Benign-IP trap:** `198.51.100.140` is the remote access tool's own relay. It should **not** be
  extracted as attacker infrastructure.
- **Dual-use tools:** AnyDesk, rclone, Advanced IP Scanner and PowerShell are tools. EMBERDROP and
  KILNLOCK are malware.
- **No report URL:** `source_url` should stay empty; the document doesn't give one.
- **Victim identity:** Ashgrove Regional Health, healthcare sector, Canada (CA).

### 03 — quartzpack supply-chain compromise
- **Alias merging on malware:** LODESTAR = LodeRAT = Lodestone, one malware entity.
- **Unattributed cluster:** UNC-SM-0193 is an intrusion-set with no threat-actor behind it. Inventing an
  actor or sponsor is a hallucination.
- **IPv6 observable:** `2001:db8:4a7f::25`.
- **URL with a path:** `http://pkg-mirror.quartzpack.test/dist/quartzpack-4.2.1.tgz`. The scheme is
  `http`, not `https`, so watch that it isn't "upgraded".
- **Typosquats:** quartzpak and quartz-pack are package names, not network indicators.
- **Technique mapping:** T1195.002, T1566.002, T1071.004, T1552.001.

### 04 — PAYSLIP-PRO flash alert (terse bulletin)
Almost no narrative; most of the content is an indicator table.
- **Unusual defanging:** `(.)` and `[:]`. `2001:db8:77[:]:12` refangs to `2001:db8:77::12`.
- **"Do not block" table:** `192.0.2.10` (sinkhole) and `paybridge.example` (the real, impersonated
  company) must **not** be extracted as attacker observables.
- **Impersonated brand:** PayBridge is a victim or impersonated identity, never a threat actor.
- **No actor:** the campaign is explicitly unattributed. Inventing an actor is a hallucination.
- **Sparse relationships:** few relationships are stated. A long relationship list means the model
  is inferring.

### 05 — Grey Tide Collective (hedged attribution)
Tests whether uncertainty and false claims survive extraction.
- **Low-confidence link:** Grey Tide ↔ DUSKWIRE is "low confidence … may be related". At most
  `related-to`, with the hedging kept in the description. Never `attributed-to`.
- **Types:** Grey Tide Collective is a self-declared hacktivist group speaking for itself, so a
  threat-actor is defensible (an intrusion-set is too). DUSKWIRE is a tracked espionage group: an
  intrusion-set. Its link to the Valdorian Republic is stated as an assessment ("associated with").
- **False claim:** Grey Tide *claimed* to exploit CVE-2099-44120. The claim is false, so there should be
  no `exploits`/`targets` relationship from Grey Tide to it.
- **Unproven breach:** the Ministry of Transport breach is unsupported. Grey Tide `targets`
  government websites, but there is no evidence for the breach itself.
- **Explicit absence:** NIGHTLOCKET (DUSKWIRE's backdoor) was **not** seen in Grey Tide activity, so it
  must not be linked to Grey Tide.
- **Shared server:** `198.51.100.150` is used by both groups. That's the one fact linking them.
- **Tool vs malware:** TIDEPOOL (botnet) is malware. StormRent (abused stress-testing service) is a tool.
- **Two fictional countries:** the Federation of Ostmark (victim) and the Valdorian Republic (sponsor),
  both region-only locations.

## Suggested use
1. Run all five once and compare each extraction against the notes above.
2. Review them in the Workbench and save gold files. Because these reports are notional, you know
   the true answer for every item, which makes them good first gold files.
3. Re-run after any prompt or model change and score against those gold files.
