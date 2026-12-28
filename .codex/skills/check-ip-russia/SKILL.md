---
name: check-ip-russia
description: Check whether a server's public IP address is usable in the Russian internet (geo databases, Gosuslugi, FNS, Russian Post, courts, banks, telephony). Use when asked to check, verify or accept an IP address or new VPS for Russian use (проверить IP на пригодность в Рунете).
---

# Check an IP address for Russian use

The check is read-only and must run from the address being tested.

1. Identify the host that owns the address and confirm SSH access. Do not test
   through a proxy from another machine: that measures the proxy's address.
2. From the `ansible-common` checkout run:

   ```sh
   ssh root@HOST python3 - < scripts/check-ip-russia.py
   ```

3. Compare with a known good Russian address when something fails, to separate
   a bad address from a service outage.
4. Report the full checklist to the operator: what passed, what failed, what
   needs a manual check, then a verdict.

## Reading the result

- `[x]` passed, `[ ]` failed, `[?]` needs a human (often an anti-bot answer).
- Any non-RU geo database is a risk: services use different databases.
- A reachable page is not proof that sign-in works. For a final verdict the
  operator opens the failed and manual items through that address.
- SIP over UDP is not tested: servers may ignore unauthenticated probes.

Verdict: **suitable** when all services pass and geo databases say RU;
**limited** when services pass but some geo databases disagree;
**unsuitable** when a service the operator needs fails from this address and
works from a known good one.
