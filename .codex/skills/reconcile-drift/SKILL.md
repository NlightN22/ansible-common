---
name: reconcile-drift
description: Use when building, changing or reviewing drift detection and reconciliation for managed hosts (routers, servers, controllers), or when a scheduled reconcile is slow, noisy or restarts services without a real change (дрифт, reconcile, проверка конфигурации).
---

# Reconcile drift: collect, compare, apply only the difference

## Standard

1. **Collect** on the managed host in one connection. A single read-only script
   returns every checked item as structured data: configuration sections, rule
   and file checksums, package versions, service states. No writes, no
   restarts. Hosts may be collected in parallel.
2. **Compare** on the control node. Render the expected state from the model and
   diff it against the collected facts. The result is a list of named drift
   items per host. An empty list ends the run for that host.
3. **Apply** only the drifted items, one host at a time. Only here take the
   maintenance lock, save the external recovery copy and arm the rollback.
4. **Verify** the applied items by collecting again, then disarm the rollback.

## Rules

- A run without drift changes nothing on the host: no backup, no rollback, no
  service stop or restart, and it reports zero changes.
- A task that reports `changed` on a converged host is a defect.
- Connectivity probes (tunnel, egress, sites) are monitoring. A failed probe
  raises an alert; it never arms or triggers a rollback on a host where nothing
  was applied.
- Legitimate runtime selection is not drift: accept any transport, endpoint or
  egress address that the model declares for the host.
- Runtime state that a service owns (counters, heartbeat files, the selected
  outbound) is not compared as configuration.
- Never collect or print secret values; compare checksums.
- Applying an uncommitted model is surprising. A scheduled run must use a
  committed revision, or at least report that the checkout is dirty.
- A failed step fails the run and notifies. Do not print "completed" after it.

## Introducing it

Run collect and compare in report-only mode beside the existing workflow first.
Explain every reported item before enabling apply, and make one host converge to
an empty report before widening the scope.
