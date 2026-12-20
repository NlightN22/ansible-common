# Agent Notes

## Shared skills

This repository is the source of truth for reusable Ansible implementation and
shared operational skills. Store generally reusable skills under
`.codex/skills/` and keep them environment-neutral. Environment repositories
should discover these skills before their own local skills and must not copy
them locally.

The repository-scoped `.agents/skills` symlink exposes `.codex/skills` to Codex
for every user. Consuming repositories can link this directory into their own
`.agents/skills` tree and keep local additions alongside it. Links must target
the source checkout, never a generated or vendored collection copy.

Keep concrete inventory, real hostnames and addresses, and encrypted
environment secrets in the consuming private infrastructure repository.
