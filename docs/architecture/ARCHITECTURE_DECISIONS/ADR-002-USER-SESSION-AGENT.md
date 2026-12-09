# ADR-002: Per-User Interactive Session Agent

- **Status:** Accepted
- **Date:** 2026-12-06

## Context
BioLock monitors window focus, user input idle time (`GetLastInputInfo`), and Windows session lock/unlock events (`WTSRegisterSessionNotification`), and coordinates lock prompts in the user's desktop session. A Session 0 Windows Service cannot interact with the user desktop or display UI directly.

## Decision
Run `BioLock.Agent` inside the user's interactive Windows session using `Microsoft.Extensions.Hosting`, communicating with `BioLock.Desktop` over Named Pipes restricted by a Windows ACL to the current user's SID. Defer `BioLock.Broker` unless Milestone 1 proves a privileged operation is strictly necessary.

## Consequences
- Direct access to interactive session hooks (`SetWinEventHook`, `WTS`, `GetLastInputInfo`) without Session 0 isolation issues.
- Cannot protect against a local administrator or a user terminating the agent via Task Manager (explicitly documented in the Threat Model).
