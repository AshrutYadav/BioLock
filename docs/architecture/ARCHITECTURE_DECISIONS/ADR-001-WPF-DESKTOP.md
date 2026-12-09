# ADR-001: WPF Desktop UI with WPF-UI

- **Status:** Accepted
- **Date:** 2026-12-06

## Context
BioLock requires a modern Windows 11-style desktop interface on .NET 10 LTS with direct access to Win32 `HWND` handles (required for `UserConsentVerifierInterop` Windows Hello verification and window management).

## Decision
Use **WPF** on `.NET 10 LTS` (`net10.0-windows10.0.22621.0`) styled with **WPF-UI** and structured with **MVVM** (`CommunityToolkit.Mvvm`).

## Consequences
- Native Win32 `HWND` interop (`WindowInteropHelper`) works reliably for Windows Hello and lock prompts.
- Android pairing UI (`DeviceManagementView`) is deferred from v1 navigation until Milestone 8 so no nonfunctional controls are exposed.
