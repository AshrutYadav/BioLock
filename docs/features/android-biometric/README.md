# Android Biometric Unlock Feature

## Capabilities
- Optional 4th authentication factor alongside BioLock Password, BioLock PIN, and Windows Hello.
- Offline fallback invariant preserved: enabling Android Companion unlock requires an active BioLock Password first.
- Works both in standalone application lock prompts (`BioLock.Desktop.exe --unlock <appId>`) and in-app verification (`Test Unlock Prompt`).
- Revoking or removing a paired Android device immediately blocks future challenge polling and signature verification.

## Components
- **Protocol:** `BioLock.Protocol.Companion` (`CompanionContracts.cs`) & `src/shared/protocol/schemas/companion-protocol.schema.json`
- **Windows Security:** `CompanionDeviceService`, `CompanionBroker`, `CompanionProtocolProcessor`, `LocalAuthenticationService`
- **Windows Agent:** `CompanionTcpServer` (port `47831`), `IpcCommandDispatcher`
- **Windows Desktop UI:** `AuthenticationView` / `AuthenticationViewModel`, `UnlockPromptWindow` / `UnlockPromptViewModel`
- **Android App:** `src/android/BioLock.Android` (`BioLockKeystoreManager`, `BiometricPromptHelper`, `CompanionTcpClient`, `BioLockCompanionScreen`)
