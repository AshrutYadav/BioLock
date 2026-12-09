# BioLock Android Companion Architecture (Milestone 8)

## Overview
The BioLock Android Companion architecture extends BioLock with hardware-backed mobile biometric approval for Windows desktop application unlocks over TLS on the local Wi-Fi network, without cloud servers or shared secrets.

## Trust & Cryptographic Model
1. **TLS Channel + Certificate Pinning:** `BioLock.Agent` hosts `CompanionTcpServer` (`SslStream` TLS 1.2 / TLS 1.3 on port `47831`) using a DPAPI-sealed ECDSA P-256 server certificate (`CompanionTlsCertificateProvider`). Its SHA-256 fingerprint (`certFingerprint`) is embedded in the pairing QR code so Android clients pin the exact host certificate before sending pairing requests or polling unlock challenges.
2. **QR Pairing Handshake (No Implicit Trust on Scan):**
   - Scanning the QR code provides endpoint discovery (`addresses`, `port`), pinned TLS fingerprint (`certFingerprint`), `sessionId`, `hostId`, and single-use `pairingToken` (180s expiry).
   - Android creates a hardware-backed ECDSA P-256 keypair inside `AndroidKeyStore` (`setUserAuthenticationRequired(true)`) and signs `BIOLOCK-PAIR-V1|{sessionId:D}|{hostId}|{pairingToken}|{deviceId}|{spkiBase64}`.
   - Windows rejects invalid signatures, mismatched `hostId`/`sessionId`, expired/canceled/reused tokens, and duplicate active registrations.
   - Both sides compute the same 6-digit SAS confirmation code (`BIOLOCK-SAS-V1|...`), and trust is only persisted to SQLite `PairedDevices` once the user clicks **Approve & Pair Device** on Windows.
3. **Replay-Resistant Unlock Challenges:**
   - Windows `CompanionBroker` issues a single-use 60-second challenge containing a 256-bit random nonce and binds `challengeId`, `applicationScope`, `hostId`, `nonceBase64`, `issuedAtUnixMs`, and `expiresAtUnixMs`.
   - Windows verifies the ASN.1 DER ECDSA P-256 signature via `ECDsa.ImportSubjectPublicKeyInfo`, checks persistent SQLite rate limits (`IRateLimiter`), logs `CompanionUnlockApproved` / `CompanionUnlockRejected` audit events, and releases suspended application processes via `ProtectionCoordinator`.
