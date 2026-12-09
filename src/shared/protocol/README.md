# BioLock Companion Wire Protocol (v1.0)

Version `1.0` defines the TLS-encrypted local-network protocol shared between the Windows `BioLock.Agent` companion listener and the Android companion app.

## Transport Security
- **Channel:** TLS 1.2 / TLS 1.3 (`SslStream`) over TCP on an unprivileged port (default `47831`, compatible with Windows 11 Home).
- **Certificate Pinning:** Windows generates a DPAPI-sealed ECDSA P-256 host certificate (`companion-tls.dat`) and advertises its SHA-256 fingerprint (`certFingerprint`) inside the pairing QR payload so clients pin the exact Windows host certificate.
- **Framing:** Single-line UTF-8 JSON per request/response terminated by `\n` (maximum `65,536` characters).
- **Envelope:** `CompanionEnvelope { Version, MessageId, Type, PayloadJson }`

## QR Pairing Payload Schema (v1.0)
```json
{
  "version": "1.0",
  "sessionId": "unique-session-guid",
  "hostId": "16-char-host-id",
  "hostName": "WINDOWS-PC",
  "addresses": ["192.168.1.10"],
  "port": 47831,
  "pairingToken": "192-bit-base64url-token",
  "expiresAt": "2026-12-06T17:15:00+00:00",
  "certFingerprint": "SHA256-HEX-CERT-FINGERPRINT"
}
```
The QR payload never contains Windows passwords, PINs, recovery keys, private keys, or permanent credentials.

## Cryptographic Verification
1. **Device Keypair:** Android generates a hardware-backed ECDSA P-256 (`secp256r1`) keypair inside `AndroidKeyStore` requiring `BiometricPrompt` user authentication (`SHA256withECDSA`, ASN.1 DER / `Rfc3279DerSequence`).
2. **Pairing Proof-of-Possession & SAS:**
   - Canonical PoP bytes:
     `BIOLOCK-PAIR-V1|{sessionId:D}|{hostId}|{pairingToken}|{deviceIdentifier}|{publicKeySpkiBase64}`
   - Short Authentication String (SAS) 6-digit code:
     First 4 big-endian bytes of `SHA-256("BIOLOCK-SAS-V1|{sessionId:D}|{hostId}|{pairingToken}|{deviceIdentifier}|{publicKeySpkiBase64}")` modulo `1_000_000`, formatted `D6`.
   - Pairing tokens are single-use (`_invalidatedPairingTokens`), bound to `sessionId` and `hostId`, expire after 180 seconds, and cannot overwrite or duplicate an existing `Active` device registration.
3. **Challenge-Response Unlock:**
   - Canonical unlock bytes:
     `BIOLOCK-UNLOCK-V1|{challengeId:D}|{applicationScope}|{hostId}|{nonceBase64}|{issuedAtUnixMs}|{expiresAtUnixMs}`
     where `applicationScope` is `{applicationId:D}` or `"prompt"`.
   - Challenges are ephemeral, single-use, valid for 60 seconds, and protected by BioLock's persistent SQLite rate limiter.
