# QR Code Device Pairing Feature

## Workflow
1. Ensure **BioLock Agent** is running (status is shown on the Dashboard and under **Authentication -> Android Companion**).
2. Open **Authentication -> Android Companion** and click **Pair Android Device**.
3. Windows starts an ephemeral 180-second TLS pairing session (`CompanionBroker`) and displays a two-column **Active Pairing Session** card:
   - **Left column:** Scannable ISO-18004 QR code (`version`, `sessionId`, `hostId`, `hostName`, `addresses`, `port`, `pairingToken`, `expiresAt`, `certFingerprint`), scan instructions, and a live expiration countdown.
   - **Right column:** Connection status badge, Windows host name, filtered LAN IPv4 addresses (excluding loopback, tunnel, and virtual host-only adapters when a physical Wi-Fi/Ethernet adapter is active), TLS port (`47831`), Wi-Fi/Firewall guidance, **Regenerate QR**, **Refresh**, **Cancel**, and a collapsed **Manual Pairing / Troubleshooting Details** expander.
4. When a companion client scans the QR code, verifies TLS `certFingerprint` pinning, and submits an ECDSA P-256 Proof-of-Possession over TLS, Windows validates:
   - Active `sessionId`, matching `hostId`, constant-time `pairingToken`, non-reuse (`_invalidatedPairingTokens`), non-expired timestamp, and absence of duplicate/active replacement registrations.
5. Windows displays the **Confirm Companion Pairing Request** prompt with the phone's name, key fingerprint, and 6-digit SAS **Confirmation Code**.
6. Only after the user explicitly clicks **Approve & Pair Device** does Windows persist the `PairedDevice` public key in SQLite and mark it `Active`.
7. Paired devices can be revoked (immediately blocking polling & signature verification) or removed at any time.
