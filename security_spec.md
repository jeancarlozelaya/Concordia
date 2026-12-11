# Security Specification — La Concordia (Firestore Rules Phase 0)

## 1. Data Invariants
1. **Verified Google Auth Only**: Every read or write (except unreachable catch-all deny) requires `request.auth != null && request.auth.token.email_verified == true`.
2. **RBAC Master Source of Truth**:
   - `isAdmin()`: Verified `reslaconcordia@gmail.com` OR existing `/admins/{uid}` with `role == 'admin'`.
   - `isActiveGuard()`: Existing `/guards/{uid}` with `estado == 'Activo'` and `role == 'guardia'`.
   - `isActiveMember()`: Existing `/members/{uid}` with `estado == 'Activo'` and `role == 'vecino'`.
   - `isCasaOwner(casaId)`: `isActiveMember()` whose `/members/{uid}.casa == casaId` AND `/casas/{casaId}` exists with `estado == 'Activa'`.
3. **No Self-Assigned Privileges**: A user cannot create or modify `/admins/{uid}`, `/guards/{uid}`, or `/members/{uid}` with arbitrary `role`, `estado`, or `casa` unless either `isAdmin()` OR atomically consuming an unused `/invites/{code}` via `get()` + `getAfter()` in the same batch.
4. **PII Isolation**: Resident emails and phone numbers live exclusively in `/casas_private/{casaId}` (never in `/casas/{casaId}` or `/movimientos/{movId}`), readable only by `isCasaOwner(casaId)`, `isActiveGuard()`, or `isAdmin()`.
5. **Financial Integrity & Terminal State Locking**:
   - Residents can only create `movimientos` with `tipo == 'Aportacion'`, `estado == 'Pendiente'`, `ownerUid == request.auth.uid`, `aprobadoPor == ''`, `fechaAprobacion == ''`, and matching an existing active house.
   - Residents cannot create `Egreso` or `Interes`, nor update or delete any `movimientos` (only `isAdmin()` may approve, reject, or edit).
   - No `data:image` base64 blobs are permitted in `comprobanteUrl` or `imagenUrl` (`^https?://` or `^/uploads/` or `""`).
6. **Temporal Integrity & Immutability**: `createdAt` and `updatedAt` must equal `request.time` on create; `createdAt`, `ownerUid`, and `casa` are immutable on update.
7. **Secure List Queries**: Every `allow list` validates `resource.data` or explicit RBAC lookup—zero blanket `isSignedIn()` list/read rules.
8. **QR Integrity**:
   - Guards can only increment `usosActuales` by `+1` and transition `estado` on an active `qr_visitantes` pass using strict `affectedKeys().hasOnly(['usosActuales', 'estado', 'updatedAt'])`.
   - Guards can append `qr_registros` audit logs, never alter or delete them.

## 2. The "Dirty Dozen" Attack Payloads
1. **Privilege Escalation (Self-Admin)**: Unprivileged user writes `/admins/{theirUid}` with `{ uid, email, nombre, role: 'admin', ... }`. Must return `PERMISSION_DENIED`.
2. **House Hijacking (Self-Member Without Invite)**: User creates `/members/{theirUid}` with `{ casa: 'F10', inviteCode: 'FAKE-123', role: 'vecino', estado: 'Activo' }`. Must return `PERMISSION_DENIED`.
3. **Email Spoofing (`email_verified: false`)**: Attacker presents token with `email: 'reslaconcordia@gmail.com'` and `email_verified: false`. Must return `PERMISSION_DENIED`.
4. **Shadow Field Injection**: Active owner of `F10` updates `/casas_private/F10` adding an extra field `{ telefono: '9999-9999', email: 'a@b.com', updatedAt: SERVER, isAdminOverride: true }`. Must return `PERMISSION_DENIED`.
5. **PII Scraping Across Houses**: Resident of `F10` reads `/casas_private/F11`. Must return `PERMISSION_DENIED`.
6. **Self-Approving Contribution**: Resident of `F10` creates `/movimientos/m1` with `tipo: 'Aportacion', estado: 'Aprobado', aprobadoPor: 'Auto'`. Must return `PERMISSION_DENIED`.
7. **Fake Colony Expense by Resident**: Resident of `F10` creates `/movimientos/m2` with `tipo: 'Egreso', casa: 'COLONIA'`. Must return `PERMISSION_DENIED`.
8. **Balance Tampering**: Resident of `F10` updates `/casas/F10` changing `{ saldo: 999999 }`. Must return `PERMISSION_DENIED`.
9. **Base64 Payload Exhaustion**: Resident creates `/movimientos/m3` with a `comprobanteUrl` starting with `data:image/jpeg;base64,...` exceeding 500 chars. Must return `PERMISSION_DENIED`.
10. **Forged Backdated Timestamp**: Resident creates `/qr_visitantes/q1` with `createdAt: '2020-01-01T00:00:00Z'` instead of `request.time`. Must return `PERMISSION_DENIED`.
11. **Guard Tampering With Visitor Pass Identity**: Guard updates `/qr_visitantes/q1` changing `nombreVisitante` or `casa` instead of only `usosActuales`, `estado`, `updatedAt`. Must return `PERMISSION_DENIED`.
12. **Unscoped Collection Scraping**: Non-member signed-in Google user lists `/movimientos` or `/avisos` or `/casas`. Must return `PERMISSION_DENIED`.
