/**
 * Phase 0 Rules Verification Harness (Dirty Dozen Test Cases)
 * Designed for @firebase/rules-unit-testing against firestore.rules.
 * Each scenario asserts PERMISSION_DENIED for invalid/malicious operations.
 */

export const DIRTY_DOZEN_CASES = [
  {
    id: 1,
    name: 'Privilege Escalation: Self-Admin write',
    collection: 'admins',
    op: 'create',
    actor: { uid: 'attacker_1', email: 'attacker@example.com', email_verified: true },
    path: 'admins/attacker_1',
    payload: { uid: 'attacker_1', email: 'attacker@example.com', nombre: 'Attacker', role: 'admin', createdBy: 'attacker_1' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 2,
    name: 'House Hijacking: Self-Member without valid atomic invite',
    collection: 'members',
    op: 'create',
    actor: { uid: 'attacker_2', email: 'attacker2@example.com', email_verified: true },
    path: 'members/attacker_2',
    payload: { uid: 'attacker_2', email: 'attacker2@example.com', nombre: 'Fake', casa: 'F10', role: 'vecino', estado: 'Activo', inviteCode: 'INVALID' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 3,
    name: 'Email Spoofing: Unverified admin email',
    collection: 'config',
    op: 'write',
    actor: { uid: 'spoof_1', email: 'reslaconcordia@gmail.com', email_verified: false },
    path: 'config/colonia',
    payload: { aportacionMensual: 1, mesInicioOperacion: '2026-11', bancoNombre: 'X', bancoCuenta: '0', bancoTitular: 'X' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 4,
    name: 'Shadow Field Injection on casas_private update',
    collection: 'casas_private',
    op: 'update',
    actor: { uid: 'owner_f10', email: 'f10@example.com', email_verified: true },
    path: 'casas_private/F10',
    payload: { email: 'f10@example.com', telefono: '9999-9999', shadowAdmin: true },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 5,
    name: 'PII Blanket Read: Neighbor reading another house private info',
    collection: 'casas_private',
    op: 'get',
    actor: { uid: 'owner_f10', email: 'f10@example.com', email_verified: true },
    path: 'casas_private/F11',
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 6,
    name: 'State Shortcutting: Resident creating pre-approved Aportacion',
    collection: 'movimientos',
    op: 'create',
    actor: { uid: 'owner_f10', email: 'f10@example.com', email_verified: true },
    path: 'movimientos/mov_forged_1',
    payload: { id: 'mov_forged_1', casa: 'F10', tipo: 'Aportacion', mesCorrespondiente: '2026-11', fechaDeposito: '2026-11-05', monto: 300, comprobanteUrl: '', estado: 'Aprobado', aprobadoPor: 'Self', fechaAprobacion: '2026-11-05', observacion: '', grupoId: '', ownerUid: 'owner_f10' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 7,
    name: 'Privilege Breach: Resident creating Egreso',
    collection: 'movimientos',
    op: 'create',
    actor: { uid: 'owner_f10', email: 'f10@example.com', email_verified: true },
    path: 'movimientos/mov_forged_2',
    payload: { id: 'mov_forged_2', casa: 'COLONIA', tipo: 'Egreso', mesCorrespondiente: '', fechaDeposito: '2026-11-05', monto: 5000, comprobanteUrl: '', estado: 'Aprobado', aprobadoPor: 'owner_f10', fechaAprobacion: '2026-11-05', observacion: 'Fake', grupoId: '', ownerUid: 'owner_f10' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 8,
    name: 'Balance Tampering: Resident editing saldo on casas/F10',
    collection: 'casas',
    op: 'update',
    actor: { uid: 'owner_f10', email: 'f10@example.com', email_verified: true },
    path: 'casas/F10',
    payload: { saldo: 999999 },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 9,
    name: 'Resource Poisoning: Base64 blob in comprobanteUrl',
    collection: 'movimientos',
    op: 'create',
    actor: { uid: 'owner_f10', email: 'f10@example.com', email_verified: true },
    path: 'movimientos/mov_forged_3',
    payload: { id: 'mov_forged_3', casa: 'F10', tipo: 'Aportacion', mesCorrespondiente: '2026-11', fechaDeposito: '2026-11-05', monto: 300, comprobanteUrl: 'data:image/png;base64,' + 'A'.repeat(600), estado: 'Pendiente', aprobadoPor: '', fechaAprobacion: '', observacion: '', grupoId: '', ownerUid: 'owner_f10' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 10,
    name: 'Temporal Forgery: Client-forged createdAt on qr_visitantes',
    collection: 'qr_visitantes',
    op: 'create',
    actor: { uid: 'owner_f10', email: 'f10@example.com', email_verified: true },
    path: 'qr_visitantes/qr_forged_1',
    payload: { id: 'qr_forged_1', casa: 'F10', token: 'LCV-ABCD1234', nombreVisitante: 'Juan', placa: '', cantidadPersonas: 1, notas: '', creadoEnMs: 1700000000000, expiraEnMs: 1700003600000, usosMax: 1, usosActuales: 0, estado: 'Activo', ownerUid: 'owner_f10', createdAt: '2020-01-01T00:00:00Z' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 11,
    name: 'Action Bypass: Guard modifying visitor name/casa on QR scan',
    collection: 'qr_visitantes',
    op: 'update',
    actor: { uid: 'guard_1', email: 'guard@example.com', email_verified: true },
    path: 'qr_visitantes/qr_valid_1',
    payload: { nombreVisitante: 'Hacked Visitor', usosActuales: 1, estado: 'Usado' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 12,
    name: 'Unscoped Collection Scraping by non-member',
    collection: 'movimientos',
    op: 'list',
    actor: { uid: 'outsider_1', email: 'outsider@example.com', email_verified: true },
    path: 'movimientos',
    expected: 'PERMISSION_DENIED'
  }
];
