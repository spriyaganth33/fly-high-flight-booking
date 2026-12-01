# SKYBOOK Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **User Account Isolation (PII Protection)**: A user account document at `/users/{userId}` contains PII (`email`, `phone`, `city`) and may only be read (`get`) by the owning authenticated user (`request.auth.uid == userId`) or an administrator. Regular users cannot `list` all user accounts.
2. **No Self-Assigned Admin Role**: On `/users/{userId}` creation, a non-admin user must set `role == 'user'`. Users cannot escalate their `role` field during updates.
3. **Immutable Audit Timestamps**: `createdAt` on `/users/{userId}`, `bookedAt` on `/bookings/{bookingId}`, and `createdAt` on `/payments/{paymentId}` must equal `request.time` on creation and cannot be modified afterward.
4. **Flight Integrity**: Only verified administrators can create, edit full schedule details, or delete `/flights/{flightId}`. Signed-in verified users may only update `availableSeats` within `[0, totalSeats]` when booking or cancelling.
5. **Booking Ownership & Terminal State Locking**: A booking at `/bookings/{bookingId}` can only be created by a verified user with `userId == request.auth.uid`, referencing an existing flight, and starting in `status == 'CONFIRMED'`. A user may only update their own `CONFIRMED` booking to `CANCELLED` (modifying only `status`), and once `CANCELLED`, non-admins cannot revert it.
6. **Immutable Payment Logs**: `/payments/{paymentId}` records can only be created by the verified owner and cannot be updated or deleted by clients.

## 2. The "Dirty Dozen" Payloads (Expected: `PERMISSION_DENIED`)
1. **Unauthenticated User Read**: Unauthenticated client attempts `get /users/usr_123`.
2. **Cross-User PII Snooping**: Authenticated user `uid_A` attempts `get /users/uid_B`.
3. **User Listing All Profiles**: Non-admin user `uid_A` attempts `list /users`.
4. **Privilege Escalation on Create**: Non-admin user `uid_A` attempts `create /users/uid_A` with `{ role: 'admin' }`.
5. **Privilege Escalation on Update**: Non-admin user `uid_A` attempts `update /users/uid_A` changing `role` from `'user'` to `'admin'`.
6. **Shadow Field Injection on User**: User `uid_A` attempts `create /users/uid_A` with an undocumented field `{ isVerified: true }`.
7. **ID Poisoning**: User attempts `create /bookings/<150-char-invalid-id!@#>` with oversized or non-alphanumeric ID.
8. **Booking Identity Spoofing**: User `uid_A` attempts `create /bookings/SB-2026-9999` with `{ userId: 'uid_B' }`.
9. **Orphaned Booking**: User `uid_A` attempts `create /bookings/SB-2026-8888` referencing non-existent `flightId: 'flt-does-not-exist'`.
10. **Terminal State Reversal**: User `uid_A` attempts `update /bookings/SB-2026-1001` changing `status` from `'CANCELLED'` back to `'CONFIRMED'`.
11. **Flight Price Tampering by Regular User**: Non-admin user `uid_A` attempts `update /flights/flt-101` changing `ticketPrice` to `1`.
12. **Payment Audit Log Tampering**: User `uid_A` attempts `update /payments/PAY-123` changing `status` from `'FAILED'` to `'SUCCESS'`.
