// Verification suite specification for SKYBOOK Firestore Security Rules (Dirty Dozen)
// Validates that all 12 adversarial payloads fail with PERMISSION_DENIED under the ruleset.

export interface SecurityTestCase {
  id: number;
  name: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  authUid: string | null;
  emailVerified: boolean;
  isAdmin: boolean;
  payload?: Record<string, unknown>;
  expectedResult: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_TESTS: SecurityTestCase[] = [
  {
    id: 1,
    name: 'Unauthenticated read on user profile',
    operation: 'get',
    path: '/users/usr_demo_01',
    authUid: null,
    emailVerified: false,
    isAdmin: false,
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Cross-user PII read attempt',
    operation: 'get',
    path: '/users/usr_victim',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Non-admin list query on users collection',
    operation: 'list',
    path: '/users',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Self-assigned admin role on user registration',
    operation: 'create',
    path: '/users/usr_attacker',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      uid: 'usr_attacker',
      fullName: 'Attacker',
      email: 'attacker@example.com',
      phone: '5550000',
      city: 'Delhi',
      role: 'admin',
    },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Role escalation on user profile update',
    operation: 'update',
    path: '/users/usr_attacker',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      role: 'admin',
    },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Shadow field injection on user document',
    operation: 'create',
    path: '/users/usr_attacker',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      uid: 'usr_attacker',
      fullName: 'Attacker',
      email: 'attacker@example.com',
      phone: '5550000',
      city: 'Delhi',
      role: 'user',
      isVerified: true,
    },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'ID poisoning on booking creation',
    operation: 'create',
    path: '/bookings/' + 'a'.repeat(140) + '$$$',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      id: 'bad',
      userId: 'usr_attacker',
    },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Booking identity spoofing for another user',
    operation: 'create',
    path: '/bookings/SB-2026-9999',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      id: 'SB-2026-9999',
      userId: 'usr_victim',
      flightId: 'flt-101',
      status: 'CONFIRMED',
    },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Orphaned booking referencing missing flight',
    operation: 'create',
    path: '/bookings/SB-2026-8888',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      id: 'SB-2026-8888',
      userId: 'usr_attacker',
      flightId: 'non-existent-flight',
      status: 'CONFIRMED',
    },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Terminal state reversal from CANCELLED to CONFIRMED',
    operation: 'update',
    path: '/bookings/SB-2026-1001',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      status: 'CONFIRMED',
    },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Flight ticket price tampering by non-admin user',
    operation: 'update',
    path: '/flights/flt-101',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      ticketPrice: 1,
    },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Payment simulation record tampering',
    operation: 'update',
    path: '/payments/PAY-123456',
    authUid: 'usr_attacker',
    emailVerified: true,
    isAdmin: false,
    payload: {
      status: 'SUCCESS',
    },
    expectedResult: 'PERMISSION_DENIED',
  },
];
