import type { MembershipRole } from '@surface/shared';

export interface AuthContext {
  userId: string;
  email: string;
  displayName: string;
  organizationId: string;
  role: MembershipRole;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
      requestId: string;
    }
  }
}
