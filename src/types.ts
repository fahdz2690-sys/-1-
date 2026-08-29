// ============================================================================
// أنواع Bindings الخاصة بـ Cloudflare Workers لهذا المشروع
// ============================================================================

export interface Bindings {
  DB: D1Database
  /** سر الخادم الرئيسي لاشتقاق مفاتيح تشفير الخزنة (AES-256-GCM) - Cloudflare Secret */
  VAULT_MASTER_SECRET: string
}

export interface AuthedUser {
  id: number
  username: string
  email: string
  role: string
  totp_enabled: number
}

export interface Vars {
  user?: AuthedUser
  sessionId?: string
  csrfSecret?: string
  clientIp: string
}
