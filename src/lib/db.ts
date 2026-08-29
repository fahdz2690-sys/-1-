// ============================================================================
// طبقة الوصول لقاعدة البيانات - جميع الاستعلامات تستخدم Prepared Statements
// (D1 .bind()) بشكل حصري لمنع SQL Injection بنيويًا.
// ============================================================================

export interface UserRow {
  id: number
  username: string
  email: string
  password_hash: string
  password_salt: string
  password_iterations: number
  totp_secret: string | null
  totp_enabled: number
  totp_backup_codes: string | null
  failed_login_attempts: number
  locked_until: string | null
  is_active: number
  role: string
  created_at: string
  updated_at: string
  last_login_at: string | null
  last_login_ip: string | null
}

export async function getUserByUsername(db: D1Database, username: string): Promise<UserRow | null> {
  const row = await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first<UserRow>()
  return row ?? null
}

export async function getUserByEmail(db: D1Database, email: string): Promise<UserRow | null> {
  const row = await db.prepare('SELECT * FROM users WHERE email = ?').bind(email).first<UserRow>()
  return row ?? null
}

export async function getUserById(db: D1Database, id: number): Promise<UserRow | null> {
  const row = await db.prepare('SELECT * FROM users WHERE id = ?').bind(id).first<UserRow>()
  return row ?? null
}

export interface AuditLogParams {
  userId?: number | null
  usernameAttempted?: string | null
  eventType: string
  ip: string
  userAgent?: string | null
  details?: Record<string, unknown> | null
  severity?: 'info' | 'warning' | 'critical'
}

export async function writeAuditLog(db: D1Database, params: AuditLogParams): Promise<void> {
  await db
    .prepare(
      `INSERT INTO audit_logs (user_id, username_attempted, event_type, ip_address, user_agent, details, severity)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      params.userId ?? null,
      params.usernameAttempted ?? null,
      params.eventType,
      params.ip,
      params.userAgent ?? null,
      params.details ? JSON.stringify(params.details) : null,
      params.severity ?? 'info'
    )
    .run()
}
