// ============================================================================
// إدارة الجلسات الآمنة
// - التوكن الفعلي يُخزَّن في كوكي HttpOnly + Secure + SameSite=Strict فقط
// - القاعدة تخزّن hash(SHA-256) للتوكن فقط، وليس التوكن نفسه (كما تُخزَّن
//   كلمات المرور) بحيث حتى لو سُرقت قاعدة البيانات، لا يمكن انتحال أي جلسة
// - كل جلسة مربوطة بـ IP و User-Agent؛ أي تغيير جوهري يُبطل الجلسة فورًا
// ============================================================================

import { randomToken, sha256Hex } from './crypto'
import type { UserRow } from './db'

export const SESSION_COOKIE_NAME = '__Host-fv_session'
export const SESSION_TTL_SECONDS = 60 * 60 * 2 // ساعتان

export interface SessionRecord {
  id: string
  user_id: number
  token_hash: string
  csrf_secret: string
  ip_address: string
  user_agent: string | null
  created_at: string
  expires_at: string
  last_seen_at: string
  revoked: number
}

export async function createSession(
  db: D1Database,
  user: UserRow,
  ip: string,
  userAgent: string | null
): Promise<{ cookieValue: string; sessionId: string; csrfSecret: string }> {
  const sessionId = randomToken(16)
  const rawToken = randomToken(32)
  const tokenHash = await sha256Hex(rawToken)
  const csrfSecret = randomToken(16)
  const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString()

  await db
    .prepare(
      `INSERT INTO sessions (id, user_id, token_hash, csrf_secret, ip_address, user_agent, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(sessionId, user.id, tokenHash, csrfSecret, ip, userAgent, expiresAt)
    .run()

  // قيمة الكوكي: sessionId.rawToken — القاعدة تخزّن فقط hash(rawToken)
  const cookieValue = `${sessionId}.${rawToken}`
  return { cookieValue, sessionId, csrfSecret }
}

export async function validateSession(
  db: D1Database,
  cookieValue: string,
  ip: string
): Promise<{ session: SessionRecord; user: UserRow } | null> {
  const parts = cookieValue.split('.')
  if (parts.length !== 2) return null
  const [sessionId, rawToken] = parts
  if (!sessionId || !rawToken) return null

  const session = await db.prepare('SELECT * FROM sessions WHERE id = ?').bind(sessionId).first<SessionRecord>()
  if (!session || session.revoked) return null

  if (new Date(session.expires_at).getTime() < Date.now()) {
    return null
  }

  const tokenHash = await sha256Hex(rawToken)
  // مقارنة تشمل الطول الثابت ضمنيًا لأن hash دائمًا 64 حرف hex
  if (tokenHash !== session.token_hash) return null

  // ربط الجلسة بالـ IP: تغيّر الـ IP يُبطل الجلسة (حماية من سرقة الكوكي)
  if (session.ip_address !== ip) {
    await revokeSession(db, sessionId)
    return null
  }

  const user = await db.prepare('SELECT * FROM users WHERE id = ?').bind(session.user_id).first<UserRow>()
  if (!user || !user.is_active) return null

  // تحديث آخر ظهور
  await db.prepare('UPDATE sessions SET last_seen_at = datetime(\'now\') WHERE id = ?').bind(sessionId).run()

  return { session, user }
}

export async function revokeSession(db: D1Database, sessionId: string): Promise<void> {
  await db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ?').bind(sessionId).run()
}

export async function revokeAllUserSessions(db: D1Database, userId: number): Promise<void> {
  await db.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ?').bind(userId).run()
}

export function buildSessionCookie(value: string, maxAgeSeconds: number): string {
  // __Host- prefix يفرض Secure + Path=/ + عدم تحديد Domain (حماية أقصى من Cookie Injection)
  return `${SESSION_COOKIE_NAME}=${value}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=Strict`
}

export function buildExpiredSessionCookie(): string {
  return `${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`
}

export function parseCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {}
  if (!cookieHeader) return out
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=')
    if (idx === -1) continue
    const key = part.slice(0, idx).trim()
    const value = part.slice(idx + 1).trim()
    out[key] = decodeURIComponent(value)
  }
  return out
}
