// ============================================================================
// مسارات إدارة الحساب: تغيير كلمة المرور
// ============================================================================

import { Hono } from 'hono'
import type { Bindings, Vars } from '../types'
import { requireAuth } from '../middleware/auth'
import { checkPasswordStrength, hashPassword, verifyPassword } from '../lib/crypto'
import { writeAuditLog } from '../lib/db'
import { revokeAllUserSessions, createSession, buildSessionCookie } from '../lib/session'
import { generateCsrfToken } from '../middleware/csrf'

const account = new Hono<{ Bindings: Bindings; Variables: Vars }>()
account.use('*', requireAuth)

account.post('/change-password', async (c) => {
  const user = c.get('user')!
  let body: { currentPassword?: string; newPassword?: string }
  try {
    body = await c.req.json()
  } catch {
    return c.json({ ok: false, error: 'بيانات غير صحيحة' }, 400)
  }

  const dbUser = await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(user.id).first<any>()
  if (!dbUser) return c.json({ ok: false, error: 'غير مصرح' }, 401)

  const currentOk = await verifyPassword(body.currentPassword ?? '', dbUser.password_salt, dbUser.password_hash, dbUser.password_iterations)
  if (!currentOk) {
    await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'password_change_fail', ip: c.get('clientIp'), severity: 'critical' })
    return c.json({ ok: false, error: 'كلمة المرور الحالية غير صحيحة' }, 401)
  }

  const strength = checkPasswordStrength(body.newPassword ?? '')
  if (!strength.ok) {
    return c.json({ ok: false, error: strength.reason }, 400)
  }

  const { hash, salt, iterations } = await hashPassword(body.newPassword!)
  await c.env.DB
    .prepare("UPDATE users SET password_hash = ?, password_salt = ?, password_iterations = ?, updated_at = datetime('now') WHERE id = ?")
    .bind(hash, salt, iterations, user.id)
    .run()

  // إبطال كل الجلسات القديمة فور تغيير كلمة المرور (بما فيها الحالية) لأسباب أمنية
  await revokeAllUserSessions(c.env.DB, user.id)

  await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'password_change', ip: c.get('clientIp'), severity: 'warning' })

  // فتح جلسة جديدة فورًا للمستخدم الحالي حتى لا يُطرَد فجأة
  const ip = c.get('clientIp')
  const ua = c.req.header('User-Agent') ?? null
  const { cookieValue, sessionId, csrfSecret } = await createSession(c.env.DB, dbUser, ip, ua)
  const csrfToken = await generateCsrfToken(csrfSecret, sessionId)
  c.header('Set-Cookie', buildSessionCookie(cookieValue, 2 * 60 * 60))

  return c.json({ ok: true, message: 'تم تغيير كلمة المرور وتسجيل الخروج من كل الأجهزة الأخرى', csrfToken })
})

export default account
