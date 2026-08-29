// ============================================================================
// مسارات المصادقة: تسجيل، دخول، تحقق 2FA، خروج
// ============================================================================

import { Hono } from 'hono'
import type { Bindings, Vars } from '../types'
import { checkPasswordStrength, hashPassword, verifyPassword } from '../lib/crypto'
import { getUserByUsername, getUserByEmail, writeAuditLog } from '../lib/db'
import { isValidUsername, isValidEmail, containsSuspiciousPayload } from '../lib/validate'
import { buildSessionCookie, buildExpiredSessionCookie, createSession, revokeSession } from '../lib/session'
import { generateCsrfToken } from '../middleware/csrf'
import { checkRateLimit, RATE_LIMIT_PRESETS, escalateIfRepeatedAbuse, isIpBlocked } from '../middleware/rate-limit'
import { verifyTOTPCode, generateBase32Secret, generateBackupCodes, buildTOTPUri } from '../lib/totp'
import { deriveVaultKey, encryptData, decryptData } from '../lib/crypto'

const auth = new Hono<{ Bindings: Bindings; Variables: Vars }>()

const ACCOUNT_LOCKOUT_THRESHOLD = 5
const ACCOUNT_LOCKOUT_MINUTES = 15

// ---------------------------------------------------------------------------
// POST /api/auth/register
// ---------------------------------------------------------------------------
auth.post('/register', async (c) => {
  const ip = c.get('clientIp')
  const ua = c.req.header('User-Agent') ?? null

  if (await isIpBlocked(c.env.DB, ip)) {
    return c.json({ ok: false, error: 'هذا العنوان محظور بسبب نشاط مريب' }, 403)
  }

  const rl = await checkRateLimit(c.env.DB, ip, RATE_LIMIT_PRESETS.register)
  if (!rl.allowed) {
    await writeAuditLog(c.env.DB, { eventType: 'rate_limit_block', ip, userAgent: ua, severity: 'warning', details: { action: 'register' } })
    await escalateIfRepeatedAbuse(c.env.DB, ip, 'register')
    return c.json({ ok: false, error: `محاولات كثيرة جدًا. حاول مرة أخرى بعد ${rl.retryAfterSeconds} ثانية` }, 429)
  }

  let body: { username?: string; email?: string; password?: string }
  try {
    body = await c.req.json()
  } catch {
    return c.json({ ok: false, error: 'بيانات الطلب غير صحيحة' }, 400)
  }

  const { username = '', email = '', password = '' } = body

  for (const field of [username, email]) {
    if (containsSuspiciousPayload(field)) {
      await writeAuditLog(c.env.DB, { eventType: 'suspicious_input', ip, userAgent: ua, severity: 'critical', details: { field: 'register' } })
      return c.json({ ok: false, error: 'مدخلات غير صالحة' }, 400)
    }
  }

  if (!isValidUsername(username)) {
    return c.json({ ok: false, error: 'اسم المستخدم يجب أن يكون 3-32 حرفًا (أحرف/أرقام/شرطة سفلية فقط)' }, 400)
  }
  if (!isValidEmail(email)) {
    return c.json({ ok: false, error: 'البريد الإلكتروني غير صالح' }, 400)
  }
  const strength = checkPasswordStrength(password)
  if (!strength.ok) {
    return c.json({ ok: false, error: strength.reason }, 400)
  }

  const existingUser = await getUserByUsername(c.env.DB, username)
  if (existingUser) {
    return c.json({ ok: false, error: 'اسم المستخدم مستخدم بالفعل' }, 409)
  }
  const existingEmail = await getUserByEmail(c.env.DB, email)
  if (existingEmail) {
    return c.json({ ok: false, error: 'البريد الإلكتروني مستخدم بالفعل' }, 409)
  }

  const { hash, salt, iterations } = await hashPassword(password)

  const result = await c.env.DB
    .prepare(
      `INSERT INTO users (username, email, password_hash, password_salt, password_iterations)
       VALUES (?, ?, ?, ?, ?)`
    )
    .bind(username, email, hash, salt, iterations)
    .run()

  await writeAuditLog(c.env.DB, {
    userId: Number(result.meta.last_row_id),
    usernameAttempted: username,
    eventType: 'register',
    ip,
    userAgent: ua,
    severity: 'info'
  })

  return c.json({ ok: true, message: 'تم إنشاء الحساب بنجاح. يمكنك تسجيل الدخول الآن.' })
})

// ---------------------------------------------------------------------------
// POST /api/auth/login  (الخطوة 1: كلمة المرور)
// ---------------------------------------------------------------------------
auth.post('/login', async (c) => {
  const ip = c.get('clientIp')
  const ua = c.req.header('User-Agent') ?? null

  if (await isIpBlocked(c.env.DB, ip)) {
    return c.json({ ok: false, error: 'هذا العنوان محظور بسبب نشاط مريب' }, 403)
  }

  const rl = await checkRateLimit(c.env.DB, ip, RATE_LIMIT_PRESETS.login)
  if (!rl.allowed) {
    await writeAuditLog(c.env.DB, { eventType: 'rate_limit_block', ip, userAgent: ua, severity: 'warning', details: { action: 'login' } })
    await escalateIfRepeatedAbuse(c.env.DB, ip, 'login')
    return c.json({ ok: false, error: `محاولات كثيرة جدًا. حاول مرة أخرى بعد ${rl.retryAfterSeconds} ثانية` }, 429)
  }

  let body: { username?: string; password?: string }
  try {
    body = await c.req.json()
  } catch {
    return c.json({ ok: false, error: 'بيانات الطلب غير صحيحة' }, 400)
  }
  const { username = '', password = '' } = body

  if (containsSuspiciousPayload(username)) {
    await writeAuditLog(c.env.DB, { eventType: 'suspicious_input', ip, userAgent: ua, severity: 'critical', details: { field: 'login' } })
    return c.json({ ok: false, error: 'مدخلات غير صالحة' }, 400)
  }

  const user = await getUserByUsername(c.env.DB, username)

  // رسالة خطأ موحّدة دائمًا (لا نكشف إن كان اسم المستخدم موجودًا أم لا)
  const genericError = { ok: false, error: 'اسم المستخدم أو كلمة المرور غير صحيحة' }

  if (!user) {
    // نؤخر الاستجابة بعملية hashing وهمية لمنع اكتشاف عدم وجود المستخدم عبر التوقيت
    await hashPassword(password)
    await writeAuditLog(c.env.DB, { usernameAttempted: username, eventType: 'login_fail', ip, userAgent: ua, severity: 'info', details: { reason: 'user_not_found' } })
    return c.json(genericError, 401)
  }

  if (!user.is_active) {
    return c.json({ ok: false, error: 'هذا الحساب معطّل' }, 403)
  }

  if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
    const minutesLeft = Math.ceil((new Date(user.locked_until).getTime() - Date.now()) / 60000)
    await writeAuditLog(c.env.DB, { userId: user.id, usernameAttempted: username, eventType: 'login_fail', ip, userAgent: ua, severity: 'warning', details: { reason: 'account_locked' } })
    return c.json({ ok: false, error: `الحساب مقفل مؤقتًا. حاول مرة أخرى بعد ${minutesLeft} دقيقة` }, 403)
  }

  const passwordOk = await verifyPassword(password, user.password_salt, user.password_hash, user.password_iterations)

  if (!passwordOk) {
    const newAttempts = user.failed_login_attempts + 1
    let lockedUntil: string | null = null
    if (newAttempts >= ACCOUNT_LOCKOUT_THRESHOLD) {
      lockedUntil = new Date(Date.now() + ACCOUNT_LOCKOUT_MINUTES * 60_000).toISOString()
      await writeAuditLog(c.env.DB, { userId: user.id, usernameAttempted: username, eventType: 'lockout', ip, userAgent: ua, severity: 'critical', details: { attempts: newAttempts } })
    }
    await c.env.DB
      .prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?')
      .bind(newAttempts, lockedUntil, user.id)
      .run()

    await writeAuditLog(c.env.DB, { userId: user.id, usernameAttempted: username, eventType: 'login_fail', ip, userAgent: ua, severity: 'warning', details: { reason: 'wrong_password', attempts: newAttempts } })
    return c.json(genericError, 401)
  }

  // كلمة المرور صحيحة: إعادة تصفير عداد الفشل
  await c.env.DB.prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?').bind(user.id).run()

  if (user.totp_enabled) {
    // لا نفتح جلسة كاملة بعد؛ نفتح "جلسة معلّقة" قصيرة جدًا بانتظار رمز 2FA
    return c.json({ ok: true, requiresTotp: true, pendingUserId: user.id })
  }

  const { cookieValue, sessionId, csrfSecret } = await createSession(c.env.DB, user, ip, ua)
  await c.env.DB
    .prepare('UPDATE users SET last_login_at = datetime(\'now\'), last_login_ip = ? WHERE id = ?')
    .bind(ip, user.id)
    .run()
  await writeAuditLog(c.env.DB, { userId: user.id, usernameAttempted: username, eventType: 'login_success', ip, userAgent: ua, severity: 'info' })

  const csrfToken = await generateCsrfToken(csrfSecret, sessionId)
  c.header('Set-Cookie', buildSessionCookie(cookieValue, 2 * 60 * 60))
  return c.json({ ok: true, requiresTotp: false, csrfToken, user: { username: user.username, role: user.role } })
})

// ---------------------------------------------------------------------------
// POST /api/auth/verify-2fa  (الخطوة 2: رمز TOTP)
// ---------------------------------------------------------------------------
auth.post('/verify-2fa', async (c) => {
  const ip = c.get('clientIp')
  const ua = c.req.header('User-Agent') ?? null

  const rl = await checkRateLimit(c.env.DB, ip, RATE_LIMIT_PRESETS['verify-2fa'])
  if (!rl.allowed) {
    await writeAuditLog(c.env.DB, { eventType: 'rate_limit_block', ip, userAgent: ua, severity: 'warning', details: { action: 'verify-2fa' } })
    return c.json({ ok: false, error: `محاولات كثيرة جدًا. حاول بعد ${rl.retryAfterSeconds} ثانية` }, 429)
  }

  let body: { pendingUserId?: number; code?: string; backupCode?: string }
  try {
    body = await c.req.json()
  } catch {
    return c.json({ ok: false, error: 'بيانات غير صحيحة' }, 400)
  }
  const { pendingUserId, code = '', backupCode } = body
  if (!pendingUserId) return c.json({ ok: false, error: 'طلب غير صالح' }, 400)

  const user = await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(pendingUserId).first<any>()
  if (!user || !user.totp_enabled || !user.totp_secret) {
    return c.json({ ok: false, error: 'طلب غير صالح' }, 400)
  }

  let verified = false

  if (backupCode) {
    const codes: string[] = user.totp_backup_codes ? JSON.parse(user.totp_backup_codes) : []
    const idx = codes.indexOf(backupCode.trim())
    if (idx !== -1) {
      verified = true
      codes.splice(idx, 1) // رمز احتياطي أحادي الاستخدام
      await c.env.DB.prepare('UPDATE users SET totp_backup_codes = ? WHERE id = ?').bind(JSON.stringify(codes), user.id).run()
      await writeAuditLog(c.env.DB, { userId: user.id, eventType: '2fa_success', ip, userAgent: ua, severity: 'warning', details: { method: 'backup_code' } })
    }
  } else {
    // فك تشفير سر TOTP قبل التحقق (السر مشفّر بمفتاح الخزنة الخاص بالمستخدم)
    try {
      const key = await deriveVaultKey(c.env.VAULT_MASTER_SECRET, user.id)
      const [ivB64, ctB64] = String(user.totp_secret).split(':')
      const secret = await decryptData(ctB64, ivB64, key)
      verified = await verifyTOTPCode(secret, code)
    } catch {
      verified = false
    }
  }

  if (!verified) {
    await writeAuditLog(c.env.DB, { userId: user.id, eventType: '2fa_fail', ip, userAgent: ua, severity: 'warning' })
    return c.json({ ok: false, error: 'رمز التحقق غير صحيح' }, 401)
  }

  const { cookieValue, sessionId, csrfSecret } = await createSession(c.env.DB, user, ip, ua)
  await c.env.DB
    .prepare('UPDATE users SET last_login_at = datetime(\'now\'), last_login_ip = ? WHERE id = ?')
    .bind(ip, user.id)
    .run()
  await writeAuditLog(c.env.DB, { userId: user.id, eventType: '2fa_success', ip, userAgent: ua, severity: 'info' })
  await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'login_success', ip, userAgent: ua, severity: 'info', details: { via: '2fa' } })

  const csrfToken = await generateCsrfToken(csrfSecret, sessionId)
  c.header('Set-Cookie', buildSessionCookie(cookieValue, 2 * 60 * 60))
  return c.json({ ok: true, csrfToken, user: { username: user.username, role: user.role } })
})

// ---------------------------------------------------------------------------
// POST /api/auth/logout
// ---------------------------------------------------------------------------
auth.post('/logout', async (c) => {
  const sessionId = c.get('sessionId')
  const user = c.get('user')
  if (sessionId) {
    await revokeSession(c.env.DB, sessionId)
  }
  if (user) {
    await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'logout', ip: c.get('clientIp'), userAgent: c.req.header('User-Agent') ?? null, severity: 'info' })
  }
  c.header('Set-Cookie', buildExpiredSessionCookie())
  return c.json({ ok: true })
})

// ---------------------------------------------------------------------------
// GET /api/auth/me
// ---------------------------------------------------------------------------
auth.get('/me', async (c) => {
  const user = c.get('user')
  if (!user) return c.json({ ok: false, authenticated: false })
  const sessionId = c.get('sessionId')!
  const csrfSecret = c.get('csrfSecret')!
  const csrfToken = await generateCsrfToken(csrfSecret, sessionId)
  return c.json({ ok: true, authenticated: true, user, csrfToken })
})

export default auth
