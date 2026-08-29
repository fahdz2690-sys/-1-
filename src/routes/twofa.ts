// ============================================================================
// مسارات تفعيل/تعطيل المصادقة الثنائية (2FA) — تتطلب مستخدمًا مسجّل الدخول
// ============================================================================

import { Hono } from 'hono'
import type { Bindings, Vars } from '../types'
import { requireAuth } from '../middleware/auth'
import { generateBase32Secret, buildTOTPUri, verifyTOTPCode, generateBackupCodes } from '../lib/totp'
import { deriveVaultKey, encryptData, verifyPassword } from '../lib/crypto'
import { writeAuditLog } from '../lib/db'
import qrcode from 'qrcode-generator'

const twofa = new Hono<{ Bindings: Bindings; Variables: Vars }>()
twofa.use('*', requireAuth)

// ---------------------------------------------------------------------------
// POST /api/2fa/setup/start  — يولّد سرًا جديدًا مؤقتًا + رمز QR (لم يُفعَّل بعد)
// ---------------------------------------------------------------------------
twofa.post('/setup/start', async (c) => {
  const user = c.get('user')!
  const secret = generateBase32Secret()
  const uri = buildTOTPUri(secret, user.username)

  // نولّد QR كصورة SVG مضمّنة (base64) بدون أي خدمة خارجية لتجنّب تسريب السر لطرف ثالث
  const qr = qrcode(0, 'M')
  qr.addData(uri)
  qr.make()
  const svg = qr.createSvgTag({ cellSize: 6, margin: 4 })

  // نشفّر السر مؤقتًا في القاعدة (pending) لحين تأكيد المستخدم بإدخال رمز صحيح
  const key = await deriveVaultKey(c.env.VAULT_MASTER_SECRET, user.id)
  const { ciphertext, iv } = await encryptData(secret, key)
  await c.env.DB
    .prepare('UPDATE users SET totp_secret = ? WHERE id = ?')
    .bind(`${iv}:${ciphertext}`, user.id)
    .run()

  return c.json({ ok: true, secret, uri, qrSvg: svg })
})

// ---------------------------------------------------------------------------
// POST /api/2fa/setup/confirm — يفعّل 2FA بعد التحقق من رمز صحيح
// ---------------------------------------------------------------------------
twofa.post('/setup/confirm', async (c) => {
  const user = c.get('user')!
  let body: { code?: string }
  try {
    body = await c.req.json()
  } catch {
    return c.json({ ok: false, error: 'بيانات غير صحيحة' }, 400)
  }

  const row = await c.env.DB.prepare('SELECT totp_secret FROM users WHERE id = ?').bind(user.id).first<{ totp_secret: string | null }>()
  if (!row?.totp_secret) return c.json({ ok: false, error: 'ابدأ إعداد 2FA أولاً' }, 400)

  const key = await deriveVaultKey(c.env.VAULT_MASTER_SECRET, user.id)
  const [ivB64, ctB64] = row.totp_secret.split(':')
  const { decryptData } = await import('../lib/crypto')
  const secret = await decryptData(ctB64, ivB64, key)

  const verified = await verifyTOTPCode(secret, body.code ?? '')
  if (!verified) {
    return c.json({ ok: false, error: 'رمز التحقق غير صحيح، حاول مرة أخرى' }, 401)
  }

  const backupCodes = generateBackupCodes(10)
  await c.env.DB
    .prepare('UPDATE users SET totp_enabled = 1, totp_backup_codes = ? WHERE id = ?')
    .bind(JSON.stringify(backupCodes), user.id)
    .run()

  await writeAuditLog(c.env.DB, { userId: user.id, eventType: '2fa_enabled', ip: c.get('clientIp'), userAgent: c.req.header('User-Agent') ?? null, severity: 'warning' })

  return c.json({ ok: true, backupCodes })
})

// ---------------------------------------------------------------------------
// POST /api/2fa/disable — يتطلب كلمة المرور الحالية كتأكيد إضافي
// ---------------------------------------------------------------------------
twofa.post('/disable', async (c) => {
  const user = c.get('user')!
  let body: { password?: string }
  try {
    body = await c.req.json()
  } catch {
    return c.json({ ok: false, error: 'بيانات غير صحيحة' }, 400)
  }

  const dbUser = await c.env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(user.id).first<any>()
  if (!dbUser) return c.json({ ok: false, error: 'غير مصرح' }, 401)

  const ok = await verifyPassword(body.password ?? '', dbUser.password_salt, dbUser.password_hash, dbUser.password_iterations)
  if (!ok) {
    await writeAuditLog(c.env.DB, { userId: user.id, eventType: '2fa_disable_fail', ip: c.get('clientIp'), severity: 'critical' })
    return c.json({ ok: false, error: 'كلمة المرور غير صحيحة' }, 401)
  }

  await c.env.DB
    .prepare('UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_backup_codes = NULL WHERE id = ?')
    .bind(user.id)
    .run()

  await writeAuditLog(c.env.DB, { userId: user.id, eventType: '2fa_disabled', ip: c.get('clientIp'), userAgent: c.req.header('User-Agent') ?? null, severity: 'critical' })

  return c.json({ ok: true })
})

export default twofa
