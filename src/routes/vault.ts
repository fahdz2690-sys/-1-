// ============================================================================
// مسارات الخزنة المشفّرة (Vault) — كل عنصر مشفّر بـ AES-256-GCM من طرف الخادم
// المفتاح يُشتق من سر الخادم + معرف المستخدم (HKDF)، بحيث لا يمكن لأي شخص
// يصل لقاعدة البيانات فقط (بدون سر الخادم) قراءة أي بيانات مخزّنة.
// ============================================================================

import { Hono } from 'hono'
import type { Bindings, Vars } from '../types'
import { requireAuth } from '../middleware/auth'
import { deriveVaultKey, encryptData, decryptData } from '../lib/crypto'
import { isNonEmptyString, containsSuspiciousPayload, clampString } from '../lib/validate'
import { writeAuditLog } from '../lib/db'

const vault = new Hono<{ Bindings: Bindings; Variables: Vars }>()
vault.use('*', requireAuth)

const ALLOWED_CATEGORIES = new Set(['password', 'note', 'card', 'other'])

// ---------------------------------------------------------------------------
// GET /api/vault  — يرجع كل عناصر المستخدم الحالي بعد فك التشفير
// ---------------------------------------------------------------------------
vault.get('/', async (c) => {
  const user = c.get('user')!
  const rows = await c.env.DB
    .prepare('SELECT id, title, ciphertext, iv, category, created_at, updated_at FROM vault_items WHERE user_id = ? ORDER BY updated_at DESC')
    .bind(user.id)
    .all<any>()

  const key = await deriveVaultKey(c.env.VAULT_MASTER_SECRET, user.id)
  const items = []
  for (const row of rows.results) {
    try {
      const [titleIv, titleCt] = String(row.title).split(':')
      const decryptedTitle = await decryptData(titleCt, titleIv, key)
      const decryptedContent = await decryptData(row.ciphertext, row.iv, key)
      items.push({
        id: row.id,
        title: decryptedTitle,
        content: decryptedContent,
        category: row.category,
        createdAt: row.created_at,
        updatedAt: row.updated_at
      })
    } catch {
      // تجاهل أي عنصر تالف بدل كسر الطلب كاملاً
    }
  }

  await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'vault_read', ip: c.get('clientIp'), severity: 'info', details: { count: items.length } })

  return c.json({ ok: true, items })
})

// ---------------------------------------------------------------------------
// POST /api/vault  — إنشاء عنصر جديد مشفّر
// ---------------------------------------------------------------------------
vault.post('/', async (c) => {
  const user = c.get('user')!
  let body: { title?: string; content?: string; category?: string }
  try {
    body = await c.req.json()
  } catch {
    return c.json({ ok: false, error: 'بيانات غير صحيحة' }, 400)
  }

  const title = clampString((body.title ?? '').trim(), 200)
  const content = clampString(body.content ?? '', 20000)
  const category = ALLOWED_CATEGORIES.has(body.category ?? '') ? body.category! : 'note'

  if (!isNonEmptyString(title, 200) || !isNonEmptyString(content, 20000)) {
    return c.json({ ok: false, error: 'العنوان والمحتوى مطلوبان' }, 400)
  }
  if (containsSuspiciousPayload(title) || containsSuspiciousPayload(content)) {
    await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'suspicious_input', ip: c.get('clientIp'), severity: 'warning', details: { field: 'vault_create' } })
  }

  const key = await deriveVaultKey(c.env.VAULT_MASTER_SECRET, user.id)
  const titleEnc = await encryptData(title, key)
  const contentEnc = await encryptData(content, key)
  // نستخدم iv منفصل للعنوان والمحتوى لتفادي إعادة استخدام IV؛ نخزّن iv المحتوى في العمود iv
  // و iv العنوان مضمّن داخل ciphertext الخاص بالعنوان (title) بصيغة iv:cipher

  const result = await c.env.DB
    .prepare('INSERT INTO vault_items (user_id, title, ciphertext, iv, category) VALUES (?, ?, ?, ?, ?)')
    .bind(user.id, `${titleEnc.iv}:${titleEnc.ciphertext}`, contentEnc.ciphertext, contentEnc.iv, category)
    .run()

  await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'vault_create', ip: c.get('clientIp'), severity: 'info', details: { itemId: result.meta.last_row_id } })

  return c.json({ ok: true, id: result.meta.last_row_id })
})

// ---------------------------------------------------------------------------
// PUT /api/vault/:id — تعديل عنصر (يجب أن يخص المستخدم الحالي)
// ---------------------------------------------------------------------------
vault.put('/:id', async (c) => {
  const user = c.get('user')!
  const id = Number(c.req.param('id'))
  if (!Number.isInteger(id)) return c.json({ ok: false, error: 'معرّف غير صالح' }, 400)

  const existing = await c.env.DB.prepare('SELECT id FROM vault_items WHERE id = ? AND user_id = ?').bind(id, user.id).first()
  if (!existing) {
    await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'vault_unauthorized_access', ip: c.get('clientIp'), severity: 'critical', details: { itemId: id } })
    return c.json({ ok: false, error: 'العنصر غير موجود' }, 404)
  }

  let body: { title?: string; content?: string; category?: string }
  try {
    body = await c.req.json()
  } catch {
    return c.json({ ok: false, error: 'بيانات غير صحيحة' }, 400)
  }
  const title = clampString((body.title ?? '').trim(), 200)
  const content = clampString(body.content ?? '', 20000)
  const category = ALLOWED_CATEGORIES.has(body.category ?? '') ? body.category! : 'note'

  if (!isNonEmptyString(title, 200) || !isNonEmptyString(content, 20000)) {
    return c.json({ ok: false, error: 'العنوان والمحتوى مطلوبان' }, 400)
  }

  const key = await deriveVaultKey(c.env.VAULT_MASTER_SECRET, user.id)
  const titleEnc = await encryptData(title, key)
  const contentEnc = await encryptData(content, key)

  await c.env.DB
    .prepare("UPDATE vault_items SET title = ?, ciphertext = ?, iv = ?, category = ?, updated_at = datetime('now') WHERE id = ? AND user_id = ?")
    .bind(`${titleEnc.iv}:${titleEnc.ciphertext}`, contentEnc.ciphertext, contentEnc.iv, category, id, user.id)
    .run()

  await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'vault_update', ip: c.get('clientIp'), severity: 'info', details: { itemId: id } })

  return c.json({ ok: true })
})

// ---------------------------------------------------------------------------
// DELETE /api/vault/:id
// ---------------------------------------------------------------------------
vault.delete('/:id', async (c) => {
  const user = c.get('user')!
  const id = Number(c.req.param('id'))
  if (!Number.isInteger(id)) return c.json({ ok: false, error: 'معرّف غير صالح' }, 400)

  const existing = await c.env.DB.prepare('SELECT id FROM vault_items WHERE id = ? AND user_id = ?').bind(id, user.id).first()
  if (!existing) {
    await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'vault_unauthorized_access', ip: c.get('clientIp'), severity: 'critical', details: { itemId: id } })
    return c.json({ ok: false, error: 'العنصر غير موجود' }, 404)
  }

  await c.env.DB.prepare('DELETE FROM vault_items WHERE id = ? AND user_id = ?').bind(id, user.id).run()
  await writeAuditLog(c.env.DB, { userId: user.id, eventType: 'vault_delete', ip: c.get('clientIp'), severity: 'info', details: { itemId: id } })

  return c.json({ ok: true })
})

export default vault
