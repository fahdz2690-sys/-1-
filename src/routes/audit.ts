// ============================================================================
// مسارات سجل الأمان (Audit Log)
// ============================================================================

import { Hono } from 'hono'
import type { Bindings, Vars } from '../types'
import { requireAuth, requireAdmin } from '../middleware/auth'

const audit = new Hono<{ Bindings: Bindings; Variables: Vars }>()
audit.use('*', requireAuth)

// المستخدم العادي يرى سجل نفسه فقط
audit.get('/me', async (c) => {
  const user = c.get('user')!
  const rows = await c.env.DB
    .prepare(
      `SELECT event_type, ip_address, user_agent, severity, created_at
       FROM audit_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 50`
    )
    .bind(user.id)
    .all()
  return c.json({ ok: true, logs: rows.results })
})

// المشرف فقط يرى سجل النظام الكامل
audit.get('/all', requireAdmin, async (c) => {
  const limit = Math.min(Number(c.req.query('limit') ?? 100), 500)
  const rows = await c.env.DB
    .prepare(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?`)
    .bind(limit)
    .all()
  return c.json({ ok: true, logs: rows.results })
})

audit.get('/stats', requireAdmin, async (c) => {
  const db = c.env.DB
  const [totalUsers, activeSessions, failedLogins24h, criticalEvents24h, blockedIps] = await Promise.all([
    db.prepare('SELECT COUNT(*) as cnt FROM users').first<{ cnt: number }>(),
    db.prepare("SELECT COUNT(*) as cnt FROM sessions WHERE revoked = 0 AND expires_at > datetime('now')").first<{ cnt: number }>(),
    db.prepare("SELECT COUNT(*) as cnt FROM audit_logs WHERE event_type = 'login_fail' AND created_at > datetime('now', '-1 day')").first<{ cnt: number }>(),
    db.prepare("SELECT COUNT(*) as cnt FROM audit_logs WHERE severity = 'critical' AND created_at > datetime('now', '-1 day')").first<{ cnt: number }>(),
    db.prepare('SELECT COUNT(*) as cnt FROM blocked_ips').first<{ cnt: number }>()
  ])
  return c.json({
    ok: true,
    stats: {
      totalUsers: totalUsers?.cnt ?? 0,
      activeSessions: activeSessions?.cnt ?? 0,
      failedLogins24h: failedLogins24h?.cnt ?? 0,
      criticalEvents24h: criticalEvents24h?.cnt ?? 0,
      blockedIps: blockedIps?.cnt ?? 0
    }
  })
})

export default audit
