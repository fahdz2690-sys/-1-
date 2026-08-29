// ============================================================================
// تحديد معدل الطلبات (Rate Limiting) - حماية من هجمات Brute Force
// يُطبَّق على مستوى D1 حتى يعمل بشكل متسق عبر كل حواف Cloudflare (Edge)
// وليس في الذاكرة المحلية للعامل الواحد (Worker instance) التي لا تدوم.
// ============================================================================

import type { Context } from 'hono'
import { writeAuditLog } from '../lib/db'

interface RateLimitOptions {
  /** اسم فريد لنوع العملية، مثل: login, register, verify-2fa */
  action: string
  /** الحد الأقصى لعدد المحاولات ضمن النافذة الزمنية */
  maxAttempts: number
  /** طول النافذة الزمنية بالثواني */
  windowSeconds: number
  /** مدة الحظر بالثواني بعد تجاوز الحد */
  blockSeconds: number
}

export function getClientIp(c: Context): string {
  return (
    c.req.header('CF-Connecting-IP') ||
    c.req.header('X-Forwarded-For')?.split(',')[0]?.trim() ||
    c.req.header('X-Real-IP') ||
    '0.0.0.0'
  )
}

/**
 * يفحص ويُحدِّث عداد معدل الطلبات لعنصر (IP + action) معيّن.
 * يرجع { allowed: false } إذا تجاوز المستخدم الحد المسموح.
 */
export async function checkRateLimit(
  db: D1Database,
  ip: string,
  opts: RateLimitOptions
): Promise<{ allowed: boolean; retryAfterSeconds?: number }> {
  const bucketKey = `${opts.action}:${ip}`
  const now = Date.now()

  const existing = await db
    .prepare('SELECT bucket_key, attempts, window_start, blocked_until FROM rate_limits WHERE bucket_key = ?')
    .bind(bucketKey)
    .first<{ bucket_key: string; attempts: number; window_start: string; blocked_until: string | null }>()

  if (existing?.blocked_until) {
    const blockedUntilMs = new Date(existing.blocked_until).getTime()
    if (blockedUntilMs > now) {
      return { allowed: false, retryAfterSeconds: Math.ceil((blockedUntilMs - now) / 1000) }
    }
  }

  if (!existing) {
    await db
      .prepare('INSERT INTO rate_limits (bucket_key, attempts, window_start, blocked_until) VALUES (?, 1, datetime(\'now\'), NULL)')
      .bind(bucketKey)
      .run()
    return { allowed: true }
  }

  const windowStartMs = new Date(existing.window_start).getTime()
  const windowElapsedSeconds = (now - windowStartMs) / 1000

  if (windowElapsedSeconds > opts.windowSeconds) {
    // نافذة جديدة
    await db
      .prepare('UPDATE rate_limits SET attempts = 1, window_start = datetime(\'now\'), blocked_until = NULL WHERE bucket_key = ?')
      .bind(bucketKey)
      .run()
    return { allowed: true }
  }

  const newAttempts = existing.attempts + 1
  if (newAttempts > opts.maxAttempts) {
    const blockedUntil = new Date(now + opts.blockSeconds * 1000).toISOString()
    await db
      .prepare('UPDATE rate_limits SET attempts = ?, blocked_until = ? WHERE bucket_key = ?')
      .bind(newAttempts, blockedUntil, bucketKey)
      .run()
    return { allowed: false, retryAfterSeconds: opts.blockSeconds }
  }

  await db.prepare('UPDATE rate_limits SET attempts = ? WHERE bucket_key = ?').bind(newAttempts, bucketKey).run()
  return { allowed: true }
}

export async function isIpBlocked(db: D1Database, ip: string): Promise<boolean> {
  const row = await db
    .prepare('SELECT blocked_until FROM blocked_ips WHERE ip_address = ?')
    .bind(ip)
    .first<{ blocked_until: string | null }>()
  if (!row) return false
  if (row.blocked_until === null) return true // حظر دائم
  return new Date(row.blocked_until).getTime() > Date.now()
}

export async function blockIpPermanently(db: D1Database, ip: string, reason: string): Promise<void> {
  await db
    .prepare(
      `INSERT INTO blocked_ips (ip_address, reason, blocked_until) VALUES (?, ?, NULL)
       ON CONFLICT(ip_address) DO UPDATE SET reason = excluded.reason, blocked_until = NULL`
    )
    .bind(ip, reason)
    .run()
}

export const RATE_LIMIT_PRESETS: Record<string, RateLimitOptions> = {
  login: { action: 'login', maxAttempts: 5, windowSeconds: 300, blockSeconds: 900 },
  register: { action: 'register', maxAttempts: 3, windowSeconds: 3600, blockSeconds: 3600 },
  'verify-2fa': { action: 'verify-2fa', maxAttempts: 5, windowSeconds: 300, blockSeconds: 900 },
  'global-ip': { action: 'global-ip', maxAttempts: 60, windowSeconds: 60, blockSeconds: 60 }
}

/** يسجّل تصعيدًا: بعد تكرار الحظر لنفس IP عدة مرات، يُحظر بشكل دائم تلقائيًا */
export async function escalateIfRepeatedAbuse(db: D1Database, ip: string, action: string): Promise<void> {
  const countRow = await db
    .prepare(
      `SELECT COUNT(*) as cnt FROM audit_logs
       WHERE ip_address = ? AND event_type = 'rate_limit_block' AND created_at > datetime('now', '-1 day')`
    )
    .bind(ip)
    .first<{ cnt: number }>()

  if (countRow && countRow.cnt >= 10) {
    await blockIpPermanently(db, ip, `تجاوز متكرر لحد الطلبات (${action}) - حظر تلقائي بعد ${countRow.cnt} محاولة`)
    await writeAuditLog(db, {
      eventType: 'auto_block_ip',
      ip,
      severity: 'critical',
      details: { action, occurrences: countRow.cnt }
    })
  }
}
