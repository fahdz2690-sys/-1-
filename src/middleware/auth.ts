// ============================================================================
// ميدل وير المصادقة: يحمّل بيانات المستخدم من الجلسة إن وُجدت
// ============================================================================

import type { MiddlewareHandler } from 'hono'
import type { Bindings, Vars } from '../types'
import { parseCookies, SESSION_COOKIE_NAME, validateSession } from '../lib/session'
import { getClientIp } from './rate-limit'

export const loadSession: MiddlewareHandler<{ Bindings: Bindings; Variables: Vars }> = async (c, next) => {
  const ip = getClientIp(c)
  c.set('clientIp', ip)

  const cookies = parseCookies(c.req.header('Cookie') ?? null)
  const cookieValue = cookies[SESSION_COOKIE_NAME]

  if (cookieValue) {
    const result = await validateSession(c.env.DB, cookieValue, ip)
    if (result) {
      c.set('user', {
        id: result.user.id,
        username: result.user.username,
        email: result.user.email,
        role: result.user.role,
        totp_enabled: result.user.totp_enabled
      })
      c.set('sessionId', result.session.id)
      c.set('csrfSecret', result.session.csrf_secret)
    }
  }

  await next()
}

export const requireAuth: MiddlewareHandler<{ Bindings: Bindings; Variables: Vars }> = async (c, next) => {
  if (!c.get('user')) {
    return c.json({ ok: false, error: 'يجب تسجيل الدخول أولاً' }, 401)
  }
  await next()
}

export const requireAdmin: MiddlewareHandler<{ Bindings: Bindings; Variables: Vars }> = async (c, next) => {
  const user = c.get('user')
  if (!user || user.role !== 'admin') {
    return c.json({ ok: false, error: 'ممنوع: صلاحيات غير كافية' }, 403)
  }
  await next()
}

/**
 * يفرض CSRF token صحيح على أي طلب من طرق التغيير (POST/PUT/PATCH/DELETE)
 * لمسارات المستخدمين المسجّلين فقط (حيث توجد جلسة فعلية يمكن استغلالها).
 * يجب استخدامه بعد requireAuth دائمًا.
 */
export const requireCsrf: MiddlewareHandler<{ Bindings: Bindings; Variables: Vars }> = async (c, next) => {
  const method = c.req.method.toUpperCase()
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const sessionId = c.get('sessionId')
    const csrfSecret = c.get('csrfSecret')
    const tokenFromHeader = c.req.header('X-CSRF-Token')

    if (!sessionId || !csrfSecret || !tokenFromHeader) {
      return c.json({ ok: false, error: 'رمز الحماية CSRF مفقود أو الجلسة غير صالحة' }, 403)
    }

    const { verifyCsrfToken } = await import('./csrf')
    const valid = await verifyCsrfToken(csrfSecret, sessionId, tokenFromHeader)
    if (!valid) {
      const { writeAuditLog } = await import('../lib/db')
      await writeAuditLog(c.env.DB, {
        userId: c.get('user')?.id ?? null,
        eventType: 'csrf_block',
        ip: c.get('clientIp'),
        userAgent: c.req.header('User-Agent') ?? null,
        severity: 'warning'
      })
      return c.json({ ok: false, error: 'رمز الحماية CSRF غير صحيح' }, 403)
    }
  }
  await next()
}

/**
 * حماية بديلة لمسارات ما قبل تسجيل الدخول (register/login/verify-2fa) التي
 * لا تملك جلسة بعد: نتحقق أن الطلب صادر من نفس الأصل (Origin) عبر رأسي
 * Origin/Referer، بالإضافة إلى SameSite=Strict على كوكي الجلسة نفسها لاحقًا.
 * هذا يمنع مواقع خارجية من إجبار متصفح الضحية على إرسال هذه الطلبات.
 */
export const requireSameOrigin: MiddlewareHandler<{ Bindings: Bindings; Variables: Vars }> = async (c, next) => {
  const method = c.req.method.toUpperCase()
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const origin = c.req.header('Origin')
    const referer = c.req.header('Referer')
    const host = c.req.header('Host')

    const sourceHeader = origin || referer
    if (sourceHeader && host) {
      try {
        const sourceHost = new URL(sourceHeader).host
        if (sourceHost !== host) {
          return c.json({ ok: false, error: 'طلب مرفوض: مصدر غير موثوق' }, 403)
        }
      } catch {
        return c.json({ ok: false, error: 'طلب مرفوض' }, 403)
      }
    }
    // إن لم يُرسل المتصفح Origin/Referer (نادر جدًا لطلبات fetch من نفس الصفحة)
    // نسمح بالمرور، لأن العديد من العملاء الشرعيين (curl عبر API مباشرة) قد
    // لا يرسلونه؛ الحماية الأساسية الحقيقية هنا هي SameSite=Strict على الكوكي.
  }
  await next()
}
