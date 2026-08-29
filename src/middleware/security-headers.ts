// ============================================================================
// رؤوس الأمان (Security Headers) - طبقة حماية على مستوى المتصفح والشبكة
// ============================================================================

import type { MiddlewareHandler } from 'hono'

export const securityHeaders: MiddlewareHandler = async (c, next) => {
  await next()
  c.res.headers.set(
    'Content-Security-Policy',
    "default-src 'self'; " +
      "script-src 'self' 'unsafe-inline'; " +
      "style-src 'self' 'unsafe-inline'; " +
      "img-src 'self' data:; " +
      "connect-src 'self'; " +
      "frame-ancestors 'none'; " +
      "base-uri 'self'; " +
      "form-action 'self'"
  )
  c.res.headers.set('X-Content-Type-Options', 'nosniff')
  c.res.headers.set('X-Frame-Options', 'DENY')
  c.res.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin')
  c.res.headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload')
  c.res.headers.set('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=()')
  c.res.headers.set('X-XSS-Protection', '0') // معطّل عمدًا: CSP هو خط الدفاع الحديث الصحيح
  c.res.headers.set('Cross-Origin-Opener-Policy', 'same-origin')
  c.res.headers.set('Cross-Origin-Resource-Policy', 'same-origin')
  c.res.headers.delete('Server')
  c.res.headers.delete('X-Powered-By')
}
