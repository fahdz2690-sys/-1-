import { Hono } from 'hono'
import type { Bindings, Vars } from './types'
import { securityHeaders } from './middleware/security-headers'
import { loadSession, requireCsrf, requireSameOrigin } from './middleware/auth'
import { checkRateLimit, RATE_LIMIT_PRESETS, getClientIp } from './middleware/rate-limit'
import authRoutes from './routes/auth'
import twofaRoutes from './routes/twofa'
import vaultRoutes from './routes/vault'
import auditRoutes from './routes/audit'
import accountRoutes from './routes/account'

const app = new Hono<{ Bindings: Bindings; Variables: Vars }>()

// ---------------------------------------------------------------------------
// طبقات الحماية العامة تُطبَّق على كل طلب قبل الوصول لأي مسار
// ---------------------------------------------------------------------------
app.use('*', securityHeaders)
app.use('*', loadSession)

// حد عام لكل الطلبات لكل IP لمنع أي إغراق (Flooding) على مستوى الخادم كله
app.use('/api/*', async (c, next) => {
  const ip = getClientIp(c)
  const rl = await checkRateLimit(c.env.DB, ip, RATE_LIMIT_PRESETS['global-ip'])
  if (!rl.allowed) {
    return c.json({ ok: false, error: 'طلبات كثيرة جدًا، حاول لاحقًا' }, 429)
  }
  await next()
})

// مسارات المصادقة العامة (register/login/verify-2fa/logout) لا تملك جلسة
// بعد؛ نحميها بفحص Origin/Referer بدل CSRF token
app.use('/api/auth/*', requireSameOrigin)

// كل باقي مسارات API (المتطلبة تسجيل دخول) تُحمى بتوكن CSRF الموقّع
app.use('/api/2fa/*', requireCsrf)
app.use('/api/vault/*', requireCsrf)
app.use('/api/audit/*', requireCsrf)
app.use('/api/account/*', requireCsrf)

app.route('/api/auth', authRoutes)
app.route('/api/2fa', twofaRoutes)
app.route('/api/vault', vaultRoutes)
app.route('/api/audit', auditRoutes)
app.route('/api/account', accountRoutes)

app.get('/api/health', (c) => c.json({ ok: true, status: 'healthy', timestamp: new Date().toISOString() }))

// أي مسار API غير معروف
app.notFound((c) => {
  if (c.req.path.startsWith('/api/')) {
    return c.json({ ok: false, error: 'المسار غير موجود' }, 404)
  }
  return c.text('404 Not Found', 404)
})

app.onError((err, c) => {
  console.error('Unhandled error:', err)
  return c.json({ ok: false, error: 'حدث خطأ غير متوقع في الخادم' }, 500)
})

export default app
