// ============================================================================
// حماية CSRF (Cross-Site Request Forgery)
// نستخدم نموذج "Double Submit + Signed Token": كل جلسة تملك csrf_secret خاص
// بها مخزّن في القاعدة، ويُشتق منه توكن مُوقَّع (HMAC) يُسلَّم للواجهة عبر
// meta tag، ويجب إرساله في رأس X-CSRF-Token مع كل طلب POST/PUT/DELETE.
// ============================================================================

import { hmacSign, hmacVerify } from '../lib/crypto'

export async function generateCsrfToken(csrfSecret: string, sessionId: string): Promise<string> {
  return hmacSign(csrfSecret, `csrf:${sessionId}`)
}

export async function verifyCsrfToken(csrfSecret: string, sessionId: string, token: string): Promise<boolean> {
  if (!token) return false
  return hmacVerify(csrfSecret, `csrf:${sessionId}`, token)
}
