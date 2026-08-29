// ============================================================================
// التحقق من صحة المدخلات وتعقيمها (Input Validation & Sanitization)
// خط الدفاع الأول ضد SQL Injection / XSS / NoSQL Injection / Command Injection
// ============================================================================

// جميع الاستعلامات في هذا المشروع تستخدم Prepared Statements (D1 .bind())
// حصرًا — هذا يمنع SQL Injection بنيويًا بغض النظر عن هذا الملف.
// هذه الدوال هي طبقة دفاع إضافية (Defense in Depth) للتحقق من الشكل والمنطق.

export function isValidUsername(username: string): boolean {
  return /^[a-zA-Z0-9_]{3,32}$/.test(username)
}

export function isValidEmail(email: string): boolean {
  if (email.length > 254) return false
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)
}

/** يهرّب أي HTML خاص قبل عرضه في الصفحة لمنع XSS (Output Encoding) */
export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

/** كشف بدائي لمحاولات حقن شائعة لتسجيلها في سجل الأمان (وليس كخط دفاع أساسي) */
const SUSPICIOUS_PATTERNS: RegExp[] = [
  /(\bunion\b.{0,20}\bselect\b)/i,
  /(\bdrop\b.{0,20}\btable\b)/i,
  /(<script[\s>])/i,
  /(javascript:)/i,
  /(\bor\b\s+1\s*=\s*1)/i,
  /(\.\.\/){2,}/,
  /(\$\{.*\})/,
  /(<\?php)/i
]

export function containsSuspiciousPayload(input: string): boolean {
  return SUSPICIOUS_PATTERNS.some((re) => re.test(input))
}

export function clampString(input: string, maxLength: number): string {
  return input.length > maxLength ? input.slice(0, maxLength) : input
}

export function isNonEmptyString(v: unknown, maxLength = 5000): v is string {
  return typeof v === 'string' && v.trim().length > 0 && v.length <= maxLength
}
