// ============================================================================
// مكتبة التشفير الأساسية - Fortress Vault
// تستخدم Web Crypto API الأصلي في Cloudflare Workers (لا توجد مكتبات خارجية
// لأي عملية تشفيرية حساسة، لتقليل سطح الهجوم والاعتماد على تطبيقات مُدقَّقة).
// ============================================================================

const te = new TextEncoder()
const td = new TextDecoder()

// ---------------------------------------------------------------------------
// أدوات ترميز عامة
// ---------------------------------------------------------------------------
export function bufToBase64(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf)
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary)
}

export function base64ToBuf(b64: string): Uint8Array {
  const binary = atob(b64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export function bufToHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf)
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('')
}

export function randomBytes(length: number): Uint8Array {
  const arr = new Uint8Array(length)
  crypto.getRandomValues(arr)
  return arr
}

/** يولّد سلسلة عشوائية عالية الإنتروبيا آمنة للاستخدام في التوكنات/الجلسات */
export function randomToken(byteLength = 32): string {
  return bufToHex(randomBytes(byteLength))
}

// ---------------------------------------------------------------------------
// مقارنة زمنية ثابتة لمنع Timing Attacks عند مقارنة القيم الحساسة (hash/token)
// ---------------------------------------------------------------------------
export function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = te.encode(a)
  const bBytes = te.encode(b)
  if (aBytes.length !== bBytes.length) {
    // نقارن بطول ثابت لتجنّب تسريب الطول عبر التوقيت أيضًا
    let dummy = 0
    for (let i = 0; i < Math.max(aBytes.length, bBytes.length); i++) dummy ^= i
    return false
  }
  let diff = 0
  for (let i = 0; i < aBytes.length; i++) diff |= aBytes[i] ^ bBytes[i]
  return diff === 0
}

// ---------------------------------------------------------------------------
// SHA-256 Hash (لأشياء غير حساسة زمنيًا كثيرًا: hashing لتوكن الجلسة الفعلي
// المخزَّن كـ cookie قبل مقارنته بما في القاعدة)
// ---------------------------------------------------------------------------
export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', te.encode(input))
  return bufToHex(digest)
}

// ---------------------------------------------------------------------------
// PBKDF2 لتشفير (hash) كلمات المرور - معيار NIST موصى به، مدعوم أصليًا
// في Web Crypto API (لا حاجة لـ bcrypt/argon2 عبر native bindings غير متاحة
// في بيئة Workers). 100,000 تكرار + salt عشوائي 128-bit لكل مستخدم.
// ---------------------------------------------------------------------------
const PBKDF2_ITERATIONS = 100_000
const PBKDF2_KEYLEN_BITS = 256

export async function hashPassword(password: string, saltHex?: string): Promise<{ hash: string; salt: string; iterations: number }> {
  const salt = saltHex ? hexToBytes(saltHex) : randomBytes(16)
  const keyMaterial = await crypto.subtle.importKey('raw', te.encode(password), { name: 'PBKDF2' }, false, ['deriveBits'])
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    PBKDF2_KEYLEN_BITS
  )
  return {
    hash: bufToHex(derived),
    salt: bufToHex(salt),
    iterations: PBKDF2_ITERATIONS
  }
}

export async function verifyPassword(password: string, saltHex: string, expectedHashHex: string, iterations = PBKDF2_ITERATIONS): Promise<boolean> {
  const salt = hexToBytes(saltHex)
  const keyMaterial = await crypto.subtle.importKey('raw', te.encode(password), { name: 'PBKDF2' }, false, ['deriveBits'])
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    keyMaterial,
    PBKDF2_KEYLEN_BITS
  )
  return constantTimeEqual(bufToHex(derived), expectedHashHex)
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16)
  return bytes
}

// ---------------------------------------------------------------------------
// تقييم قوة كلمة المرور (Zxcvbn-lite): يرفض كلمات مرور ضعيفة قبل التسجيل
// ---------------------------------------------------------------------------
const COMMON_PASSWORDS = new Set([
  '123456', 'password', '123456789', '12345678', '12345', 'qwerty', 'abc123',
  '111111', '123123', 'admin', 'letmein', '1234', '000000', 'iloveyou',
  'password1', 'qwerty123', 'welcome', 'monkey', 'dragon', 'football'
])

export function checkPasswordStrength(password: string): { ok: boolean; reason?: string } {
  if (password.length < 10) return { ok: false, reason: 'كلمة المرور يجب أن تكون 10 أحرف على الأقل' }
  if (password.length > 128) return { ok: false, reason: 'كلمة المرور طويلة جدًا' }
  if (COMMON_PASSWORDS.has(password.toLowerCase())) return { ok: false, reason: 'كلمة المرور شائعة جدًا وسهلة التخمين' }
  const hasLower = /[a-z]/.test(password)
  const hasUpper = /[A-Z]/.test(password)
  const hasDigit = /[0-9]/.test(password)
  const hasSymbol = /[^a-zA-Z0-9]/.test(password)
  const varietyScore = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length
  if (varietyScore < 3) {
    return { ok: false, reason: 'يجب أن تحتوي كلمة المرور على 3 أنواع مختلفة على الأقل من: أحرف صغيرة، أحرف كبيرة، أرقام، رموز' }
  }
  // رفض التكرار الممل مثل aaaaaaaaaa
  if (/(.)\1{4,}/.test(password)) return { ok: false, reason: 'كلمة المرور تحتوي على تكرار كبير لحرف واحد' }
  return { ok: true }
}

// ---------------------------------------------------------------------------
// AES-256-GCM: تشفير بيانات الخزنة (vault) من طرف الخادم
// يُشتق مفتاح التشفير من (كلمة سر خاصة بالخادم + معرف المستخدم) عبر HKDF
// بحيث لا يمكن فك تشفير بيانات أي مستخدم دون معرفة مفتاح الخادم السري.
// ---------------------------------------------------------------------------
export async function deriveVaultKey(serverSecret: string, userId: number): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey('raw', te.encode(serverSecret), { name: 'HKDF' }, false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: te.encode(`fortress-vault-salt-v1`),
      info: te.encode(`user:${userId}`)
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

export async function encryptData(plaintext: string, key: CryptoKey): Promise<{ ciphertext: string; iv: string }> {
  const iv = randomBytes(12)
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(plaintext))
  return { ciphertext: bufToBase64(ct), iv: bufToBase64(iv) }
}

export async function decryptData(ciphertextB64: string, ivB64: string, key: CryptoKey): Promise<string> {
  const iv = base64ToBuf(ivB64)
  const ct = base64ToBuf(ciphertextB64)
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct)
  return td.decode(pt)
}

// ---------------------------------------------------------------------------
// HMAC-SHA256: لتوقيع كوكيز/توكنات CSRF ومنع التلاعب بها
// ---------------------------------------------------------------------------
export async function hmacSign(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', te.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const sig = await crypto.subtle.sign('HMAC', key, te.encode(message))
  return bufToHex(sig)
}

export async function hmacVerify(secret: string, message: string, signatureHex: string): Promise<boolean> {
  const expected = await hmacSign(secret, message)
  return constantTimeEqual(expected, signatureHex)
}
