// ============================================================================
// تطبيق TOTP (Time-based One-Time Password) - RFC 6238
// متوافق تمامًا مع Google Authenticator / Microsoft Authenticator / Authy
// ============================================================================

const te = new TextEncoder()

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

export function generateBase32Secret(byteLength = 20): string {
  const bytes = new Uint8Array(byteLength)
  crypto.getRandomValues(bytes)
  return base32Encode(bytes)
}

function base32Encode(bytes: Uint8Array): string {
  let bits = 0
  let value = 0
  let output = ''
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i]
    bits += 8
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  }
  return output
}

function base32Decode(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, '')
  let bits = 0
  let value = 0
  const output: number[] = []
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i])
    if (idx === -1) continue
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return new Uint8Array(output)
}

async function hmacSha1(keyBytes: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign'])
  const sig = await crypto.subtle.sign('HMAC', key, message)
  return new Uint8Array(sig)
}

function intToBytes(num: number): Uint8Array {
  // TOTP counter is 64-bit big-endian; num fits in 32 bits comfortably for our timeframe
  const buf = new ArrayBuffer(8)
  const view = new DataView(buf)
  view.setUint32(4, num, false)
  return new Uint8Array(buf)
}

async function generateTOTPCode(secretBase32: string, timeStepSeconds = 30, digits = 6, timestamp = Date.now()): Promise<string> {
  const counter = Math.floor(timestamp / 1000 / timeStepSeconds)
  const keyBytes = base32Decode(secretBase32)
  const counterBytes = intToBytes(counter)
  const hmac = await hmacSha1(keyBytes, counterBytes)
  const offset = hmac[hmac.length - 1] & 0x0f
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff)
  const code = (binCode % Math.pow(10, digits)).toString().padStart(digits, '0')
  return code
}

/**
 * يتحقق من رمز TOTP مع نافذة تسامح ±1 خطوة زمنية (30 ثانية) للتعامل مع
 * فروق الساعة الطفيفة بين الخادم وجهاز المستخدم.
 */
export async function verifyTOTPCode(secretBase32: string, code: string, windowSteps = 1): Promise<boolean> {
  const cleanCode = code.replace(/\s/g, '')
  if (!/^\d{6}$/.test(cleanCode)) return false
  const now = Date.now()
  for (let i = -windowSteps; i <= windowSteps; i++) {
    const t = now + i * 30_000
    const expected = await generateTOTPCode(secretBase32, 30, 6, t)
    if (expected === cleanCode) return true
  }
  return false
}

export function buildTOTPUri(secretBase32: string, accountName: string, issuer = 'FortressVault'): string {
  const label = encodeURIComponent(`${issuer}:${accountName}`)
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30'
  })
  return `otpauth://totp/${label}?${params.toString()}`
}

/** يولّد رموز احتياطية أحادية الاستخدام (10 رموز) عند تفعيل 2FA */
export function generateBackupCodes(count = 10): string[] {
  const codes: string[] = []
  for (let i = 0; i < count; i++) {
    const bytes = new Uint8Array(5)
    crypto.getRandomValues(bytes)
    const code = Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 10)
    codes.push(`${code.slice(0, 5)}-${code.slice(5, 10)}`)
  }
  return codes
}
