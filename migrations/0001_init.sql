-- ============================================================
-- Fortress Vault - Security Schema
-- كل جدول هنا مصمم لدعم طبقة أمان حقيقية وليست شكلية
-- ============================================================

-- المستخدمون: كلمات المرور لا تُخزَّن أبدًا كنص صريح
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  -- تشفير كلمة المرور: PBKDF2-SHA256 (100,000 تكرار) + Salt عشوائي لكل مستخدم
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  password_iterations INTEGER NOT NULL DEFAULT 100000,
  -- المصادقة الثنائية (TOTP)
  totp_secret TEXT,               -- مشفّر بمفتاح الخادم قبل التخزين
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_backup_codes TEXT,         -- JSON array من الأكواد المشفّرة (hash) للاستخدام مرة واحدة
  -- حالة الحساب والقفل التلقائي
  failed_login_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,              -- ISO datetime حتى يُقفل الحساب مؤقتًا
  is_active INTEGER NOT NULL DEFAULT 1,
  role TEXT NOT NULL DEFAULT 'user', -- 'user' | 'admin'
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_login_at TEXT,
  last_login_ip TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

-- الجلسات: لكل جلسة توكن عشوائي مُوقَّع (HMAC) + معرف جهاز/IP للتحقق من السرقة
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,           -- session_id عشوائي 256-bit
  user_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL,      -- hash(SHA-256) لتوكن الجلسة الفعلي (التوكن نفسه لا يُخزَّن)
  csrf_secret TEXT NOT NULL,     -- سر خاص بالجلسة لتوليد/تحقق CSRF tokens
  ip_address TEXT NOT NULL,
  user_agent TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- خزنة البيانات المشفّرة: كل عنصر مشفّر بـ AES-256-GCM بمفتاح مُشتق من كلمة مرور المستخدم
CREATE TABLE IF NOT EXISTS vault_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  title TEXT NOT NULL,           -- العنوان مشفّر أيضًا (base64 من ciphertext)
  ciphertext TEXT NOT NULL,      -- Base64(IV + ciphertext + authTag) من AES-256-GCM
  iv TEXT NOT NULL,              -- Base64 IV منفصل (12 bytes)
  category TEXT NOT NULL DEFAULT 'note', -- 'password' | 'note' | 'card' | 'other'
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_vault_user ON vault_items(user_id);

-- سجل الأمان الشامل (Audit Log): يسجل كل محاولة دخول/تغيير/وصول
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,               -- قد يكون NULL لمحاولات فاشلة قبل تحديد المستخدم
  username_attempted TEXT,
  event_type TEXT NOT NULL,      -- login_success, login_fail, register, logout, 2fa_fail, 2fa_success,
                                  -- lockout, vault_create, vault_read, vault_update, vault_delete,
                                  -- password_change, csrf_block, rate_limit_block, suspicious_input
  ip_address TEXT NOT NULL,
  user_agent TEXT,
  details TEXT,                  -- JSON لأي تفاصيل إضافية
  severity TEXT NOT NULL DEFAULT 'info', -- info | warning | critical
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_logs(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_ip ON audit_logs(ip_address);

-- تحديد معدل الطلبات (Rate Limiting) على مستوى IP لكل نوع عملية
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,   -- مثال: "login:1.2.3.4" أو "register:1.2.3.4"
  attempts INTEGER NOT NULL DEFAULT 1,
  window_start TEXT NOT NULL DEFAULT (datetime('now')),
  blocked_until TEXT
);

-- قائمة الحظر الدائم لعناوين IP (بعد تجاوزات متكررة وخطيرة)
CREATE TABLE IF NOT EXISTS blocked_ips (
  ip_address TEXT PRIMARY KEY,
  reason TEXT NOT NULL,
  blocked_at TEXT NOT NULL DEFAULT (datetime('now')),
  blocked_until TEXT             -- NULL = حظر دائم
);
