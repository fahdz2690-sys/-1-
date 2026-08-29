# 🛡️ Fortress Vault — خزنة رقمية حصينة

نظام حماية بيانات متكامل حقيقي (وليس واجهة فقط) مبني على Cloudflare Workers + Hono + D1.

## طبقات الحماية المطبَّقة فعليًا في الكود

1. **تشفير كلمات المرور**: PBKDF2-SHA256 بـ100,000 تكرار + Salt عشوائي فريد لكل مستخدم (`src/lib/crypto.ts`)
2. **تشفير بيانات الخزنة**: AES-256-GCM من طرف الخادم، المفتاح مُشتق بـHKDF من سر الخادم + معرف المستخدم (`src/lib/crypto.ts`, `src/routes/vault.ts`)
3. **مصادقة ثنائية (2FA/TOTP)**: تطبيق كامل لمعيار RFC 6238 من الصفر، متوافق مع Google Authenticator، مع رموز احتياطية أحادية الاستخدام (`src/lib/totp.ts`)
4. **جلسات آمنة**: كوكي `__Host-` مع `HttpOnly + Secure + SameSite=Strict`، توكن الجلسة نفسه لا يُخزَّن (فقط hash منه)، وربط الجلسة بعنوان IP (`src/lib/session.ts`)
5. **حماية CSRF**: توكنات موقّعة بـHMAC خاصة بكل جلسة لمسارات المستخدم المسجّل، وفحص Origin/Referer لمسارات الدخول/التسجيل (`src/middleware/csrf.ts`, `src/middleware/auth.ts`)
6. **منع SQL Injection**: Prepared Statements حصريًا (`.bind()`) في كل استعلام + كشف أنماط مريبة تُسجَّل في سجل الأمان (`src/lib/db.ts`, `src/lib/validate.ts`)
7. **منع XSS**: `escapeHtml` + Content-Security-Policy صارم يمنع تنفيذ أي سكربت خارجي (`src/middleware/security-headers.ts`)
8. **Rate Limiting حقيقي على مستوى D1**: حظر تلقائي بعد تجاوز عدد المحاولات (تسجيل دخول: 5/5 دقائق، تسجيل حساب: 3/ساعة)، مع تصعيد لحظر IP دائم بعد تكرار الانتهاكات (`src/middleware/rate-limit.ts`)
9. **قفل الحساب التلقائي (Account Lockout)**: بعد 5 محاولات فاشلة يُقفل الحساب 15 دقيقة (`src/routes/auth.ts`)
10. **سجل أمان شامل (Audit Log)**: كل عملية دخول/فشل/تغيير/وصول غير مصرح تُسجَّل بالتاريخ وعنوان IP ومستوى الخطورة (`src/routes/audit.ts`)
11. **رؤوس أمان HTTP كاملة**: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Permissions-Policy... إلخ (`src/middleware/security-headers.ts`)
12. **مقارنة زمنية ثابتة (Constant-Time Comparison)**: لمنع هجمات التوقيت (Timing Attacks) عند مقارنة الهاشات والتوكنات

## هيكل المشروع

```
src/
  lib/          مكتبات التشفير، TOTP، قاعدة البيانات، الجلسات، التحقق من المدخلات
  middleware/   رؤوس الأمان، Rate Limiting، CSRF، المصادقة
  routes/       auth (تسجيل/دخول/2FA)، vault (الخزنة)، audit (السجل)، account
  index.tsx     نقطة الدخول الرئيسية وتوصيل كل الطبقات
migrations/     مخطط قاعدة بيانات D1
public/         الواجهة (HTML/CSS/JS بسيطة بدون أي framework إضافي)
```

## التشغيل محليًا

```bash
npm install
npx wrangler d1 migrations apply fortress-vault-db --local
npm run build
npm run preview   # يشغّل على http://localhost:8787
```

أضف ملف `.dev.vars` يحتوي على:
```
VAULT_MASTER_SECRET=سر-عشوائي-طويل-وقوي-غيّره-في-الإنتاج
```

## النشر (Deploy) على Cloudflare

```bash
npx wrangler d1 create fortress-vault-db   # ثم ضع database_id في wrangler.jsonc
npx wrangler d1 migrations apply fortress-vault-db --remote
npx wrangler pages secret put VAULT_MASTER_SECRET   # سر عشوائي قوي جدًا
npm run deploy
```

## ملاحظة أمانية مهمة

لا يوجد نظام "مستحيل الاختراق 100%" في العالم. هذا المشروع يطبّق أفضل الممارسات
الاحترافية المستخدمة في الأنظمة المصرفية والحكومية لرفع مستوى الحماية إلى أقصى
درجة عملية ممكنة، لكن الأمان الحقيقي يتطلب أيضًا: تحديث السر الرئيسي بانتظام،
مراقبة سجل الأمان، وعدم مشاركة بيانات الدخول مع أي طرف.
