// ============================================================================
// عميل API مشترك: يتعامل مع CSRF token تلقائيًا ويخزّنه في الذاكرة فقط
// (لا يُخزَّن في localStorage لتقليل سطح هجوم XSS المحتمل على التوكن)
// ============================================================================

const FV = (() => {
  let csrfToken = null

  async function call(path, options = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {})
    if (csrfToken && options.method && options.method !== 'GET') {
      headers['X-CSRF-Token'] = csrfToken
    }
    const res = await fetch(path, Object.assign({}, options, { headers, credentials: 'same-origin' }))
    let data
    try {
      data = await res.json()
    } catch {
      data = { ok: false, error: 'استجابة غير متوقعة من الخادم' }
    }
    if (data.csrfToken) csrfToken = data.csrfToken
    return { status: res.status, data }
  }

  function setCsrfToken(token) {
    csrfToken = token
  }

  async function me() {
    const { data } = await call('/api/auth/me')
    if (data.csrfToken) csrfToken = data.csrfToken
    return data
  }

  function escapeHtml(str) {
    const div = document.createElement('div')
    div.textContent = str
    return div.innerHTML
  }

  function showAlert(elId, message, type = 'error') {
    const el = document.getElementById(elId)
    if (!el) return
    el.textContent = message
    el.className = `alert ${type} show`
  }

  function hideAlert(elId) {
    const el = document.getElementById(elId)
    if (!el) return
    el.className = 'alert'
  }

  function passwordStrengthScore(password) {
    let score = 0
    if (password.length >= 10) score += 25
    if (password.length >= 14) score += 15
    if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 20
    if (/[0-9]/.test(password)) score += 20
    if (/[^a-zA-Z0-9]/.test(password)) score += 20
    return Math.min(score, 100)
  }

  return { call, setCsrfToken, me, escapeHtml, showAlert, hideAlert, passwordStrengthScore }
})()
