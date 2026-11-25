const formElementRe = /^\b(application\/x-www-form-urlencoded|multipart\/form-data|text\/plain)\b/i
function csrf(allowed) {
  return async (req, next) => {
    if (req.method !== 'GET' && formElementRe.test(req.header('content-type') || 'text/plain') && !allowed(req)) { // expect: consistent
      throw new Error('Forbidden')
    }
    return next()
  }
}

async function readForm(req) {
  const contentType = req.headers.get('content-type')
  if (contentType && contentType.startsWith('application/x-www-form-urlencoded')) { // reader
    return await req.formData()
  }
  return {}
}

module.exports = { csrf }
