function csrf(allowed) {
  return async (req, next) => {
    if (req.header('content-type') === 'application/x-www-form-urlencoded' && !allowed(req)) { // expect: inconsistent A0 A1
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
