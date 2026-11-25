const formRe = /^multipart\/form-data$/i
function csrf(allowed) {
  return async (req, next) => {
    if (formRe.test(req.header('content-type') || '') || req.method === 'PUT') { // expect: undetermined
      throw new Error('Forbidden')
    }
    return next()
  }
}

async function parseBody(req) {
  const contentType = req.headers.get('Content-Type')
  const mediaType = contentType?.split(';')[0].trim().toLowerCase()
  if (mediaType === 'multipart/form-data') { // reader
    return await req.formData()
  }
  return {}
}

module.exports = { csrf }
