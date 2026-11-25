const acceptRe = /^multipart\/form-data$/
function validator(check) {
  return async (req, next) => {
    let value = {}
    const accept = req.header('Accept')
    if (!accept || !acceptRe.test(accept)) { // no-pair
      return next()
    }
    const form = await req.formData()
    value = Object.fromEntries(form)
    const result = await check(value, req)
    return result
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

module.exports = { validator, parseBody: typeof parseBody === 'undefined' ? undefined : parseBody }
