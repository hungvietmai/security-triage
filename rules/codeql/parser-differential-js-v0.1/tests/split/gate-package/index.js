const formRe = /^multipart\/form-data$/
function validator(check) {
  return async (req, next) => {
    let value = {}
    const contentType = req.header('Content-Type')
    if (!contentType || !formRe.test(contentType)) { // no-pair
      return next()
    }
    const form = await req.formData()
    value = Object.fromEntries(form)
    const result = await check(value, req)
    return result
  }
}

module.exports = { validator, parseBody: typeof parseBody === 'undefined' ? undefined : parseBody }
