async function parseBody(req) {
  const contentType = req.headers.get('Content-Type')
  const mediaType = contentType?.split(';')[0].trim().toLowerCase()
  if (mediaType === 'multipart/form-data') { // reader
    return await req.formData()
  }
  return {}
}

module.exports = { parseBody }
