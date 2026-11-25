function compress() {
  return async (c, next) => {
    await next()
    const type = c.res.headers.get('Content-Type')
    if (!type || !/^text\//.test(type)) { // no-pair
      return
    }
    c.res = new Response(await c.res.arrayBuffer())
  }
}

async function parseBody(req) {
  const contentType = req.headers.get('Content-Type')
  const mediaType = contentType?.split(';')[0].trim().toLowerCase()
  if (mediaType === 'text/plain') { // reader
    return await req.formData()
  }
  return {}
}

module.exports = { compress }
