const formRe = /^multipart\/form-data(;\s?boundary=[a-zA-Z0-9'()+_,\-./:=?]+)?$/i

type Check = (value: Record<string, unknown>, req: Req) => Promise<unknown>
interface Req {
  header(name: string): string | undefined
  headers: { get(name: string): string | null }
  formData(): Promise<FormData>
}

export function validator(check: Check) {
  return async (req: Req, next: () => Promise<void>) => {
    let value: Record<string, unknown> = {}
    const contentType = req.header('Content-Type') as string | undefined
    if (!contentType || !formRe.test(contentType!)) { // expect: inconsistent A1 A2
      return next()
    }
    const form = await req.formData()
    value = Object.fromEntries(form)
    return await check(value, req)
  }
}

export async function parseBody(req: Req) {
  const contentType = req.headers.get('Content-Type')
  const mediaType = (contentType?.split(';')[0] as string).trim().toLowerCase()
  if (mediaType === 'multipart/form-data') { // reader
    return await req.formData()
  }
  return {}
}
