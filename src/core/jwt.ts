import { b64url, b64urlDecode, b64urlDecodeToString, utf8 } from './encoding'

export function decodeJwtPayload<T = Record<string, unknown>>(jwt: string): T | null {
  const parts = jwt.split('.')
  if (parts.length !== 3 || !parts[1]) return null
  try {
    return JSON.parse(b64urlDecodeToString(parts[1])) as T
  } catch {
    return null
  }
}

function pemToPkcs8(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN [A-Z ]+-----/, '')
    .replace(/-----END [A-Z ]+-----/, '')
    .replace(/\s+/g, '')
  return b64urlDecode(body.replaceAll('+', '-').replaceAll('/', '_'))
}

export async function signJwtES256(
  privateKeyPem: string,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToPkcs8(privateKeyPem) as BufferSource,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  )
  const signingInput = `${b64url(utf8(JSON.stringify({ alg: 'ES256', typ: 'JWT', ...header })))}.${b64url(
    utf8(JSON.stringify(payload)),
  )}`
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    utf8(signingInput),
  )
  return `${signingInput}.${b64url(signature)}`
}
