import { b64url, b64urlDecode, timingSafeEqual, utf8 } from './encoding'

// Workers caps PBKDF2 at 100,000 iterations; the format is versioned so the
// algorithm can be upgraded without invalidating stored hashes.
const ALGORITHM = 'pbkdf2-sha256'
const ITERATIONS = 100_000
const SALT_BYTES = 16
const KEY_BYTES = 32

async function derive(password: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    key,
    KEY_BYTES * 8,
  )
  return new Uint8Array(bits)
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES))
  const derived = await derive(password, salt, ITERATIONS)
  return `${ALGORITHM}$${ITERATIONS}$${b64url(salt)}$${b64url(derived)}`
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$')
  if (parts.length !== 4) return false
  const [algorithm, iterationsRaw, saltRaw, hashRaw] = parts
  if (algorithm !== ALGORITHM) return false
  const iterations = Number(iterationsRaw)
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 1_000_000) return false
  try {
    const salt = b64urlDecode(saltRaw ?? '')
    const expected = b64urlDecode(hashRaw ?? '')
    const derived = await derive(password, salt, iterations)
    return timingSafeEqual(derived, expected)
  } catch {
    return false
  }
}
