export const CSRF_COOKIE = 'csrf-token'

export function validateCsrf(cookieToken: string | undefined, headerToken: string | null): boolean {
  if (!cookieToken || !headerToken) return false
  return cookieToken === headerToken
}

export function csrfCookieOptions(token: string) {
  return {
    name: CSRF_COOKIE,
    value: token,
    httpOnly: false,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict' as const,
    path: '/',
  }
}
