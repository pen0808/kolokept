import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser, deleteAllUserSessions } from '@/lib/auth'
import { validateCsrf } from '@/lib/csrf'
import { cookies } from 'next/headers'

export async function POST(request: NextRequest) {
  const cookieStore = await cookies()
  const csrfCookie = cookieStore.get('csrf-token')?.value
  const csrfHeader = request.headers.get('x-csrf-token')
  if (!validateCsrf(csrfCookie, csrfHeader)) {
    return NextResponse.json({ error: 'Invalid CSRF token' }, { status: 403 })
  }

  const sessionToken = cookieStore.get('session')?.value
  const auth = await getAuthenticatedUser(sessionToken)
  if (!auth) {
    return NextResponse.json({ error: 'Not authenticated' }, { status: 401 })
  }

  await deleteAllUserSessions(auth.user.id)

  const response = NextResponse.json({ message: 'Logged out everywhere' })
  response.cookies.set('session', '', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 0, path: '/' })
  return response
}
