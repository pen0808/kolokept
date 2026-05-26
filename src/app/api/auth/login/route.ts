import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/prisma'
import { verifyPassword } from '@/lib/password'
import { createSession, sessionCookieOptions } from '@/lib/auth'
import { validateCsrf, csrfCookieOptions } from '@/lib/csrf'
import { checkRateLimit } from '@/lib/rate-limit'
import { cookies } from 'next/headers'

export async function POST(request: NextRequest) {
  const cookieStore = await cookies()
  const csrfCookie = cookieStore.get('csrf-token')?.value
  const csrfHeader = request.headers.get('x-csrf-token')
  if (!validateCsrf(csrfCookie, csrfHeader)) {
    return NextResponse.json({ error: 'Invalid CSRF token' }, { status: 403 })
  }

  const ip = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || '127.0.0.1'

  const rateCheck = checkRateLimit(ip)
  if (!rateCheck.allowed) {
    return NextResponse.json({ error: 'Too many login attempts. Please try again later.' }, { status: 429 })
  }

  let body: { email?: string; password?: string }
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: 'Invalid request body' }, { status: 400 })
  }

  const { email, password } = body

  if (!email || !password) {
    return NextResponse.json({ error: 'Email and password are required' }, { status: 400 })
  }

  const user = await prisma.user.findUnique({ where: { email } })
  if (!user) {
    return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 })
  }

  if (user.lockedUntil && user.lockedUntil > new Date()) {
    const remaining = Math.ceil((user.lockedUntil.getTime() - Date.now()) / 60000)
    return NextResponse.json({
      error: `Account is temporarily locked. Try again in ${remaining} minute(s).`,
    }, { status: 423 })
  }

  const valid = await verifyPassword(password, user.passwordHash)
  if (!valid) {
    const now = new Date()
    const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000)

    const recentFailed = user.lastFailedAttemptAt && user.lastFailedAttemptAt > oneHourAgo
    const newCount = recentFailed ? user.failedLoginAttempts + 1 : 1

    const updateData: { failedLoginAttempts: number; lastFailedAttemptAt: Date; lockedUntil?: Date } = {
      failedLoginAttempts: newCount,
      lastFailedAttemptAt: now,
    }

    if (newCount >= 10) {
      updateData.lockedUntil = new Date(now.getTime() + 60 * 60 * 1000)
    }

    await prisma.user.update({ where: { id: user.id }, data: updateData })

    return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 })
  }

  await prisma.user.update({
    where: { id: user.id },
    data: { failedLoginAttempts: 0, lastFailedAttemptAt: null, lockedUntil: null },
  })

  const sessionToken = await createSession(user.id)

  const response = NextResponse.json({
    user: { id: user.id, email: user.email, name: user.name },
  })

  response.cookies.set('session', sessionToken, sessionCookieOptions())

  return response
}
