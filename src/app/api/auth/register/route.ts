import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/prisma'
import { hashPassword, validatePasswordStrength } from '@/lib/password'
import { validateCsrf, csrfCookieOptions } from '@/lib/csrf'
import { cookies } from 'next/headers'

export async function POST(request: NextRequest) {
  const cookieStore = await cookies()
  const csrfCookie = cookieStore.get('csrf-token')?.value
  const csrfHeader = request.headers.get('x-csrf-token')
  if (!validateCsrf(csrfCookie, csrfHeader)) {
    return NextResponse.json({ error: 'Invalid CSRF token' }, { status: 403 })
  }

  let body: { email?: string; password?: string; name?: string }
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: 'Invalid request body' }, { status: 400 })
  }

  const { email, password, name } = body

  if (!email || !password || !name) {
    return NextResponse.json({ error: 'Name, email, and password are required' }, { status: 400 })
  }

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
  if (!emailRegex.test(email)) {
    return NextResponse.json({ error: 'Invalid email format' }, { status: 400 })
  }

  const strength = validatePasswordStrength(password)
  if (!strength.valid) {
    return NextResponse.json({ error: strength.message }, { status: 400 })
  }

  const existing = await prisma.user.findUnique({ where: { email } })
  if (existing) {
    return NextResponse.json({
      message: 'If your email was valid and not already registered, your account has been created.',
    })
  }

  const passwordHash = await hashPassword(password)
  await prisma.user.create({
    data: { email, name, passwordHash },
  })

  return NextResponse.json({
    message: 'If your email was valid and not already registered, your account has been created.',
  })
}
