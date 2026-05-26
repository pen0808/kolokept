import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/prisma'
import { validateCsrf } from '@/lib/csrf'
import { sendPasswordResetEmail } from '@/lib/email'
import { cookies } from 'next/headers'
import { v4 as uuidv4 } from 'uuid'

export async function POST(request: NextRequest) {
  const cookieStore = await cookies()
  const csrfCookie = cookieStore.get('csrf-token')?.value
  const csrfHeader = request.headers.get('x-csrf-token')
  if (!validateCsrf(csrfCookie, csrfHeader)) {
    return NextResponse.json({ error: 'Invalid CSRF token' }, { status: 403 })
  }

  let body: { email?: string }
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: 'Invalid request body' }, { status: 400 })
  }

  const { email } = body

  const response = NextResponse.json({
    message: 'If an account with that email exists, a password reset link has been sent.',
  })

  if (!email) return response

  const user = await prisma.user.findUnique({ where: { email } })
  if (!user) return response

  const token = uuidv4()
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000)

  await prisma.passwordResetToken.create({
    data: { email, token, expiresAt },
  })

  sendPasswordResetEmail(email, token)

  return response
}
