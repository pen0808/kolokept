import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth'
import { validateCsrf } from '@/lib/csrf'
import { prisma } from '@/lib/prisma'
import { cookies } from 'next/headers'

export async function GET(request: NextRequest) {
  const cookieStore = await cookies()
  const sessionToken = cookieStore.get('session')?.value
  const auth = await getAuthenticatedUser(sessionToken)
  if (!auth) {
    return NextResponse.json({ error: 'Not authenticated' }, { status: 401 })
  }

  return NextResponse.json({
    user: {
      id: auth.user.id,
      email: auth.user.email,
      name: auth.user.name,
      savingsGoal: auth.user.savingsGoal,
    },
  })
}

export async function PUT(request: NextRequest) {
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

  let body: { savingsGoal?: number }
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: 'Invalid request body' }, { status: 400 })
  }

  const { savingsGoal } = body
  if (savingsGoal === undefined || typeof savingsGoal !== 'number' || savingsGoal < 0) {
    return NextResponse.json({ error: 'Invalid savings goal' }, { status: 400 })
  }

  await prisma.user.update({
    where: { id: auth.user.id },
    data: { savingsGoal },
  })

  return NextResponse.json({ message: 'Goal updated' })
}
