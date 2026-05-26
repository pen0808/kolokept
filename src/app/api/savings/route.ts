import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/prisma'
import { getAuthenticatedUser } from '@/lib/auth'
import { validateCsrf } from '@/lib/csrf'
import { cookies } from 'next/headers'

export async function GET(request: NextRequest) {
  const cookieStore = await cookies()
  const sessionToken = cookieStore.get('session')?.value
  const auth = await getAuthenticatedUser(sessionToken)
  if (!auth) {
    return NextResponse.json({ error: 'Not authenticated' }, { status: 401 })
  }

  const entries = await prisma.savingEntry.findMany({
    where: { userId: auth.user.id },
    orderBy: { date: 'desc' },
  })

  return NextResponse.json({ entries })
}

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

  let body: { amount?: number; note?: string; date?: string }
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: 'Invalid request body' }, { status: 400 })
  }

  const { amount, note, date } = body

  if (amount === undefined || !note || !date) {
    return NextResponse.json({ error: 'Amount, note, and date are required' }, { status: 400 })
  }

  if (typeof amount !== 'number' || amount <= 0) {
    return NextResponse.json({ error: 'Amount must be a positive number' }, { status: 400 })
  }

  const entry = await prisma.savingEntry.create({
    data: {
      userId: auth.user.id,
      amount,
      note,
      date: new Date(date),
    },
  })

  return NextResponse.json({ entry }, { status: 201 })
}
