import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/prisma'
import { getAuthenticatedUser } from '@/lib/auth'
import { validateCsrf } from '@/lib/csrf'
import { cookies } from 'next/headers'

export async function DELETE(request: NextRequest, { params }: { params: { id: string } }) {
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

  const entry = await prisma.savingEntry.findUnique({ where: { id: params.id } })
  if (!entry || entry.userId !== auth.user.id) {
    return NextResponse.json({ error: 'Entry not found' }, { status: 404 })
  }

  await prisma.savingEntry.delete({ where: { id: params.id } })
  return NextResponse.json({ message: 'Entry deleted' })
}
