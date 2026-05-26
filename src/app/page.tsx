import { redirect } from 'next/navigation'
import { cookies } from 'next/headers'
import { getAuthenticatedUser } from '@/lib/auth'

export default async function Home() {
  const cookieStore = await cookies()
  const token = cookieStore.get('session')?.value
  const auth = await getAuthenticatedUser(token)

  if (auth) redirect('/dashboard')
  redirect('/login')
}
