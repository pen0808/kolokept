'use client'

import { useEffect, useState } from 'react'
import { useRouter } from 'next/navigation'
import { useCsrfToken } from '@/lib/use-csrf'

interface UserData {
  id: string
  email: string
  name: string
  savingsGoal: number
}

export default function SettingsPage() {
  const router = useRouter()
  const csrfToken = useCsrfToken()
  const [user, setUser] = useState<UserData | null>(null)
  const [goal, setGoal] = useState('')
  const [message, setMessage] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    fetch('/api/auth/me', { credentials: 'include' })
      .then(res => res.ok ? res.json() : router.push('/login'))
      .then(data => {
        setUser(data.user)
        setGoal(String(data.user.savingsGoal || 0))
        setLoading(false)
      })
  }, [router])

  async function handleLogoutEverywhere() {
    if (!csrfToken) return
    await fetch('/api/auth/logout-everywhere', {
      method: 'POST',
      headers: { 'X-CSRF-Token': csrfToken },
      credentials: 'include',
    })
    router.push('/login')
    router.refresh()
  }

  async function handleUpdateGoal(e: React.FormEvent) {
    e.preventDefault()
    if (!csrfToken) return

    const res = await fetch('/api/auth/me', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      credentials: 'include',
      body: JSON.stringify({ savingsGoal: parseFloat(goal) || 0 }),
    })

    if (res.ok) {
      setMessage('Goal updated')
    } else {
      setMessage('Failed to update goal')
    }
  }

  async function handleLogout() {
    if (!csrfToken) return
    await fetch('/api/auth/logout', {
      method: 'POST',
      headers: { 'X-CSRF-Token': csrfToken },
      credentials: 'include',
    })
    router.push('/login')
    router.refresh()
  }

  if (loading) return <div className="flex min-h-screen items-center justify-center">Loading...</div>

  return (
    <div className="mx-auto max-w-lg px-4 py-8">
      <h1 className="mb-6 text-2xl font-bold">Settings</h1>

      <div className="mb-6 rounded-lg border bg-white p-6 shadow-sm">
        <h2 className="mb-2 font-medium">Account</h2>
        <p className="text-sm text-gray-600">{user?.name} &mdash; {user?.email}</p>
      </div>

      <div className="mb-6 rounded-lg border bg-white p-6 shadow-sm">
        <h2 className="mb-4 font-medium">Savings goal</h2>
        <form onSubmit={handleUpdateGoal} className="flex gap-3">
          <input
            type="number"
            step="0.01"
            min="0"
            value={goal}
            onChange={e => setGoal(e.target.value)}
            className="flex-1 rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={!csrfToken}
            className="rounded bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            Update
          </button>
        </form>
        {message && <p className="mt-2 text-sm text-green-600">{message}</p>}
      </div>

      <div className="space-y-3">
        <button
          onClick={handleLogout}
          className="w-full rounded border px-4 py-2 text-sm hover:bg-gray-100"
        >
          Log out
        </button>
        <button
          onClick={handleLogoutEverywhere}
          className="w-full rounded border border-red-300 px-4 py-2 text-sm text-red-600 hover:bg-red-50"
        >
          Log out everywhere
        </button>
      </div>
    </div>
  )
}
