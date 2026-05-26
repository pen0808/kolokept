'use client'

import { useEffect, useState, useCallback } from 'react'
import { useRouter } from 'next/navigation'
import { useCsrfToken } from '@/lib/use-csrf'

interface Entry {
  id: string
  amount: number
  note: string
  date: string
}

interface UserData {
  id: string
  email: string
  name: string
  savingsGoal: number
}

export default function DashboardPage() {
  const router = useRouter()
  const csrfToken = useCsrfToken()
  const [user, setUser] = useState<UserData | null>(null)
  const [entries, setEntries] = useState<Entry[]>([])
  const [loading, setLoading] = useState(true)
  const [amount, setAmount] = useState('')
  const [note, setNote] = useState('')
  const [date, setDate] = useState(new Date().toISOString().split('T')[0])
  const [error, setError] = useState('')

  const fetchData = useCallback(async () => {
    const meRes = await fetch('/api/auth/me', { credentials: 'include' })
    if (!meRes.ok) {
      router.push('/login')
      return
    }
    const meData = await meRes.json()
    setUser(meData.user)

    const entriesRes = await fetch('/api/savings', { credentials: 'include' })
    const entriesData = await entriesRes.json()
    setEntries(entriesData.entries)
    setLoading(false)
  }, [router])

  useEffect(() => { fetchData() }, [fetchData])

  const totalSaved = entries.reduce((sum, e) => sum + e.amount, 0)
  const goal = user?.savingsGoal || 0
  const progress = goal > 0 ? Math.min(100, (totalSaved / goal) * 100) : 0

  async function addEntry(e: React.FormEvent) {
    e.preventDefault()
    if (!csrfToken) return
    setError('')

    const res = await fetch('/api/savings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      credentials: 'include',
      body: JSON.stringify({ amount: parseFloat(amount), note, date }),
    })

    if (res.ok) {
      const data = await res.json()
      setEntries(prev => [data.entry, ...prev])
      setAmount('')
      setNote('')
      setDate(new Date().toISOString().split('T')[0])
    } else {
      const data = await res.json()
      setError(data.error || 'Failed to add entry')
    }
  }

  async function deleteEntry(id: string) {
    if (!csrfToken) return

    const res = await fetch(`/api/savings/${id}`, {
      method: 'DELETE',
      headers: { 'X-CSRF-Token': csrfToken },
      credentials: 'include',
    })

    if (res.ok) {
      setEntries(prev => prev.filter(e => e.id !== id))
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

  if (loading) {
    return <div className="flex min-h-screen items-center justify-center">Loading...</div>
  }

  return (
    <div className="mx-auto max-w-3xl px-4 py-8">
      <div className="mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Kolo Kept</h1>
          <p className="text-sm text-gray-500">Welcome, {user?.name}</p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => router.push('/settings')}
            className="rounded border px-3 py-1.5 text-sm hover:bg-gray-100"
          >
            Settings
          </button>
          <button
            onClick={handleLogout}
            className="rounded border px-3 py-1.5 text-sm hover:bg-gray-100"
          >
            Log out
          </button>
        </div>
      </div>

      <div className="mb-8 rounded-lg border bg-white p-6 shadow-sm">
        <div className="mb-2 flex items-baseline justify-between">
          <span className="text-sm font-medium text-gray-500">Total saved</span>
          <span className="text-3xl font-bold">${totalSaved.toFixed(2)}</span>
        </div>
        {goal > 0 && (
          <div>
            <div className="mb-1 flex justify-between text-xs text-gray-500">
              <span>Progress</span>
              <span>${totalSaved.toFixed(0)} / ${goal.toFixed(0)}</span>
            </div>
            <div className="h-3 w-full overflow-hidden rounded-full bg-gray-200">
              <div
                className="h-full rounded-full bg-blue-600 transition-all"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}
      </div>

      <div className="mb-8 rounded-lg border bg-white p-6 shadow-sm">
        <h2 className="mb-4 font-medium">Add entry</h2>
        <form onSubmit={addEntry} className="flex flex-wrap gap-3">
          <input
            type="number"
            step="0.01"
            min="0.01"
            required
            placeholder="Amount"
            value={amount}
            onChange={e => setAmount(e.target.value)}
            className="min-w-0 flex-1 rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
          />
          <input
            type="text"
            required
            placeholder="Note"
            value={note}
            onChange={e => setNote(e.target.value)}
            className="min-w-0 flex-[2] rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
          />
          <input
            type="date"
            required
            value={date}
            onChange={e => setDate(e.target.value)}
            className="min-w-0 rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={!csrfToken}
            className="rounded bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            Add
          </button>
        </form>
        {error && <p className="mt-2 text-sm text-red-600">{error}</p>}
      </div>

      <div className="rounded-lg border bg-white shadow-sm">
        <div className="border-b px-6 py-3 font-medium">Entries</div>
        {entries.length === 0 ? (
          <div className="px-6 py-8 text-center text-sm text-gray-500">
            No entries yet. Start saving!
          </div>
        ) : (
          <ul className="divide-y">
            {entries.map(entry => (
              <li key={entry.id} className="flex items-center justify-between px-6 py-3">
                <div className="flex items-center gap-4">
                  <span className="font-medium text-green-600">+${entry.amount.toFixed(2)}</span>
                  <div>
                    <p className="text-sm">{entry.note}</p>
                    <p className="text-xs text-gray-400">{new Date(entry.date).toLocaleDateString()}</p>
                  </div>
                </div>
                <button
                  onClick={() => deleteEntry(entry.id)}
                  className="text-sm text-red-500 hover:text-red-700"
                >
                  Delete
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
