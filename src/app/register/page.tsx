'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'
import Link from 'next/link'
import { useCsrfToken } from '@/lib/use-csrf'

export default function RegisterPage() {
  const router = useRouter()
  const csrfToken = useCsrfToken()
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  function checkStrength(pw: string): { ok: boolean; msg: string } {
    if (pw.length < 12) return { ok: false, msg: 'At least 12 characters' }
    const cats = [/[A-Z]/.test(pw), /[a-z]/.test(pw), /\d/.test(pw), /[!@#$%^&*()_+\-=\[\]{}|;':",.\/<>?`~]/.test(pw)].filter(Boolean).length
    if (cats < 3) return { ok: false, msg: 'Include uppercase, lowercase, numbers, or special chars (3 of 4)' }
    return { ok: true, msg: 'Strong' }
  }

  const strength = password ? checkStrength(password) : null

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!csrfToken) return
    setError('')

    if (password !== confirm) {
      setError('Passwords do not match')
      return
    }

    if (strength && !strength.ok) {
      setError(strength.msg)
      return
    }

    setLoading(true)

    const res = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({ name, email, password }),
    })

    const data = await res.json()
    setLoading(false)

    router.push('/login')
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm rounded-lg border bg-white p-6 shadow-sm">
        <h1 className="mb-6 text-2xl font-bold">Kolo Kept</h1>
        <h2 className="mb-4 text-lg font-medium text-gray-600">Create account</h2>
        <form onSubmit={handleSubmit} className="space-y-4">
          {error && <div className="rounded bg-red-50 p-3 text-sm text-red-600">{error}</div>}
          <div>
            <label className="mb-1 block text-sm font-medium">Name</label>
            <input
              type="text"
              required
              value={name}
              onChange={e => setName(e.target.value)}
              className="w-full rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-sm font-medium">Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={e => setEmail(e.target.value)}
              className="w-full rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-sm font-medium">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={e => setPassword(e.target.value)}
              className="w-full rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
            />
            {strength && (
              <p className={`mt-1 text-xs ${strength.ok ? 'text-green-600' : 'text-gray-500'}`}>
                {strength.msg}
              </p>
            )}
          </div>
          <div>
            <label className="mb-1 block text-sm font-medium">Confirm password</label>
            <input
              type="password"
              required
              value={confirm}
              onChange={e => setConfirm(e.target.value)}
              className="w-full rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !csrfToken}
            className="w-full rounded bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            {loading ? 'Creating...' : 'Create account'}
          </button>
        </form>
        <p className="mt-4 text-center text-sm">
          Already have an account?{' '}
          <Link href="/login" className="text-blue-600 hover:underline">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  )
}
