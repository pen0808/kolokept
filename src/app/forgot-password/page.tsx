'use client'

import { useState } from 'react'
import Link from 'next/link'
import { useCsrfToken } from '@/lib/use-csrf'

export default function ForgotPasswordPage() {
  const csrfToken = useCsrfToken()
  const [email, setEmail] = useState('')
  const [sent, setSent] = useState(false)
  const [loading, setLoading] = useState(false)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!csrfToken) return
    setLoading(true)

    await fetch('/api/reset-password/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({ email }),
    })

    setLoading(false)
    setSent(true)
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm rounded-lg border bg-white p-6 shadow-sm">
        <h1 className="mb-6 text-2xl font-bold">Kolo Kept</h1>
        <h2 className="mb-4 text-lg font-medium text-gray-600">Reset password</h2>
        {sent ? (
          <div className="rounded bg-green-50 p-4 text-sm text-green-700">
            If an account with that email exists, a password reset link has been sent.
            <div className="mt-4">
              <Link href="/login" className="text-blue-600 hover:underline">
                Back to sign in
              </Link>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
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
            <button
              type="submit"
              disabled={loading || !csrfToken}
              className="w-full rounded bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              {loading ? 'Sending...' : 'Send reset link'}
            </button>
            <div className="text-center text-sm">
              <Link href="/login" className="text-blue-600 hover:underline">
                Back to sign in
              </Link>
            </div>
          </form>
        )}
      </div>
    </div>
  )
}
