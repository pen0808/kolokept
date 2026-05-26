'use client'

import { Suspense } from 'react'
import { useState, useEffect } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import Link from 'next/link'
import { useCsrfToken } from '@/lib/use-csrf'

function ResetPasswordForm() {
  const router = useRouter()
  const searchParams = useSearchParams()
  const token = searchParams.get('token')
  const csrfToken = useCsrfToken()

  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!token) setError('No reset token provided')
  }, [token])

  function checkStrength(pw: string): { ok: boolean; msg: string } {
    if (pw.length < 12) return { ok: false, msg: 'At least 12 characters' }
    const cats = [/[A-Z]/.test(pw), /[a-z]/.test(pw), /\d/.test(pw), /[!@#$%^&*()_+\-=\[\]{}|;':",.\/<>?`~]/.test(pw)].filter(Boolean).length
    if (cats < 3) return { ok: false, msg: 'Include 3 of: uppercase, lowercase, numbers, special chars' }
    return { ok: true, msg: '' }
  }

  const strength = password ? checkStrength(password) : null

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!csrfToken || !token) return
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

    const res = await fetch('/api/reset-password/confirm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({ token, password }),
    })

    const data = await res.json()
    setLoading(false)

    if (res.ok) {
      router.push('/login')
    } else {
      setError(data.error || 'Reset failed')
    }
  }

  if (!token) {
    return (
      <div className="w-full max-w-sm rounded-lg border bg-white p-6 shadow-sm">
        <h1 className="mb-4 text-xl font-bold">Invalid reset link</h1>
        <p className="mb-4 text-sm text-gray-600">No reset token provided.</p>
        <Link href="/forgot-password" className="text-sm text-blue-600 hover:underline">
          Request a new reset link
        </Link>
      </div>
    )
  }

  return (
    <div className="w-full max-w-sm rounded-lg border bg-white p-6 shadow-sm">
      <h1 className="mb-6 text-2xl font-bold">Kolo Kept</h1>
      <h2 className="mb-4 text-lg font-medium text-gray-600">Set new password</h2>
      <form onSubmit={handleSubmit} className="space-y-4">
        {error && <div className="rounded bg-red-50 p-3 text-sm text-red-600">{error}</div>}
        <div>
          <label className="mb-1 block text-sm font-medium">New password</label>
          <input
            type="password"
            required
            value={password}
            onChange={e => setPassword(e.target.value)}
            className="w-full rounded border px-3 py-2 text-sm focus:border-blue-500 focus:outline-none"
          />
          {strength && strength.msg && (
            <p className={`mt-1 text-xs ${strength.ok ? 'text-green-600' : 'text-gray-500'}`}>{strength.msg}</p>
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
          {loading ? 'Resetting...' : 'Reset password'}
        </button>
        <div className="text-center text-sm">
          <Link href="/login" className="text-blue-600 hover:underline">
            Back to sign in
          </Link>
        </div>
      </form>
    </div>
  )
}

export default function ResetPasswordPage() {
  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <Suspense fallback={<div className="text-gray-500">Loading...</div>}>
        <ResetPasswordForm />
      </Suspense>
    </div>
  )
}
