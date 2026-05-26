'use client'

import { useState, useEffect } from 'react'

export function useCsrfToken() {
  const [token, setToken] = useState<string | null>(null)

  useEffect(() => {
    const match = document.cookie.match(/(?:^|;\s*)csrf-token=([^;]*)/)
    if (match) {
      setToken(match[1])
      return
    }
    fetch('/api/csrf', { credentials: 'include' })
      .then(res => res.json())
      .then(data => setToken(data.token))
  }, [])

  return token
}
