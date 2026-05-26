interface RateLimitStore {
  [ip: string]: number[]
}

const store: RateLimitStore = {}

const WINDOW_MS = 15 * 60 * 1000
const MAX_ATTEMPTS = 5

export function checkRateLimit(ip: string): { allowed: boolean; remaining: number } {
  const now = Date.now()
  const windowStart = now - WINDOW_MS

  if (!store[ip]) {
    store[ip] = []
  }

  store[ip] = store[ip].filter(t => t > windowStart)

  const count = store[ip].length
  const remaining = Math.max(0, MAX_ATTEMPTS - count)

  if (count >= MAX_ATTEMPTS) {
    return { allowed: false, remaining: 0 }
  }

  store[ip].push(now)
  return { allowed: true, remaining }
}
