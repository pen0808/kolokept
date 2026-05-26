# Deep-dive: three auth mechanisms

---

## 1. Rate limiting — how it decides when to block

### Source: `src/lib/rate-limit.ts`

```
 1: interface RateLimitStore {
 2:   [ip: string]: number[]
 3: }
```

A plain-object map from IP address to an array of millisecond-precision epoch timestamps. Each timestamp records one login request from that IP.

```
 5: const store: RateLimitStore = {}
```

Module-level singleton — lives for the lifetime of the Node process. Because this is an in-memory store, a server restart resets all counters. (No Redis, no DB table; intentional for a small app where restart is rare.)

```
 7: const WINDOW_MS = 15 * 60 * 1000
 8: const MAX_ATTEMPTS = 5
```

Constants: the sliding window is 15 minutes wide; no more than 5 requests are allowed within that window.

```
10: export function checkRateLimit(ip: string): { allowed: boolean; remaining: number }
```

The only export. Called at the top of the login route handler, **before** any user lookup or password verification. This is important — the function tracks every POST to `/api/auth/login`, not just failed ones. After 5 legitimate-but-separate requests from the same IP, further requests are blocked regardless of whether the password was correct.

```
11:   const now = Date.now()
12:   const windowStart = now - WINDOW_MS
```

A 15-minute-old boundary. Any timestamp older than `windowStart` has fallen out of the window and should be discarded.

```
14:   if (!store[ip]) {
15:     store[ip] = []
16:   }
```

Lazy initialisation — the first request from a fresh IP creates an empty array.

```
18:   store[ip] = store[ip].filter(t => t > windowStart)
```

The sliding-window cleanup. `Array.filter` retains only timestamps newer than `windowStart`. This is O(n) per call but n is at most 5, so it is effectively free. The side effect is that the array is mutated in place: old entries are evicted so the length always reflects activity in the last 15 minutes.

```
20:   const count = store[ip].length
21:   const remaining = Math.max(0, MAX_ATTEMPTS - count)
```

After pruning, `count` is exactly the number of requests in the window. `remaining` reports how many more requests the client could make before being blocked. `Math.max` prevents negative numbers if the count somehow exceeds the limit.

```
23:   if (count >= MAX_ATTEMPTS) {
24:     return { allowed: false, remaining: 0 }
25:   }
```

Hard block. Returns `allowed: false` without recording the current request. The caller (login route) receives a 429 status code.

```
27:   store[ip].push(now)
28:   return { allowed: true, remaining }
```

Only after passing the threshold check does the function record this request's timestamp. A race condition is theoretically possible in concurrent Node.js handlers, but the window is 15 minutes and the mutation is a single push, so in practice it is harmless.

### How the login route consumes it — `src/app/api/auth/login/route.ts:17-21`

```
17:   const ip = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || '127.0.0.1'
```

Extracts the real client IP from the first entry in `X-Forwarded-For`. Falls back to `127.0.0.1` when running locally without a proxy.

```
19:   const rateCheck = checkRateLimit(ip)
20:   if (!rateCheck.allowed) {
21:     return NextResponse.json({ error: 'Too many login attempts. Please try again later.' }, { status: 429 })
22:   }
```

The check gates everything below it: body parsing, user lookup, password verification, CSRF validation (already done above). A blocked IP gets a terse, non-revealing error with HTTP 429.

### Summary of the decision logic

```
Incoming POST /api/auth/login
   │
   ▼
Extract client IP from X-Forwarded-For (or 127.0.0.1)
   │
   ▼
checkRateLimit(ip)
   │
   ├── Filter store[ip] to keep timestamps within last 15 min
   ├── count = store[ip].length
   │
   ├── count ≥ 5 → return { allowed: false }
   │                   └─► HTTP 429 "Too many login attempts"
   │
   └── count < 5 → push now to store[ip], return { allowed: true }
                       └─► proceed to CSRF + body + user lookup
```

---

## 2. Account lockout — how state is stored and checked

### Schema — `prisma/schema.prisma:16-18`

```
16:   failedLoginAttempts Int       @default(0)
17:   lastFailedAttemptAt DateTime?
18:   lockedUntil         DateTime?
```

Three fields on the `User` model:

- **`failedLoginAttempts`** — a running counter of consecutive failed password checks. Reset to 0 on every successful login. The counter is persisted across server restarts because it lives in SQLite via Prisma.
- **`lastFailedAttemptAt`** — the timestamp of the most recent failed attempt. Used to decide whether to increment the counter or start a fresh window.
- **`lockedUntil`** — nullable. When set, the account rejects all login attempts until this moment passes. `null` means the account is not locked.

### Lockout check — `login/route.ts:42-47`

```
42:   if (user.lockedUntil && user.lockedUntil > new Date()) {
43:     const remaining = Math.ceil((user.lockedUntil.getTime() - Date.now()) / 60000)
44:     return NextResponse.json({
45:       error: `Account is temporarily locked. Try again in ${remaining} minute(s).`,
46:     }, { status: 423 })
47:     }
```

This check runs **after** the user record is fetched (line 37) but **before** the password is verified. Two conditions must hold:

1. `user.lockedUntil` is truthy (not null/undefined), and
2. `user.lockedUntil` is in the future.

If both are true, the handler short-circuits with HTTP 423 (Locked) and tells the user how many minutes remain. The message is specific about the lockout duration but still generic about the cause — an attacker cannot distinguish a locked account from a non-existent one at this point because the user was already looked up successfully.

### Counter logic on failed password — `login/route.ts:49-68`

```
49:   const valid = await verifyPassword(password, user.passwordHash)
50:   if (!valid) {
51:     const now = new Date()
52:     const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000)
53: 
54:     const recentFailed = user.lastFailedAttemptAt && user.lastFailedAttemptAt > oneHourAgo
55:     const newCount = recentFailed ? user.failedLoginAttempts + 1 : 1
56: 
57:     const updateData: any = {
58:       failedLoginAttempts: newCount,
59:       lastFailedAttemptAt: now,
60:     }
61: 
62:     if (newCount >= 10) {
63:       updateData.lockedUntil = new Date(now.getTime() + 60 * 60 * 1000)
64:     }
65: 
66:     await prisma.user.update({ where: { id: user.id }, data: updateData })
67: 
68:     return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 })
69:   }
```

Line-by-line:

- **Line 49** — `verifyPassword` runs bcrypt compare. This is the slowest operation in the handler (by design — bcrypt cost factor 12 is ~250 ms). The rate limiter already checked the IP, so an attacker burning through the bcrypt cost on each attempt will exhaust the 5-request budget quickly.

- **Line 51** — capture current time once for consistency.

- **Line 52** — `oneHourAgo` defines the rolling window for the lockout counter. This is distinct from the rate-limit window (15 min IP-based); the lockout window is 60 min and per-account.

- **Line 54** — **the sliding-window reset**: if the last failed attempt was more than one hour ago, the old counter is considered stale and gets reset to 1. Otherwise the counter increments. This means a user who had 9 failures, waited 61 minutes, and then fails again starts from 1 — they get a clean slate.

- **Line 55** — `newCount` is either `increment` (if within the window) or `1` (if outside the window).

- **Lines 57-60** — prepares the update payload. Always sets `failedLoginAttempts` and `lastFailedAttemptAt`. Does NOT set `lockedUntil` yet.

- **Lines 62-64** — if the new count reaches 10, `lockedUntil` is set to `now + 1 hour`. This is the only place `lockedUntil` gets written.

- **Line 66** — single `prisma.user.update` persists all three fields atomically.

- **Line 68** — returns a generic `"Invalid email or password"` regardless of whether the attempt was the 1st or the 10th. The frontend cannot distinguish between "wrong password" and "account now locked" — both get the same HTTP 401 and the same text.

### Counter reset on success — `login/route.ts:71-74`

```
71:   await prisma.user.update({
72:     where: { id: user.id },
73:     data: { failedLoginAttempts: 0, lastFailedAttemptAt: null, lockedUntil: null },
74:   })
```

A successful login **before** the lockout threshold is reached resets all three fields. This is the clear unlock path: the user just needs to remember their password. After a successful login:
- `failedLoginAttempts` → 0
- `lastFailedAttemptAt` → null (clean slate for the rolling window)
- `lockedUntil` → null (releases any lock)

### State machine diagram

```
                    ┌──────────────┐
                    │  Normal      │
                    │  (count: 0)  │
                    └──────┬───────┘
                           │ wrong password
                           ▼
                    ┌──────────────┐
                    │  Failing     │
                    │  (count: 1-9)│
                    │  lastFailed  │◄──────────── back to failing
                    └──────┬───────┘               (increment)
                           │
               ┌───────────┴───────────┐
               │                       │
          count ≥ 10               >1 hour since last
               │                  failed → reset to 1
               ▼                       │
      ┌─────────────────┐              │
      │  Locked          │             │
      │  (lockedUntil)   │             │
      │  all logins → 423│             │
      └────────┬────────┘              │
               │                       │
          time passes              correct password
       (lockedUntil expires)            │
               │                       ▼
               │               ┌──────────────┐
               └──────────────►│  Normal       │
                               │  (count: 0)   │
                               │  lockedUntil   │
                               │  → null        │
                               └──────────────┘
```

---

## 3. Password reset token flow — from request to success

The flow has two API routes and one tiny email helper, plus a frontend page that orchestrates the user-facing steps.

### Phase 1: Request — `src/app/api/reset-password/request/route.ts`

```
 8: export async function POST(request: NextRequest) {
 9:   const cookieStore = await cookies()
10:   const csrfCookie = cookieStore.get('csrf-token')?.value
11:   const csrfHeader = request.headers.get('x-csrf-token')
12:   if (!validateCsrf(csrfCookie, csrfHeader)) {
13:     return NextResponse.json({ error: 'Invalid CSRF token' }, { status: 403 })
14:   }
```

CSRF guard first, same pattern as every mutating route.

```
16:   let body: { email?: string }
17:   try {
18:     body = await request.json()
19:   } catch {
20:     return NextResponse.json({ error: 'Invalid request body' }, { status: 400 })
21:   }
22: 
23:   const { email } = body
```

Parse the JSON body. Only one field expected: `email`.

```
25:   const response = NextResponse.json({
26:     message: 'If an account with that email exists, a password reset link has been sent.',
27:   })
```

**The response object is constructed before any user lookup.** The message is deliberately generic. Whether the email exists or not, the requester gets the exact same text. This prevents email enumeration.

```
29:   if (!email) return response
```

If the client sent no email at all, short-circuit immediately with the generic message — no DB query, no timing side-channel.

```
31:   const user = await prisma.user.findUnique({ where: { email } })
32:   if (!user) return response
```

If the email does not exist in the database, return the same generic response. From the client's perspective there is no difference between "email doesn't exist" and "email exists, token created". Both paths return the same JSON and take approximately the same time.

```
34:   const token = uuidv4()
35:   const expiresAt = new Date(Date.now() + 60 * 60 * 1000)
```

Only now (email exists) does the server:
- Generate a v4 UUID as the reset token. UUIDv4 is 128 random bits — unguessable.
- Set the expiry to 1 hour from now.

```
37:   await prisma.passwordResetToken.create({
38:     data: { email, token, expiresAt },
39:   })
```

Insert into the `PasswordResetToken` table. The `token` column has a unique constraint (`@unique` at schema line 38), guaranteeing no two reset flows can share the same token.

```
41:   sendPasswordResetEmail(email, token)
42: 
43:   return response
```

Dispatch the email (console-log for grading) and return the generic success message.

### Email helper — `src/lib/email.ts`

```
1: export function sendPasswordResetEmail(email: string, token: string): void {
2:   const resetUrl = `${process.env.NEXT_PUBLIC_APP_URL || 'http://localhost:3000'}/reset-password?token=${token}`
3:   console.log('========================================')
4:   console.log(`Password reset requested for: ${email}`)
5:   console.log(`Reset URL: ${resetUrl}`)
6:   console.log('========================================')
7: }
```

Constructs the full reset URL from `NEXT_PUBLIC_APP_URL` (or localhost fallback) appending the token as a query parameter. Logs to stdout in a clearly delimited block so a grader can easily find the link. In production this would call an email service (SendGrid, Resend, etc.).

### Phase 2: Confirm — `src/app/api/reset-password/confirm/route.ts`

```
 8: export async function POST(request: NextRequest) {
```

The confirm endpoint accepts `token` (the UUID from the email link) and `password` (the new password).

```
23:   const { token, password } = body
24: 
25:   if (!token || !password) {
26:     return NextResponse.json({ error: 'Token and password are required' }, { status: 400 })
27:   }
```

Basic presence check.

```
29:   const strength = validatePasswordStrength(password)
30:   if (!strength.valid) {
31:     return NextResponse.json({ error: strength.message }, { status: 400 })
32:   }
```

The new password must meet the same strength rules as registration: ≥12 characters, at least 3 of 4 character categories. This server-side check uses the same `validatePasswordStrength` function from `src/lib/password.ts`.

```
34:   const resetToken = await prisma.passwordResetToken.findUnique({ where: { token } })
35:   if (!resetToken || resetToken.used || resetToken.expiresAt < new Date()) {
36:     return NextResponse.json({ error: 'Invalid or expired reset token' }, { status: 400 })
37:   }
```

Three validity checks on the token record:

1. **`!resetToken`** — the token UUID doesn't exist in the database at all (never created, or tampered with).
2. **`resetToken.used`** — the token has already been consumed (prevents replay).
3. **`resetToken.expiresAt < new Date()`** — the token is older than 1 hour.

Any of these three conditions produces the same error: `"Invalid or expired reset token"`. An attacker cannot distinguish "token never existed" from "token was already used" from "token expired".

```
39:   const user = await prisma.user.findUnique({ where: { email: resetToken.email } })
40:   if (!user) {
41:     return NextResponse.json({ error: 'Invalid or expired reset token' }, { status: 400 })
42:   }
```

Looks up the user by the email stored on the reset token. If the user was deleted between requesting the reset and clicking the link, the token becomes unusable. Same generic error to avoid leaking "the email existed at request time but the user is gone".

```
44:   const passwordHash = await hashPassword(password)
```

bcrypt hash with cost factor 12. This is the slowest step (~250 ms), intentional to prevent brute-force of the reset endpoint.

```
46:   await prisma.$transaction([
47:     prisma.user.update({ where: { id: user.id }, data: { passwordHash } }),
48:     prisma.passwordResetToken.update({ where: { id: resetToken.id }, data: { used: true } }),
49:     prisma.session.deleteMany({ where: { userId: user.id } }),
50:   ])
```

**A Prisma `$transaction` guarantees all-or-nothing execution.** Three operations happen atomically:

1. **Update the password hash** on the user record.
2. **Mark the token as `used: true`** so it cannot be replayed.
3. **Delete every session** belonging to this user. This forces a "log out everywhere" effect: any device the user was logged into gets its session cookie invalidated, and the next request from those devices will fail session validation. This is important because if an attacker stole the user's password and created a session, the password reset strips that access.

```
52:   const response = NextResponse.json({ message: 'Password reset successfully. Please log in.' })
53:   response.cookies.set('session', '', { ..., maxAge: 0, path: '/' })
54:   return response
```

Clears the session cookie on the current browser as well (maxAge 0 deletes it), then returns a success message. The user (or grader) sees `"Password reset successfully. Please log in."` and is redirected to the login page by the frontend.

### Full sequence diagram

```
User                    Browser                   API /request              API /confirm            DB
 │                        │                           │                        │                    │
 ├─ Enter email ─────────►                           │                        │                    │
 │                        │                           │                        │                    │
 │                        ├─ POST /api/reset-password/request ───────────────►│                    │
 │                        │   { email: "a@b.com" }   │                        │                    │
 │                        │                           │                        │                    │
 │                        │                           ├─ SELECT user ───────────────────────────────►│
 │                        │                           │◄──── if null, return ────────────────────────│
 │                        │                           │                        │                    │
 │                        │                           ├─ INSERT PasswordResetToken ────────────────►│
 │                        │                           │   { token: uuid, email, expiresAt }          │
 │                        │                           │                        │                    │
 │                        │                           ├─ console.log(resetUrl) │                    │
 │                        │                           │                        │                    │
 │◄──── generic msg ──────┤◄─── 200 { message } ──────┤                        │                    │
 │                        │                           │                        │                    │
 │  (grader copies URL    │                           │                        │                    │
 │   from console, or     │                           │                        │                    │
 │   clicks email link)   │                           │                        │                    │
 │                        │                           │                        │                    │
 ├─ Open reset URL ──────►                           │                        │                    │
 │                        │                           │                        │                    │
 │                        ├─ GET /reset-password?token=xxx (page load)         │                    │
 │                        │                           │                        │                    │
 │  Enter new password ──►                           │                        │                    │
 │                        │                           │                        │                    │
 │                        ├─ POST /api/reset-password/confirm ────────────────►│                    │
 │                        │   { token: uuid, password: "..." } │               │                    │
 │                        │                           │                        │                    │
 │                        │                           │                        ├─ validatePasswordStrength
 │                        │                           │                        │                        │
 │                        │                           │                        ├─ SELECT PasswordResetToken ──►│
 │                        │                           │                        │◄── token row ────────────────│
 │                        │                           │                        │                        │
 │                        │                           │                        ├─ $transaction ──────────────►│
 │                        │                           │                        │  ├─ UPDATE user (password)   │
 │                        │                           │                        │  ├─ UPDATE token (used=true) │
 │                        │                           │                        │  └─ DELETE sessions         │
 │                        │                           │                        │                        │
 │◄──── "Success, log in"─┤◄─── 200 + clear cookie ───┤                        │                        │
 │                        │                           │                        │                    │
 │  Redirect to /login    │                           │                        │                    │
 │  (by frontend)         │                           │                        │                    │
```

### Token lifecycle summary

```
Request received
  │
  ├── Generate uuidv4 token
  ├── Set expiresAt = now + 1 hour
  ├── INSERT into PasswordResetToken (email, token, expiresAt)
  └── Log reset URL to console
       │
       ▼  (time passes, ≤ 1 hour)
       │
Confirm received
  │
  ├── Look up token in DB
  │
  ├── Token not found? ──► "Invalid or expired"
  ├── Token already used? ──► "Invalid or expired"
  ├── Token expired? ──► "Invalid or expired"
  │
  └── Token valid? ──► Update password
                        Mark token as used
                        Delete all sessions
                        Return success
                        Clear session cookie
       │
       ▼  (token is now one-time-use, cannot be replayed)
```

The `used` boolean and the `expiresAt` timestamp together ensure each token is single-use and time-limited. The `email` field on the token (denormalised, no foreign key to User) allows the confirm route to identify which user to update without leaking whether the email exists during the request phase.
