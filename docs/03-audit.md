# Security audit

---

## 1. Enumeration attacks through different response times

### Login route — `src/app/api/auth/login/route.ts`

**Finding: non-existing email vs. wrong password on same email produce different response times (critical)**

```
37:   const user = await prisma.user.findUnique({ where: { email } })
38:   if (!user) {
39:     return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 })
40:   }
  ...
49:   const valid = await verifyPassword(password, user.passwordHash)
```

When the email does not exist, the handler returns at line 39 — a fast path. When the email exists but the password is wrong, it reaches line 49 where `verifyPassword` runs bcrypt compare at cost factor 12 (~250 ms). An attacker who controls a stopwatch can distinguish these two paths.

The 5-attempt-per-15-minute-per-IP rate limiter at line 19 makes bulk enumeration slow but does not prevent it. An attacker could:
- Rotate through 5 different IP addresses per 15 minutes to get 20 guesses per hour per email.
- Simply wait — 5 emails tested every 15 minutes means ~480 emails can be probed in 24 hours from a single IP.

**Finding: locked vs. non-existing produce different HTTP status codes (critical)**

```
38:   if (!user) {
39:     return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 })
40:   }
  ...
42:   if (user.lockedUntil && user.lockedUntil > new Date()) {
43:     ...
44-46: return NextResponse.json({ ... }, { status: 423 })
47:   }
```

A non-existing email gets HTTP 401. An existing but locked email gets HTTP 423. An attacker does not need a stopwatch — the status code alone reveals that the email exists. This bypasses the generic error text by using two different HTTP response codes for the same conceptual failure.

### Register route — `src/app/api/auth/register/route.ts`

**Finding: existing vs. new email produce different response times (high)**

```
38:   const existing = await prisma.user.findUnique({ where: { email } })
39:   if (existing) {
40-42: return NextResponse.json({ message: '...' })
43:   }
44: 
45:   const passwordHash = await hashPassword(password)
```

Both branches return the same JSON message body, but:
- Existing email: returns immediately after the DB lookup (fast, ~5 ms).
- New email: runs `hashPassword` at cost factor 12 (slow, ~250 ms).

There is no rate limiting on the register endpoint. An attacker can send thousands of requests and time them. This is a reliable email enumeration oracle.

### Reset password request — `src/app/api/reset-password/request/route.ts`

**Finding: existing vs. non-existing email produce different response times (medium)**

```
29:   if (!email) return response
31:   const user = await prisma.user.findUnique({ where: { email } })
32:   if (!user) return response
34:   const token = uuidv4()
35:   const expiresAt = new Date(Date.now() + 60 * 60 * 1000)
37:   await prisma.passwordResetToken.create({ data: { email, token, expiresAt } })
41:   sendPasswordResetEmail(email, token)
43:   return response
```

All three branches return the same JSON at line 25-27, constructed before any work begins. However:
- No email provided: returns at line 29 (very fast, before DB query).
- Email not in DB: returns at line 32 after one DB query (fast).
- Email in DB: generates a UUID, inserts a row into SQLite, and calls `sendPasswordResetEmail` (slower, involves DB write + I/O).

The difference between "not in DB" (line 32) and "in DB" (line 37-41) is measurable — a DB write and UUID generation take noticeably longer than a DB read. An attacker can distinguish them.

**Recommended mitigations for all three routes:**
- Add a constant artificial delay to the non-existing email paths (e.g., `await new Promise(r => setTimeout(r, 300))` before returning).
- Use the same HTTP status code for locked and non-existing accounts (return 401 for both).
- Add rate limiting to the register and forgot-password endpoints.
- Consider a constant-time user lookup pattern: always run bcrypt regardless of whether the user exists.

---

## 2. CSRF gaps on the password reset endpoint

**Finding: all mutating routes have CSRF validation — no code-level gap (pass)**

Every POST, PUT, and DELETE route calls `validateCsrf` before processing:

| Route | Method | CSRF check | Location |
|---|---|---|---|
| `/api/auth/login` | POST | Yes | line 13 |
| `/api/auth/register` | POST | Yes | line 11 |
| `/api/auth/logout` | POST | Yes | line 10 |
| `/api/auth/logout-everywhere` | POST | Yes | line 9 |
| `/api/auth/me` | PUT | Yes | line 29 |
| `/api/reset-password/request` | POST | Yes | line 12 |
| `/api/reset-password/confirm` | POST | Yes | line 12 |
| `/api/savings` | POST | Yes | line 27 |
| `/api/savings/[id]` | DELETE | Yes | line 11 |

**Finding: CSRF cookie has no expiry (low)**

```
src/app/api/csrf/route.ts:7-12
    response.cookies.set('csrf-token', token, {
      httpOnly: false,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      path: '/',
    })
```

No `maxAge` is set, so the CSRF cookie is a session cookie. It lives until the browser tab closes. If a user opens the app, gets a CSRF token, and then leaves the tab open for days without closing it, the same CSRF token is reused indefinitely. This is acceptable for the double-submit pattern (the token never needs to change), but OWASP recommends rotating CSRF tokens periodically — e.g., after a login or password change. Currently no such rotation exists.

**Finding: unused dead code in `csrf.ts` (low)**

```
src/lib/csrf.ts:8-16
    export function csrfCookieOptions(token: string) { ... }
```

This function is defined but never imported or called anywhere. The actual CSRF cookie is set inline in `csrf/route.ts`. Dead code should be removed to avoid confusion during maintenance.

**Finding: no CSRF on GET endpoints — correct by design (info)**

No GET endpoint has CSRF validation. This is correct — GET requests are idempotent and should never produce side effects. All four GET routes (`/api/auth/me`, `/api/savings`, `/api/csrf`) are read-only.

---

## 3. Token entropy and expiry

**Session tokens — adequate**

```
src/lib/auth.ts:8      const token = uuidv4()               // 128 random bits
src/lib/auth.ts:5      SESSION_MAX_AGE_SECONDS = 7 * 24 * 60 * 60  // 604800 seconds
src/lib/auth.ts:9      expiresAt = now + 7 days
```

- UUIDv4 generates 122-128 bits of randomness — unguessable within the 7-day window.
- Both the DB record (`expiresAt`) and the cookie (`maxAge`) are set to 7 days. Consistent.
- `prisma/schema.prisma:28` — `token String @unique` — the unique constraint prevents two sessions from sharing the same token (collision probability is negligible with UUIDv4, but the constraint is a safety net).

**CSRF tokens — adequate but no server-side expiry**

```
src/app/api/csrf/route.ts:4     const token = crypto.randomUUID()   // 122 random bits
```

- `crypto.randomUUID()` generates a cryptographically secure random UUID.
- No `maxAge` on the cookie — it expires when the browser closes.
- No server-side token store, so there is no way to revoke a CSRF token early.
- **No rotation:** the token is set once and reused for every mutating request until the tab closes. If an attacker obtains a CSRF token (via XSS or other means), they can use it for the entire session. Mitigation: rotate the CSRF token after sensitive operations (password change, logout-everywhere).

**Password reset tokens — adequate**

```
src/app/api/reset-password/request/route.ts:34     const token = uuidv4()       // 128 random bits
src/app/api/reset-password/request/route.ts:35     expiresAt = now + 1 hour
```

- UUIDv4, unguessable within 1 hour.
- Expiry is checked in `confirm/route.ts:35` — `resetToken.expiresAt < new Date()`.
- Single-use via `used` boolean (`prisma/schema.prisma:40`, checked at line 35, set to true at line 48).

**Finding: reset token expiry uses server clock only (low)**

The expiry is computed from `Date.now()` at request time and compared to `new Date()` at confirm time. If the server clock jumps backward (NTP sync, daylight saving, etc.), the window could lengthen. Mitigation: store a fixed duration alongside the absolute timestamp and check elapsed time instead.

---

## 4. Race conditions on the rate limiter

**Source:** `src/lib/rate-limit.ts`

**Finding: read-modify-write is not atomic (medium)**

```
18:   store[ip] = store[ip].filter(t => t > windowStart)
19: 
20:   const count = store[ip].length
21:   const remaining = Math.max(0, MAX_ATTEMPTS - count)
22: 
23:   if (count >= MAX_ATTEMPTS) {
24:     return { allowed: false, remaining: 0 }
25:   }
26: 
27:   store[ip].push(now)
28:   return { allowed: true, remaining }
```

Between the `filter` at line 18 and the `push` at line 27, there is a window where a second concurrent request from the same IP can enter `checkRateLimit`, see the same (pre-push) array, find `count < 5`, and also pass the check. Both requests then push, allowing up to `MAX_ATTEMPTS + N` requests where N is the number of concurrent arrivals.

In Node.js, JavaScript is single-threaded, so true parallel execution within one process is impossible. However, `async` functions yield control at `await` points. `checkRateLimit` is synchronous (no `await`), so within a single Node.js process, the race window exists only if something interrupts the synchronous flow — which nothing does here.

**The real issue is multi-process/serverless:**

```
src/lib/rate-limit.ts:5     const store: RateLimitStore = {}
```

The store is a module-level object in the Node.js process memory. When the app is deployed to:
- **Multiple Node.js instances** (clustered mode) — each worker has its own store, so the effective limit is `MAX_ATTEMPTS × worker_count` per IP.
- **Serverless (Vercel, Netlify)** — each invocation gets a fresh store, so rate limiting is completely disabled. An attacker just needs to send requests fast enough to hit different instances.

**Finding: no store cleanup (low)**

IP entries accumulate in the store indefinitely. Each failed request adds a timestamp. While old timestamps are filtered out on every call (line 18), the array node for each IP is never deleted from the `store` object. If the app sees 10,000 distinct IPs, the store holds 10,000 keys each with a small array — a minor but real memory leak.

**Recommended mitigations:**
- Move rate limiting to a shared store (SQLite or Redis) via Prisma.
- Add a periodic cleanup that removes IPs with empty arrays.
- Or, accept the in-memory limitation for a single-process dev/grade environment and document that production requires Redis.

---

## 5. What happens when the email service fails

**Source:** `src/app/api/reset-password/request/route.ts` and `src/lib/email.ts`

**Finding: email send is not awaited and has no error handling (high if integrated with real email)**

```
// src/app/api/reset-password/request/route.ts
37:   await prisma.passwordResetToken.create({ data: { email, token, expiresAt } })
41:   sendPasswordResetEmail(email, token)
43:   return response
```

Current state: `sendPasswordResetEmail` is synchronous (just `console.log`), so it always "succeeds". If this were replaced with an async email API call:

1. **Line 41 is not awaited.** The `POST` handler proceeds to line 43 and returns success before the email is sent. If the email fails, the handler has already told the client "email sent."

2. **No try/catch.** If `sendPasswordResetEmail` throws, it becomes an unhandled promise rejection. Node.js will log a warning, but the response was already sent. The user sees success, yet no email arrives.

3. **Token is created before the email is sent (line 37).** If the email fails, the token exists in the database, is valid for 1 hour, and can never be delivered. The user has no way to know the token exists, so it is orphaned.

4. **No retry mechanism.** A transient email failure (SMTP timeout, rate-limited by email provider) causes permanent loss of that reset attempt. The user must request a new reset.

**Finding: no rate limiting on reset request (medium)**

```
// src/app/api/reset-password/request/route.ts — no rate limiter called
```

An attacker can call this endpoint repeatedly. With a real email service:
- Each call triggers an email send (potentially costing money).
- Each call creates a DB record, growing the `PasswordResetToken` table.
- An attacker could spam this endpoint to fill the user's email inbox with reset links.

**Recommended mitigations:**
- Await the email send: `await sendPasswordResetEmail(email, token)`.
- Wrap in try/catch: if email fails, delete the orphaned token and return a generic error.
- Add rate limiting to the reset-request endpoint (same 5-per-15-minute pattern as login).

---

## 6. Error messages that leak information

### Every route's error response reviewed

| Route | Line(s) | Message | Leaks? |
|---|---|---|---|
| `login` POST | 14 | `"Invalid CSRF token"` | No |
| | 21 | `"Too many login attempts. Please try again later."` | No |
| | 28 | `"Invalid request body"` | No |
| | 34 | `"Email and password are required"` | No |
| | 39 | `"Invalid email or password"` | No |
| | **45** | **`"Account is temporarily locked. Try again in X minute(s)."`** | **Yes — reveals email exists + exact lockout duration** |
| | **46** | **HTTP 423 (vs 401 for non-existing)** | **Yes — different status code reveals account exists** |
| | 68 | `"Invalid email or password"` | No (same as line 39) |
| `register` POST | 12 | `"Invalid CSRF token"` | No |
| | 19 | `"Invalid request body"` | No |
| | 25 | `"Name, email, and password are required"` | No |
| | 30 | `"Invalid email format"` | No |
| | 35 | (strength message) | No |
| | 41/51 | `"If your email was valid and not already registered..."` | No (same for both paths) |
| | **timing** | **bcrypt on new, no bcrypt on existing** | **Yes — timing side-channel (see §1)** |
| `logout` POST | 11 | `"Invalid CSRF token"` | No |
| `logout-everywhere` POST | 11 | `"Invalid CSRF token"` | No |
| | 17 | `"Not authenticated"` | No |
| `me` GET | 12 | `"Not authenticated"` | No |
| `me` PUT | 30 | `"Invalid CSRF token"` | No |
| | 36 | `"Not authenticated"` | No |
| | 43 | `"Invalid request body"` | No |
| | 48 | `"Invalid savings goal"` | No |
| `csrf` GET | — | (no error paths) | N/A |
| `reset-password/request` POST | 13 | `"Invalid CSRF token"` | No |
| | 20 | `"Invalid request body"` | No |
| | 26 | `"If an account with that email exists..."` | No |
| | **timing** | **DB write vs no write (line 37 vs 32)** | **Yes — timing side-channel (see §1)** |
| `reset-password/confirm` POST | 12 | `"Invalid CSRF token"` | No |
| | 20 | `"Invalid request body"` | No |
| | 26 | `"Token and password are required"` | No |
| | 31 | (strength message) | No |
| | 36/41 | `"Invalid or expired reset token"` | No |
| `savings` POST | 28 | `"Invalid CSRF token"` | No |
| | 34 | `"Not authenticated"` | No |
| | 41 | `"Invalid request body"` | No |
| | 47 | `"Amount, note, and date are required"` | No |
| | 51 | `"Amount must be a positive number"` | No |
| `savings/[id]` DELETE | 12 | `"Invalid CSRF token"` | No |
| | 18 | `"Not authenticated"` | No |
| | 23 | `"Entry not found"` | No (same for missing and not-owned) |

### Two leaks found

**Leak A — Login: 423 vs 401 (`login/route.ts:42-46`):**
The handler returns HTTP 423 with a detailed message when the account is locked. A non-existing email gets HTTP 401. An attacker can trivially enumerate existing email addresses by observing the response status code. The error message also reveals the exact number of minutes remaining in the lockout.

**Leak B — Login/Register/Reset timing (see §1 for all three):**
Response timing differences across all three auth-adjacent endpoints allow an attacker with a stopwatch to distinguish existing from non-existing emails.

### False positive notes

- `"Entry not found"` at `savings/[id]/route.ts:23` — This is returned both when the entry does not exist AND when it exists but belongs to another user. Safe.
- `"Invalid or expired reset token"` at `reset-password/confirm/route.ts:36` — Three failure modes, one message. Safe.
- Register's generic message at lines 41/51 — Same string for both "already exists" and "just created." Safe on text, but bypassed by timing (see §1).

---

## Additional findings

### F1. Dead import in `savings/[id]/route.ts`

```
src/app/api/savings/[id]/route.ts:3
    import { getAuthenticatedUser, deleteSession } from '@/lib/auth'
```

`deleteSession` is imported but never used in this file. Submitted a patch in the next session.

### F2. `updateData: any` bypasses TypeScript safety

```
src/app/api/auth/login/route.ts:57
    const updateData: any = {
```

The `any` type assertion defeats TypeScript's ability to catch misspelled field names. If a future refactor renames `lockedUntil` to `lockedUntilDate`, this line will not produce a compile error — it will silently write a non-existent field to the Prisma query.

### F3. No audit logging

Authentication-relevant events (successful login, failed login, password reset, logout everywhere, account lockout) are never logged. Incident responders cannot reconstruct the timeline of a compromised account.

### F4. No password change endpoint

There is no `POST /api/auth/change-password` route. Users cannot change their password without going through the reset flow, which requires email access. A settings page with a password change form (old password + new password + CSRF) would complete the auth surface.

### F5. CSRF token and session cookie share `path: '/'`

Both the CSRF token cookie and the session cookie are scoped to `path: '/'` (`csrf/route.ts:11`, `auth.ts:48`). If any sub-path on the same origin has an XSS vulnerability, both cookies are exposed. Mitigation: scope the CSRF cookie to only the API prefix (`path: '/api'`).

### F6. No password expiry

Passwords never expire. A credential leaked through a third-party breach remains valid indefinitely (until manually changed via the reset flow).

---

## Severity summary

| # | Finding | Severity | Location |
|---|---|---|---|
| 1 | Locked vs non-existing returns different HTTP status codes (423 vs 401) | **Critical** | `login/route.ts:38-46` |
| 2 | Login response timing leaks email existence (bcrypt vs no-bcrypt) | **High** | `login/route.ts:37-39 vs 49` |
| 3 | Register response timing leaks email existence (bcrypt vs no-bcrypt, no rate limit) | **High** | `register/route.ts:38-45` |
| 4 | Reset-request response timing leaks email existence (DB write vs no write) | **Medium** | `request/route.ts:31-41` |
| 5 | Rate limiter is per-process, useless in serverless/multi-worker | **Medium** | `rate-limit.ts:5` |
| 6 | Email send is not awaited, no error handling, token created pre-send | **Medium** | `request/route.ts:37-41` |
| 7 | No rate limiting on register or reset-request endpoints | **Medium** | `register/route.ts`, `request/route.ts` |
| 8 | CSRF token has no expiry or rotation | **Low** | `csrf/route.ts:7-12` |
| 9 | Unused `deleteSession` import | **Low** | `[id]/route.ts:3` |
| 10 | Unused `csrfCookieOptions` dead code | **Low** | `csrf.ts:8-16` |
| 11 | `updateData: any` type bypass | **Low** | `login/route.ts:57` |
| 12 | No audit logging for auth events | **Low** | entire app |
| 13 | No password change endpoint | **Low** | missing route |
