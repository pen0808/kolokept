# Authentication principles — code mapping

---

## 1. Least privilege

**Plain definition:** Every component, function, and query should have only the permissions it absolutely needs to do its job — nothing more. If a component is compromised, the blast radius is minimised.

### Code references

**Scoped DB queries prevent data leakage between users**
- `src/app/api/savings/route.ts:15-17` — `GET` filters entries by `userId: auth.user.id`. Even if an attacker guesses another user's entry ID, the WHERE clause rejects it.
- `src/app/api/savings/route.ts:54-60` — `POST` creates entries with `userId: auth.user.id`. The client never sends a `userId`; the server derives it from the session token, so a user cannot forge entries for another account.
- `src/app/api/savings/[id]/route.ts:21-23` — `DELETE` checks `entry.userId !== auth.user.id` before deleting. Even if a user knows another user's entry ID, the ownership gate blocks it.

**Session token is an opaque reference, not a data container**
- `src/lib/auth.ts:8` — `const token = uuidv4()`. The token is a random 128-bit string, not a JWT carrying user data. An attacker who steals the token learns nothing about the user — it is just a database key.

**Password hash is stored, never the plaintext**
- `prisma/schema.prisma:14` — `passwordHash String`. The schema name itself documents the principle. Plaintext is never written to the DB.
- `src/lib/password.ts:26` — `bcrypt.hash(password, 12)`. The raw password exists in memory only during the register/login request and is discarded after hashing or comparing.

**Register does not create a session**
- `src/app/api/auth/register/route.ts:45-48` — The register handler creates the user and returns immediately. No session is issued. The user must authenticate through `/api/auth/login` to get a session. This prevents a registration CSRF from granting an implicit login.

**Password reset strips all existing sessions**
- `src/app/api/reset-password/confirm/route.ts:49` — `prisma.session.deleteMany({ where: { userId: user.id } })`. A password reset revokes every outstanding session, preventing a compromised old session from surviving the credential change.

---

## 2. Defense in depth

**Plain definition:** Multiple independent security layers are stacked so that if one layer fails, the next layer still blocks the attack. No single vulnerability compromises the system.

### Code references

**Login route — four independent layers before password verification**

```
src/app/api/auth/login/route.ts
  Line 13:  CSRF validation        — blocks cross-origin forged requests
  Line 19:  Rate-limit check        — blocks IP-based brute force
  Line 37:  User existence check    — (same message as wrong password)
  Line 42:  Account lockout check   — blocks compromised-credential replay
  Line 49:  Password verification   — bcrypt compare (cost 12, ~250 ms)
  Line 82:  HTTP-only secure cookie — prevents XSS token theft
```

Each layer operates independently:
- CSRF does not depend on the rate limiter.
- The rate limiter does not know whether the account is locked.
- The lockout check does not verify the password.
- If any single layer is bypassed (e.g., misconfigured CORS), the remaining layers still protect the system.

**Savings POST route — two layers**
- `src/app/api/savings/route.ts:27` — CSRF validation (cross-origin protection).
- `src/app/api/savings/route.ts:31-35` — Session authentication (identity verification).

**Savings DELETE route — three layers**
- `src/app/api/savings/[id]/route.ts:11` — CSRF validation.
- `src/app/api/savings/[id]/route.ts:17` — Session authentication.
- `src/app/api/savings/[id]/route.ts:22` — Ownership check (`entry.userId !== auth.user.id`).

**Password reset confirm — four layers**
- `src/app/api/reset-password/confirm/route.ts:12` — CSRF validation.
- `src/app/api/reset-password/confirm/route.ts:29` — Password strength validation.
- `src/app/api/reset-password/confirm/route.ts:34-36` — Token validity (exists + not used + not expired).
- `src/app/api/reset-password/confirm/route.ts:46-50` — Atomic transaction (password + mark used + delete sessions). Even if a race condition slips through the token check, the `used` flag prevents double-use.

**Cookie hardening — three independent flags**
- `src/lib/auth.ts:44` — `httpOnly: true`. JavaScript cannot read the session cookie, so an XSS vulnerability cannot steal it.
- `src/lib/auth.ts:45` — `secure: process.env.NODE_ENV === 'production'`. The cookie is only sent over HTTPS in production.
- `src/lib/auth.ts:46` — `sameSite: 'lax'`. The browser will not send the cookie on cross-site POST requests, which is the primary CSRF vector for login.

**Token-based CSRF — two checks**
- `src/lib/csrf.ts:4-5` — The server compares the cookie value against the header value. Both must match. The cookie is set as `sameSite: 'strict'` (`src/lib/csrf.ts:14`), preventing the cookie from being sent on cross-origin requests at all.

---

## 3. Fail securely

**Plain definition:** When an operation fails — missing input, malformed data, expired token — the system defaults to denial, not permission. The safe outcome is always the default.

### Code references

**CSRF validation — missing token = denied**
- `src/lib/csrf.ts:3-5`:
  ```
  if (!cookieToken || !headerToken) return false
  return cookieToken === headerToken
  ```
  If either the cookie or the header is missing, the function returns `false` (denied). An empty string, undefined, null — all result in denial. The comparison is strict equality, so type-coercion tricks do not apply.

**Session validation — missing or expired token = denied**
- `src/lib/auth.ts:18-19`:
  ```
  if (!token) return null
  ```
  If the token is undefined (no cookie), the function returns null immediately — no DB query, no error thrown, just denial.
- `src/lib/auth.ts:26-28`:
  ```
  if (!session || session.expiresAt < new Date()) {
    if (session) await prisma.session.delete({ where: { id: session.id } })
    return null
  }
  ```
  Two failure modes produce denial: session does not exist in the DB, or session is past its expiry. The expired session is cleaned up (defensive), but the function still returns null.

**JSON body parsing — malformed JSON = denied**
- `src/app/api/auth/login/route.ts:25-28`:
  ```
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: 'Invalid request body' }, { status: 400 })
  }
  ```
  Every POST route wraps `request.json()` in a try/catch. Malformed JSON (e.g., `{email: broken`) results in a 400 error — the request is never processed further.

**Rate limiter — full window = denied**
- `src/lib/rate-limit.ts:23-25`:
  ```
  if (count >= MAX_ATTEMPTS) {
    return { allowed: false, remaining: 0 }
  }
  ```
  When the count reaches the threshold, the function returns `allowed: false`. The caller (login route) turns this into a 429 response. Notably, the timestamp is NOT pushed to the store when the limit is reached — the function does not record the blocked attempt, so the window does not extend itself maliciously.

**Password strength — weak password = denied**
- `src/lib/password.ts:4-6`:
  ```
  if (password.length < 12) {
    return { valid: false, ... }
  }
  ```
  Returns `valid: false` for any strength failure. The caller checks `.valid` and returns a 400 error before any user is created or updated.

**Account lockout — locked account = denied**
- `src/app/api/auth/login/route.ts:42-47`:
  ```
  if (user.lockedUntil && user.lockedUntil > new Date()) {
    ...
    return NextResponse.json({ ... }, { status: 423 })
  }
  ```
  If `lockedUntil` is set and still in the future, the handler returns HTTP 423 before the password is verified. The bcrypt comparison is never reached, saving CPU time and preventing timing artefacts.

**Token lookup — missing/invalid token = denied**
- `src/app/api/reset-password/confirm/route.ts:34-36`:
  ```
  if (!resetToken || resetToken.used || resetToken.expiresAt < new Date()) {
    return NextResponse.json({ error: 'Invalid or expired reset token' }, { status: 400 })
  }
  ```
  Three failure modes, all producing the same denial. The `||` chain means any single failure is sufficient — no partial processing occurs.

---

## 4. Generic errors

**Plain definition:** Error responses must never reveal whether a specific piece of data (especially an email address) exists in the system. An attacker should not be able to enumerate valid users through error messages or response timing.

### Code references

**Login — single message for all failure modes**
- `src/app/api/auth/login/route.ts:39` — user not found:
  ```
  return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 })
  ```
- `src/app/api/auth/login/route.ts:68` — wrong password:
  ```
  return NextResponse.json({ error: 'Invalid email or password' }, { status: 401 })
  ```
  Both branches return the exact same text and the exact same HTTP status code. The client cannot distinguish "email does not exist" from "email exists but password is wrong."

**Registration — single message for new and existing emails**
- `src/app/api/auth/register/route.ts:40-42` — email already registered:
  ```
  return NextResponse.json({
    message: 'If your email was valid and not already registered, your account has been created.',
  })
  ```
- `src/app/api/auth/register/route.ts:50-52` — registration succeeded:
  ```
  return NextResponse.json({
    message: 'If your email was valid and not already registered, your account has been created.',
  })
  ```
  Both paths use the identical message. The client cannot tell whether the account was created or already existed.

**Password reset request — single message for all cases**
- `src/app/api/reset-password/request/route.ts:25-27` — response built before any lookup:
  ```
  const response = NextResponse.json({
    message: 'If an account with that email exists, a password reset link has been sent.',
  })
  ```
- Line 29: no email provided → returns this same response.
- Line 31-32: email not in DB → still returns this same response.
- Line 41-43: email found, token created → still returns this same response.

Because the response object is created at line 25 before any database query, all three paths return identical JSON. There is no timing side-channel (the DB query on line 31 runs for both existing and non-existing emails, and the response is already constructed before it completes).

**Password reset confirm — single message for three failure modes**
- `src/app/api/reset-password/confirm/route.ts:35-36`:
  ```
  if (!resetToken || resetToken.used || resetToken.expiresAt < new Date()) {
    return NextResponse.json({ error: 'Invalid or expired reset token' }, { status: 400 })
  }
  ```
  Token never created / token already used / token expired → all produce `"Invalid or expired reset token"`. The client cannot distinguish between a typo in the URL and a previously consumed reset.
- Line 40-41: user deleted between request and confirm:
  ```
  return NextResponse.json({ error: 'Invalid or expired reset token' }, { status: 400 })
  ```
  Same message. The client cannot learn that the email existed at request time.

---

## 5. Secure defaults

**Plain definition:** Security-sensitive settings default to the safe option. Weakening security requires an explicit, deliberate change. This minimises accidental misconfiguration.

### Code references

**Session cookie flags — locked down by default**
- `src/lib/auth.ts:43-48`:
  ```
  httpOnly: true,                       // JS cannot read it
  secure: process.env.NODE_ENV === 'production',  // HTTPS only in prod
  sameSite: 'lax' as const,            // cross-site POST blocked
  maxAge,                               // 7 days (explicit, finite)
  path: '/',
  ```
  Every flag is set explicitly. `httpOnly` defaults to `true` (the unsafe `false` must be opted into). `sameSite` defaults to `lax` (the unsafe `none` must be opted into). `secure` is conditional on production, which is correct — local development runs on HTTP.

**CSRF cookie flags — even stricter defaults**
- `src/app/api/csrf/route.ts:7-12`:
  ```
  httpOnly: false,      // intentionally non-httpOnly so JS can read it
  secure: true,         // always HTTPS (in prod)
  sameSite: 'strict',   // never sent cross-site
  ```
  The CSRF cookie uses `sameSite: 'strict'` (stricter than the session cookie's `'lax'`). `httpOnly: false` is the only deviation from the maximally safe default, and it is deliberate — JavaScript needs to read this cookie to implement the double-submit pattern.

**Password hashing — high cost by default**
- `src/lib/password.ts:26` — `bcrypt.hash(password, 12)`. Cost factor 12 (~250 ms per hash) is the default for this app. There is no lower-cost option exposed. A developer would have to change this line explicitly to weaken it.

**Session expiry — finite by default**
- `src/lib/auth.ts:5`:
  ```
  export const SESSION_MAX_AGE_SECONDS = 7 * 24 * 60 * 60
  ```
  Sessions do not live forever. The constant is 7 days, set at the module level and used by both the DB record (`expiresAt`) and the cookie (`maxAge`). There is no "remember forever" code path.

**Account lockout — counter starts at 0 by default**
- `prisma/schema.prisma:16`:
  ```
  failedLoginAttempts Int @default(0)
  ```
  Every new user starts with a clean slate. The lock is purely reactive — it only engages after 10 failures within the sliding window.

**Reset token — single-use by default**
- `prisma/schema.prisma:40`:
  ```
  used Boolean @default(false)
  ```
  Every reset token starts as unused. The confirm route sets it to `true` after one successful use. There is no code path that resets `used` back to `false`.

**Goal tracking — zero by default**
- `prisma/schema.prisma:15`:
  ```
  savingsGoal Float @default(0)
  ```
  A goal of 0 means the progress bar is hidden (dashboard checks `goal > 0` before rendering). The system does not assume a default savings target.

---

## 6. Separation of concerns — auth vs. business logic

**Plain definition:** Authentication and authorisation logic is isolated in dedicated library modules. Business logic (creating savings entries, computing totals) never implements auth decisions directly. This makes auth code independently testable, auditable, and replaceable without touching business code.

### Code references

**Auth library — pure session management**
- `src/lib/auth.ts` — Contains:
  - `createSession(userId)` — creates a DB session record and returns a token.
  - `getAuthenticatedUser(token)` — looks up a session, returns user or null.
  - `deleteSession(token)` / `deleteAllUserSessions(userId)` — session revocation.
  - `sessionCookieOptions()` — returns cookie configuration.

  These functions know nothing about savings, goals, entries, or password reset. They operate exclusively on the `Session` and `User` models. They are the sole interface for session concerns.

**Password library — pure credential management**
- `src/lib/password.ts` — Contains:
  - `validatePasswordStrength(password)` — string analysis, returns valid/invalid.
  - `hashPassword(password)` — bcrypt hash.
  - `verifyPassword(password, hash)` — bcrypt compare.

  These functions know nothing about users, sessions, or HTTP. They accept and return plain data. They could be used in any Node.js project.

**CSRF library — pure token comparison**
- `src/lib/csrf.ts` — Contains:
  - `validateCsrf(cookieToken, headerToken)` — compares two values.
  - `csrfCookieOptions(token)` — returns cookie config.

  Stateless pure function + config factory. No DB access, no HTTP knowledge.

**Rate-limit library — pure request counting**
- `src/lib/rate-limit.ts` — Contains:
  - `checkRateLimit(ip)` — timestamp-array management, returns allowed/remaining.

  In-memory only. Knows nothing about auth, users, or the HTTP layer. The caller decides what to do with the `{ allowed, remaining }` result.

**Business logic routes — consume auth, do not implement it**
- `src/app/api/savings/route.ts`:
  - Line 10: `getAuthenticatedUser(sessionToken)` — one call to the auth library.
  - Lines 15-18: pure business logic (query entries by userId, order by date).
  - The route never touches `Session` or `User` models directly beyond the auth call.
- `src/app/api/savings/[id]/route.ts`:
  - Line 16: `getAuthenticatedUser(sessionToken)`.
  - Lines 21-24: business logic (find entry, check ownership).
  - Ownership check uses `auth.user.id` from the auth library, not a manual session query.

**Auth routes — orchestrate lib functions, contain minimal logic**
- `src/app/api/auth/login/route.ts` — Composes:
  1. `validateCsrf` (from `csrf.ts`)
  2. `checkRateLimit` (from `rate-limit.ts`)
  3. `verifyPassword` (from `password.ts`)
  4. `createSession` (from `auth.ts`)
  5. `sessionCookieOptions` (from `auth.ts`)

  The route handler is an orchestrator. Individual auth decisions are delegated to the lib modules. This makes it easy to swap implementations — e.g., replace in-memory rate limiting with Redis without touching the login route's logic.

**Dependency graph**

```
┌─────────────────────┐
│   Business routes   │
│  /api/savings/*     │
│  /api/auth/*        │
└──────┬──────────────┘
       │ depends on
       ▼
┌──────────────────────────────────────────────┐
│              Auth library layer              │
│  auth.ts  password.ts  csrf.ts  rate-limit.ts │
│  email.ts                                    │
└──────┬───────────────────────────────────────┘
       │ depends on
       ▼
┌──────────────────────┐
│   Prisma client      │
│   (data access)      │
└──────────────────────┘
```

Auth routes depend on the auth library; business routes depend on the auth library; the auth library depends on Prisma. There is no circular dependency and no business logic inside the auth library.
