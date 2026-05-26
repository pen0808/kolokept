# Tinker: Brute-force your own login

## Prediction (before running)

Read the code in `src/lib/rate-limit.ts` and `src/app/api/auth/login/route.ts`.

| Attempt | Predicted status | Predicted response | Reasoning |
|---|---|---|---|
| 5 | `401` | `"Invalid email or password"` | Rate limiter allows it (4 prior timestamps, count < 5), request reaches bcrypt verify and fails |
| 6 | `429` | `"Too many login attempts. Please try again later."` | Rate limiter now sees 5 timestamps in the sliding window → count >= 5 → blocks without recording |
| 11 | `429` | `"Too many login attempts. Please try again later."` | Still blocked by rate limiter; the account‑level lockout (threshold = 10) is never reached because the IP‑level rate limiter (threshold = 5) gates first |

**Key prediction:** The account lockout mechanism (10 failed attempts within 1 hour, DB-backed, documented in `01-explanation.md`) can never trigger from a single IP because the in-memory rate limiter blocks at attempt 6.

---

## Experiment

Used `_brute-force.js`:
1. GET `/api/csrf` to obtain a CSRF token cookie.
2. POST `/api/auth/register` to create a test account.
3. POST `/api/auth/login` 15 times with wrong passwords in quick succession, reusing the same CSRF token.

Raw output:
```
[Attempt 1]  401 | Invalid email or password              | 2573ms
[Attempt 2]  401 | Invalid email or password              | 1290ms
[Attempt 3]  401 | Invalid email or password              | 1028ms
[Attempt 4]  401 | Invalid email or password              | 1015ms
[Attempt 5]  401 | Invalid email or password              | 1090ms
[Attempt 6]  429 | Too many login attempts. ...           | 29ms
[Attempt 7]  429 | Too many login attempts. ...           | 26ms
[Attempt 8]  429 | Too many login attempts. ...           | 23ms
[Attempt 9]  429 | Too many login attempts. ...           | 20ms
[Attempt 10] 429 | Too many login attempts. ...           | 26ms
[Attempt 11] 429 | Too many login attempts. ...           | 19ms
[Attempt 12] 429 | Too many login attempts. ...           | 22ms
[Attempt 13] 429 | Too many login attempts. ...           | 22ms
[Attempt 14] 429 | Too many login attempts. ...           | 17ms
[Attempt 15] 429 | Too many login attempts. ...           | 20ms
```

Post-experiment DB state:
```
failedLoginAttempts: 5
lockedUntil:         null
```

---

## Gap between prediction and reality

**Zero gap on the three predicted points** — Attempts 5, 6, and 11 behaved exactly as predicted.

| Attempt | Prediction | Actual | Match? |
|---|---|---|---|
| 5 | 401 | 401 | ✓ |
| 6 | 429 | 429 | ✓ |
| 11 | 429 | 429 | ✓ |

### The real gap: design vs. reality

The interesting gap is between the **designed security architecture** and what actually executes:

1. **Dead lockout code** — The account lockout (10 failures within 1 hour → 1-hour ban) can never be reached by a single IP. The IP rate limiter (5/15 min) blocks at attempt 6. The `lockedUntil` field stayed `null`. The lockout exists as defense-in-depth in case an attacker rotates IPs, but from one IP it is effectively dead code.

2. **CSRF tokens are reusable** — A single CSRF token obtained at the start sufficed for all 15 login attempts. There is no one-time-use or invalidation mechanism on CSRF tokens after consumption.

3. **Timing side-channel on rate-limit state** — Blocked attempts returned in ~20 ms (no bcrypt), while allowed attempts took ~1000–2500 ms (bcrypt cost factor 12). An attacker can distinguish "rate-limited" from "not rate-limited" by response timing alone.

### What the gap means

A determined attacker who rotates IPs (via a botnet, proxies, or IPv6 rotation) could:
- Bypass the IP rate limiter (one attempt per IP)
- Reach the 10-failure account lockout threshold
- Still not get blocked persistently (lockout lasts only 1 hour)

The two-layer defense works correctly for a casual single-IP attacker, but the outer layer (rate limiter) completely eclipses the inner layer (account lockout), making the lockout invisible in the common case.
