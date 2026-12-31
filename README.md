# SecureCart

A local stationery shop built with Python 3.12, FastAPI and PostgreSQL 16. A customer uses a password and authenticator app to place a practice order. Staff can view the fulfilment queue and mark an order shipped. The shop uses fictional inventory and never collects payment or delivery details.

[Open the guided checkout walkthrough](https://jayasrikannuchamy.github.io/SecureCart/) · [Download the verified full project](SecureCart.zip) · [Read the test record](VERIFICATION.md)

The GitHub Pages walkthrough illustrates the local test results. To try passwords, MFA and persistent orders, run the full application below.

## Start on Windows 11

1. Install Python 3.12 and start Docker Desktop with Linux containers. Have a time-based authenticator app available. The first image build needs internet.
2. Extract the whole ZIP. Open the SecureCart folder and double-click **START_SECURECART.cmd**. It creates local credentials once, waits for the services and opens **http://localhost:8180** in your browser.
3. Choose **Register**. Create a handle and a password of at least 15 characters. In your authenticator choose manual setup, time-based, 6 digits, 30 seconds, and enter the displayed setup key. Enter the current code in SecureCart.
4. Choose **Add** beside a product and **Place practice order**. Open **View** on the receipt. Refresh to check that the order and signed-in session persist.

Use the exact localhost URL in a current Chrome or Edge browser. The loopback setup uses HTTP and retains the Secure cookie flag. The configured origin must match the address in the browser. Outside loopback the application requires an HTTPS origin.

Equivalent terminal commands from this folder:

```bat
py -3.12 bootstrap.py
docker compose up --build -d --wait
```

Stop with `docker compose stop` and restart with `docker compose start`. The database volume persists across those commands. Preserve your generated .env file alongside the volume. It holds database credentials and the key used to decrypt enrolled authenticator seeds. Do not commit or share it.

## Demonstrate the role boundary

Register a second account named `packing_desk` in another browser profile and finish MFA. In the extracted project directory, promote that specific account using the database owner's local command:

```bat
docker compose exec db sh /opt/securecart/promote.sh packing_desk
```

The command uses bound psql values, updates an enrolled handle and revokes its existing sessions. Check that one account was updated. Refresh the second browser, sign in again and use a fresh code. Staff can see the order and choose **Mark shipped**. Refresh the original customer window to see the new status. The automated ownership test checks that a second ordinary customer cannot list or open that order.

## Run the regression suite

From the project directory:

```bat
py -3.12 bootstrap.py
docker compose --profile test run --build --rm tests
```

The test profile provisions a separate PostgreSQL service, owner and runtime credentials, and an ephemeral database named `securecart_test`. Each test clears that test database. The fixtures reject other database names before truncation. Keep test database credentials separate from the shop.

## Security design

| Boundary | Implementation | A check to inspect |
| --- | --- | --- |
| Password and MFA | Argon2id password hashes. A password opens a five-minute verification session. A valid TOTP completes sign-in. Seeds are encrypted with Fernet and accepted time steps are consumed atomically. | `test_concurrent_mfa_accepts_only_one_challenge` |
| Session | A fresh random token replaces the challenge token. The database stores its SHA-256 digest. The host-only cookie is Secure, HttpOnly and SameSite=Strict. Server enforces 20 minutes idle and eight hours absolute. Logout revokes the database entry. | `test_cookie_rotation_and_logout` |
| Browser request | Mutating API requests require the exact configured Origin, a custom header and JSON. Cross-origin resource sharing is disabled. Request bodies are capped at 8 KiB. | `test_origin_and_custom_header` |
| Access rules | Registration creates customers. Customers can manage their own cart and orders. Staff can read the fulfilment queue and ship orders. The runtime database role cannot grant staff or edit prices. | `test_ownership_and_staff_boundary`, `test_account_cannot_grant_itself_role_or_edit_prices` |
| Queries and checkout | Psycopg binds user values separately from SQL. Unit prices come from the server catalog. A single transaction snapshots line items and empties the cart. A per-customer database lock serializes checkout across sessions. Amounts are integer paise. | `test_checkout_pricing_and_receipt`, `test_double_checkout_different_sessions_one_order` |
| API rate limits | Atomic PostgreSQL counters are shared across processes. All API routes share a 180/minute peer limit. Registration adds 8/10 minutes per peer. Password checks add 30/5 minutes per peer and 8/5 minutes per handle. MFA adds 5/5 minutes per account. The app returns 429 with Retry-After. | `test_login_limit_across_clients`, `test_mfa_counter_survives_new_password_challenge` |
| Privacy-aware logs | The application emits event names and keyed pseudonymous account references. Login denials omit the account reference. Uvicorn access logging and proxy-header trust are disabled in the supplied launcher. Passwords, handles, cookies, setup keys and order contents are excluded from these audit events. | `test_log_privacy` |

Inspect application events with `docker compose logs app`. Pseudonyms allow correlation within this deployment. Operators with the database and keys remain trusted.

## Scope and trade-offs

- The shop supports local registration, catalog, cart, practice checkout, receipts and staff fulfilment. There is no payment provider, stock allocation or shipping integration.
- MFA is required for both roles. There is no email verification, password reset or lost-authenticator recovery flow. Incomplete enrolment resumes after a correct password. Keep the enrolled authenticator for meaningful demo accounts.
- A previously accepted code cannot be reused in the same time step. Wait for the next code if you sign back in immediately. Keep the computer and authenticator clocks in sync.
- Fixed-window limits trade simplicity for boundary bursts. The direct network peer is the source for IP limits. A reverse proxy or Docker network can cause several users to share one bucket.
- Designed for a single local workstation. Public deployment would need a separate review of TLS termination, proxy trust, recovery, secret rotation, backups and operational monitoring. The project has not undergone an independent security audit.

## Source map

- `securecart/app.py` — API, authentication flow, access checks and checkout.
- `securecart/security.py`, `store.py`, `payloads.py` — credentials, sessions, transactions, throttling and request size.
- `securecart/static/` — the offline storefront, written in HTML, CSS and JavaScript.
- `db/` — schema, role grants, bootstrap and staff promotion.
- `tests/` — authentication, privacy, authorization, session and commerce regression tests.
- `VERIFICATION.md` — what was exercised for this build and which environments remain unverified.

Implementation references: [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [OWASP CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html), [Psycopg parameter binding](https://www.psycopg.org/psycopg3/docs/basic/params.html).
