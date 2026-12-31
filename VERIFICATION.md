# SecureCart verification

Build checked on 29 December 2026. These results cover the supplied local portfolio prototype.

| Check | Environment and observed result |
| --- | --- |
| API and security regression | 28 Pytest cases passed against a real PostgreSQL 16.2 database and the restricted application role. The API ran on Python 3.12. The simulated clock in the tests controls timeouts and TOTP steps. |
| Concurrent changes | Two active sessions checking out one cart produced one order. Two challenges submitting the same valid MFA code produced one successful authentication. |
| Customer browser flow | Headless Chromium opened the loopback HTTP storefront, enrolled a new customer, verified MFA, added a notebook, placed an order and displayed its receipt after a page refresh. |
| Staff browser flow | A separate browser context enrolled a second account. The owner promotion script revoked its session. Fresh password and MFA authentication opened the fulfilment queue. Shipping was visible after refreshing the buyer's screen. The customer then signed out. The staff flow also ran at a 390-pixel viewport with no horizontal overflow. |
| Browser diagnostics | Both browser flows completed with zero uncaught page errors. |
| Packaging checks | Verified the Compose configuration against the Compose Specification JSON schema and checked referenced mounts, host port binding, shell syntax, JavaScript syntax and the ZIP contents. |

The PostgreSQL tests and browser checks ran natively on Linux. Docker Engine and a Windows 11 desktop were unavailable in the build environment. A clean Docker image build and the Windows double-click launcher remain to be verified on the target laptop. The tests use synthetic users, products and orders. This is not an independent security audit.
