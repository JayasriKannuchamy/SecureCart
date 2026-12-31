#!/bin/sh
set -eu
if [ "$#" -ne 1 ]; then echo 'Usage: promote.sh CUSTOMER_HANDLE' >&2; exit 2; fi
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set=handle="$1" <<'SQL'
BEGIN;
UPDATE accounts SET role='staff' WHERE handle=lower(:'handle') AND enrolled RETURNING handle,role;
DELETE FROM sessions WHERE account_id IN (SELECT id FROM accounts WHERE handle=lower(:'handle') AND role='staff' AND enrolled);
COMMIT;
SQL
