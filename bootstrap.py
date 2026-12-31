"""Create local Compose credentials once. Uses only Python's standard library."""

import base64
import secrets
from pathlib import Path


def main():
    path = Path(__file__).resolve().with_name(".env")
    try:
        with path.open("x", encoding="ascii", newline="\n") as handle:
            handle.write(
                "APP_KEY="
                + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
                + "\n"
            )
            for name in (
                "OWNER_PASSWORD",
                "APP_DB_PASSWORD",
                "TEST_OWNER_PASSWORD",
                "TEST_DB_PASSWORD",
            ):
                handle.write(f"{name}={secrets.token_urlsafe(32)}\n")
        path.chmod(0o600)
        print("Created local credentials in .env. Keep this file private.")
    except FileExistsError:
        print("Using existing .env.")


if __name__ == "__main__":
    main()
