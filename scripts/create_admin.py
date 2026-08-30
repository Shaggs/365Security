import argparse
import getpass

from app.auth.passwords import hash_password
from app.core.db import SessionLocal
from app.core.security_models import User


def main():
    parser = argparse.ArgumentParser(description="Create the initial M365 Security Advisor administrator")
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", required=True)
    args = parser.parse_args()

    password = getpass.getpass("Temporary password (14+ characters): ")
    confirm = getpass.getpass("Confirm temporary password: ")
    if password != confirm:
        raise SystemExit("Passwords do not match")

    db = SessionLocal()
    try:
        if db.query(User).filter(User.email == args.email.lower()).first():
            raise SystemExit("User already exists")
        if db.query(User).count():
            raise SystemExit("Bootstrap is allowed only when no application users exist")

        db.add(
            User(
                email=args.email.lower(),
                display_name=args.name,
                password_hash=hash_password(password),
                role="ADMIN",
                must_change_password=True,
            )
        )
        db.commit()
        print("Administrator created. Password change will be required at first login.")
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    main()
