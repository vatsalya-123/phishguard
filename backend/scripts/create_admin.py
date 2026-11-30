from getpass import getpass

from pydantic import TypeAdapter, EmailStr, ValidationError
from sqlalchemy.exc import IntegrityError

from backend.app.core.security import hash_password
from backend.app.db.models import User
from backend.app.db.session import SessionLocal


def main():
    print("\nPHISHGUARD ADMIN ACCOUNT SETUP")
    print("-" * 36)

    raw_email = input("Administrator email: ").strip()

    try:
        email = str(TypeAdapter(EmailStr).validate_python(raw_email)).lower()
    except ValidationError:
        print("Invalid email address.")
        return

    password = getpass("Administrator password: ")
    confirmation = getpass("Confirm password: ")

    if len(password) < 12:
        print("Password must contain at least 12 characters.")
        return

    if len(password) > 128:
        print("Password must not exceed 128 characters.")
        return

    if password != confirmation:
        print("Passwords do not match.")
        return

    db = SessionLocal()

    try:
        existing = db.query(User).filter(User.email == email).first()

        if existing:
            if existing.is_admin:
                print("An administrator account with this email already exists.")
            else:
                print(
                    "A normal account already uses this email. "
                    "No changes were made. Review it separately."
                )
            return

        admin = User(
            email=email,
            hashed_password=hash_password(password),
            is_active=True,
            is_admin=True,
        )

        db.add(admin)
        db.commit()

        print("\nAdministrator account created successfully.")
        print("Email:", email)
        print("Administrator privileges: enabled")

    except IntegrityError:
        db.rollback()
        print("Account creation conflict. No changes were committed.")

    finally:
        db.close()


if __name__ == "__main__":
    main()
