"""Quick health check: can the app connect, and is it connected with a SAFE (limited) role?

Run:  python -m scripts.check_db
Exit code 0 = safe, 1 = problem found.
"""
import sys

from sqlalchemy import text

from app.core.database import find_database_role_problems, get_engine


def main() -> int:
    engine = get_engine()
    with engine.connect() as conn:
        who = conn.execute(text("SELECT current_user, current_database()")).one()
    print(f"Connected as '{who[0]}' to database '{who[1]}'")

    problems = find_database_role_problems(engine)
    if problems:
        print("UNSAFE database configuration:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("OK: the app role is limited as designed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
