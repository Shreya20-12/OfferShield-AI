
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE = "offershield.db"


# Database Connection
def get_db_connection():

    connection = sqlite3.connect(
        DATABASE,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


# Create Users Table
def create_users_table():

    connection = get_db_connection()

    try:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)

        connection.commit()

    finally:
        connection.close()


# Register New User
def register_user(name, email, password):

    connection = get_db_connection()

    try:

        # Hash Password Before Saving
        hashed_password = generate_password_hash(password)

        connection.execute(
            """
            INSERT INTO users (name, email, password)
            VALUES (?, ?, ?)
            """,
            (name, email, hashed_password)
        )

        connection.commit()

        return True

    except sqlite3.IntegrityError:

        connection.rollback()

        return False

    except Exception:

        connection.rollback()

        raise

    finally:
        connection.close()


# Login User
def login_user(email, password):

    connection = get_db_connection()

    try:

        user = connection.execute(
            """
            SELECT id, name, email, password
            FROM users
            WHERE email = ?
            """,
            (email,)
        ).fetchone()

    finally:
        connection.close()

    # Verify Password
    if user and check_password_hash(user["password"], password):
        return user

    return None


# Get User Profile Details
def get_user_by_id(user_id):

    connection = get_db_connection()

    try:

        user = connection.execute(
            """
            SELECT id, name, email
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

        return user

    finally:
        connection.close()
