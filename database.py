import os
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_DIR = os.path.join(BASE_DIR, "database")
DATABASE_PATH = os.path.join(DATABASE_DIR, "demo.db")


def get_db_connection():
    """Return a SQLite connection configured with row factory and foreign keys."""
    os.makedirs(DATABASE_DIR, exist_ok=True)
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db():
    """Initialize SQLite schema and ensure demonstration accounts exist."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        cursor.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('shopkeeper', 'operator', 'admin')),
                phone TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS shopkeepers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                shop_name TEXT NOT NULL,
                business_type TEXT,
                address TEXT NOT NULL,
                city TEXT NOT NULL,
                gst_number TEXT,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS transport_operators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                company_name TEXT NOT NULL,
                license_number TEXT,
                service_area TEXT NOT NULL,
                address TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS vehicles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operator_id INTEGER NOT NULL,
                vehicle_type TEXT NOT NULL,
                vehicle_model TEXT NOT NULL,
                registration_number TEXT NOT NULL UNIQUE,
                max_capacity REAL NOT NULL CHECK (max_capacity > 0),
                available_capacity REAL NOT NULL CHECK (available_capacity >= 0),
                status TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Inactive', 'Maintenance')),
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (operator_id) REFERENCES transport_operators (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                shopkeeper_id INTEGER NOT NULL,
                operator_id INTEGER,
                vehicle_id INTEGER,
                tracking_id TEXT UNIQUE,
                item_name TEXT NOT NULL,
                item_description TEXT,
                quantity INTEGER NOT NULL CHECK (quantity > 0),
                pickup_location TEXT NOT NULL,
                destination TEXT NOT NULL,
                preferred_date TEXT NOT NULL,
                expected_delivery_date TEXT,
                receiver_name TEXT NOT NULL,
                receiver_mobile TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending' CHECK (
                    status IN ('Pending', 'Accepted', 'Processing', 'Dispatched', 'Delivered', 'Rejected', 'Cancelled')
                ),
                rejection_reason TEXT,
                receiver_confirmed INTEGER NOT NULL DEFAULT 0,
                confirmed_at TIMESTAMP,
                confirmation_note TEXT,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (shopkeeper_id) REFERENCES shopkeepers (id) ON DELETE CASCADE,
                FOREIGN KEY (operator_id) REFERENCES transport_operators (id) ON DELETE SET NULL,
                FOREIGN KEY (vehicle_id) REFERENCES vehicles (id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS request_status_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                remarks TEXT,
                updated_by INTEGER,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (request_id) REFERENCES requests (id) ON DELETE CASCADE,
                FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS idx_requests_tracking_id ON requests (tracking_id);
            CREATE INDEX IF NOT EXISTS idx_requests_shopkeeper_id ON requests (shopkeeper_id);
            CREATE INDEX IF NOT EXISTS idx_requests_operator_id ON requests (operator_id);
            CREATE INDEX IF NOT EXISTS idx_requests_status ON requests (status);
            CREATE INDEX IF NOT EXISTS idx_status_history_request_id ON request_status_history (request_id);
            """
        )

        _seed_demo_accounts(cursor)
        conn.commit()
    finally:
        conn.close()


def _seed_demo_accounts(cursor):
    """Create one demonstration account per authenticated actor if not present."""
    demo_accounts = [
        {
            "full_name": "Rohan Mehta",
            "email": "shopkeeper@parcelmatch.demo",
            "password": "Shopkeeper@123",
            "role": "shopkeeper",
            "phone": "9876543210",
            "profile": {
                "shop_name": "Mehta Electronics & Goods",
                "business_type": "Electronics & Retail",
                "address": "42 MG Road, Commercial Complex",
                "city": "Bengaluru",
                "gst_number": "29ABCDE1234F1Z5",
            },
        },
        {
            "full_name": "Vikram Nair",
            "email": "operator@parcelmatch.demo",
            "password": "Operator@123",
            "role": "operator",
            "phone": "9823456789",
            "profile": {
                "company_name": "SwiftLine Logistics",
                "license_number": "KA-01-TRANS-2026-884",
                "service_area": "Bengaluru, Mysuru, Chennai, Hyderabad",
                "address": "18 Transport Nagar, Peenya Phase II",
            },
        },
        {
            "full_name": "Ananya Rao",
            "email": "admin@parcelmatch.demo",
            "password": "Admin@123",
            "role": "admin",
            "phone": "9900112233",
            "profile": None,
        },
    ]

    for account in demo_accounts:
        existing = cursor.execute(
            "SELECT id FROM users WHERE email = ?", (account["email"],)
        ).fetchone()
        if existing:
            continue

        password_hash = generate_password_hash(account["password"])
        cursor.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, phone, is_active)
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (
                account["full_name"],
                account["email"],
                password_hash,
                account["role"],
                account["phone"],
            ),
        )
        user_id = cursor.lastrowid

        if account["role"] == "shopkeeper":
            p = account["profile"]
            cursor.execute(
                """
                INSERT INTO shopkeepers (user_id, shop_name, business_type, address, city, gst_number)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    p["shop_name"],
                    p["business_type"],
                    p["address"],
                    p["city"],
                    p["gst_number"],
                ),
            )
        elif account["role"] == "operator":
            p = account["profile"]
            cursor.execute(
                """
                INSERT INTO transport_operators (user_id, company_name, license_number, service_area, address)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    p["company_name"],
                    p["license_number"],
                    p["service_area"],
                    p["address"],
                ),
            )


def generate_tracking_id(conn, request_id):
    """Generate a unique tracking ID such as PM202600001."""
    year = datetime.now().year
    sequence = int(request_id)
    while True:
        candidate = f"PM{year}{sequence:05d}"
        exists = conn.execute(
            "SELECT 1 FROM requests WHERE tracking_id = ?", (candidate,)
        ).fetchone()
        if not exists:
            return candidate
        sequence += 1


if __name__ == "__main__":
    init_db()
    print(f"Database initialized at {DATABASE_PATH}")
