import os
import re
import secrets
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from database import DATABASE_PATH, generate_tracking_id, get_db_connection, init_db

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "PARCELMATCH_SECRET_KEY", "parcelmatch-demo-dev-secret-2026"
)

VEHICLE_TYPES = [
    "Two-Wheeler / Scooter",
    "Three-Wheeler / Auto",
    "Mini Van",
    "Pickup Truck",
    "Light Commercial Truck",
    "Heavy Truck",
    "Container Van",
]

REQUEST_STATUSES = [
    "Pending",
    "Accepted",
    "Processing",
    "Dispatched",
    "Delivered",
    "Rejected",
    "Cancelled",
]

OPERATOR_UPDATE_STATUSES = ["Processing", "Dispatched", "Delivered"]

STATUS_BADGE_MAP = {
    "Pending": "badge-status-pending",
    "Accepted": "badge-status-accepted",
    "Processing": "badge-status-processing",
    "Dispatched": "badge-status-dispatched",
    "Delivered": "badge-status-delivered",
    "Rejected": "badge-status-rejected",
    "Cancelled": "badge-status-cancelled",
    "Request Created": "badge-status-pending",
}


# ---------------------------------------------------------------------------
# Database lifecycle & CSRF helpers
# ---------------------------------------------------------------------------

init_db()


def get_db():
    """Get a per-request SQLite connection stored on flask.g."""
    if "db" not in g:
        g.db = get_db_connection()
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    """Close per-request database connection."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def get_csrf_token():
    """Return or initialize the session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.before_request
def validate_csrf_on_post():
    """Protect all POST endpoints against CSRF submissions."""
    if request.method == "POST":
        session_token = session.get("csrf_token")
        form_token = request.form.get("csrf_token")
        if not session_token or not form_token or not secrets.compare_digest(
            session_token, form_token
        ):
            abort(400, description="Invalid or missing CSRF token. Please refresh and try again.")


@app.context_processor
def inject_template_globals():
    """Expose common helpers and active user metadata to all Jinja templates."""
    current_user = None
    user_id = session.get("user_id")
    if user_id:
        current_user = get_db().execute(
            "SELECT id, full_name, email, role, phone, is_active FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return {
        "csrf_token": get_csrf_token,
        "current_user": current_user,
        "status_badge_class": lambda s: STATUS_BADGE_MAP.get(s, "badge-status-cancelled"),
        "vehicle_types": VEHICLE_TYPES,
        "all_statuses": REQUEST_STATUSES,
        "current_year": datetime.now().year,
    }


# ---------------------------------------------------------------------------
# Validation & authentication decorators
# ---------------------------------------------------------------------------


def dashboard_url_for_role(role):
    """Return the home dashboard URL for a given authenticated role."""
    mapping = {
        "shopkeeper": "shopkeeper_dashboard",
        "operator": "operator_dashboard",
        "admin": "admin_dashboard",
    }
    return url_for(mapping.get(role, "index"))


def login_required(view):
    """Ensure a user is logged in and their account remains active."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            flash("Please sign in to access your dashboard.", "warning")
            return redirect(url_for("login"))

        user = get_db().execute(
            "SELECT id, role, is_active FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if not user:
            session.clear()
            flash("Your session expired. Please sign in again.", "warning")
            return redirect(url_for("login"))

        if not user["is_active"]:
            session.clear()
            flash(
                "Your account has been deactivated by an administrator. Contact support for help.",
                "danger",
            )
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped


def role_required(*allowed_roles):
    """Ensure the authenticated user holds one of the allowed roles."""

    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            user_role = session.get("role")
            if user_role not in allowed_roles:
                flash("You do not have permission to access that section.", "danger")
                return redirect(dashboard_url_for_role(user_role))
            return view(*args, **kwargs)

        return wrapped

    return decorator


def get_current_shopkeeper():
    """Fetch the shopkeeper record for the active user."""
    return get_db().execute(
        "SELECT * FROM shopkeepers WHERE user_id = ?", (session["user_id"],)
    ).fetchone()


def get_current_operator():
    """Fetch the transport_operator record for the active user."""
    return get_db().execute(
        "SELECT * FROM transport_operators WHERE user_id = ?", (session["user_id"],)
    ).fetchone()


def is_valid_email(email):
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email or ""))


def is_valid_mobile(mobile):
    digits = re.sub(r"[\s\-()+]", "", mobile or "")
    return digits.isdigit() and 10 <= len(digits) <= 15


def parse_valid_date(date_str):
    try:
        datetime.strptime((date_str or "").strip(), "%Y-%m-%d")
        return True
    except ValueError:
        return False


def parse_positive_int(value):
    try:
        num = int(value)
        return num if num > 0 else None
    except (TypeError, ValueError):
        return None


def parse_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def record_status_history(conn, request_id, status, remarks, user_id=None):
    """Append an audit status entry to request_status_history."""
    conn.execute(
        """
        INSERT INTO request_status_history (request_id, status, remarks, updated_by)
        VALUES (?, ?, ?, ?)
        """,
        (request_id, status, remarks, user_id),
    )


def update_user_password(conn, user_id, current_password, new_password, confirm_password):
    """Validate and update a user's password; returns (success, error_message)."""
    if not current_password or not new_password or not confirm_password:
        return False, "All password fields are required."
    if len(new_password) < 6:
        return False, "New password must be at least 6 characters long."
    if new_password != confirm_password:
        return False, "New password and confirmation do not match."

    user = conn.execute(
        "SELECT password_hash FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if not user or not check_password_hash(user["password_hash"], current_password):
        return False, "Current password is incorrect."

    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), user_id),
    )
    conn.commit()
    return True, None


# ---------------------------------------------------------------------------
# Public Routes (Landing, Login, Register, Logout, Receiver Tracking)
# ---------------------------------------------------------------------------


@app.route("/")
def index():
    """Public landing page with parcel tracking box and actor portal links."""
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Role-aware login page for Shopkeeper, Transport Operator, and Admin."""
    if session.get("user_id") and session.get("role"):
        return redirect(dashboard_url_for_role(session["role"]))

    selected_role = request.args.get("role", "all").strip().lower()
    if selected_role not in ("all", "shopkeeper", "operator", "admin"):
        selected_role = "all"

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        portal_role = (request.form.get("portal_role") or "all").strip().lower()
        selected_role = portal_role if portal_role in ("all", "shopkeeper", "operator", "admin") else "all"

        if not email or not password:
            flash("Please enter both email address and password.", "danger")
            return render_template("login.html", selected_role=selected_role, email=email)

        user = get_db().execute(
            "SELECT * FROM users WHERE LOWER(email) = ?", (email,)
        ).fetchone()

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid email address or password.", "danger")
            return render_template("login.html", selected_role=selected_role, email=email)

        if not user["is_active"]:
            flash(
                "This account is currently deactivated. Please contact the Administrator.",
                "danger",
            )
            return render_template("login.html", selected_role=selected_role, email=email)

        if portal_role in ("shopkeeper", "operator", "admin") and user["role"] != portal_role:
            role_labels = {
                "shopkeeper": "Shopkeeper",
                "operator": "Transport Operator",
                "admin": "Administrator",
            }
            flash(
                f"This account is registered as {role_labels.get(user['role'], user['role'])}. "
                f"Please select the matching role tab or choose Auto-Detect.",
                "warning",
            )
            return render_template("login.html", selected_role=selected_role, email=email)

        session.clear()
        session["user_id"] = user["id"]
        session["role"] = user["role"]
        session["full_name"] = user["full_name"]
        session["csrf_token"] = secrets.token_hex(32)

        flash(f"Welcome back, {user['full_name']}.", "success")
        return redirect(dashboard_url_for_role(user["role"]))

    return render_template("login.html", selected_role=selected_role, email="")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Allow manual creation of new Shopkeeper or Transport Operator accounts."""
    if session.get("user_id") and session.get("role"):
        return redirect(dashboard_url_for_role(session["role"]))

    form_data = {"role": request.args.get("role", "shopkeeper")}
    if form_data["role"] not in ("shopkeeper", "operator"):
        form_data["role"] = "shopkeeper"

    if request.method == "POST":
        form_data = {k: (v or "").strip() for k, v in request.form.items()}
        role = form_data.get("role", "shopkeeper")
        full_name = form_data.get("full_name", "")
        email = form_data.get("email", "").lower()
        phone = form_data.get("phone", "")
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        errors = []
        if role not in ("shopkeeper", "operator"):
            errors.append("Please choose a valid account role.")
        if len(full_name) < 2:
            errors.append("Full name must be at least 2 characters.")
        if not is_valid_email(email):
            errors.append("Please provide a valid email address.")
        if not is_valid_mobile(phone):
            errors.append("Please enter a valid 10 to 15 digit mobile number.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters.")
        if password != confirm_password:
            errors.append("Passwords do not match.")

        if role == "shopkeeper":
            if len(form_data.get("shop_name", "")) < 2:
                errors.append("Shop name is required.")
            if len(form_data.get("address", "")) < 4:
                errors.append("Shop address is required.")
            if len(form_data.get("city", "")) < 2:
                errors.append("City is required.")
        elif role == "operator":
            if len(form_data.get("company_name", "")) < 2:
                errors.append("Company name is required.")
            if len(form_data.get("service_area", "")) < 2:
                errors.append("Service area is required.")
            if len(form_data.get("operator_address", "")) < 4:
                errors.append("Office address is required.")

        conn = get_db()
        if conn.execute("SELECT id FROM users WHERE LOWER(email) = ?", (email,)).fetchone():
            errors.append("An account with this email already exists.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("register.html", form_data=form_data)

        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, phone, is_active)
                VALUES (?, ?, ?, ?, ?, 1)
                """,
                (full_name, email, generate_password_hash(password), role, phone),
            )
            user_id = cursor.lastrowid

            if role == "shopkeeper":
                cursor.execute(
                    """
                    INSERT INTO shopkeepers (user_id, shop_name, business_type, address, city, gst_number)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        form_data["shop_name"],
                        form_data.get("business_type", ""),
                        form_data["address"],
                        form_data["city"],
                        form_data.get("gst_number", ""),
                    ),
                )
            else:
                cursor.execute(
                    """
                    INSERT INTO transport_operators (user_id, company_name, license_number, service_area, address)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        form_data["company_name"],
                        form_data.get("license_number", ""),
                        form_data["service_area"],
                        form_data["operator_address"],
                    ),
                )
            conn.commit()
        except sqlite3.Error as exc:
            conn.rollback()
            flash(f"Unable to register account: {exc}", "danger")
            return render_template("register.html", form_data=form_data)

        flash("Account created successfully! Please sign in with your credentials.", "success")
        return redirect(url_for("login", role=role))

    return render_template("register.html", form_data=form_data)


@app.route("/logout")
def logout():
    """Log out the current user and clear session state."""
    session.clear()
    flash("You have been signed out safely.", "info")
    return redirect(url_for("login"))


@app.route("/track", methods=["GET", "POST"])
def receiver_track():
    """Public Receiver tracking interface requiring no login or registration."""
    if request.method == "POST":
        tid = (request.form.get("tracking_id") or "").strip().upper()
        if not tid:
            flash("Please enter a Tracking ID to track your parcel.", "warning")
            return redirect(url_for("receiver_track"))
        return redirect(url_for("receiver_track", tracking_id=tid))

    tracking_id = (request.args.get("tracking_id") or "").strip().upper()
    parcel = None
    timeline = []
    searched = bool(tracking_id)
    can_confirm = False

    if tracking_id:
        conn = get_db()
        # Only select non-sensitive public tracking fields
        parcel = conn.execute(
            """
            SELECT
                r.id,
                r.tracking_id,
                r.item_name,
                r.quantity,
                r.pickup_location,
                r.destination,
                r.preferred_date,
                r.expected_delivery_date,
                r.status,
                r.receiver_confirmed,
                r.confirmed_at,
                r.confirmation_note,
                o.company_name AS operator_name,
                v.vehicle_type AS vehicle_type
            FROM requests r
            LEFT JOIN transport_operators o ON r.operator_id = o.id
            LEFT JOIN vehicles v ON r.vehicle_id = v.id
            WHERE UPPER(r.tracking_id) = ?
            """,
            (tracking_id,),
        ).fetchone()

        if parcel:
            timeline = conn.execute(
                """
                SELECT status, remarks, created_at
                FROM request_status_history
                WHERE request_id = ?
                ORDER BY id ASC
                """,
                (parcel["id"],),
            ).fetchall()
            can_confirm = (
                parcel["status"] in ("Dispatched", "Delivered")
                and parcel["receiver_confirmed"] == 0
            )

    return render_template(
        "receiver/track.html",
        tracking_id=tracking_id,
        parcel=parcel,
        timeline=timeline,
        searched=searched,
        can_confirm=can_confirm,
    )


@app.route("/track/<tracking_id>/confirm", methods=["POST"])
def receiver_confirm_delivery(tracking_id):
    """Allow public receiver to confirm successful delivery for an eligible tracking ID."""
    tid = (tracking_id or "").strip().upper()
    note = (request.form.get("confirmation_note") or "").strip()[:250]

    conn = get_db()
    parcel = conn.execute(
        """
        SELECT id, tracking_id, status, receiver_confirmed
        FROM requests
        WHERE UPPER(tracking_id) = ?
        """,
        (tid,),
    ).fetchone()

    if not parcel:
        flash("Tracking ID not found.", "danger")
        return redirect(url_for("receiver_track"))

    if parcel["receiver_confirmed"]:
        flash("Delivery has already been confirmed for this parcel.", "info")
        return redirect(url_for("receiver_track", tracking_id=parcel["tracking_id"]))

    if parcel["status"] not in ("Dispatched", "Delivered"):
        flash(
            "Delivery confirmation is only available once the parcel is Dispatched or Delivered.",
            "warning",
        )
        return redirect(url_for("receiver_track", tracking_id=parcel["tracking_id"]))

    try:
        if parcel["status"] != "Delivered":
            conn.execute(
                """
                UPDATE requests
                SET status = 'Delivered',
                    receiver_confirmed = 1,
                    confirmed_at = CURRENT_TIMESTAMP,
                    confirmation_note = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (note or "Confirmed by receiver", parcel["id"]),
            )
            record_status_history(
                conn,
                parcel["id"],
                "Delivered",
                f"Parcel delivered and receipt confirmed by receiver."
                + (f" Note: {note}" if note else ""),
                None,
            )
        else:
            conn.execute(
                """
                UPDATE requests
                SET receiver_confirmed = 1,
                    confirmed_at = CURRENT_TIMESTAMP,
                    confirmation_note = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (note or "Confirmed by receiver", parcel["id"]),
            )
        conn.commit()
        flash(
            f"Thank you! Delivery receipt for {parcel['tracking_id']} has been confirmed successfully.",
            "success",
        )
    except sqlite3.Error as exc:
        conn.rollback()
        flash(f"Could not confirm delivery: {exc}", "danger")

    return redirect(url_for("receiver_track", tracking_id=parcel["tracking_id"]))


# ---------------------------------------------------------------------------
# Shopkeeper Routes
# ---------------------------------------------------------------------------


@app.route("/shopkeeper/dashboard")
@role_required("shopkeeper")
def shopkeeper_dashboard():
    """Shopkeeper KPI overview and recent parcel requests."""
    shopkeeper = get_current_shopkeeper()
    conn = get_db()

    stats = conn.execute(
        """
        SELECT
            COUNT(*) AS total_requests,
            SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) AS pending_requests,
            SUM(CASE WHEN status IN ('Accepted', 'Processing', 'Dispatched') THEN 1 ELSE 0 END) AS accepted_requests,
            SUM(CASE WHEN status = 'Delivered' THEN 1 ELSE 0 END) AS completed_requests
        FROM requests
        WHERE shopkeeper_id = ?
        """,
        (shopkeeper["id"],),
    ).fetchone()

    recent_requests = conn.execute(
        """
        SELECT r.*, o.company_name AS operator_name
        FROM requests r
        LEFT JOIN transport_operators o ON r.operator_id = o.id
        WHERE r.shopkeeper_id = ?
        ORDER BY r.created_at DESC, r.id DESC
        LIMIT 8
        """,
        (shopkeeper["id"],),
    ).fetchall()

    return render_template(
        "shopkeeper/dashboard.html",
        shopkeeper=shopkeeper,
        stats=stats,
        recent_requests=recent_requests,
    )


def _validate_request_form(form):
    """Validate shopkeeper parcel request form inputs."""
    data = {
        "item_name": (form.get("item_name") or "").strip(),
        "item_description": (form.get("item_description") or "").strip(),
        "quantity": (form.get("quantity") or "").strip(),
        "pickup_location": (form.get("pickup_location") or "").strip(),
        "destination": (form.get("destination") or "").strip(),
        "preferred_date": (form.get("preferred_date") or "").strip(),
        "receiver_name": (form.get("receiver_name") or "").strip(),
        "receiver_mobile": (form.get("receiver_mobile") or "").strip(),
    }
    errors = []
    if len(data["item_name"]) < 2 or len(data["item_name"]) > 120:
        errors.append("Item name must be between 2 and 120 characters.")
    if len(data["item_description"]) > 500:
        errors.append("Item description cannot exceed 500 characters.")
    qty = parse_positive_int(data["quantity"])
    if qty is None:
        errors.append("Quantity must be a positive whole number.")
    if len(data["pickup_location"]) < 2:
        errors.append("Pickup location is required.")
    if len(data["destination"]) < 2:
        errors.append("Destination is required.")
    if not parse_valid_date(data["preferred_date"]):
        errors.append("Please enter a valid preferred pickup/delivery date.")
    if len(data["receiver_name"]) < 2:
        errors.append("Receiver name is required.")
    if not is_valid_mobile(data["receiver_mobile"]):
        errors.append("Receiver mobile number must contain 10 to 15 digits.")

    return data, qty, errors


@app.route("/shopkeeper/requests/new", methods=["GET", "POST"])
@role_required("shopkeeper")
def shopkeeper_create_request():
    """Create a new parcel delivery request."""
    shopkeeper = get_current_shopkeeper()
    form_data = {
        "pickup_location": f"{shopkeeper['address']}, {shopkeeper['city']}",
        "preferred_date": datetime.now().strftime("%Y-%m-%d"),
    }

    if request.method == "POST":
        form_data, qty, errors = _validate_request_form(request.form)
        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "shopkeeper/create_request.html",
                shopkeeper=shopkeeper,
                form_data=form_data,
            )

        conn = get_db()
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO requests (
                    shopkeeper_id, item_name, item_description, quantity,
                    pickup_location, destination, preferred_date,
                    receiver_name, receiver_mobile, status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending')
                """,
                (
                    shopkeeper["id"],
                    form_data["item_name"],
                    form_data["item_description"],
                    qty,
                    form_data["pickup_location"],
                    form_data["destination"],
                    form_data["preferred_date"],
                    form_data["receiver_name"],
                    form_data["receiver_mobile"],
                ),
            )
            req_id = cursor.lastrowid
            record_status_history(
                conn,
                req_id,
                "Request Created",
                f"Parcel delivery request submitted by {shopkeeper['shop_name']}.",
                session["user_id"],
            )
            conn.commit()
            flash(
                f"Parcel request #{req_id} created successfully and sent to Transport Operators.",
                "success",
            )
            return redirect(url_for("shopkeeper_my_requests"))
        except sqlite3.Error as exc:
            conn.rollback()
            flash(f"Failed to create request: {exc}", "danger")

    return render_template(
        "shopkeeper/create_request.html",
        shopkeeper=shopkeeper,
        form_data=form_data,
    )


@app.route("/shopkeeper/requests")
@role_required("shopkeeper")
def shopkeeper_my_requests():
    """View, filter, and manage submitted requests."""
    shopkeeper = get_current_shopkeeper()
    q = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    query = """
        SELECT r.*, o.company_name AS operator_name, v.vehicle_type, v.registration_number
        FROM requests r
        LEFT JOIN transport_operators o ON r.operator_id = o.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE r.shopkeeper_id = ?
    """
    params = [shopkeeper["id"]]

    if status_filter and status_filter in REQUEST_STATUSES:
        query += " AND r.status = ?"
        params.append(status_filter)

    if q:
        like = f"%{q}%"
        query += """
            AND (
                r.item_name LIKE ?
                OR r.pickup_location LIKE ?
                OR r.destination LIKE ?
                OR r.receiver_name LIKE ?
                OR COALESCE(r.tracking_id, '') LIKE ?
            )
        """
        params.extend([like, like, like, like, like])

    query += " ORDER BY r.created_at DESC, r.id DESC"
    requests_list = get_db().execute(query, params).fetchall()

    return render_template(
        "shopkeeper/my_requests.html",
        shopkeeper=shopkeeper,
        requests_list=requests_list,
        q=q,
        status_filter=status_filter,
    )


@app.route("/shopkeeper/requests/<int:req_id>")
@role_required("shopkeeper")
def shopkeeper_request_details(req_id):
    """View details and full status timeline of a shopkeeper's request."""
    shopkeeper = get_current_shopkeeper()
    conn = get_db()
    req = conn.execute(
        """
        SELECT r.*, o.company_name AS operator_name, o.service_area,
               v.vehicle_type, v.vehicle_model, v.registration_number
        FROM requests r
        LEFT JOIN transport_operators o ON r.operator_id = o.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE r.id = ? AND r.shopkeeper_id = ?
        """,
        (req_id, shopkeeper["id"]),
    ).fetchone()

    if not req:
        flash("Request not found.", "danger")
        return redirect(url_for("shopkeeper_my_requests"))

    timeline = conn.execute(
        """
        SELECT h.*, u.full_name AS actor_name
        FROM request_status_history h
        LEFT JOIN users u ON h.updated_by = u.id
        WHERE h.request_id = ?
        ORDER BY h.id ASC
        """,
        (req_id,),
    ).fetchall()

    return render_template(
        "shopkeeper/request_details.html",
        shopkeeper=shopkeeper,
        req=req,
        timeline=timeline,
    )


@app.route("/shopkeeper/requests/<int:req_id>/edit", methods=["GET", "POST"])
@role_required("shopkeeper")
def shopkeeper_edit_request(req_id):
    """Edit an eligible (Pending) shopkeeper parcel request."""
    shopkeeper = get_current_shopkeeper()
    conn = get_db()
    req = conn.execute(
        "SELECT * FROM requests WHERE id = ? AND shopkeeper_id = ?",
        (req_id, shopkeeper["id"]),
    ).fetchone()

    if not req:
        flash("Request not found.", "danger")
        return redirect(url_for("shopkeeper_my_requests"))

    if req["status"] != "Pending":
        flash("Only Pending requests can be edited.", "warning")
        return redirect(url_for("shopkeeper_request_details", req_id=req_id))

    form_data = dict(req)
    if request.method == "POST":
        form_data, qty, errors = _validate_request_form(request.form)
        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "shopkeeper/edit_request.html",
                shopkeeper=shopkeeper,
                req=req,
                form_data=form_data,
            )

        try:
            conn.execute(
                """
                UPDATE requests
                SET item_name = ?, item_description = ?, quantity = ?,
                    pickup_location = ?, destination = ?, preferred_date = ?,
                    receiver_name = ?, receiver_mobile = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ? AND shopkeeper_id = ? AND status = 'Pending'
                """,
                (
                    form_data["item_name"],
                    form_data["item_description"],
                    qty,
                    form_data["pickup_location"],
                    form_data["destination"],
                    form_data["preferred_date"],
                    form_data["receiver_name"],
                    form_data["receiver_mobile"],
                    req_id,
                    shopkeeper["id"],
                ),
            )
            conn.commit()
            flash(f"Request #{req_id} updated successfully.", "success")
            return redirect(url_for("shopkeeper_request_details", req_id=req_id))
        except sqlite3.Error as exc:
            conn.rollback()
            flash(f"Failed to update request: {exc}", "danger")

    return render_template(
        "shopkeeper/edit_request.html",
        shopkeeper=shopkeeper,
        req=req,
        form_data=form_data,
    )


@app.route("/shopkeeper/requests/<int:req_id>/cancel", methods=["POST"])
@role_required("shopkeeper")
def shopkeeper_cancel_request(req_id):
    """Cancel an eligible (Pending) request."""
    shopkeeper = get_current_shopkeeper()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        """
        UPDATE requests
        SET status = 'Cancelled', updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND shopkeeper_id = ? AND status = 'Pending'
        """,
        (req_id, shopkeeper["id"]),
    )
    if cursor.rowcount == 0:
        conn.rollback()
        flash("Only Pending requests belonging to your shop can be cancelled.", "warning")
    else:
        record_status_history(
            conn,
            req_id,
            "Cancelled",
            "Request cancelled by shopkeeper prior to dispatch.",
            session["user_id"],
        )
        conn.commit()
        flash(f"Request #{req_id} has been cancelled.", "info")

    return redirect(url_for("shopkeeper_my_requests"))


@app.route("/shopkeeper/history")
@role_required("shopkeeper")
def shopkeeper_request_history():
    """Show completed, rejected, and cancelled requests for the shopkeeper."""
    shopkeeper = get_current_shopkeeper()
    q = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    history_statuses = ("Delivered", "Rejected", "Cancelled")
    query = """
        SELECT r.*, o.company_name AS operator_name, v.vehicle_type
        FROM requests r
        LEFT JOIN transport_operators o ON r.operator_id = o.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE r.shopkeeper_id = ? AND r.status IN ('Delivered', 'Rejected', 'Cancelled')
    """
    params = [shopkeeper["id"]]

    if status_filter in history_statuses:
        query += " AND r.status = ?"
        params.append(status_filter)

    if q:
        like = f"%{q}%"
        query += """
            AND (
                r.item_name LIKE ?
                OR r.destination LIKE ?
                OR r.receiver_name LIKE ?
                OR COALESCE(r.tracking_id, '') LIKE ?
            )
        """
        params.extend([like, like, like, like])

    query += " ORDER BY r.updated_at DESC, r.id DESC"
    history_list = get_db().execute(query, params).fetchall()

    return render_template(
        "shopkeeper/request_history.html",
        shopkeeper=shopkeeper,
        history_list=history_list,
        q=q,
        status_filter=status_filter,
    )


@app.route("/shopkeeper/profile", methods=["GET", "POST"])
@role_required("shopkeeper")
def shopkeeper_profile():
    """View and update shopkeeper profile and password."""
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    shopkeeper = get_current_shopkeeper()

    if request.method == "POST":
        action = request.form.get("action", "profile")
        if action == "password":
            ok, err = update_user_password(
                conn,
                user["id"],
                request.form.get("current_password"),
                request.form.get("new_password"),
                request.form.get("confirm_password"),
            )
            if ok:
                flash("Password updated successfully.", "success")
            else:
                flash(err, "danger")
            return redirect(url_for("shopkeeper_profile"))

        full_name = (request.form.get("full_name") or "").strip()
        phone = (request.form.get("phone") or "").strip()
        shop_name = (request.form.get("shop_name") or "").strip()
        business_type = (request.form.get("business_type") or "").strip()
        address = (request.form.get("address") or "").strip()
        city = (request.form.get("city") or "").strip()
        gst_number = (request.form.get("gst_number") or "").strip().upper()

        errors = []
        if len(full_name) < 2:
            errors.append("Full name must be at least 2 characters.")
        if not is_valid_mobile(phone):
            errors.append("Please enter a valid phone number.")
        if len(shop_name) < 2:
            errors.append("Shop name is required.")
        if len(address) < 4:
            errors.append("Address is required.")
        if len(city) < 2:
            errors.append("City is required.")

        if errors:
            for err in errors:
                flash(err, "danger")
        else:
            try:
                conn.execute(
                    "UPDATE users SET full_name = ?, phone = ? WHERE id = ?",
                    (full_name, phone, user["id"]),
                )
                conn.execute(
                    """
                    UPDATE shopkeepers
                    SET shop_name = ?, business_type = ?, address = ?, city = ?, gst_number = ?
                    WHERE user_id = ?
                    """,
                    (shop_name, business_type, address, city, gst_number, user["id"]),
                )
                conn.commit()
                session["full_name"] = full_name
                flash("Shopkeeper profile updated successfully.", "success")
                return redirect(url_for("shopkeeper_profile"))
            except sqlite3.Error as exc:
                conn.rollback()
                flash(f"Failed to update profile: {exc}", "danger")

    return render_template(
        "shopkeeper/profile.html",
        user=user,
        shopkeeper=shopkeeper,
    )


# ---------------------------------------------------------------------------
# Transport Operator Routes
# ---------------------------------------------------------------------------


@app.route("/operator/dashboard")
@role_required("operator")
def operator_dashboard():
    """Transport Operator KPI overview and recent request activity."""
    operator = get_current_operator()
    conn = get_db()

    total_vehicles = conn.execute(
        "SELECT COUNT(*) FROM vehicles WHERE operator_id = ?", (operator["id"],)
    ).fetchone()[0]

    pending_requests = conn.execute(
        "SELECT COUNT(*) FROM requests WHERE status = 'Pending'"
    ).fetchone()[0]

    operator_stats = conn.execute(
        """
        SELECT
            COUNT(*) AS assigned_total,
            SUM(CASE WHEN status = 'Delivered' THEN 1 ELSE 0 END) AS completed_requests,
            SUM(CASE WHEN status IN ('Accepted', 'Processing', 'Dispatched') THEN 1 ELSE 0 END) AS active_requests
        FROM requests
        WHERE operator_id = ?
        """,
        (operator["id"],),
    ).fetchone()

    assigned_total = operator_stats["assigned_total"] or 0
    stats = {
        "total_vehicles": total_vehicles,
        "total_requests_received": pending_requests + assigned_total,
        "pending_requests": pending_requests,
        "completed_requests": operator_stats["completed_requests"] or 0,
        "active_requests": operator_stats["active_requests"] or 0,
    }

    recent_activity = conn.execute(
        """
        SELECT r.*, s.shop_name, v.registration_number
        FROM requests r
        JOIN shopkeepers s ON r.shopkeeper_id = s.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE r.status = 'Pending' OR r.operator_id = ?
        ORDER BY r.updated_at DESC, r.id DESC
        LIMIT 8
        """,
        (operator["id"],),
    ).fetchall()

    return render_template(
        "operator/dashboard.html",
        operator=operator,
        stats=stats,
        recent_activity=recent_activity,
    )


def _validate_vehicle_form(form):
    """Validate transport operator vehicle registration/update form."""
    data = {
        "vehicle_type": (form.get("vehicle_type") or "").strip(),
        "vehicle_model": (form.get("vehicle_model") or "").strip(),
        "registration_number": (form.get("registration_number") or "").strip().upper(),
        "max_capacity": (form.get("max_capacity") or "").strip(),
        "available_capacity": (form.get("available_capacity") or "").strip(),
        "status": (form.get("status") or "Active").strip(),
    }
    errors = []
    if data["vehicle_type"] not in VEHICLE_TYPES:
        errors.append("Please select a valid vehicle type.")
    if len(data["vehicle_model"]) < 2:
        errors.append("Vehicle model is required.")
    if len(data["registration_number"]) < 4:
        errors.append("Vehicle registration number is required.")
    max_cap = parse_float(data["max_capacity"])
    avail_cap = parse_float(data["available_capacity"])
    if max_cap is None or max_cap <= 0:
        errors.append("Maximum capacity must be a positive number.")
    if avail_cap is None or avail_cap < 0:
        errors.append("Available capacity must be zero or greater.")
    if max_cap is not None and avail_cap is not None and avail_cap > max_cap:
        errors.append("Available capacity cannot exceed maximum capacity.")
    if data["status"] not in ("Active", "Inactive", "Maintenance"):
        errors.append("Invalid vehicle status selected.")
    return data, max_cap, avail_cap, errors


@app.route("/operator/vehicles")
@role_required("operator")
def operator_vehicles():
    """List and filter vehicles registered by the current operator."""
    operator = get_current_operator()
    q = (request.args.get("q") or "").strip()
    type_filter = (request.args.get("vehicle_type") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    query = "SELECT * FROM vehicles WHERE operator_id = ?"
    params = [operator["id"]]

    if type_filter in VEHICLE_TYPES:
        query += " AND vehicle_type = ?"
        params.append(type_filter)
    if status_filter in ("Active", "Inactive", "Maintenance"):
        query += " AND status = ?"
        params.append(status_filter)
    if q:
        like = f"%{q}%"
        query += " AND (vehicle_model LIKE ? OR registration_number LIKE ? OR vehicle_type LIKE ?)"
        params.extend([like, like, like])

    query += " ORDER BY created_at DESC, id DESC"
    vehicles_list = get_db().execute(query, params).fetchall()

    return render_template(
        "operator/vehicles.html",
        operator=operator,
        vehicles_list=vehicles_list,
        q=q,
        type_filter=type_filter,
        status_filter=status_filter,
    )


@app.route("/operator/vehicles/add", methods=["GET", "POST"])
@role_required("operator")
def operator_add_vehicle():
    """Register a new vehicle under the current transport operator."""
    operator = get_current_operator()
    form_data = {"status": "Active"}

    if request.method == "POST":
        form_data, max_cap, avail_cap, errors = _validate_vehicle_form(request.form)
        conn = get_db()
        if conn.execute(
            "SELECT id FROM vehicles WHERE UPPER(registration_number) = ?",
            (form_data["registration_number"],),
        ).fetchone():
            errors.append("A vehicle with this registration number is already registered.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "operator/add_vehicle.html", operator=operator, form_data=form_data
            )

        try:
            conn.execute(
                """
                INSERT INTO vehicles (
                    operator_id, vehicle_type, vehicle_model, registration_number,
                    max_capacity, available_capacity, status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    operator["id"],
                    form_data["vehicle_type"],
                    form_data["vehicle_model"],
                    form_data["registration_number"],
                    max_cap,
                    avail_cap,
                    form_data["status"],
                ),
            )
            conn.commit()
            flash(
                f"Vehicle {form_data['registration_number']} added to your fleet.",
                "success",
            )
            return redirect(url_for("operator_vehicles"))
        except sqlite3.Error as exc:
            conn.rollback()
            flash(f"Failed to register vehicle: {exc}", "danger")

    return render_template(
        "operator/add_vehicle.html", operator=operator, form_data=form_data
    )


@app.route("/operator/vehicles/<int:vehicle_id>/edit", methods=["GET", "POST"])
@role_required("operator")
def operator_edit_vehicle(vehicle_id):
    """Edit an existing vehicle owned by the current operator."""
    operator = get_current_operator()
    conn = get_db()
    vehicle = conn.execute(
        "SELECT * FROM vehicles WHERE id = ? AND operator_id = ?",
        (vehicle_id, operator["id"]),
    ).fetchone()

    if not vehicle:
        flash("Vehicle not found.", "danger")
        return redirect(url_for("operator_vehicles"))

    form_data = dict(vehicle)
    if request.method == "POST":
        form_data, max_cap, avail_cap, errors = _validate_vehicle_form(request.form)
        if conn.execute(
            "SELECT id FROM vehicles WHERE UPPER(registration_number) = ? AND id != ?",
            (form_data["registration_number"], vehicle_id),
        ).fetchone():
            errors.append("Another vehicle already uses this registration number.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "operator/edit_vehicle.html",
                operator=operator,
                vehicle=vehicle,
                form_data=form_data,
            )

        try:
            conn.execute(
                """
                UPDATE vehicles
                SET vehicle_type = ?, vehicle_model = ?, registration_number = ?,
                    max_capacity = ?, available_capacity = ?, status = ?
                WHERE id = ? AND operator_id = ?
                """,
                (
                    form_data["vehicle_type"],
                    form_data["vehicle_model"],
                    form_data["registration_number"],
                    max_cap,
                    avail_cap,
                    form_data["status"],
                    vehicle_id,
                    operator["id"],
                ),
            )
            conn.commit()
            flash(
                f"Vehicle {form_data['registration_number']} updated successfully.",
                "success",
            )
            return redirect(url_for("operator_vehicles"))
        except sqlite3.Error as exc:
            conn.rollback()
            flash(f"Failed to update vehicle: {exc}", "danger")

    return render_template(
        "operator/edit_vehicle.html",
        operator=operator,
        vehicle=vehicle,
        form_data=form_data,
    )


@app.route("/operator/vehicles/<int:vehicle_id>/delete", methods=["POST"])
@role_required("operator")
def operator_delete_vehicle(vehicle_id):
    """Delete a vehicle if it is not currently assigned to an in-progress delivery."""
    operator = get_current_operator()
    conn = get_db()
    vehicle = conn.execute(
        "SELECT * FROM vehicles WHERE id = ? AND operator_id = ?",
        (vehicle_id, operator["id"]),
    ).fetchone()

    if not vehicle:
        flash("Vehicle not found.", "danger")
        return redirect(url_for("operator_vehicles"))

    active_use = conn.execute(
        """
        SELECT COUNT(*) FROM requests
        WHERE vehicle_id = ? AND status IN ('Accepted', 'Processing', 'Dispatched')
        """,
        (vehicle_id,),
    ).fetchone()[0]

    if active_use > 0:
        flash(
            "Cannot delete this vehicle while it is assigned to active in-transit requests.",
            "warning",
        )
        return redirect(url_for("operator_vehicles"))

    try:
        conn.execute(
            "DELETE FROM vehicles WHERE id = ? AND operator_id = ?",
            (vehicle_id, operator["id"]),
        )
        conn.commit()
        flash(f"Vehicle {vehicle['registration_number']} deleted.", "info")
    except sqlite3.Error as exc:
        conn.rollback()
        flash(f"Could not delete vehicle: {exc}", "danger")

    return redirect(url_for("operator_vehicles"))


@app.route("/operator/requests/incoming")
@role_required("operator")
def operator_incoming_requests():
    """List pending requests awaiting Transport Operator acceptance or rejection."""
    operator = get_current_operator()
    conn = get_db()
    q = (request.args.get("q") or "").strip()

    query = """
        SELECT r.*, s.shop_name, s.city AS shop_city
        FROM requests r
        JOIN shopkeepers s ON r.shopkeeper_id = s.id
        WHERE r.status = 'Pending'
    """
    params = []
    if q:
        like = f"%{q}%"
        query += """
            AND (
                r.item_name LIKE ?
                OR r.pickup_location LIKE ?
                OR r.destination LIKE ?
                OR s.shop_name LIKE ?
            )
        """
        params.extend([like, like, like, like])

    query += " ORDER BY r.created_at DESC, r.id DESC"
    incoming = conn.execute(query, params).fetchall()

    active_vehicles = conn.execute(
        "SELECT * FROM vehicles WHERE operator_id = ? AND status = 'Active' ORDER BY vehicle_type, registration_number",
        (operator["id"],),
    ).fetchall()

    return render_template(
        "operator/incoming_requests.html",
        operator=operator,
        incoming=incoming,
        active_vehicles=active_vehicles,
        q=q,
    )


@app.route("/operator/requests/<int:req_id>")
@role_required("operator")
def operator_request_details(req_id):
    """View request details, accept/reject forms, or status update controls."""
    operator = get_current_operator()
    conn = get_db()
    req = conn.execute(
        """
        SELECT r.*, s.shop_name, s.city AS shop_city, u.full_name AS shopkeeper_name,
               u.phone AS shopkeeper_phone,
               v.vehicle_type, v.vehicle_model, v.registration_number
        FROM requests r
        JOIN shopkeepers s ON r.shopkeeper_id = s.id
        JOIN users u ON s.user_id = u.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE r.id = ? AND (r.status = 'Pending' OR r.operator_id = ?)
        """,
        (req_id, operator["id"]),
    ).fetchone()

    if not req:
        flash("Request not found or not assigned to your company.", "danger")
        return redirect(url_for("operator_incoming_requests"))

    active_vehicles = conn.execute(
        "SELECT * FROM vehicles WHERE operator_id = ? AND status = 'Active' ORDER BY vehicle_type",
        (operator["id"],),
    ).fetchall()

    timeline = conn.execute(
        """
        SELECT h.*, u.full_name AS actor_name
        FROM request_status_history h
        LEFT JOIN users u ON h.updated_by = u.id
        WHERE h.request_id = ?
        ORDER BY h.id ASC
        """,
        (req_id,),
    ).fetchall()

    return render_template(
        "operator/request_details.html",
        operator=operator,
        req=req,
        active_vehicles=active_vehicles,
        timeline=timeline,
        update_statuses=OPERATOR_UPDATE_STATUSES,
    )


@app.route("/operator/requests/<int:req_id>/accept", methods=["POST"])
@role_required("operator")
def operator_accept_request(req_id):
    """Accept a pending request, assign a vehicle, and generate a unique Tracking ID."""
    operator = get_current_operator()
    conn = get_db()

    vehicle_id = parse_positive_int(request.form.get("vehicle_id"))
    expected_delivery_date = (request.form.get("expected_delivery_date") or "").strip()

    req = conn.execute(
        "SELECT * FROM requests WHERE id = ? AND status = 'Pending'", (req_id,)
    ).fetchone()
    if not req:
        flash("This request is no longer pending.", "warning")
        return redirect(url_for("operator_incoming_requests"))

    if not vehicle_id:
        flash("Please select an active vehicle before accepting a request.", "danger")
        return redirect(url_for("operator_request_details", req_id=req_id))

    vehicle = conn.execute(
        "SELECT * FROM vehicles WHERE id = ? AND operator_id = ? AND status = 'Active'",
        (vehicle_id, operator["id"]),
    ).fetchone()
    if not vehicle:
        flash("Selected vehicle is invalid or not currently Active.", "danger")
        return redirect(url_for("operator_request_details", req_id=req_id))

    if expected_delivery_date:
        if not parse_valid_date(expected_delivery_date):
            flash("Please provide a valid expected delivery date.", "danger")
            return redirect(url_for("operator_request_details", req_id=req_id))
    else:
        expected_delivery_date = req["preferred_date"]

    try:
        tracking_id = generate_tracking_id(conn, req_id)
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE requests
            SET operator_id = ?,
                vehicle_id = ?,
                tracking_id = ?,
                expected_delivery_date = ?,
                status = 'Accepted',
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND status = 'Pending'
            """,
            (operator["id"], vehicle["id"], tracking_id, expected_delivery_date, req_id),
        )
        if cursor.rowcount == 0:
            conn.rollback()
            flash("Request was already processed by another operator.", "warning")
            return redirect(url_for("operator_incoming_requests"))

        record_status_history(
            conn,
            req_id,
            "Accepted",
            f"Accepted by {operator['company_name']} ({vehicle['vehicle_type']} - {vehicle['registration_number']}). Tracking ID: {tracking_id}.",
            session["user_id"],
        )
        conn.commit()
        flash(
            f"Request #{req_id} accepted! Generated Tracking ID: {tracking_id}",
            "success",
        )
        return redirect(url_for("operator_accepted_requests"))
    except sqlite3.Error as exc:
        conn.rollback()
        flash(f"Could not accept request: {exc}", "danger")
        return redirect(url_for("operator_incoming_requests"))


@app.route("/operator/requests/<int:req_id>/reject", methods=["POST"])
@role_required("operator")
def operator_reject_request(req_id):
    """Reject a pending request with optional reason."""
    operator = get_current_operator()
    reason = (request.form.get("rejection_reason") or "").strip()[:250]
    conn = get_db()

    cursor = conn.cursor()
    cursor.execute(
        """
        UPDATE requests
        SET operator_id = ?,
            status = 'Rejected',
            rejection_reason = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND status = 'Pending'
        """,
        (operator["id"], reason or "Capacity or route unavailable", req_id),
    )
    if cursor.rowcount == 0:
        conn.rollback()
        flash("Request is no longer pending.", "warning")
    else:
        record_status_history(
            conn,
            req_id,
            "Rejected",
            f"Rejected by {operator['company_name']}. Reason: {reason or 'Capacity or route unavailable'}.",
            session["user_id"],
        )
        conn.commit()
        flash(f"Request #{req_id} marked as Rejected.", "info")

    return redirect(url_for("operator_incoming_requests"))


@app.route("/operator/requests/accepted")
@role_required("operator")
def operator_accepted_requests():
    """List active accepted/processing/dispatched requests for this operator."""
    operator = get_current_operator()
    q = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    query = """
        SELECT r.*, s.shop_name, v.vehicle_type, v.registration_number
        FROM requests r
        JOIN shopkeepers s ON r.shopkeeper_id = s.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE r.operator_id = ? AND r.status IN ('Accepted', 'Processing', 'Dispatched')
    """
    params = [operator["id"]]

    if status_filter in ("Accepted", "Processing", "Dispatched"):
        query += " AND r.status = ?"
        params.append(status_filter)

    if q:
        like = f"%{q}%"
        query += """
            AND (
                r.item_name LIKE ?
                OR r.destination LIKE ?
                OR s.shop_name LIKE ?
                OR COALESCE(r.tracking_id, '') LIKE ?
            )
        """
        params.extend([like, like, like, like])

    query += " ORDER BY r.updated_at DESC, r.id DESC"
    accepted_list = get_db().execute(query, params).fetchall()

    return render_template(
        "operator/accepted_requests.html",
        operator=operator,
        accepted_list=accepted_list,
        q=q,
        status_filter=status_filter,
        update_statuses=OPERATOR_UPDATE_STATUSES,
    )


@app.route("/operator/requests/<int:req_id>/status", methods=["POST"])
@role_required("operator")
def operator_update_status(req_id):
    """Update delivery progress status for an accepted request."""
    operator = get_current_operator()
    new_status = (request.form.get("status") or "").strip()
    remarks = (request.form.get("remarks") or "").strip()[:250]

    if new_status not in OPERATOR_UPDATE_STATUSES:
        flash("Invalid status update option selected.", "danger")
        return redirect(url_for("operator_accepted_requests"))

    conn = get_db()
    req = conn.execute(
        "SELECT * FROM requests WHERE id = ? AND operator_id = ?",
        (req_id, operator["id"]),
    ).fetchone()

    if not req:
        flash("Request not found.", "danger")
        return redirect(url_for("operator_accepted_requests"))

    if req["status"] in ("Delivered", "Rejected", "Cancelled", "Pending"):
        flash(f"Cannot update status when request is currently {req['status']}.", "warning")
        return redirect(url_for("operator_request_details", req_id=req_id))

    if req["status"] == new_status:
        flash(f"Request is already marked as {new_status}.", "info")
        return redirect(url_for("operator_request_details", req_id=req_id))

    default_remarks = {
        "Processing": "Parcel received and being prepared for dispatch.",
        "Dispatched": "Parcel dispatched in assigned transport vehicle.",
        "Delivered": "Parcel delivered to destination by transport operator.",
    }

    try:
        conn.execute(
            """
            UPDATE requests
            SET status = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND operator_id = ?
            """,
            (new_status, req_id, operator["id"]),
        )
        record_status_history(
            conn,
            req_id,
            new_status,
            remarks or default_remarks[new_status],
            session["user_id"],
        )
        conn.commit()
        flash(
            f"Tracking {req['tracking_id']} updated to '{new_status}'.",
            "success",
        )
    except sqlite3.Error as exc:
        conn.rollback()
        flash(f"Failed to update status: {exc}", "danger")

    next_page = request.form.get("next")
    if next_page == "details":
        return redirect(url_for("operator_request_details", req_id=req_id))
    if new_status == "Delivered":
        return redirect(url_for("operator_completed_requests"))
    return redirect(url_for("operator_accepted_requests"))


@app.route("/operator/requests/completed")
@role_required("operator")
def operator_completed_requests():
    """List completed (Delivered) and optionally Rejected requests handled by this operator."""
    operator = get_current_operator()
    q = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "Delivered").strip()
    if status_filter not in ("Delivered", "Rejected", "All"):
        status_filter = "Delivered"

    query = """
        SELECT r.*, s.shop_name, v.vehicle_type, v.registration_number
        FROM requests r
        JOIN shopkeepers s ON r.shopkeeper_id = s.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE r.operator_id = ?
    """
    params = [operator["id"]]

    if status_filter == "All":
        query += " AND r.status IN ('Delivered', 'Rejected')"
    else:
        query += " AND r.status = ?"
        params.append(status_filter)

    if q:
        like = f"%{q}%"
        query += """
            AND (
                r.item_name LIKE ?
                OR r.destination LIKE ?
                OR s.shop_name LIKE ?
                OR COALESCE(r.tracking_id, '') LIKE ?
            )
        """
        params.extend([like, like, like, like])

    query += " ORDER BY r.updated_at DESC, r.id DESC"
    completed_list = get_db().execute(query, params).fetchall()

    return render_template(
        "operator/completed_requests.html",
        operator=operator,
        completed_list=completed_list,
        q=q,
        status_filter=status_filter,
    )


@app.route("/operator/profile", methods=["GET", "POST"])
@role_required("operator")
def operator_profile():
    """View and update transport operator profile and password."""
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    operator = get_current_operator()

    if request.method == "POST":
        action = request.form.get("action", "profile")
        if action == "password":
            ok, err = update_user_password(
                conn,
                user["id"],
                request.form.get("current_password"),
                request.form.get("new_password"),
                request.form.get("confirm_password"),
            )
            if ok:
                flash("Password updated successfully.", "success")
            else:
                flash(err, "danger")
            return redirect(url_for("operator_profile"))

        full_name = (request.form.get("full_name") or "").strip()
        phone = (request.form.get("phone") or "").strip()
        company_name = (request.form.get("company_name") or "").strip()
        license_number = (request.form.get("license_number") or "").strip().upper()
        service_area = (request.form.get("service_area") or "").strip()
        address = (request.form.get("address") or "").strip()

        errors = []
        if len(full_name) < 2:
            errors.append("Full name must be at least 2 characters.")
        if not is_valid_mobile(phone):
            errors.append("Please enter a valid phone number.")
        if len(company_name) < 2:
            errors.append("Company name is required.")
        if len(service_area) < 2:
            errors.append("Service area is required.")
        if len(address) < 4:
            errors.append("Office address is required.")

        if errors:
            for err in errors:
                flash(err, "danger")
        else:
            try:
                conn.execute(
                    "UPDATE users SET full_name = ?, phone = ? WHERE id = ?",
                    (full_name, phone, user["id"]),
                )
                conn.execute(
                    """
                    UPDATE transport_operators
                    SET company_name = ?, license_number = ?, service_area = ?, address = ?
                    WHERE user_id = ?
                    """,
                    (company_name, license_number, service_area, address, user["id"]),
                )
                conn.commit()
                session["full_name"] = full_name
                flash("Transport Operator profile updated successfully.", "success")
                return redirect(url_for("operator_profile"))
            except sqlite3.Error as exc:
                conn.rollback()
                flash(f"Failed to update profile: {exc}", "danger")

    return render_template(
        "operator/profile.html",
        user=user,
        operator=operator,
    )


# ---------------------------------------------------------------------------
# Administrator Routes
# ---------------------------------------------------------------------------


@app.route("/admin/dashboard")
@role_required("admin")
def admin_dashboard():
    """Administrator system-wide statistics and monitoring dashboard."""
    conn = get_db()
    stats = {
        "total_shopkeepers": conn.execute("SELECT COUNT(*) FROM shopkeepers").fetchone()[0],
        "total_operators": conn.execute("SELECT COUNT(*) FROM transport_operators").fetchone()[0],
        "tracked_deliveries": conn.execute(
            "SELECT COUNT(*) FROM requests WHERE tracking_id IS NOT NULL"
        ).fetchone()[0],
        "confirmed_deliveries": conn.execute(
            "SELECT COUNT(*) FROM requests WHERE receiver_confirmed = 1"
        ).fetchone()[0],
        "total_requests": conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0],
        "pending_requests": conn.execute(
            "SELECT COUNT(*) FROM requests WHERE status = 'Pending'"
        ).fetchone()[0],
        "completed_requests": conn.execute(
            "SELECT COUNT(*) FROM requests WHERE status = 'Delivered'"
        ).fetchone()[0],
    }

    recent_requests = conn.execute(
        """
        SELECT r.*, s.shop_name, o.company_name AS operator_name
        FROM requests r
        JOIN shopkeepers s ON r.shopkeeper_id = s.id
        LEFT JOIN transport_operators o ON r.operator_id = o.id
        ORDER BY r.updated_at DESC, r.id DESC
        LIMIT 8
        """
    ).fetchall()

    return render_template(
        "admin/dashboard.html",
        stats=stats,
        recent_requests=recent_requests,
    )


@app.route("/admin/shopkeepers")
@role_required("admin")
def admin_shopkeepers():
    """View, search, filter, and manage all registered shopkeepers."""
    q = (request.args.get("q") or "").strip()
    account_status = (request.args.get("status") or "").strip()

    query = """
        SELECT s.*, u.id AS user_id, u.full_name, u.email, u.phone, u.is_active, u.created_at AS user_created,
               (SELECT COUNT(*) FROM requests r WHERE r.shopkeeper_id = s.id) AS request_count
        FROM shopkeepers s
        JOIN users u ON s.user_id = u.id
        WHERE 1=1
    """
    params = []

    if account_status == "active":
        query += " AND u.is_active = 1"
    elif account_status == "inactive":
        query += " AND u.is_active = 0"

    if q:
        like = f"%{q}%"
        query += " AND (s.shop_name LIKE ? OR u.full_name LIKE ? OR u.email LIKE ? OR s.city LIKE ?)"
        params.extend([like, like, like, like])

    query += " ORDER BY u.created_at DESC, s.id DESC"
    shopkeepers = get_db().execute(query, params).fetchall()

    return render_template(
        "admin/shopkeepers.html",
        shopkeepers=shopkeepers,
        q=q,
        account_status=account_status,
    )


@app.route("/admin/shopkeepers/add", methods=["POST"])
@role_required("admin")
def admin_add_shopkeeper():
    """Allow Admin to create a new shopkeeper account directly."""
    full_name = (request.form.get("full_name") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    phone = (request.form.get("phone") or "").strip()
    password = request.form.get("password") or ""
    shop_name = (request.form.get("shop_name") or "").strip()
    business_type = (request.form.get("business_type") or "").strip()
    address = (request.form.get("address") or "").strip()
    city = (request.form.get("city") or "").strip()
    gst_number = (request.form.get("gst_number") or "").strip().upper()

    errors = []
    if len(full_name) < 2 or len(shop_name) < 2 or len(address) < 4 or len(city) < 2:
        errors.append("Please fill in all required owner and shop fields.")
    if not is_valid_email(email):
        errors.append("Valid email address is required.")
    if not is_valid_mobile(phone):
        errors.append("Valid phone number is required.")
    if len(password) < 6:
        errors.append("Password must be at least 6 characters.")

    conn = get_db()
    if conn.execute("SELECT id FROM users WHERE LOWER(email) = ?", (email,)).fetchone():
        errors.append("Email is already registered.")

    if errors:
        for err in errors:
            flash(err, "danger")
        return redirect(url_for("admin_shopkeepers"))

    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, phone, is_active)
            VALUES (?, ?, ?, 'shopkeeper', ?, 1)
            """,
            (full_name, email, generate_password_hash(password), phone),
        )
        cursor.execute(
            """
            INSERT INTO shopkeepers (user_id, shop_name, business_type, address, city, gst_number)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (cursor.lastrowid, shop_name, business_type, address, city, gst_number),
        )
        conn.commit()
        flash(f"Shopkeeper '{shop_name}' created successfully.", "success")
    except sqlite3.Error as exc:
        conn.rollback()
        flash(f"Failed to create shopkeeper: {exc}", "danger")

    return redirect(url_for("admin_shopkeepers"))


@app.route("/admin/operators")
@role_required("admin")
def admin_operators():
    """View, search, filter, and manage all transport operators."""
    q = (request.args.get("q") or "").strip()
    account_status = (request.args.get("status") or "").strip()

    query = """
        SELECT o.*, u.id AS user_id, u.full_name, u.email, u.phone, u.is_active, u.created_at AS user_created,
               (SELECT COUNT(*) FROM vehicles v WHERE v.operator_id = o.id) AS vehicle_count,
               (SELECT COUNT(*) FROM requests r WHERE r.operator_id = o.id) AS request_count
        FROM transport_operators o
        JOIN users u ON o.user_id = u.id
        WHERE 1=1
    """
    params = []

    if account_status == "active":
        query += " AND u.is_active = 1"
    elif account_status == "inactive":
        query += " AND u.is_active = 0"

    if q:
        like = f"%{q}%"
        query += " AND (o.company_name LIKE ? OR u.full_name LIKE ? OR u.email LIKE ? OR o.service_area LIKE ?)"
        params.extend([like, like, like, like])

    query += " ORDER BY u.created_at DESC, o.id DESC"
    operators = get_db().execute(query, params).fetchall()

    return render_template(
        "admin/operators.html",
        operators=operators,
        q=q,
        account_status=account_status,
    )


@app.route("/admin/operators/add", methods=["POST"])
@role_required("admin")
def admin_add_operator():
    """Allow Admin to create a new transport operator account directly."""
    full_name = (request.form.get("full_name") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    phone = (request.form.get("phone") or "").strip()
    password = request.form.get("password") or ""
    company_name = (request.form.get("company_name") or "").strip()
    license_number = (request.form.get("license_number") or "").strip().upper()
    service_area = (request.form.get("service_area") or "").strip()
    address = (request.form.get("address") or "").strip()

    errors = []
    if len(full_name) < 2 or len(company_name) < 2 or len(service_area) < 2 or len(address) < 4:
        errors.append("Please fill in all required operator and company fields.")
    if not is_valid_email(email):
        errors.append("Valid email address is required.")
    if not is_valid_mobile(phone):
        errors.append("Valid phone number is required.")
    if len(password) < 6:
        errors.append("Password must be at least 6 characters.")

    conn = get_db()
    if conn.execute("SELECT id FROM users WHERE LOWER(email) = ?", (email,)).fetchone():
        errors.append("Email is already registered.")

    if errors:
        for err in errors:
            flash(err, "danger")
        return redirect(url_for("admin_operators"))

    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, phone, is_active)
            VALUES (?, ?, ?, 'operator', ?, 1)
            """,
            (full_name, email, generate_password_hash(password), phone),
        )
        cursor.execute(
            """
            INSERT INTO transport_operators (user_id, company_name, license_number, service_area, address)
            VALUES (?, ?, ?, ?, ?)
            """,
            (cursor.lastrowid, company_name, license_number, service_area, address),
        )
        conn.commit()
        flash(f"Transport Operator '{company_name}' created successfully.", "success")
    except sqlite3.Error as exc:
        conn.rollback()
        flash(f"Failed to create transport operator: {exc}", "danger")

    return redirect(url_for("admin_operators"))


@app.route("/admin/users/<int:user_id>/toggle-status", methods=["POST"])
@role_required("admin")
def admin_toggle_user_status(user_id):
    """Activate or deactivate a Shopkeeper or Transport Operator account."""
    if user_id == session["user_id"]:
        flash("You cannot deactivate your own Administrator account.", "warning")
        return redirect(url_for("admin_dashboard"))

    conn = get_db()
    user = conn.execute(
        "SELECT id, full_name, role, is_active FROM users WHERE id = ?", (user_id,)
    ).fetchone()

    if not user:
        flash("Account not found.", "danger")
        return redirect(url_for("admin_dashboard"))

    new_state = 0 if user["is_active"] else 1
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, user_id))
    conn.commit()

    label = "activated" if new_state else "deactivated"
    flash(f"Account for {user['full_name']} has been {label}.", "success")

    if user["role"] == "shopkeeper":
        return redirect(url_for("admin_shopkeepers"))
    if user["role"] == "operator":
        return redirect(url_for("admin_operators"))
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/vehicles")
@role_required("admin")
def admin_vehicles():
    """View all registered vehicles across operators."""
    q = (request.args.get("q") or "").strip()
    type_filter = (request.args.get("vehicle_type") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    query = """
        SELECT v.*, o.company_name, u.full_name AS operator_owner
        FROM vehicles v
        JOIN transport_operators o ON v.operator_id = o.id
        JOIN users u ON o.user_id = u.id
        WHERE 1=1
    """
    params = []

    if type_filter in VEHICLE_TYPES:
        query += " AND v.vehicle_type = ?"
        params.append(type_filter)
    if status_filter in ("Active", "Inactive", "Maintenance"):
        query += " AND v.status = ?"
        params.append(status_filter)
    if q:
        like = f"%{q}%"
        query += " AND (v.registration_number LIKE ? OR v.vehicle_model LIKE ? OR o.company_name LIKE ?)"
        params.extend([like, like, like])

    query += " ORDER BY v.created_at DESC, v.id DESC"
    vehicles = get_db().execute(query, params).fetchall()

    return render_template(
        "admin/vehicles.html",
        vehicles=vehicles,
        q=q,
        type_filter=type_filter,
        status_filter=status_filter,
    )


@app.route("/admin/requests")
@role_required("admin")
def admin_requests():
    """Monitor all parcel requests and statuses across the platform."""
    q = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "").strip()

    query = """
        SELECT r.*, s.shop_name, o.company_name AS operator_name, v.registration_number
        FROM requests r
        JOIN shopkeepers s ON r.shopkeeper_id = s.id
        LEFT JOIN transport_operators o ON r.operator_id = o.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE 1=1
    """
    params = []

    if status_filter in REQUEST_STATUSES:
        query += " AND r.status = ?"
        params.append(status_filter)

    if q:
        like = f"%{q}%"
        query += """
            AND (
                r.item_name LIKE ?
                OR r.pickup_location LIKE ?
                OR r.destination LIKE ?
                OR s.shop_name LIKE ?
                OR COALESCE(o.company_name, '') LIKE ?
                OR COALESCE(r.tracking_id, '') LIKE ?
            )
        """
        params.extend([like, like, like, like, like, like])

    query += " ORDER BY r.created_at DESC, r.id DESC"
    requests_list = get_db().execute(query, params).fetchall()

    return render_template(
        "admin/requests.html",
        requests_list=requests_list,
        q=q,
        status_filter=status_filter,
    )


@app.route("/admin/requests/<int:req_id>")
@role_required("admin")
def admin_request_details(req_id):
    """Read-only monitoring view of a single request and its status history."""
    conn = get_db()
    req = conn.execute(
        """
        SELECT r.*, s.shop_name, s.city AS shop_city,
               su.full_name AS shopkeeper_name, su.phone AS shopkeeper_phone,
               o.company_name AS operator_name, ou.full_name AS operator_owner,
               v.vehicle_type, v.vehicle_model, v.registration_number
        FROM requests r
        JOIN shopkeepers s ON r.shopkeeper_id = s.id
        JOIN users su ON s.user_id = su.id
        LEFT JOIN transport_operators o ON r.operator_id = o.id
        LEFT JOIN users ou ON o.user_id = ou.id
        LEFT JOIN vehicles v ON r.vehicle_id = v.id
        WHERE r.id = ?
        """,
        (req_id,),
    ).fetchone()

    if not req:
        flash("Request not found.", "danger")
        return redirect(url_for("admin_requests"))

    timeline = conn.execute(
        """
        SELECT h.*, u.full_name AS actor_name, u.role AS actor_role
        FROM request_status_history h
        LEFT JOIN users u ON h.updated_by = u.id
        WHERE h.request_id = ?
        ORDER BY h.id ASC
        """,
        (req_id,),
    ).fetchall()

    return render_template(
        "admin/request_details.html",
        req=req,
        timeline=timeline,
    )


@app.route("/admin/reports")
@role_required("admin")
def admin_reports():
    """Basic SQLite aggregation reports for administrator review."""
    conn = get_db()
    total_requests = conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0]

    status_breakdown = conn.execute(
        """
        SELECT status, COUNT(*) AS count
        FROM requests
        GROUP BY status
        ORDER BY count DESC
        """
    ).fetchall()

    vehicle_breakdown = conn.execute(
        """
        SELECT vehicle_type,
               COUNT(*) AS vehicle_count,
               COALESCE(SUM(max_capacity), 0) AS total_max_capacity,
               COALESCE(SUM(available_capacity), 0) AS total_available_capacity
        FROM vehicles
        GROUP BY vehicle_type
        ORDER BY vehicle_count DESC
        """
    ).fetchall()

    operator_summary = conn.execute(
        """
        SELECT o.company_name, u.is_active,
               COUNT(DISTINCT v.id) AS total_vehicles,
               COUNT(DISTINCT r.id) AS total_assigned,
               SUM(CASE WHEN r.status = 'Delivered' THEN 1 ELSE 0 END) AS delivered_count
        FROM transport_operators o
        JOIN users u ON o.user_id = u.id
        LEFT JOIN vehicles v ON v.operator_id = o.id
        LEFT JOIN requests r ON r.operator_id = o.id
        GROUP BY o.id
        ORDER BY total_assigned DESC, o.company_name ASC
        """
    ).fetchall()

    shopkeeper_summary = conn.execute(
        """
        SELECT s.shop_name, s.city, u.is_active,
               COUNT(r.id) AS total_requests,
               SUM(CASE WHEN r.status = 'Pending' THEN 1 ELSE 0 END) AS pending_count,
               SUM(CASE WHEN r.status = 'Delivered' THEN 1 ELSE 0 END) AS delivered_count
        FROM shopkeepers s
        JOIN users u ON s.user_id = u.id
        LEFT JOIN requests r ON r.shopkeeper_id = s.id
        GROUP BY s.id
        ORDER BY total_requests DESC, s.shop_name ASC
        """
    ).fetchall()

    top_routes = conn.execute(
        """
        SELECT pickup_location, destination, COUNT(*) AS shipment_count
        FROM requests
        GROUP BY pickup_location, destination
        ORDER BY shipment_count DESC
        LIMIT 10
        """
    ).fetchall()

    return render_template(
        "admin/reports.html",
        total_requests=total_requests,
        status_breakdown=status_breakdown,
        vehicle_breakdown=vehicle_breakdown,
        operator_summary=operator_summary,
        shopkeeper_summary=shopkeeper_summary,
        top_routes=top_routes,
    )


@app.route("/admin/settings", methods=["GET", "POST"])
@role_required("admin")
def admin_settings():
    """Administrator profile settings, password update, and SQLite database overview."""
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()

    if request.method == "POST":
        action = request.form.get("action", "profile")
        if action == "password":
            ok, err = update_user_password(
                conn,
                user["id"],
                request.form.get("current_password"),
                request.form.get("new_password"),
                request.form.get("confirm_password"),
            )
            if ok:
                flash("Administrator password updated successfully.", "success")
            else:
                flash(err, "danger")
            return redirect(url_for("admin_settings"))

        full_name = (request.form.get("full_name") or "").strip()
        phone = (request.form.get("phone") or "").strip()
        if len(full_name) < 2 or not is_valid_mobile(phone):
            flash("Please provide a valid full name and phone number.", "danger")
        else:
            conn.execute(
                "UPDATE users SET full_name = ?, phone = ? WHERE id = ?",
                (full_name, phone, user["id"]),
            )
            conn.commit()
            session["full_name"] = full_name
            flash("Administrator profile updated successfully.", "success")
            return redirect(url_for("admin_settings"))

    table_counts = {
        tbl: conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
        for tbl in (
            "users",
            "shopkeepers",
            "transport_operators",
            "vehicles",
            "requests",
            "request_status_history",
        )
    }

    return render_template(
        "admin/settings.html",
        user=user,
        table_counts=table_counts,
        db_path=DATABASE_PATH,
    )


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------


@app.errorhandler(400)
def handle_bad_request(error):
    flash(getattr(error, "description", "Invalid request."), "danger")
    return redirect(request.referrer or url_for("index"))


@app.errorhandler(404)
def handle_not_found(error):
    return render_template("errors/404.html"), 404


if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="127.0.0.1", port=5000)
