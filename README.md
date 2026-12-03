# ParcelMatch Demo

A sample multi-actor web application built with **Python Flask**, **SQLite3**, **HTML5**, **CSS3**, **Bootstrap 5**, and **JavaScript** to demonstrate the user interfaces and core database workflows of four independent actors for a BCA final-year project review.

> **Scope Note:** This application is a sample UI/workflow demonstration only. It uses straightforward relational SQLite operations without machine learning, predictive models, live GPS/maps, or external payment/SMS APIs.

---

## Technology Stack

- **Backend:** Python Flask
- **Database:** SQLite (`database/demo.db`) via Python's built-in `sqlite3`
- **Frontend:** HTML5, CSS3, Bootstrap 5, Vanilla JavaScript
- **Security:** Werkzeug PBKDF2 password hashing (`generate_password_hash` / `check_password_hash`), role-based session guards, and CSRF token validation on POST forms

---

## Demo Login Accounts

The database initializes automatically with one demonstration account per authenticated actor:

| Actor | Email | Password | Login Required? |
| :--- | :--- | :--- | :--- |
| **Shopkeeper** | `shopkeeper@parcelmatch.demo` | `Shopkeeper@123` | Yes |
| **Transport Operator** | `operator@parcelmatch.demo` | `Operator@123` | Yes |
| **Administrator** | `admin@parcelmatch.demo` | `Admin@123` | Yes |
| **Receiver** | *No account needed* | *Access via Tracking ID* | **No** |

New Shopkeeper and Transport Operator accounts can also be created manually using the **Register** page (`/register`) or from the Administrator management pages.

---

## Project Folder Structure

```text
ParcelMatch_Demo/
├── app.py
├── database.py
├── requirements.txt
├── README.md
├── database/
│   └── demo.db
├── templates/
│   ├── base.html
│   ├── public_base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── errors/
│   │   └── 404.html
│   ├── shopkeeper/
│   │   ├── dashboard.html
│   │   ├── create_request.html
│   │   ├── my_requests.html
│   │   ├── request_details.html
│   │   ├── edit_request.html
│   │   ├── request_history.html
│   │   └── profile.html
│   ├── operator/
│   │   ├── dashboard.html
│   │   ├── vehicles.html
│   │   ├── add_vehicle.html
│   │   ├── edit_vehicle.html
│   │   ├── incoming_requests.html
│   │   ├── accepted_requests.html
│   │   ├── completed_requests.html
│   │   ├── request_details.html
│   │   └── profile.html
│   ├── receiver/
│   │   └── track.html
│   └── admin/
│       ├── dashboard.html
│       ├── shopkeepers.html
│       ├── operators.html
│       ├── vehicles.html
│       ├── requests.html
│       ├── request_details.html
│       ├── reports.html
│       └── settings.html
└── static/
    ├── css/
    │   └── style.css
    ├── js/
    │   └── script.js
    └── images/
        └── logo.svg
```

---

## Database Schema

All six tables are initialized automatically inside `database/demo.db` with primary keys and foreign key constraints (`PRAGMA foreign_keys = ON`):

1. `users` — User credentials, hashed passwords, roles (`shopkeeper`, `operator`, `admin`), and active flag
2. `shopkeepers` — Shop business profile linked to `users`
3. `transport_operators` — Transport company profile linked to `users`
4. `vehicles` — Vehicles registered by transport operators with type, registration number, max capacity, and available capacity
5. `requests` — Parcel shipment requests, generated `tracking_id`, status, and receiver confirmation metadata
6. `request_status_history` — Chronological audit log of actually recorded parcel status changes (`Request Created`, `Accepted`, `Processing`, `Dispatched`, `Delivered`, `Rejected`, `Cancelled`)

---

## Installation & Execution (VS Code / Windows)

1. **Open the Project Folder**
   Open `ParcelMatch_Demo` in VS Code (`File -> Open Folder...`).

2. **Create and Activate a Virtual Environment (Recommended)**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
   *(Or use your system Python installation if Flask is already installed.)*

3. **Install Dependencies**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Run the Application**
   ```powershell
   python app.py
   ```
   `app.py` automatically creates `database/demo.db` and the demo login accounts on startup.

5. **Open in Browser**
   Visit:
   ```text
   http://127.0.0.1:5000
   ```

---

## Suggested Live Demo Walkthrough

1. **Transport Operator Vehicle Setup**
   - Sign in as `operator@parcelmatch.demo` / `Operator@123`.
   - Open **Add Vehicle**, register a vehicle (e.g., `Mini Van`, `Tata Ace Gold`, `KA01AB1234`, `750`, `750`).
   - Verify it appears in **Vehicle Management** (test Edit / Delete as needed).
2. **Shopkeeper Request Submission**
   - Sign in as `shopkeeper@parcelmatch.demo` / `Shopkeeper@123`.
   - Open **Create New Request**, fill in item, quantity, pickup, destination, preferred date, receiver name, and mobile number.
   - Verify it appears in **My Requests** as `Pending` (test editing a pending request).
3. **Transport Operator Acceptance & Tracking ID Generation**
   - Sign back in as Transport Operator and open **Incoming Requests**.
   - Click **Accept**, choose the registered vehicle, and submit.
   - A unique Tracking ID (e.g., `PM202600001`) is generated and stored in SQLite.
   - Go to **Accepted Requests** and update status through `Processing` -> `Dispatched`.
4. **Shopkeeper Copy Tracking ID**
   - Sign in as Shopkeeper and open **My Requests** or **Dashboard** to copy the generated Tracking ID.
5. **Receiver Public Tracking & Delivery Confirmation (No Login)**
   - Open `/` or `/track` without logging in.
   - Enter the Tracking ID (e.g., `PM202600001`) and click **Track**.
   - Inspect the recorded delivery timeline and click **Confirm Parcel Received**.
6. **Administrator Oversight**
   - Sign in as `admin@parcelmatch.demo` / `Admin@123`.
   - Review the 6 dashboard KPI cards, **Shopkeeper Management** / **Transport Operator Management** (activate/deactivate accounts), **Vehicle Management**, **Request Management**, and **Reports**.
