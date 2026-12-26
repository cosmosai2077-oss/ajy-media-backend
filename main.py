from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import sqlite3
from datetime import datetime
import hashlib

# ==========================================
# DATABASE SETUP
# ==========================================
DATABASE_FILE = "users.db"

def init_db():
    with sqlite3.connect(DATABASE_FILE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                plan TEXT DEFAULT 'trial',
                trial_start_date TEXT NOT NULL,
                is_active INTEGER DEFAULT 1
            )
        """)

init_db()

def get_db_connection():
    conn = sqlite3.connect(DATABASE_FILE)
    conn.row_factory = sqlite3.Row
    return conn

# ==========================================
# DATA MODELS
# ==========================================
class UserRegister(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=128)

class UserLogin(BaseModel):
    username: str
    password: str

class UpgradeRequest(BaseModel):
    username: str

# ==========================================
# HELPER FUNCTIONS
# ==========================================
def hash_password(password: str) -> str:
    # NOTE: SHA-256 is retained for compatibility with the original code.
    # For production, use a password-hashing algorithm such as Argon2 or bcrypt.
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

def get_user_status(username: str):
    conn = get_db_connection()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        conn.close()

    if not user:
        return None

    if not user["is_active"]:
        raise HTTPException(status_code=403, detail="Account is inactive")

    if user["plan"] == "pro":
        return {"username": user["username"], "plan": "pro", "trial_days_left": None}

    try:
        trial_start = datetime.fromisoformat(user["trial_start_date"])
    except (TypeError, ValueError):
        raise HTTPException(status_code=500, detail="Invalid trial start date in database")

    days_used = (datetime.now() - trial_start).days
    
    FULL_TRIAL = 7
    GRACE = 3
    TOTAL_TRIAL_PLUS_GRACE = FULL_TRIAL + GRACE

    if days_used <= FULL_TRIAL:
        plan = "trial"
        days_left = FULL_TRIAL - days_used
    elif days_used <= TOTAL_TRIAL_PLUS_GRACE:
        plan = "grace"
        days_left = TOTAL_TRIAL_PLUS_GRACE - days_used
    else:
        plan = "expired"
        days_left = 0

    return {
        "username": user["username"],
        "plan": plan,
        "trial_days_left": days_left
    }


# ==========================================
# CREATE APP
# ==========================================
app = FastAPI(title="AJY Media — Subscription System")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {"message": "AJY Media API — Online Subscription System"}

@app.post("/register")
def register(user: UserRegister):
    username = user.username.strip()
    email = user.email.strip().lower()

    if not username or not email:
        raise HTTPException(status_code=400, detail="Username and email are required")

    conn = get_db_connection()
    try:
        exists = conn.execute(
            "SELECT 1 FROM users WHERE username = ? OR email = ?",
            (username, email)
        ).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="Username or email already exists")

        conn.execute("""
            INSERT INTO users (username, email, password_hash, trial_start_date)
            VALUES (?, ?, ?, ?)
        """, (username, email, hash_password(user.password), datetime.now().isoformat()))
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Registration failed: username or email already exists")
    finally:
        conn.close()

    return {"message": "Account created! Your 7-day Free Trial starts now", "username": username}

@app.post("/login")
def login(user: UserLogin):
    conn = get_db_connection()
    try:
        db_user = conn.execute(
            "SELECT username, password_hash FROM users WHERE username = ?",
            (user.username,)
        ).fetchone()
    finally:
        conn.close()

    if not db_user or db_user["password_hash"] != hash_password(user.password):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    status = get_user_status(user.username)
    return status

@app.post("/upgrade-to-pro")
def upgrade_to_pro(request: UpgradeRequest):
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "UPDATE users SET plan = 'pro' WHERE username = ? AND is_active = 1",
            (request.username,)
        )
        conn.commit()

        if cursor.rowcount == 0:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (request.username,)
            ).fetchone()
            if not exists:
                raise HTTPException(status_code=404, detail="User not found")
            raise HTTPException(status_code=403, detail="Account is inactive")
    finally:
        conn.close()

    print(f"User '{request.username}' upgraded to PRO.")
    return {"message": f"{request.username} upgraded to PRO!", "username": request.username, "plan": "pro"}

# ==========================================
# 🛠️ ADMIN DASHBOARD ENDPOINTS
# ==========================================
from pydantic import BaseModel

class AdminSetPlanRequest(BaseModel):
    username: str
    new_plan: str

@app.get("/admin/users")
def get_all_users():
    conn = get_db_connection()
    users = conn.execute("SELECT username, email, plan, trial_start_date, is_active FROM users").fetchall()
    conn.close()
    user_list = []
    for u in users:
        user_list.append({
            "username": u["username"],
            "email": u["email"],
            "plan": u["plan"],
            "trial_start_date": u["trial_start_date"],
            "is_active": u["is_active"]
        })
    return {"users": user_list}

@app.post("/admin/set-plan")
def admin_set_plan(request: AdminSetPlanRequest):
    allowed_plans = ["trial", "pro", "expired"]
    if request.new_plan not in allowed_plans:
        raise HTTPException(status_code=400, detail="Invalid plan! Must be trial, pro, or expired")
    
    conn = get_db_connection()
    cursor = conn.execute("UPDATE users SET plan = ? WHERE username = ?", (request.new_plan, request.username))
    conn.commit()
    conn.close()
    
    if cursor.rowcount == 0:
        raise HTTPException(status_code=404, detail="User not found")
    
    return {"message": f"✅ User {request.username} plan updated to {request.new_plan}!"}

# ==========================================
# 🛡️ ADMIN PASSWORD PROTECTION
# ==========================================
ADMIN_PASSWORD_HASH = hashlib.sha256(b"admin123456").hexdigest()

class AdminLoginRequest(BaseModel):
    admin_password: str

@app.post("/admin/login")
def admin_login(request: AdminLoginRequest):
    input_hash = hashlib.sha256(request.admin_password.encode("utf-8")).hexdigest()
    if input_hash != ADMIN_PASSWORD_HASH:
        raise HTTPException(status_code=401, detail="❌ Wrong admin password!")
    return {"message": "✅ Admin authenticated successfully!"}

# ==========================================
# 💰 PAYMENT WEBHOOK — Called automatically after successful payment
# ==========================================
class PaymentWebhook(BaseModel):
    username: str
    payment_method: str = "manual"

@app.post("/webhook/payment-success")
def payment_success(payload: PaymentWebhook):
    """Auto-upgrade user from trial → pro after payment"""
    username = payload.username
    
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "UPDATE users SET plan = 'pro' WHERE username = ? AND is_active = 1",
            (username,)
        )
        conn.commit()
        
        if cursor.rowcount == 0:
            exists = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
            if not exists:
                raise HTTPException(status_code=404, detail="User not found")
            raise HTTPException(status_code=403, detail="Account is inactive")
    finally:
        conn.close()
    
    print(f"💰 PAYMENT RECEIVED — {username} upgraded to PRO!")
    return {"status": "ok", "message": f"{username} is now PRO"}

