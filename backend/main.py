from fastapi import (
    FastAPI,
    HTTPException,
    Query,
    Depends,
    status
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, HttpUrl, Field
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
import re
import sqlite3
import secrets
import hashlib
import hmac
from difflib import SequenceMatcher


# =========================================================
# APPLICATION CONFIGURATION
# =========================================================

app = FastAPI(
    title="ScamShield AI",
    description="AI-Based Phishing and Scam Detection System",
    version="3.1.0"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATABASE_PATH = os.path.join(
    BASE_DIR,
    "scamshield.db"
)

SESSION_DAYS = 7
PBKDF2_ITERATIONS = 600000

security = HTTPBearer(auto_error=False)


# =========================================================
# CORS CONFIGURATION
# =========================================================

app.add_middleware(
    CORSMiddleware,
   allow_origins=[
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://scam-shield-ai-beta-fawn.vercel.app"

    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


# =========================================================
# DATABASE CONNECTION
# =========================================================

def get_db():

    conn = sqlite3.connect(DATABASE_PATH)

    conn.row_factory = sqlite3.Row

    return conn


# =========================================================
# DATABASE INITIALIZATION
# =========================================================


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            input_data TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            verdict TEXT NOT NULL DEFAULT 'Unknown',
            reasons TEXT NOT NULL DEFAULT '[]',
            result TEXT,
            created_at TEXT NOT NULL,
            user_id INTEGER
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS auth_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # Check existing users columns
    cursor.execute("PRAGMA table_info(users)")
    user_columns = {
        row["name"] for row in cursor.fetchall()
    }

    # Check existing scan history columns
    cursor.execute("PRAGMA table_info(scan_history)")
    history_columns = {
        row["name"] for row in cursor.fetchall()
    }

    # Safe scan history migrations
    if "user_id" not in history_columns:
        cursor.execute("""
            ALTER TABLE scan_history
            ADD COLUMN user_id INTEGER
        """)

    if "result" not in history_columns:
        cursor.execute("""
            ALTER TABLE scan_history
            ADD COLUMN result TEXT
        """)

    if "verdict" not in history_columns:
        cursor.execute("""
            ALTER TABLE scan_history
            ADD COLUMN verdict TEXT NOT NULL DEFAULT 'Unknown'
        """)

    if "reasons" not in history_columns:
        cursor.execute("""
            ALTER TABLE scan_history
            ADD COLUMN reasons TEXT NOT NULL DEFAULT '[]'
        """)

    conn.commit()
    conn.close()


init_db()


# =========================================================
# PASSWORD SECURITY
# =========================================================

def hash_password(password: str) -> str:

    salt = secrets.token_hex(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS
    ).hex()

    return f"{salt}${password_hash}"


def verify_password(password: str, stored_password: str) -> bool:
    try:
        salt, stored_hash = stored_password.split("$", 1)

        salt_candidates = [salt.encode("utf-8")]

        try:
            decoded_salt = bytes.fromhex(salt)
            if decoded_salt not in salt_candidates:
                salt_candidates.append(decoded_salt)
        except ValueError:
            pass

        for salt_bytes in salt_candidates:
            calculated_hash = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt_bytes,
                PBKDF2_ITERATIONS
            ).hex()

            if hmac.compare_digest(calculated_hash, stored_hash):
                return True

        return False

    except (ValueError, AttributeError):
        return False


# =========================================================
# TOKEN SECURITY
# =========================================================

def hash_token(token: str) -> str:

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_session(user_id: int) -> str:

    token = secrets.token_urlsafe(48)

    token_hash = hash_token(token)

    now = datetime.now(timezone.utc)

    expires_at = now + timedelta(
        days=SESSION_DAYS
    )

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO auth_sessions (
            user_id,
            token_hash,
            expires_at,
            created_at
        )
        VALUES (?, ?, ?, ?)
    """, (
        user_id,
        token_hash,
        expires_at.isoformat(),
        now.isoformat()
    ))

    conn.commit()
    conn.close()

    return token


# =========================================================
# CURRENT USER AUTHENTICATION
# =========================================================


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Please login."
        )

    token = credentials.credentials
    token_hash = hash_token(token)

    conn = get_db()
    cursor = conn.cursor()

    session = cursor.execute("""
        SELECT
            auth_sessions.user_id,
            auth_sessions.expires_at,
            users.id,
            users.full_name AS name,
            users.email,
            users.created_at

        FROM auth_sessions

        JOIN users
        ON users.id = auth_sessions.user_id

        WHERE auth_sessions.token_hash = ?

    """, (token_hash,)).fetchone()

    if not session:
        conn.close()
        raise HTTPException(
            status_code=401,
            detail="Session expired or invalid. Please login again."
        )

    expires_at = datetime.fromisoformat(
        session["expires_at"]
    )

    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(
            tzinfo=timezone.utc
        )

    if expires_at <= datetime.now(timezone.utc):
        cursor.execute("""
            DELETE FROM auth_sessions
            WHERE token_hash = ?
        """, (token_hash,))

        conn.commit()
        conn.close()

        raise HTTPException(
            status_code=401,
            detail="Session expired or invalid. Please login again."
        )

    user = {
        "id": session["id"],
        "name": session["name"],
        "email": session["email"],
        "created_at": session["created_at"]
    }

    conn.close()
    return user


# =========================================================
# PUBLIC USER RESPONSE
# =========================================================


def public_user(user):
    return {
        "id": user["id"],
        "name": user["full_name"],
        "email": user["email"],
        "created_at": user["created_at"]
    }


# =========================================================
# PYDANTIC MODELS
# =========================================================

class SignupRequest(BaseModel):

    name: str = Field(
        min_length=2,
        max_length=100
    )

    email: str = Field(
        min_length=5,
        max_length=254
    )

    password: str = Field(
        min_length=8,
        max_length=128
    )


class LoginRequest(BaseModel):

    email: str

    password: str


class URLRequest(BaseModel):

    url: HttpUrl


class MessageRequest(BaseModel):

    message: str = Field(
        min_length=1,
        max_length=10000
    )


class EmailRequest(BaseModel):

    sender: str

    subject: str

    body: str = Field(
        min_length=1,
        max_length=20000
    )


class CallRequest(BaseModel):

    transcript: str = Field(
        min_length=1,
        max_length=10000
    )

# =========================================================
# AUTHENTICATION ROUTES
# =========================================================

@app.post("/auth/signup")

def signup(data: SignupRequest):

    name = data.name.strip()
    email = data.email.strip().lower()

    if not re.match(
        r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$",
        email
    ):
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid email address."
        )

    if not name:
        raise HTTPException(
            status_code=400,
            detail="Name is required."
        )

    password_hash = hash_password(data.password)

    conn = get_db()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            INSERT INTO users (
                full_name,
                email,
                password_hash,
                created_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            name,
            email,
            password_hash,
            datetime.now(timezone.utc).isoformat()
        ))

        user_id = cursor.lastrowid

        conn.commit()

        user = cursor.execute("""
            SELECT *
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        conn.close()

        return {
            "message": "Account created successfully.",
            "user": public_user(user)
        }

    except sqlite3.IntegrityError:
        conn.close()

        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists."
        )

    except Exception:
        conn.close()
        raise



@app.post("/auth/login")
def login(data: LoginRequest):

    email = data.email.strip().lower()

    conn = get_db()
    cursor = conn.cursor()

    user = cursor.execute("""
        SELECT *
        FROM users
        WHERE email = ?
    """, (email,)).fetchone()

    conn.close()

    if not user or not verify_password(
        data.password,
        user["password_hash"]
    ):

        raise HTTPException(
            status_code=401,
            detail="Invalid email or password."
        )

    token = create_session(user["id"])

    return {
        "message": "Login successful.",
        "access_token": token,
        "token_type": "bearer",
        "user": public_user(user)
    }


@app.get("/auth/me")
def get_me(
    current_user=Depends(get_current_user)
):

    return {
        "authenticated": True,
        "user": current_user
    }


@app.post("/auth/logout")
def logout(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    current_user=Depends(get_current_user)
):

    token = credentials.credentials

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM auth_sessions
        WHERE token_hash = ?
    """, (hash_token(token),))

    conn.commit()
    conn.close()

    return {
        "message": "Logged out successfully."
    }


# =========================================================
# RISK CLASSIFICATION
# =========================================================

def classify_risk(score: int):

    score = max(0, min(100, int(score)))

    if score >= 60:

        return "High"

    elif score >= 30:

        return "Medium"

    return "Low"


def get_risk_description(level: str):

    descriptions = {

        "Low": "No major suspicious indicators were detected.",

        "Medium": "Some suspicious indicators were detected. Proceed carefully.",

        "High": "Multiple dangerous indicators were detected. Avoid interacting with this content."

    }

    return descriptions.get(
        level,
        "Risk assessment completed."
    )


# =========================================================
# SUSPICIOUS KEYWORDS
# =========================================================

SUSPICIOUS_KEYWORDS = [

    "login",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "password",
    "signin",
    "sign-in",
    "banking",
    "wallet",
    "payment",
    "refund",
    "reward",
    "prize",
    "free",
    "claim",
    "urgent",
    "suspended",
    "blocked",
    "confirm",
    "authenticate",
    "otp",
    "kyc",
    "gift",
    "bonus",
    "limited",
    "support",
    "recovery",
    "unlock",
    "validate"

]


# =========================================================
# KNOWN URL SHORTENERS
# =========================================================

SHORTENER_DOMAINS = {

    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
    "lnkd.in"

}


# =========================================================
# RISKY TOP LEVEL DOMAINS
# =========================================================

RISKY_TLDS = {

    "xyz",
    "top",
    "click",
    "work",
    "support",
    "rest",
    "country",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "buzz",
    "zip"

}


# =========================================================
# BRANDS PROTECTED AGAINST IMPERSONATION
# =========================================================

PROTECTED_BRANDS = {

    "paypal": [
        "paypal"
    ],

    "google": [
        "google"
    ],

    "microsoft": [
        "microsoft",
        "outlook"
    ],

    "amazon": [
        "amazon"
    ],

    "apple": [
        "apple"
    ],

    "facebook": [
        "facebook",
        "meta"
    ],

    "instagram": [
        "instagram"
    ],

    "netflix": [
        "netflix"
    ],

    "whatsapp": [
        "whatsapp"
    ],

    "telegram": [
        "telegram"
    ],

    "sbi": [
        "sbi"
    ],

    "hdfc": [
        "hdfc"
    ],

    "icici": [
        "icici"
    ],

    "axisbank": [
        "axisbank"
    ],

    "phonepe": [
        "phonepe"
    ],

    "paytm": [
        "paytm"
    ],

    "gpay": [
        "gpay"
    ]

}


# =========================================================
# BRAND SIMILARITY HELPER
# =========================================================

def normalize_domain_text(value: str):

    value = value.lower()

    value = value.replace("0", "o")
    value = value.replace("1", "l")
    value = value.replace("3", "e")
    value = value.replace("4", "a")
    value = value.replace("5", "s")
    value = value.replace("7", "t")

    return re.sub(
        r"[^a-z]",
        "",
        value
    )


def detect_brand_impersonation(hostname: str):

    hostname = hostname.lower().strip(".")

    if not hostname:
        return None

    labels = hostname.split(".")

    # Ignore official brand domains and their subdomains.
    for brand, aliases in PROTECTED_BRANDS.items():

        for alias in aliases:

            if hostname == alias + ".com":
                return None

            if hostname.endswith("." + alias + ".com"):
                return None

            if hostname == alias + ".in":
                return None

            if hostname.endswith("." + alias + ".in"):
                return None

    normalized_labels = [
        normalize_domain_text(label)
        for label in labels[:-1]
    ]

    for brand, aliases in PROTECTED_BRANDS.items():

        for alias in aliases:

            for label in normalized_labels:

                if not label:
                    continue

                similarity = SequenceMatcher(
                    None,
                    label,
                    alias
                ).ratio()

                if label == alias:

                    return {
                        "brand": brand,
                        "reason": "Brand name appears in a non-official domain."
                    }

                if similarity >= 0.84 and label != alias:

                    return {
                        "brand": brand,
                        "reason": "Possible lookalike brand domain detected."
                    }

                if alias in label and label != alias:

                    return {
                        "brand": brand,
                        "reason": "Brand name combined with suspicious domain text."
                    }

    return None


# =========================================================
# SHORTENER CHECK
# =========================================================

def is_shortener(hostname: str):

    hostname = hostname.lower().strip(".")

    return hostname in SHORTENER_DOMAINS


# =========================================================
# IP ADDRESS CHECK
# =========================================================

def is_ip_address(hostname: str):

    try:

        ipaddress.ip_address(hostname)

        return True

    except ValueError:

        return False


# =========================================================
# DOMAIN KEYWORD CHECK
# =========================================================

def count_suspicious_keywords(text: str):

    text = text.lower()

    return [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in text
    ]


# =========================================================
# COMMON RISK RESULT FORMAT
# =========================================================

def build_risk_result(
    score: int,
    scan_type: str,
    details: list,
    extra=None
):

    score = max(
        0,
        min(100, int(score))
    )

    level = classify_risk(score)

    result = {

        "scan_type": scan_type,

        "risk_score": score,

        "risk_level": level,

        "status": level,

        "description": get_risk_description(level),

        "details": details,

        "recommendation": get_risk_description(level),

        "detection_method": "Enhanced rule-based analysis",

        "disclaimer": (
            "This result is based on heuristic analysis. "
            "It is not a guarantee of safety and does not use "
            "live threat-intelligence or a trained ML model."
        )

    }

    if extra:

        result.update(extra)

    return result

# =========================================================
# SAVE SCAN HISTORY
# =========================================================


def save_scan(
    user_id: int,
    scan_type: str,
    input_data: dict,
    result: dict
):
    conn = get_db()
    cursor = conn.cursor()

    result_json = json.dumps(result)

    verdict = str(
        result.get("verdict")
        or result.get("risk_level")
        or "Unknown"
    )

    reasons = result.get("reasons", [])

    if not isinstance(reasons, str):
        reasons = json.dumps(reasons)

    cursor.execute("""
        INSERT INTO scan_history (
            scan_type,
            input_data,
            risk_score,
            risk_level,
            verdict,
            reasons,
            result,
            created_at,
            user_id
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_type,
        json.dumps(input_data),
        result.get("risk_score", 0),
        result.get("risk_level", "Unknown"),
        verdict,
        reasons,
        result_json,
        datetime.now(timezone.utc).isoformat(),
        user_id
    ))

    scan_id = cursor.lastrowid

    conn.commit()
    conn.close()

    result["scan_id"] = scan_id

    return result


# =========================================================
# URL SCANNER ENGINE
# =========================================================

def analyze_url(url: str):

    score = 0
    details = []

    try:

        parsed = urlparse(url)

        hostname = (parsed.hostname or "").lower()

        if not hostname:

            return build_risk_result(
                100,
                "URL",
                ["Invalid or unreadable URL."]
            )

        # -------------------------------------------------
        # HTTPS CHECK
        # -------------------------------------------------

        if parsed.scheme.lower() != "https":

            score += 10

            details.append(
                "Website does not use HTTPS encryption."
            )

        else:

            details.append(
                "Website uses HTTPS encryption."
            )

        # -------------------------------------------------
        # IP ADDRESS CHECK
        # -------------------------------------------------

        if is_ip_address(hostname):

            score += 30

            details.append(
                "URL uses a direct IP address instead of a domain name."
            )

        # -------------------------------------------------
        # USER INFORMATION IN URL
        # -------------------------------------------------

        if "@" in url:

            score += 25

            details.append(
                "URL contains @ symbol which may hide the real destination."
            )

        # -------------------------------------------------
        # PUNYCODE CHECK
        # -------------------------------------------------

        if "xn--" in hostname:

            score += 20

            details.append(
                "Domain contains Punycode characters."
            )

        # -------------------------------------------------
        # SUBDOMAIN CHECK
        # -------------------------------------------------

        domain_parts = hostname.split(".")

        if len(domain_parts) >= 5:

            score += 15

            details.append(
                "URL contains an unusually large number of subdomains."
            )

        elif len(domain_parts) == 4:

            score += 5

            details.append(
                "URL contains multiple subdomains."
            )

        # -------------------------------------------------
        # SHORTENER CHECK
        # -------------------------------------------------

        if is_shortener(hostname):

            score += 20

            details.append(
                "URL uses a known URL shortening service."
            )

        # -------------------------------------------------
        # RISKY TLD CHECK
        # -------------------------------------------------

        extension = hostname.split(".")[-1]

        if extension in RISKY_TLDS:

            score += 15

            details.append(
                f"Domain uses a potentially risky extension: .{extension}"
            )

        # -------------------------------------------------
        # BRAND IMPERSONATION CHECK
        # -------------------------------------------------

        brand_result = detect_brand_impersonation(
            hostname
        )

        if brand_result:

            score += 45

            details.append(
                "Possible impersonation of "
                + brand_result["brand"]
                + ": "
                + brand_result["reason"]
            )

        # -------------------------------------------------
        # SUSPICIOUS DOMAIN KEYWORDS
        # -------------------------------------------------

        domain_keywords = count_suspicious_keywords(
            hostname
        )

        if domain_keywords:

            keyword_score = min(
                len(domain_keywords) * 5,
                20
            )

            score += keyword_score

            details.append(
                "Suspicious words found in domain: "
                + ", ".join(domain_keywords)
            )

        # -------------------------------------------------
        # PATH AND QUERY ANALYSIS
        # -------------------------------------------------

        path_and_query = (
            parsed.path + " " + parsed.query
        ).lower()

        path_keywords = count_suspicious_keywords(
            path_and_query
        )

        if path_keywords:

            keyword_score = min(
                len(path_keywords) * 3,
                15
            )

            score += keyword_score

            details.append(
                "Suspicious words found in URL path/query: "
                + ", ".join(path_keywords)
            )

        # -------------------------------------------------
        # URL LENGTH CHECK
        # -------------------------------------------------

        if len(url) > 200:

            score += 15

            details.append(
                "URL is unusually long."
            )

        elif len(url) > 100:

            score += 5

            details.append(
                "URL length is relatively large."
            )

        # -------------------------------------------------
        # EXECUTABLE FILE CHECK
        # -------------------------------------------------

        dangerous_extensions = [

            ".exe",
            ".scr",
            ".bat",
            ".cmd",
            ".msi",
            ".apk",
            ".vbs",
            ".ps1",
            ".jar"

        ]

        if any(
            parsed.path.lower().endswith(ext)
            for ext in dangerous_extensions
        ):

            score += 20

            details.append(
                "URL points to a potentially dangerous executable file."
            )

        # -------------------------------------------------
        # MULTIPLE HYPHENS CHECK
        # -------------------------------------------------

        if hostname.count("-") >= 3:

            score += 10

            details.append(
                "Domain contains an unusually high number of hyphens."
            )

        # -------------------------------------------------
        # FINAL RESULT
        # -------------------------------------------------

        if not details:

            details.append(
                "No major suspicious indicators detected."
            )

        return build_risk_result(
            score,
            "URL",
            details,
            {
                "url": url,
                "domain": hostname,
                "detection_method": "Advanced rule-based URL analysis"
            }
        )

    except Exception as error:

        return build_risk_result(
            0,
            "URL",
            [
                "Unable to completely analyze the supplied URL.",
                str(error)
            ],
            {
                "url": url
            }
        )


# =========================================================
# URL SCANNER API
# =========================================================

@app.post("/scan", include_in_schema=False)
@app.post("/scan/url")
def scan_url(
    data: URLRequest,
    current_user=Depends(get_current_user)
):
    url = str(data.url)

    result = analyze_url(url)

    return save_scan(
        current_user["id"],
        "URL",
        {"url": url},
        result
    )
    # =========================================================
# SMS SCANNER ENGINE
# =========================================================

SMS_SCAM_KEYWORDS = {

    "urgent": 10,
    "immediately": 10,
    "click here": 15,
    "verify now": 15,
    "account blocked": 20,
    "account suspended": 20,
    "claim reward": 15,
    "free gift": 15,
    "won prize": 15,
    "lottery": 15,
    "otp": 10,
    "share otp": 25,
    "bank account": 10,
    "kyc": 10,
    "update kyc": 20,
    "send money": 20,
    "transfer money": 20,
    "refund": 10,
    "cashback": 10,
    "upi": 10,
    "pin": 10,
    "password": 10,
    "suspended": 15,
    "limited time": 10,
    "act now": 10

}


def analyze_sms(message: str):

    score = 0
    details = []

    text = message.lower()

    # Keyword analysis
    for keyword, points in SMS_SCAM_KEYWORDS.items():

        if keyword in text:

            score += points

            details.append(
                f"Suspicious keyword detected: {keyword}"
            )

    # URL detection
    urls = re.findall(
        r"https?://[^\s]+|www\.[^\s]+",
        text
    )

    if urls:

        score += min(
            len(urls) * 10,
            20
        )

        details.append(
            "Message contains one or more links."
        )

    # OTP sharing request
    if (
        "otp" in text
        and any(
            word in text
            for word in ["share", "send", "tell", "provide"]
        )
    ):

        score += 20

        details.append(
            "Message may be requesting sensitive OTP information."
        )

    # Money request
    money_words = [
        "pay",
        "payment",
        "transfer",
        "send money",
        "deposit"
    ]

    if any(word in text for word in money_words):

        score += 10

        details.append(
            "Message contains financial transaction language."
        )

    # Threatening language
    threat_words = [
        "blocked",
        "suspended",
        "legal action",
        "police",
        "arrest",
        "expire"
    ]

    if any(word in text for word in threat_words):

        score += 10

        details.append(
            "Message uses threatening or pressure-based language."
        )

    # Final result
    if not details:

        details.append(
            "No major suspicious SMS indicators detected."
        )

    return build_risk_result(
        score,
        "SMS",
        details,
        {
            "message": message,
            "detection_method": "Rule-based SMS scam analysis"
        }
    )


# =========================================================
# SMS SCANNER API
# =========================================================

@app.post("/scan-message", include_in_schema=False)
@app.post("/scan/sms", include_in_schema=False)
@app.post("/scan/message")
def scan_sms(
    data: MessageRequest,
    current_user=Depends(get_current_user)
):
    result = analyze_sms(data.message)

    return save_scan(
        current_user["id"],
        "SMS",
        {"message": data.message},
        result
    )


# =========================================================
# EMAIL SCANNER ENGINE
# =========================================================

EMAIL_SCAM_KEYWORDS = {

    "verify your account": 15,
    "account suspended": 20,
    "account blocked": 20,
    "password expired": 15,
    "reset your password": 10,
    "urgent action required": 20,
    "click here": 10,
    "claim your reward": 15,
    "congratulations": 5,
    "you have won": 15,
    "lottery": 15,
    "bank details": 15,
    "credit card": 10,
    "social security": 10,
    "update your kyc": 20,
    "confirm your identity": 15,
    "payment failed": 10,
    "refund pending": 10,
    "wire transfer": 15,
    "gift card": 15,
    "confidential information": 10,
    "login immediately": 15

}


def analyze_email(
    sender: str,
    subject: str,
    body: str
):

    score = 0
    details = []

    sender = sender.strip().lower()
    subject = subject.strip()
    body = body.strip()

    full_text = (
        subject + " " + body
    ).lower()

    # -----------------------------------------------------
    # SENDER EMAIL VALIDATION
    # -----------------------------------------------------

    email_match = re.search(
        r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}",
        sender
    )

    if not email_match:

        score += 25

        details.append(
            "Sender email address appears invalid."
        )

    else:

        sender_domain = sender.split("@")[-1].lower()

        # -------------------------------------------------
        # BRAND IMPERSONATION
        # -------------------------------------------------

        brand_result = detect_brand_impersonation(
            sender_domain
        )

        if brand_result:

            score += 40

            details.append(
                "Sender may be impersonating "
                + brand_result["brand"]
                + "."
            )

        # -------------------------------------------------
        # SUSPICIOUS SENDER DOMAIN
        # -------------------------------------------------

        domain_extension = sender_domain.split(".")[-1]

        if domain_extension in RISKY_TLDS:

            score += 15

            details.append(
                "Sender uses a potentially risky domain extension."
            )

        if sender_domain.startswith("xn--"):

            score += 20

            details.append(
                "Sender domain contains Punycode."
            )

    # -----------------------------------------------------
    # SUBJECT ANALYSIS
    # -----------------------------------------------------

    if not subject:

        score += 5

        details.append(
            "Email subject is empty."
        )

    elif any(
        word in subject.lower()
        for word in [
            "urgent",
            "immediate",
            "warning",
            "suspended",
            "action required"
        ]
    ):

        score += 10

        details.append(
            "Email subject uses urgent or pressure-based language."
        )

    # -----------------------------------------------------
    # EMAIL KEYWORD ANALYSIS
    # -----------------------------------------------------

    for keyword, points in EMAIL_SCAM_KEYWORDS.items():

        if keyword in full_text:

            score += points

            details.append(
                f"Suspicious email phrase detected: {keyword}"
            )

    # -----------------------------------------------------
    # EMAIL URL ANALYSIS
    # -----------------------------------------------------

    urls = re.findall(
        r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
        body,
        re.IGNORECASE
    )

    if urls:

        score += min(
            len(urls) * 10,
            25
        )

        details.append(
            "Email contains external links. Verify them before opening."
        )

        for url in urls[:5]:

            normalized_url = (
                url if "://" in url else "https://" + url
            )

            try:

                hostname = (
                    urlparse(normalized_url).hostname or ""
                ).lower()

                brand_result = detect_brand_impersonation(
                    hostname
                )

                if brand_result:

                    score += 20

                    details.append(
                        "Email link may impersonate "
                        + brand_result["brand"]
                        + "."
                    )

            except Exception:

                pass

    # -----------------------------------------------------
    # ATTACHMENT INDICATORS
    # -----------------------------------------------------

    dangerous_extensions = [
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".msi",
        ".apk",
        ".js",
        ".vbs"
    ]

    if any(
        extension in full_text
        for extension in dangerous_extensions
    ):

        score += 20

        details.append(
            "Email mentions a potentially dangerous attachment type."
        )

    # -----------------------------------------------------
    # FINAL RESULT
    # -----------------------------------------------------

    if not details:

        details.append(
            "No major suspicious email indicators detected."
        )

    return build_risk_result(
        score,
        "EMAIL",
        details,
        {
            "sender": sender,
            "subject": subject,
            "detection_method": "Rule-based email phishing analysis"
        }
    )


# =========================================================
# EMAIL SCANNER API
# =========================================================

@app.post("/scan-email", include_in_schema=False)
@app.post("/scan/email")
def scan_email(
    data: EmailRequest,
    current_user=Depends(get_current_user)
):
    result = analyze_email(
        data.sender,
        data.subject,
        data.body
    )

    return save_scan(
        current_user["id"],
        "EMAIL",
        {
            "sender": data.sender,
            "subject": data.subject,
            "body": data.body
        },
        result
    )
    # =========================================================
# CALL SCANNER ENGINE
# =========================================================

CALL_SCAM_KEYWORDS = {

    "share your otp": 25,
    "tell me your otp": 25,
    "bank account details": 20,
    "atm pin": 25,
    "card number": 20,
    "cvv": 20,
    "account blocked": 20,
    "kyc update": 20,
    "police case": 20,
    "digital arrest": 25,
    "arrest warrant": 25,
    "pay immediately": 20,
    "transfer money": 20,
    "remote access": 25,
    "screen sharing": 15,
    "anydesk": 20,
    "teamviewer": 20,
    "refund processing": 15,
    "lottery winner": 15,
    "prize money": 15,
    "verification code": 15,
    "password": 10,
    "upi pin": 25,
    "send money": 20

}


def analyze_call(transcript: str):

    score = 0

    details = []

    text = transcript.lower()

    # -----------------------------------------------------
    # SCAM KEYWORD ANALYSIS
    # -----------------------------------------------------

    for keyword, points in CALL_SCAM_KEYWORDS.items():

        if keyword in text:

            score += points

            details.append(
                f"Suspicious call phrase detected: {keyword}"
            )

    # -----------------------------------------------------
    # OTP REQUEST
    # -----------------------------------------------------

    if (
        "otp" in text
        and any(
            word in text
            for word in [
                "share",
                "tell",
                "provide",
                "send",
                "read"
            ]
        )
    ):

        score += 20

        details.append(
            "Caller may be attempting to obtain an OTP."
        )

    # -----------------------------------------------------
    # FINANCIAL PRESSURE
    # -----------------------------------------------------

    financial_words = [

        "transfer",
        "payment",
        "deposit",
        "send money",
        "upi",
        "bank"

    ]

    if sum(
        word in text
        for word in financial_words
    ) >= 2:

        score += 15

        details.append(
            "Call contains multiple financial transaction indicators."
        )

    # -----------------------------------------------------
    # THREATS AND INTIMIDATION
    # -----------------------------------------------------

    threat_words = [

        "arrest",
        "police",
        "court",
        "legal action",
        "warrant",
        "case registered",
        "account freeze",
        "digital arrest"

    ]

    if any(
        word in text
        for word in threat_words
    ):

        score += 20

        details.append(
            "Caller may be using threats or intimidation."
        )

    # -----------------------------------------------------
    # REMOTE ACCESS REQUEST
    # -----------------------------------------------------

    remote_access_words = [

        "anydesk",
        "teamviewer",
        "remote access",
        "screen sharing",
        "install this application"

    ]

    if any(
        word in text
        for word in remote_access_words
    ):

        score += 20

        details.append(
            "Caller may be requesting remote access to your device."
        )

    # -----------------------------------------------------
    # URGENCY ANALYSIS
    # -----------------------------------------------------

    urgency_words = [

        "immediately",
        "right now",
        "urgent",
        "within 10 minutes",
        "last chance",
        "do it now"

    ]

    if any(
        word in text
        for word in urgency_words
    ):

        score += 10

        details.append(
            "Caller uses urgency or pressure-based language."
        )

    # -----------------------------------------------------
    # FINAL RESULT
    # -----------------------------------------------------

    if not details:

        details.append(
            "No major suspicious call indicators detected."
        )

    return build_risk_result(
        score,
        "CALL",
        details,
        {
            "transcript": transcript,
            "detection_method": "Rule-based call scam analysis"
        }
    )


# =========================================================
# CALL SCANNER API
# =========================================================

@app.post("/scan-call", include_in_schema=False)
@app.post("/scan/call")
def scan_call(
    data: CallRequest,
    current_user=Depends(get_current_user)
):
    result = analyze_call(data.transcript)

    return save_scan(
        current_user["id"],
        "CALL",
        {"transcript": data.transcript},
        result
    )


# =========================================================
# SCAN HISTORY API
# =========================================================

@app.get("/history")

def get_history(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    current_user=Depends(get_current_user)
):
    conn = get_db()
    cursor = conn.cursor()

    rows = cursor.execute("""
        SELECT *
        FROM scan_history
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT ? OFFSET ?
    """, (
        current_user["id"],
        limit,
        offset
    )).fetchall()

    total = cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE user_id = ?
    """, (
        current_user["id"],
    )).fetchone()[0]

    conn.close()

    history = []

    for row in rows:
        try:
            input_data = json.loads(row["input_data"])
        except (ValueError, TypeError):
            input_data = {}

        try:
            result = json.loads(row["result"]) if row["result"] else {}
        except (ValueError, TypeError):
            result = {}

        # Support older database records
        if not result:
            result = {
                "risk_score": row["risk_score"],
                "risk_level": row["risk_level"],
                "verdict": row["verdict"],
                "reasons": row["reasons"]
            }

        history.append({
            "id": row["id"],
            "scan_type": row["scan_type"],
            "input_data": input_data,
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "verdict": row["verdict"],
            "reasons": row["reasons"],
            "result": result,
            "created_at": row["created_at"]
        })

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "history": history
    }

# =========================================================
# SINGLE HISTORY RECORD
# =========================================================

@app.get("/history/{scan_id}")

def get_single_history(
    scan_id: int,
    current_user=Depends(get_current_user)
):
    conn = get_db()
    cursor = conn.cursor()

    row = cursor.execute("""
        SELECT *
        FROM scan_history
        WHERE id = ?
        AND user_id = ?
    """, (
        scan_id,
        current_user["id"]
    )).fetchone()

    conn.close()

    if not row:
        raise HTTPException(
            status_code=404,
            detail="Scan record not found."
        )

    try:
        input_data = json.loads(row["input_data"])
    except (ValueError, TypeError):
        input_data = {}

    try:
        result = json.loads(row["result"]) if row["result"] else {}
    except (ValueError, TypeError):
        result = {}

    if not result:
        result = {
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "verdict": row["verdict"],
            "reasons": row["reasons"]
        }

    return {
        "id": row["id"],
        "scan_type": row["scan_type"],
        "input_data": input_data,
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "verdict": row["verdict"],
        "reasons": row["reasons"],
        "result": result,
        "created_at": row["created_at"]
    }
    
    
# =========================================================
# DASHBOARD STATISTICS API
# =========================================================

@app.get("/stats")
def get_dashboard_stats(
    current_user=Depends(get_current_user)
):
    conn = get_db()
    cursor = conn.cursor()

    try:
        rows = cursor.execute("""
            SELECT scan_type, risk_level, verdict
            FROM scan_history
            WHERE user_id = ?
        """, (current_user["id"],)).fetchall()

        total_scans = len(rows)
        safe_scans = 0
        medium_scans = 0
        high_scans = 0

        scans_by_type = {
            "URL": 0,
            "SMS": 0,
            "EMAIL": 0,
            "CALL": 0
        }

        for row in rows:
            risk = str(
                row["risk_level"] or row["verdict"] or ""
            ).lower()

            scan_type = str(row["scan_type"] or "").upper()

            # Count scan types
            if scan_type in scans_by_type:
                scans_by_type[scan_type] += 1

            # Count risk categories
            if "medium" in risk or "moderate" in risk:
                medium_scans += 1

            elif (
                "high" in risk
                or "critical" in risk
                or "danger" in risk
            ):
                high_scans += 1

            elif (
                "low" in risk
                or "safe" in risk
                or "clean" in risk
            ):
                safe_scans += 1

        return {
            "total_scans": total_scans,
            "safe_scans": safe_scans,
            "low_risk": safe_scans,
            "low_scans": safe_scans,
            "medium_risk": medium_scans,
            "medium_scans": medium_scans,
            "high_risk": high_scans,
            "high_scans": high_scans,
            "threats_detected": high_scans,
            "scans_by_type": scans_by_type
        }

    finally:
        conn.close()


@app.get("/health")
def health_check():
    try:
        conn = get_db()
        conn.execute("SELECT 1")
        conn.close()

        return {
            "status": "healthy",
            "backend": "online",
            "database": "connected"
        }

    except Exception as e:
        return {
            "status": "unhealthy",
            "backend": "online",
            "database": "disconnected",
            "error": str(e)
        }