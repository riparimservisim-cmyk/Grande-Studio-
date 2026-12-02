import base64
import json
import os
import queue
import random
import secrets
import smtplib
import sqlite3
import string
import struct
import threading
import time
import zlib
from datetime import datetime, timedelta
from email.message import EmailMessage
from functools import wraps
from flask import Flask, request, redirect, url_for, session, Response, jsonify, send_from_directory, stream_with_context
from werkzeug.security import generate_password_hash, check_password_hash

try:
    from PIL import Image, ImageFilter, ImageDraw
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    from pywebpush import webpush, WebPushException
    from py_vapid import Vapid
    from cryptography.hazmat.primitives import serialization
    HAS_WEBPUSH = True
except ImportError:
    HAS_WEBPUSH = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", BASE_DIR)
STATIC_DIR = os.path.join(BASE_DIR, "static")
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

SCRIPT_MTIME = os.path.getmtime(__file__) if os.path.exists(__file__) else 0
IG_USERNAME = "grande_studio3"
IG_WEB_URL = f"https://www.instagram.com/{IG_USERNAME}/"
IG_APP_URL = f"instagram://user?username={IG_USERNAME}"

app = Flask(__name__, static_folder=STATIC_DIR)
def _load_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    key_path = os.path.join(DATA_DIR, "secret_key.txt")
    try:
        if os.path.exists(key_path):
            with open(key_path, "r", encoding="utf-8") as f:
                val = f.read().strip()
                if val:
                    return val
        val = secrets.token_hex(32)
        with open(key_path, "w", encoding="utf-8") as f:
            f.write(val)
        return val
    except Exception:
        return secrets.token_hex(32)


app.secret_key = _load_secret_key()
app.permanent_session_lifetime = timedelta(days=3650)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=3650)

DB_PATH = os.path.join(DATA_DIR, "grande_studio.db")
VAPID_KEYS_PATH = os.path.join(DATA_DIR, "vapid_keys.json")

WORK_START = "09:00"
WORK_END = "18:30"
SLOT_STEP_MIN = 30

SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER or "noreply@grandestudio.local")

FAILED_LOGIN_TRACKER: dict[str, list[float]] = {}
MAX_FAILED_ATTEMPTS = 5
LOCK_WINDOW_SECONDS = 300

# ==============================================================================
# REAL-TIME SSE BROKER (Dërgim i menjëhershëm < 0.2s Admin <-> Klient)
# ==============================================================================
SSE_LOCK = threading.Lock()
ADMIN_SSE_SUBSCRIBERS: list[queue.Queue] = []
CLIENT_SSE_SUBSCRIBERS: dict[str, list[queue.Queue]] = {}


def publish_realtime_event(target_role: str, payload: dict, client_contact: str = "") -> None:
    """Dërgon ngjarjen në kohë reale tek të gjitha pajisjet e lidhura (Admin ose Klient)."""
    msg = json.dumps(payload, ensure_ascii=False)
    with SSE_LOCK:
        if target_role == "admin":
            dead = []
            for q in ADMIN_SSE_SUBSCRIBERS:
                try:
                    q.put_nowait(msg)
                except Exception:
                    dead.append(q)
            for q in dead:
                if q in ADMIN_SSE_SUBSCRIBERS:
                    ADMIN_SSE_SUBSCRIBERS.remove(q)
        else:
            norm = (client_contact or "").strip().lower()
            targets = list(CLIENT_SSE_SUBSCRIBERS.get(norm, []))
            for q in targets:
                try:
                    q.put_nowait(msg)
                except Exception:
                    pass


def run_async_push(fn, *args, **kwargs) -> None:
    """Ekzekuton Web Push në sfond që përgjigjja HTTP të jetë e menjëhershme."""
    t = threading.Thread(target=fn, args=args, kwargs=kwargs, daemon=True)
    t.start()


VAPID_SUBJECT = os.environ.get("VAPID_SUBJECT", "mailto:grandestudio.admin@gmail.com")


def get_vapid_keys() -> dict:
    """Gjeneron ose ngarkon çelësat VAPID për Web Push Notifications."""
    env_priv = (os.environ.get("VAPID_PRIVATE_KEY") or "").replace("\\n", "\n").strip()
    env_pub = (os.environ.get("VAPID_PUBLIC_KEY") or "").strip()
    if env_priv and env_pub:
        return {"private_key": env_priv, "public_key": env_pub}
    if os.path.exists(VAPID_KEYS_PATH):
        try:
            with open(VAPID_KEYS_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if data.get("private_key") and data.get("public_key"):
                    return data
        except Exception:
            pass

    if HAS_WEBPUSH:
        try:
            vapid = Vapid()
            vapid.generate_keys()
            priv_pem = vapid.private_pem().decode("utf-8")
            pub_raw = vapid.public_key.public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
            pub_b64 = base64.urlsafe_b64encode(pub_raw).rstrip(b"=").decode("utf-8")
            keys = {"private_key": priv_pem, "public_key": pub_b64}
            with open(VAPID_KEYS_PATH, "w", encoding="utf-8") as f:
                json.dump(keys, f)
            return keys
        except Exception as e:
            print(f"[VAPID] Gabim gjatë gjenerimit të çelësave: {e}")

    return {"private_key": "", "public_key": ""}


def is_login_locked(client_ip: str) -> tuple[bool, int]:
    now = time.time()
    attempts = [t for t in FAILED_LOGIN_TRACKER.get(client_ip, []) if now - t < LOCK_WINDOW_SECONDS]
    FAILED_LOGIN_TRACKER[client_ip] = attempts
    if len(attempts) >= MAX_FAILED_ATTEMPTS:
        remaining = int(LOCK_WINDOW_SECONDS - (now - attempts[0]))
        return True, max(1, remaining)
    return False, 0


def record_failed_login(client_ip: str) -> None:
    now = time.time()
    attempts = [t for t in FAILED_LOGIN_TRACKER.get(client_ip, []) if now - t < LOCK_WINDOW_SECONDS]
    attempts.append(now)
    FAILED_LOGIN_TRACKER[client_ip] = attempts


def clear_failed_login(client_ip: str) -> None:
    FAILED_LOGIN_TRACKER.pop(client_ip, None)


def _remove_solid_white_background(img: "Image.Image") -> "Image.Image":
    """Heq sfondin e bardhë ose pothuajse të bardhë nga një imazh PNG/JPG duke ruajtur transparencën dhe skajet."""
    rgba = img.convert("RGBA")
    px = rgba.load()
    w, h = rgba.size

    # Kontrollo nëse imazhi ka tashmë transparencë të dukshme
    transparent_pixels = 0
    sample_step = max(1, (w * h) // 4000)
    sampled = 0
    for y in range(0, h, max(1, h // 60)):
        for x in range(0, w, max(1, w // 60)):
            sampled += 1
            if px[x, y][3] < 245:
                transparent_pixels += 1
    if sampled > 0 and (transparent_pixels / sampled) > 0.08:
        return rgba

    # Pastro sfondin e bardhë duke llogaritur alfa të butë bazuar në ndriçimin e piksellit
    for y in range(h):
        for x in range(w):
            r, g, b, a = px[x, y]
            if a == 0:
                continue
            min_c = min(r, g, b)
            max_c = max(r, g, b)
            # Nëse është nuancë shumë e bardhë / e çelët pa ngjyrë të ngopur
            if min_c >= 238 and (max_c - min_c) <= 18:
                px[x, y] = (r, g, b, 0)
            elif min_c >= 210 and (max_c - min_c) <= 22:
                alpha_factor = max(0.0, min(1.0, (238 - min_c) / 28.0))
                px[x, y] = (r, g, b, int(a * alpha_factor))
    return rgba


def prepare_clean_nails_asset() -> str | None:
    clean_path = os.path.join(STATIC_DIR, "thonjet_clean.png")
    custom_png_candidates = [
        os.path.join(STATIC_DIR, "logo_grande.png"),
        os.path.join(BASE_DIR, "logo_grande.png"),
        os.path.join(STATIC_DIR, "thonjet_logo.png"),
        os.path.join(BASE_DIR, "thonjet_logo.png"),
    ]
    custom_png = next((p for p in custom_png_candidates if os.path.exists(p)), None)

    if custom_png and HAS_PIL:
        try:
            img = Image.open(custom_png).convert("RGBA")
            img = _remove_solid_white_background(img)
            bbox = img.getbbox()
            if bbox:
                img = img.crop(bbox)
            img.thumbnail((480, 260), Image.Resampling.LANCZOS)
            img.save(clean_path, "PNG")
            return "/static/thonjet_clean.png"
        except Exception:
            pass

    if os.path.exists(clean_path) and HAS_PIL:
        try:
            img = Image.open(clean_path).convert("RGBA")
            cleaned = _remove_solid_white_background(img)
            bbox = cleaned.getbbox()
            if bbox:
                cleaned = cleaned.crop(bbox)
            cleaned.thumbnail((480, 260), Image.Resampling.LANCZOS)
            cleaned.save(clean_path, "PNG")
            return "/static/thonjet_clean.png"
        except Exception:
            return "/static/thonjet_clean.png"
    elif os.path.exists(clean_path):
        return "/static/thonjet_clean.png"

    candidates = [
        os.path.join(BASE_DIR, "thonjët.jpg"),
        os.path.join(BASE_DIR, "Thonjët.jpg"),
        os.path.join(BASE_DIR, "thonjet.jpg"),
        os.path.join(BASE_DIR, "Thonjet.jpg"),
        os.path.join(BASE_DIR, "thonjët.png"),
        os.path.join(BASE_DIR, "thonjet.png"),
        os.path.join(STATIC_DIR, "thonjët.jpg"),
        os.path.join(STATIC_DIR, "Thonjët.jpg"),
        os.path.join(STATIC_DIR, "thonjet.jpg"),
    ]

    src_file = next((p for p in candidates if os.path.exists(p)), None)
    if not src_file:
        return None

    if HAS_PIL:
        try:
            img = Image.open(src_file).convert("RGBA")
            img = _remove_solid_white_background(img)
            bbox = img.getbbox()
            if bbox:
                img = img.crop(bbox)
            img.thumbnail((480, 260), Image.Resampling.LANCZOS)
            img.save(clean_path, "PNG")
            return "/static/thonjet_clean.png"
        except Exception:
            pass

    fallback_static = os.path.join(STATIC_DIR, "thonjet_source.jpg")
    try:
        if not os.path.exists(fallback_static):
            with open(src_file, "rb") as f_in, open(fallback_static, "wb") as f_out:
                f_out.write(f_in.read())
        return "/static/thonjet_source.jpg"
    except Exception:
        return None


def prepare_ig_avatar_asset() -> str | None:
    clean_path = os.path.join(STATIC_DIR, "ig_avatar_clean.png")
    if os.path.exists(clean_path):
        return "/static/ig_avatar_clean.png"

    candidates = [
        os.path.join(BASE_DIR, "896023468_18110131619343947_7234878166828640368_n.jpg"),
        os.path.join(BASE_DIR, "ig_profile.jpg"),
        os.path.join(BASE_DIR, "ig_profile.png"),
        os.path.join(BASE_DIR, "instagram.jpg"),
        os.path.join(BASE_DIR, "instagram.png"),
        os.path.join(STATIC_DIR, "896023468_18110131619343947_7234878166828640368_n.jpg"),
        os.path.join(STATIC_DIR, "ig_profile.jpg"),
    ]

    src_file = next((p for p in candidates if os.path.exists(p)), None)
    if not src_file:
        return None

    if HAS_PIL:
        try:
            img = Image.open(src_file).convert("RGBA")
            w, h = img.size
            side = min(w, h)
            left = (w - side) // 2
            top = (h - side) // 2
            size = 160
            square = img.crop((left, top, left + side, top + side)).resize((size, size), Image.Resampling.BILINEAR)
            square.save(clean_path, "PNG")
            return "/static/ig_avatar_clean.png"
        except Exception:
            pass

    fallback_static = os.path.join(STATIC_DIR, "ig_avatar_source.jpg")
    try:
        if not os.path.exists(fallback_static):
            with open(src_file, "rb") as f_in, open(fallback_static, "wb") as f_out:
                f_out.write(f_in.read())
        return "/static/ig_avatar_source.jpg"
    except Exception:
        return None


def prepare_app_icons() -> None:
    icon_192 = os.path.join(STATIC_DIR, "icon-192.png")
    icon_512 = os.path.join(STATIC_DIR, "icon-512.png")
    if os.path.exists(icon_192) and os.path.exists(icon_512):
        return

    if HAS_PIL:
        try:
            ig_clean = os.path.join(STATIC_DIR, "ig_avatar_clean.png")
            nails_clean = os.path.join(STATIC_DIR, "thonjet_clean.png")
            for size, out_path in [(192, icon_192), (512, icon_512)]:
                img = Image.new("RGBA", (size, size), (114, 9, 29, 255))
                draw = ImageDraw.Draw(img)
                pad = int(size * 0.06)
                draw.ellipse(
                    (pad, pad, size - pad, size - pad),
                    fill=(69, 3, 15, 255),
                    outline=(242, 118, 224, 255),
                    width=max(3, size // 64),
                )

                if os.path.exists(ig_clean):
                    av = Image.open(ig_clean).convert("RGBA")
                    av_size = int(size * 0.76)
                    av = av.resize((av_size, av_size), Image.Resampling.LANCZOS)
                    pos = (size - av_size) // 2
                    img.paste(av, (pos, pos), av)
                elif os.path.exists(nails_clean):
                    nl = Image.open(nails_clean).convert("RGBA")
                    nl.thumbnail((int(size * 0.82), int(size * 0.82)), Image.Resampling.LANCZOS)
                    pos_x = (size - nl.width) // 2
                    pos_y = (size - nl.height) // 2
                    img.paste(nl, (pos_x, pos_y), nl)
                else:
                    cx, cy = size // 2, size // 2
                    r = int(size * 0.18)
                    draw.text((cx - r, cy - r // 2), "GS", fill=(255, 230, 240, 255))

                img.save(out_path, "PNG")
            return
        except Exception:
            pass

    def make_solid_png(w: int, h: int, rgba: tuple[int, int, int, int]) -> bytes:
        raw_row = b"\x00" + bytes(rgba) * w
        raw_data = raw_row * h

        def chunk(tag: bytes, data: bytes) -> bytes:
            return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", zlib.crc32(tag + data) & 0xFFFFFFFF)

        ihdr = struct.pack("!IIBBBBB", w, h, 8, 6, 0, 0, 0)
        return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw_data)) + chunk(b"IEND", b"")

    for sz, pth in [(192, icon_192), (512, icon_512)]:
        if not os.path.exists(pth):
            with open(pth, "wb") as f:
                f.write(make_solid_png(sz, sz, (114, 9, 29, 255)))


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


_DB_INITIALIZED = False
_DB_INIT_LOCK = threading.Lock()

def init_db(force: bool = False):
    global _DB_INITIALIZED
    if _DB_INITIALIZED and not force:
        return
    with _DB_INIT_LOCK:
        if _DB_INITIALIZED and not force:
            return
        _run_init_db_schema()
        _DB_INITIALIZED = True

def _run_init_db_schema():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS admin_account (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS salon_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            work_start TEXT NOT NULL DEFAULT '09:00',
            work_end TEXT NOT NULL DEFAULT '18:30',
            slot_step_min INTEGER NOT NULL DEFAULT 30,
            hygiene_note TEXT NOT NULL DEFAULT 'Veglat e thonjve, qerpikëve dhe vetullave sterilizohen pas çdo klienteje.',
            updated_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL DEFAULT '',
            contact_type TEXT NOT NULL,
            contact_value TEXT UNIQUE NOT NULL,
            client_phone TEXT DEFAULT '',
            password_hash TEXT NOT NULL,
            reset_pending INTEGER DEFAULT 0,
            reset_token TEXT DEFAULT '',
            reset_sent_via TEXT DEFAULT '',
            is_blocked INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS closed_days (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            closed_date TEXT UNIQUE NOT NULL,
            reason TEXT DEFAULT 'Ditë pushimi',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS closed_slots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            closed_date TEXT NOT NULL,
            start_time TEXT NOT NULL,
            end_time TEXT NOT NULL,
            reason TEXT DEFAULT 'Orar i mbyllur',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            name TEXT NOT NULL,
            duration_min INTEGER NOT NULL,
            price REAL NOT NULL,
            description TEXT DEFAULT ''
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_name TEXT NOT NULL,
            client_phone TEXT NOT NULL,
            client_contact TEXT DEFAULT '',
            service_id INTEGER,
            appt_date TEXT NOT NULL,
            start_time TEXT NOT NULL,
            end_time TEXT NOT NULL,
            notes TEXT DEFAULT '',
            status TEXT DEFAULT 'Konfirmuar',
            is_new INTEGER DEFAULT 1,
            client_notified INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (service_id) REFERENCES services (id) ON DELETE SET NULL
        )
    """)

    cur.execute("PRAGMA table_info(clients)")
    _c_cols = [r["name"] for r in cur.fetchall()]
    if "is_blocked" not in _c_cols:
        cur.execute("ALTER TABLE clients ADD COLUMN is_blocked INTEGER DEFAULT 0")
    cur.execute("PRAGMA table_info(appointments)")
    appt_cols = [row["name"] for row in cur.fetchall()]
    if "is_new" not in appt_cols:
        cur.execute("ALTER TABLE appointments ADD COLUMN is_new INTEGER DEFAULT 0")
    if "client_contact" not in appt_cols:
        cur.execute("ALTER TABLE appointments ADD COLUMN client_contact TEXT DEFAULT ''")
    if "client_notified" not in appt_cols:
        cur.execute("ALTER TABLE appointments ADD COLUMN client_notified INTEGER DEFAULT 0")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS push_subscriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint TEXT UNIQUE NOT NULL,
            subscription_json TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            client_contact TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("PRAGMA table_info(push_subscriptions)")
    push_cols = [row["name"] for row in cur.fetchall()]
    if "role" not in push_cols:
        cur.execute("ALTER TABLE push_subscriptions ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
    if "client_contact" not in push_cols:
        cur.execute("ALTER TABLE push_subscriptions ADD COLUMN client_contact TEXT NOT NULL DEFAULT ''")

    cur.execute("SELECT COUNT(*) AS cnt FROM salon_settings")
    if cur.fetchone()["cnt"] == 0:
        cur.execute(
            """
            INSERT INTO salon_settings (id, work_start, work_end, slot_step_min, hygiene_note, updated_at)
            VALUES (1, ?, ?, ?, ?, ?)
            """,
            (
                WORK_START,
                WORK_END,
                SLOT_STEP_MIN,
                "Veglat e thonjve, qerpikëve dhe vetullave sterilizohen pas çdo klienteje.",
                datetime.now().isoformat(),
            ),
        )

    cur.execute("SELECT COUNT(*) AS cnt FROM services")
    if cur.fetchone()["cnt"] == 0:
        default_services = [
            ("Thonj", "Manikyr me Xhel (Gel Polish)", 60, 15.0, "Pastrim kutikulash, formësim dhe xhel me shkëlqim vishnje."),
            ("Thonj", "Zgjatje me Tipsa / Xhel", 90, 25.0, "Zgjatje natyrale ose të gjata me përforcim xheli."),
            ("Thonj", "Pedikyr Estetik + Xhel", 75, 22.0, "Trajtim i plotë i shputave dhe ngjyrë xheli."),
            ("Qerpikë", "Lash Lift & Tint (Ngritje Qerpikësh)", 60, 25.0, "Ngritje dhe ngjyrosje për pamje të hapur e natyrale."),
            ("Qerpikë", "Zgjatje Qerpikësh Classic / Volume", 120, 35.0, "Fije të lehta dhe të buta të përshtatura për formën e syrit."),
            ("Vetulla", "Laminim Vetullash + Formësim", 45, 20.0, "Rregullim, ushqim dhe formësim i saktë i vetullave."),
            ("Vetulla", "Dizajn, Depilim & Ngjyrosje Vetullash", 30, 12.0, "Pastrim dhe nuancim harmonik sipas fizionomisë."),
            ("Kombinim", "Paketa Grande: Manikyr Xhel + Laminim Vetullash", 105, 32.0, "Kombinim ideal për thonj të kuruar dhe vetulla të rregulluara."),
            ("Kombinim", "Kombo Qerpikë (Lash Lift) + Vetulla (Dizajn & Tint)", 90, 33.0, "Pamje e freskët e syve pa nevojë për grim të përditshëm."),
            ("Kombinim", "Total Glow: Thonj Xhel + Qerpikë + Vetulla", 150, 52.0, "Trajtim i plotë i kombinuar për thonj, qerpikë dhe vetulla."),
        ]
        cur.executemany(
            "INSERT INTO services (category, name, duration_min, price, description) VALUES (?, ?, ?, ?, ?)",
            default_services,
        )

    conn.commit()
    conn.close()


def normalize_contact_identifier(raw_val: str) -> tuple[str, str]:
    val = (raw_val or "").strip()
    if "@" in val and "." in val.split("@")[-1]:
        return "email", val.lower()
    ig_clean = val.lstrip("@").strip().lower()
    return "instagram", f"@{ig_clean}" if ig_clean else ""


def send_client_password_reset_notification(client_row: sqlite3.Row, reset_url: str) -> tuple[str, str]:
    c_type = client_row["contact_type"]
    c_val = client_row["contact_value"]
    msg_text = (
        f"Përshëndetje,\n\n"
        f"Admini i Grande Studio ka aktivizuar rivendosjen e fjalëkalimit për llogarinë tuaj ({c_val}).\n"
        f"Hapni aplikacionin Grande Studio ose klikoni linkun më poshtë për të shënuar passwordin e ri:\n"
        f"{reset_url}\n"
    )

    if c_type == "email":
        if SMTP_HOST and SMTP_USER and SMTP_PASS:
            try:
                msg = EmailMessage()
                msg["Subject"] = "Grande Studio — Shëno passwordin e ri"
                msg["From"] = SMTP_FROM
                msg["To"] = c_val
                msg.set_content(msg_text)
                with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
                    server.starttls()
                    server.login(SMTP_USER, SMTP_PASS)
                    server.send_message(msg)
            except Exception as exc:
                print(f"[CLIENT EMAIL RESET] Gabim SMTP: {exc}")
        return f"Email ({c_val})", f"mailto:{c_val}?subject=Grande%20Studio%20-%20Sheno%20passwordin%20e%20ri&body={msg_text.replace(chr(10), '%0A')}"

    ig_handle = c_val.lstrip("@")
    ig_dm_url = f"https://www.instagram.com/{ig_handle}/"
    return f"Instagram (@{ig_handle})", ig_dm_url


_SETTINGS_CACHE = {"ts": 0.0, "data": None}
_ADMIN_CACHE = {"ts": 0.0, "data": None}

def invalidate_runtime_caches():
    _SETTINGS_CACHE["ts"] = 0.0
    _ADMIN_CACHE["ts"] = 0.0

def get_salon_settings() -> dict:
    now = time.time()
    if _SETTINGS_CACHE["data"] is not None and (now - _SETTINGS_CACHE["ts"]) < 3.0:
        return _SETTINGS_CACHE["data"]
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM salon_settings WHERE id = 1")
        row = cur.fetchone()
        conn.close()
        res = dict(row) if row else {
            "work_start": WORK_START,
            "work_end": WORK_END,
            "slot_step_min": SLOT_STEP_MIN,
            "hygiene_note": "Veglat e thonjve, qerpikëve dhe vetullave sterilizohen pas çdo klienteje.",
        }
    except Exception:
        res = {
            "work_start": WORK_START,
            "work_end": WORK_END,
            "slot_step_min": SLOT_STEP_MIN,
            "hygiene_note": "Veglat e thonjve, qerpikëve dhe vetullave sterilizohen pas çdo klienteje.",
        }
    _SETTINGS_CACHE["data"] = res
    _SETTINGS_CACHE["ts"] = now
    return res


def dispatch_web_push(subs: list[sqlite3.Row], payload_dict: dict, target_label: str = "push") -> int:
    if not subs:
        print(f"[WEBPUSH:{target_label}] Nuk ka abonime push të regjistruara në databazë (0 subscriptions).")
        return 0
    if not HAS_WEBPUSH:
        print(f"[WEBPUSH:{target_label}] Paralajmërim: 'pywebpush' ose 'py-vapid' nuk është instaluar. Instaloni: pip install pywebpush py-vapid cryptography")
        return 0
    vapid = get_vapid_keys()
    if not vapid.get("private_key"):
        print(f"[WEBPUSH:{target_label}] Mungon çelësi privat VAPID.")
        return 0

    payload = json.dumps(payload_dict, ensure_ascii=False)
    dead_ids = []
    sent_count = 0
    try:
        vapid_obj = Vapid.from_pem(vapid["private_key"].encode("utf-8"))
    except Exception as ex:
        print(f"[WEBPUSH:{target_label}] Çelësi privat VAPID është i pavlefshëm: {ex}")
        return 0

    for sub in subs:
        try:
            sub_info = json.loads(sub["subscription_json"])
            endpoint = (sub_info or {}).get("endpoint", "")
            if not sub_info or not endpoint:
                continue
            webpush(
                subscription_info=sub_info,
                data=payload,
                vapid_private_key=vapid_obj,
                vapid_claims={"sub": VAPID_SUBJECT},
                ttl=86400,
                headers={"Urgency": "high"},
            )
            sent_count += 1
            print(f"[WEBPUSH:{target_label}] U dërgua me sukses tek sub_id={sub['id']} ({endpoint[:45]}...)")
        except WebPushException as ex:
            status_code = ex.response.status_code if getattr(ex, "response", None) is not None else None
            print(f"[WEBPUSH:{target_label}] WebPushException (status={status_code}) për sub_id={sub['id']}: {ex}")
            if status_code in (404, 410):
                dead_ids.append(sub["id"])
        except Exception as ex:
            print(f"[WEBPUSH:{target_label}] Gabim për sub_id={sub['id']}: {ex}")

    if dead_ids:
        conn = get_db()
        cur = conn.cursor()
        cur.executemany("DELETE FROM push_subscriptions WHERE id = ?", [(i,) for i in dead_ids])
        conn.commit()
        conn.close()
        print(f"[WEBPUSH:{target_label}] U hoqën {len(dead_ids)} abonime të skaduara (404/410).")

    print(f"[WEBPUSH:{target_label}] Përmbledhje: {sent_count}/{len(subs)} njoftime u dërguan.")
    return sent_count


def send_push_to_admins(
    title: str,
    body: str,
    url: str = "/admin",
    appt_id: int | None = None,
    extra_data: dict | None = None,
) -> None:
    payload = {
        "type": "new_booking",
        "title": title,
        "body": body,
        "url": url,
        "appt_id": appt_id,
        "tag": f"grande-studio-admin-{appt_id or 'alert'}",
        "actions": [
            {"action": "confirm_appt", "title": "✅ Konfirmo"},
            {"action": "cancel_appt", "title": "❌ Anulo"},
        ] if appt_id else [],
        "timestamp": datetime.now().isoformat(),
    }
    if extra_data:
        payload.update(extra_data)

    # 1. Dërgim i menjëhershëm (< 0.1s) përmes SSE tek pajisjet e hapura të adminit
    publish_realtime_event("admin", payload)

    # 2. Dërgim në sfond përmes Web Push (për lock screen / kur është mbyllur)
    def _bg():
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT id, subscription_json FROM push_subscriptions WHERE role = 'admin'")
        subs = cur.fetchall()
        conn.close()
        print(f"[PUSH_ADMIN] appt_id={appt_id} | u gjetën {len(subs)} abonime me role='admin'.")
        dispatch_web_push(subs, payload, target_label="admin")

    run_async_push(_bg)


def send_push_to_client(
    client_contact: str,
    title: str,
    body: str,
    url: str = "/",
    appt_id: int | None = None,
    status_val: str = "",
    extra_data: dict | None = None,
) -> None:
    norm_contact = (client_contact or "").strip().lower()
    payload = {
        "type": "status_update",
        "title": title,
        "body": body,
        "url": url,
        "appt_id": appt_id,
        "status": status_val,
        "tag": f"grande-studio-client-{appt_id or 'alert'}",
        "actions": [],
        "timestamp": datetime.now().isoformat(),
    }
    if extra_data:
        payload.update(extra_data)

    # 1. Dërgim i menjëhershëm (< 0.1s) përmes SSE tek klienti
    publish_realtime_event("client", payload, client_contact=norm_contact)

    # 2. Dërgim në sfond përmes Web Push (për lock screen / sfond)
    def _bg():
        conn = get_db()
        cur = conn.cursor()
        if norm_contact:
            cur.execute(
                "SELECT id, subscription_json FROM push_subscriptions WHERE role = 'client' AND LOWER(client_contact) = ?",
                (norm_contact,),
            )
            subs = cur.fetchall()
        else:
            subs = []
        conn.close()
        dispatch_web_push(subs, payload)

    run_async_push(_bg)


def get_admin_account():
    now = time.time()
    if _ADMIN_CACHE["data"] is not None and (now - _ADMIN_CACHE["ts"]) < 3.0:
        return _ADMIN_CACHE["data"]
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM admin_account WHERE id = 1")
        row = cur.fetchone()
        conn.close()
        acc = dict(row) if row else None
    except Exception:
        acc = None
    _ADMIN_CACHE["data"] = acc
    _ADMIN_CACHE["ts"] = now
    return acc


def generate_temp_password(length: int = 12) -> str:
    chars = string.ascii_letters + string.digits
    return "".join(random.choice(chars) for _ in range(length))


def send_reset_email(to_email: str, new_password: str) -> tuple[bool, str]:
    if SMTP_HOST and SMTP_USER and SMTP_PASS:
        try:
            msg = EmailMessage()
            msg["Subject"] = "Grande Studio — Reset Fjalëkalimi Admin"
            msg["From"] = SMTP_FROM
            msg["To"] = to_email
            msg.set_content(
                f"Përshëndetje,\n\n"
                f"Është kryer resetimi i fjalëkalimit për panelin e Adminit te Grande Studio.\n"
                f"Fjalëkalimi juaj i ri është: {new_password}\n\n"
                f"Pas kyçjes, rekomandohet ta ndryshoni nga seksioni i fjalëkalimit në panelin Admin.\n"
            )
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
                server.starttls()
                server.login(SMTP_USER, SMTP_PASS)
                server.send_message(msg)
            return True, f"Fjalëkalimi i ri u dërgua në emailin {to_email}."
        except Exception as exc:
            return False, f"Gabim gjatë dërgimit të email-it: {exc}"

    print(f"\n[GRANDE STUDIO - EMAIL RESET] Për: {to_email} | Fjalëkalimi i ri: {new_password}\n")
    return True, f"Fjalëkalimi i ri u gjenerua dhe u dërgua te {to_email} (verifikoni emailin ose terminalin lokal)."


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated


def time_to_min(hhmm: str) -> int:
    h, m = map(int, hhmm.split(":"))
    return h * 60 + m


def min_to_time(minutes: int) -> str:
    h = minutes // 60
    m = minutes % 60
    return f"{h:02d}:{m:02d}"


def get_available_slots(appt_date: str, duration_min: int):
    now_dt = datetime.now()
    today_str = now_dt.strftime("%Y-%m-%d")
    now_min = now_dt.hour * 60 + now_dt.minute

    if not appt_date or appt_date < today_str:
        return []

    settings = get_salon_settings()
    w_start = settings.get("work_start") or WORK_START
    w_end = settings.get("work_end") or WORK_END
    step_min = int(settings.get("slot_step_min") or SLOT_STEP_MIN)

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='closed_days'")
    if cur.fetchone():
        cur.execute("SELECT id FROM closed_days WHERE closed_date = ?", (appt_date,))
        if cur.fetchone():
            conn.close()
            return []

    cur.execute(
        """
        SELECT start_time, end_time FROM appointments
        WHERE appt_date = ? AND status IN ('Konfirmuar', 'Në Pritje', 'Bllokuar')
        """,
        (appt_date,),
    )
    busy = [(time_to_min(r["start_time"]), time_to_min(r["end_time"])) for r in cur.fetchall()]

    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='closed_slots'")
    if cur.fetchone():
        cur.execute(
            """
            SELECT start_time, end_time FROM closed_slots
            WHERE closed_date = ?
            """,
            (appt_date,),
        )
        for r in cur.fetchall():
            busy.append((time_to_min(r["start_time"]), time_to_min(r["end_time"])))

    conn.close()

    start_m = time_to_min(w_start)
    end_m = time_to_min(w_end)

    slots = []
    curr = start_m
    while curr + duration_min <= end_m:
        cand_start = curr
        cand_end = curr + duration_min
        if appt_date == today_str and cand_start <= now_min:
            curr += step_min
            continue
        overlap = any(not (cand_end <= b_start or cand_start >= b_end) for b_start, b_end in busy)
        if not overlap:
            slots.append(min_to_time(cand_start))
        curr += step_min

    return slots

def get_banner_artwork_html() -> str:
    nails_url = prepare_clean_nails_asset()
    ig_avatar_url = prepare_ig_avatar_asset()

    if ig_avatar_url:
        ig_top_html = f'<img src="{ig_avatar_url}" alt="Instagram Grande Studio" class="ig-banner-avatar">'
    else:
        ig_top_html = '<div class="ig-banner-avatar ig-fallback-badge" aria-hidden="true">IG</div>'

    if nails_url:
        nails_bottom_html = f'<img src="{nails_url}" alt="Grande Studio Nails" class="nails-banner-bottom">'
    else:
        nails_bottom_html = """
        <svg class="nails-banner-bottom" viewBox="0 0 210 68" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
          <text x="8" y="34" fill="#ff7ae8" font-size="16" font-weight="900" letter-spacing="0.5">GRANDE STUDIO</text>
          <text x="8" y="52" fill="#ffffff" font-size="9.5" font-weight="800" letter-spacing="1.1">NAILS - BEAUTY - CARE</text>
        </svg>
        """

    return f"{ig_top_html}\n{nails_bottom_html}"


def get_ig_nav_button_html() -> str:
    return f"""
    <a href="{IG_WEB_URL}"
       data-ig-app="{IG_APP_URL}"
       data-ig-web="{IG_WEB_URL}"
       onclick="openInstagramProfile(event)"
       class="btn-3d btn-ig-3d"
       title="Hap Instagramin @{IG_USERNAME}">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <rect x="2" y="2" width="20" height="20" rx="5" ry="5"></rect>
        <path d="M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z"></path>
        <line x1="17.5" y1="6.5" x2="17.51" y2="6.5"></line>
      </svg>
      <span>IG</span>
    </a>
    """


BASE_STYLE = """
<style>
  :root {
    --vishnje-dark: #45030f;
    --vishnje: #72091d;
    --vishnje-mid: #96112b;
    --vishnje-bright: #b81d3d;
    --vishnje-soft: #f9ecef;
    --bg: #fdf6f7;
    --card: #ffffff;
    --text: #261217;
    --muted: #6e4e57;
    --border: #edd3da;
    --ok: #1f7a3d;
    --warn: #b41e2d;
  }

  * {
    box-sizing: border-box;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Roboto, sans-serif;
  }

  body {
    margin: 0;
    min-height: 100vh;
    color: var(--text);
    background-color: #26030a;
    background-image:
      radial-gradient(circle at 18% 20%, rgba(184, 29, 61, 0.42), transparent 45%),
      radial-gradient(circle at 82% 80%, rgba(150, 17, 43, 0.48), transparent 50%),
      url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='320' height='320' viewBox='0 0 320 320'%3E%3Cg fill='none' stroke='rgba(255,215,225,0.09)' stroke-width='1.5'%3E%3Cpath d='M35 85 C75 60, 125 60, 165 85 C125 105, 75 105, 35 85 Z'/%3E%3Cpath d='M45 73 L33 58 M72 65 L66 47 M100 63 L100 44 M128 65 L134 47 M155 73 L167 58'/%3E%3Cpath d='M30 46 C72 24, 128 24, 170 46' stroke-width='2.4'/%3E%3Crect x='215' y='165' width='18' height='75' rx='9'/%3E%3Crect x='240' y='150' width='18' height='90' rx='9'/%3E%3Crect x='265' y='160' width='18' height='80' rx='9'/%3E%3Cpath d='M217 166 C217 153, 231 153, 231 166 Z' fill='rgba(255,190,206,0.12)'/%3E%3Cpath d='M242 151 C242 137, 256 137, 256 151 Z' fill='rgba(255,190,206,0.14)'/%3E%3Cpath d='M267 161 C267 148, 281 148, 281 161 Z' fill='rgba(255,190,206,0.12)'/%3E%3C/g%3E%3C/svg%3E");
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 18px 12px;
  }

  .studio-stage-label {
    color: #ffdce4;
    font-size: 0.82rem;
    letter-spacing: 0.5px;
    margin-bottom: 10px;
    text-align: center;
    opacity: 0.9;
  }

  .iphone-chassis {
    width: 412px;
    max-width: 100%;
    height: 852px;
    max-height: calc(100vh - 64px);
    background: #141112;
    border-radius: 52px;
    padding: 13px;
    box-shadow:
      0 0 0 2px #5e2430,
      0 0 0 5px #24090f,
      0 28px 65px rgba(0, 0, 0, 0.65);
    position: relative;
    display: flex;
    flex-direction: column;
  }

  .iphone-chassis::before {
    content: "";
    position: absolute;
    left: -4px;
    top: 150px;
    width: 3px;
    height: 46px;
    background: #6b2937;
    border-radius: 3px 0 0 3px;
    box-shadow: 0 62px 0 #6b2937;
  }

  .iphone-chassis::after {
    content: "";
    position: absolute;
    right: -4px;
    top: 185px;
    width: 3px;
    height: 74px;
    background: #6b2937;
    border-radius: 0 3px 3px 0;
  }

  .iphone-screen {
    flex: 1;
    border-radius: 40px;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    position: relative;
    background-color: #fdf5f7;
    background-image:
      radial-gradient(circle at top right, rgba(184, 29, 61, 0.11), transparent 48%),
      radial-gradient(circle at bottom left, rgba(114, 9, 29, 0.09), transparent 52%),
      url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='260' height='260' viewBox='0 0 260 260'%3E%3Cg fill='none' stroke='rgba(114,9,29,0.055)' stroke-width='1.4'%3E%3Cpath d='M25 65 C55 45, 95 45, 125 65 C95 82, 55 82, 25 65 Z'/%3E%3Cpath d='M35 55 L26 43 M56 49 L51 35 M75 47 L75 32 M94 49 L99 35 M115 55 L124 43'/%3E%3Cpath d='M22 34 C55 16, 95 16, 128 34' stroke-width='2'/%3E%3Crect x='172' y='145' width='14' height='58' rx='7'/%3E%3Crect x='192' y='133' width='14' height='70' rx='7'/%3E%3Crect x='212' y='142' width='14' height='61' rx='7'/%3E%3Cpath d='M174 146 C174 136, 184 136, 184 146 Z' fill='rgba(184,29,61,0.07)'/%3E%3Cpath d='M194 134 C194 123, 204 123, 204 134 Z' fill='rgba(184,29,61,0.09)'/%3E%3Cpath d='M214 143 C214 133, 224 133, 224 143 Z' fill='rgba(184,29,61,0.07)'/%3E%3C/g%3E%3C/svg%3E");
  }

  .ios-status-bar {
    background: linear-gradient(180deg, #4f0413, #630719);
    color: #fff;
    padding: 10px 22px 6px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 0.76rem;
    font-weight: 700;
    flex-shrink: 0;
  }

  .dynamic-island {
    width: 96px;
    height: 24px;
    background: #090708;
    border-radius: 999px;
    display: flex;
    align-items: center;
    justify-content: flex-end;
    padding-right: 9px;
  }

  .dynamic-island-cam {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: radial-gradient(circle, #283b63 25%, #0d1322 70%);
  }

  .app-scroll-area {
    flex: 1;
    overflow-y: auto;
    overflow-x: hidden;
    -webkit-overflow-scrolling: touch;
  }

  .ios-home-indicator {
    height: 20px;
    background: rgba(253, 245, 247, 0.92);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .ios-home-indicator span {
    width: 124px;
    height: 4px;
    background: #3b1922;
    border-radius: 999px;
    opacity: 0.45;
  }

  @media (max-width: 520px), (display-mode: standalone) {
    body { padding: 0; background: var(--bg); display: block; }
    .studio-stage-label, .ios-status-bar, .ios-home-indicator { display: none !important; }
    .iphone-chassis { width: 100%; height: auto; min-height: 100vh; max-height: none; border-radius: 0; padding: 0; background: transparent; box-shadow: none; }
    .iphone-chassis::before, .iphone-chassis::after { display: none; }
    .iphone-screen { border-radius: 0; overflow: visible; min-height: 100vh; }
    .app-scroll-area { overflow: visible; }
    header { padding-top: calc(12px + env(safe-area-inset-top)); }
    .container { padding-bottom: calc(28px + env(safe-area-inset-bottom)); }
  }

  header {
    background: linear-gradient(145deg, var(--vishnje-bright), var(--vishnje) 55%, var(--vishnje-dark));
    color: #fff;
    padding: 12px 12px;
    position: sticky;
    top: 0;
    z-index: 30;
    box-shadow: 0 5px 0 var(--vishnje-dark), 0 10px 20px rgba(74, 4, 17, 0.25);
    border-bottom: 1px solid rgba(255, 255, 255, 0.18);
  }

  .header-inner {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
  }

  .header-mid {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    justify-content: flex-end;
  }

  .brand-title {
    margin: 0;
    font-size: 0.94rem;
    letter-spacing: 0.4px;
    font-weight: 800;
    white-space: nowrap;
    text-shadow: 0 2px 4px rgba(0, 0, 0, 0.35);
  }

  .brand-sub {
    margin: 2px 0 0;
    font-size: 0.65rem;
    color: #ffd6df;
    white-space: nowrap;
  }

  .btn-3d {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    border: none;
    border-radius: 11px;
    font-weight: 700;
    cursor: pointer;
    text-decoration: none;
    transition: transform 0.12s ease, box-shadow 0.12s ease, filter 0.15s ease;
    user-select: none;
  }

  .btn-3d:hover { filter: brightness(1.04); }
  .btn-3d:active { transform: translateY(3px); }

  .btn-vishnje-3d {
    background: linear-gradient(180deg, var(--vishnje-bright), var(--vishnje));
    color: #fff;
    padding: 10px 14px;
    font-size: 0.88rem;
    box-shadow: 0 4px 0 var(--vishnje-dark), 0 7px 14px rgba(114, 9, 29, 0.26);
  }

  .btn-vishnje-3d:active { box-shadow: 0 2px 0 var(--vishnje-dark); }

  .btn-confirm-3d {
    background: linear-gradient(180deg, #16a34a, #15803d);
    color: #fff;
    padding: 8px 10px;
    font-size: 0.76rem;
    box-shadow: 0 3px 0 #14532d, 0 5px 10px rgba(21, 128, 61, 0.25);
  }

  .btn-cancel-3d {
    background: linear-gradient(180deg, #e11d48, #be123c);
    color: #fff;
    padding: 8px 10px;
    font-size: 0.76rem;
    box-shadow: 0 3px 0 #881337, 0 5px 10px rgba(190, 18, 60, 0.25);
  }

  .btn-ghost-3d {
    background: rgba(255, 255, 255, 0.15);
    color: #fff;
    padding: 6px 8px;
    font-size: 0.7rem;
    border: 1px solid rgba(255, 255, 255, 0.28);
    box-shadow: 0 3px 0 rgba(45, 2, 10, 0.65);
    white-space: nowrap;
  }

  .btn-ig-3d {
    background: linear-gradient(135deg, #f58529, #dd2a7b 55%, #8134af);
    color: #fff;
    padding: 6px 9px;
    font-size: 0.72rem;
    border: 1px solid rgba(255, 255, 255, 0.42);
    box-shadow: 0 3px 0 rgba(45, 2, 10, 0.7);
    white-space: nowrap;
  }

  .container { padding: 13px 12px 28px; }

  .combo-banner {
    background: linear-gradient(135deg, #47020e 0%, #7a0a1f 55%, #a81632 100%);
    color: #fff;
    border-radius: 17px;
    padding: 13px 13px 16px;
    margin-bottom: 13px;
    position: relative;
    overflow: hidden;
    min-height: 192px;
    box-shadow: 0 5px 0 var(--vishnje-dark), 0 12px 22px rgba(114, 9, 29, 0.22);
  }

  .ig-banner-avatar {
    position: absolute;
    right: 36px;
    top: 8px;
    width: 66px;
    height: 66px;
    border-radius: 50%;
    object-fit: cover;
    border: 2px solid rgba(255, 255, 255, 0.88);
    box-shadow: 0 4px 12px rgba(15, 0, 4, 0.82);
    pointer-events: none;
    z-index: 2;
  }

  .ig-fallback-badge {
    display: flex;
    align-items: center;
    justify-content: center;
    background: linear-gradient(135deg, #f58529, #dd2a7b, #8134af);
    color: #fff;
    font-weight: 900;
    font-size: 1rem;
  }

  .nails-banner-bottom {
    position: absolute;
    right: 4px;
    bottom: 8px;
    width: 192px;
    max-width: 52%;
    max-height: 112px;
    object-fit: contain;
    background: transparent !important;
    border: none !important;
    border-radius: 0 !important;
    box-shadow: none !important;
    pointer-events: none;
    opacity: 1;
    filter: drop-shadow(0 0 8px rgba(255, 195, 235, 0.35)) drop-shadow(0 3px 8px rgba(12, 0, 3, 0.92));
    z-index: 1;
  }

  .combo-banner-content { position: relative; z-index: 3; max-width: 100%; }

  .combo-banner h3 {
    margin: 0 0 4px;
    font-size: 0.94rem;
    font-weight: 800;
    color: #ffffff;
    text-shadow: 0 2px 6px rgba(25, 1, 5, 0.92);
  }

  .combo-banner p {
    margin: 0 0 10px;
    font-size: 0.76rem;
    color: #ffffff;
    line-height: 1.38;
    max-width: 54%;
    text-shadow: 0 1px 5px rgba(25, 1, 5, 0.92);
  }

  .pillar-pills {
    position: relative;
    z-index: 4;
    display: grid;
    grid-template-columns: repeat(2, max-content);
    gap: 5px 6px;
    width: fit-content;
  }

  .pillar-pill {
    position: relative;
    z-index: 4;
    background: rgba(42, 2, 10, 0.88);
    border: 1px solid rgba(255, 255, 255, 0.55);
    padding: 4px 8px;
    border-radius: 999px;
    font-size: 0.69rem;
    font-weight: 700;
    color: #ffffff;
    box-shadow: 0 2px 6px rgba(0, 0, 0, 0.42);
    white-space: nowrap;
  }

  .tabs-bar {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8px;
    margin-bottom: 13px;
  }

  .tab-btn {
    background: linear-gradient(180deg, #ffffff, #f8e8ec);
    color: var(--vishnje);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 9px 6px;
    font-size: 0.74rem;
    font-weight: 700;
    cursor: pointer;
    box-shadow: 0 4px 0 #dec0c8;
    transition: transform 0.12s ease, box-shadow 0.12s ease;
    text-align: center;
  }

  .tab-btn.active {
    background: linear-gradient(180deg, var(--vishnje-bright), var(--vishnje));
    color: #fff;
    border-color: var(--vishnje-dark);
    box-shadow: 0 4px 0 var(--vishnje-dark);
  }

  .tab-panel { display: none; }
  .tab-panel.active { display: block; animation: fadeIn 0.2s ease; }

  @keyframes fadeIn {
    from { opacity: 0; transform: translateY(4px); }
    to { opacity: 1; transform: translateY(0); }
  }

  .card-3d {
    background: rgba(255, 255, 255, 0.96);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 14px;
    margin-bottom: 13px;
    box-shadow: 0 5px 0 #e6cbd2, 0 10px 20px rgba(74, 4, 17, 0.07);
  }

  h2 { margin: 0 0 9px; font-size: 0.98rem; color: var(--vishnje); }

  .cat-filter-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .cat-chip-3d {
    background: linear-gradient(180deg, #fff, #f9eaee);
    color: var(--vishnje);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 5px 9px;
    font-size: 0.74rem;
    font-weight: 700;
    cursor: pointer;
    box-shadow: 0 3px 0 #dfc2ca;
  }

  .cat-chip-3d.active {
    background: linear-gradient(180deg, var(--vishnje-bright), var(--vishnje));
    color: #fff;
    border-color: var(--vishnje-dark);
    box-shadow: 0 3px 0 var(--vishnje-dark);
  }

  label {
    display: block;
    font-size: 0.8rem;
    font-weight: 700;
    margin: 10px 0 4px;
    color: var(--vishnje-dark);
  }

  input, select, textarea {
    width: 100%;
    padding: 9px 10px;
    border: 1.5px solid #e2c2ca;
    border-radius: 10px;
    font-size: 0.86rem;
    background: #fffdfd;
    color: var(--text);
  }

  .slots { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .slot-3d {
    padding: 7px 10px;
    border-radius: 9px;
    border: 1px solid #dfb9c3;
    background: linear-gradient(180deg, #ffffff, #fdf0f3);
    color: var(--vishnje);
    font-size: 0.8rem;
    font-weight: 700;
    cursor: pointer;
    box-shadow: 0 3px 0 #d6aeb8;
  }

  .slot-3d.active {
    background: linear-gradient(180deg, var(--vishnje-bright), var(--vishnje));
    color: #fff;
    border-color: var(--vishnje-dark);
    box-shadow: 0 3px 0 var(--vishnje-dark);
  }

  .svc-grid { display: grid; grid-template-columns: 1fr; gap: 10px; margin-top: 9px; }
  .svc-card-3d {
    background: linear-gradient(180deg, #ffffff, #fff7f9);
    border: 1px solid var(--border);
    border-radius: 13px;
    padding: 12px;
    box-shadow: 0 4px 0 #e5c8d0;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 7px;
  }

  .svc-tag {
    display: inline-block;
    background: var(--vishnje-soft);
    color: var(--vishnje);
    border: 1px solid #e6c2cb;
    font-size: 0.68rem;
    font-weight: 800;
    padding: 2px 7px;
    border-radius: 999px;
    margin-bottom: 4px;
  }

  .svc-title { font-weight: 800; font-size: 0.88rem; color: var(--text); }
  .svc-desc { font-size: 0.78rem; color: var(--muted); line-height: 1.35; margin: 3px 0; }

  .alert {
    padding: 10px 12px;
    border-radius: 12px;
    margin-bottom: 11px;
    font-size: 0.82rem;
    font-weight: 600;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .alert-ok { background: #ebfaef; color: var(--ok); border: 1px solid #a8e4ba; }
  .alert-err { background: #fff0f2; color: var(--warn); border: 1px solid #f7bcc4; }

  .dismiss-btn {
    background: rgba(0, 0, 0, 0.08);
    color: inherit;
    border: none;
    border-radius: 8px;
    padding: 4px 8px;
    font-size: 0.72rem;
    font-weight: 800;
    cursor: pointer;
    flex-shrink: 0;
  }

  @keyframes pulseNew {
    0% { box-shadow: 0 0 0 0 rgba(225, 29, 72, 0.55); }
    70% { box-shadow: 0 0 0 8px rgba(225, 29, 72, 0); }
    100% { box-shadow: 0 0 0 0 rgba(225, 29, 72, 0); }
  }

  .new-booking-card {
    background: linear-gradient(135deg, #fff1f2 0%, #ffe4e6 100%);
    border: 2px solid #e11d48;
    border-radius: 14px;
    padding: 12px;
    margin-bottom: 10px;
    animation: pulseNew 2s infinite;
  }

  .badge-new-live {
    background: #e11d48;
    color: #fff;
    font-size: 0.68rem;
    font-weight: 900;
    padding: 3px 8px;
    border-radius: 999px;
    letter-spacing: 0.5px;
    text-transform: uppercase;
    display: inline-block;
  }

  .live-toast-banner {
    position: fixed;
    top: 14px;
    left: 50%;
    transform: translateX(-50%);
    width: 92%;
    max-width: 390px;
    background: linear-gradient(135deg, #9f1239, #e11d48);
    color: #fff;
    padding: 14px;
    border-radius: 16px;
    z-index: 9999;
    box-shadow: 0 15px 35px rgba(159, 18, 57, 0.55);
    border: 2px solid #fda4af;
    display: none;
  }

  .install-prompt-box {
    background: linear-gradient(135deg, #fff5f7, #ffe4ea);
    border: 1.5px solid #f43f5e;
    border-radius: 14px;
    padding: 10px 12px;
    margin-bottom: 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .notif-status-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 9px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 800;
    background: #dcfce7;
    color: #166534;
    border: 1px solid #86efac;
  }

  .notif-status-pill.warn {
    background: #fef3c7;
    color: #92400e;
    border-color: #fcd34d;
  }

  table { width: 100%; border-collapse: collapse; font-size: 0.76rem; }
  th, td { padding: 7px 5px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
  th { color: var(--vishnje); font-size: 0.7rem; text-transform: uppercase; }

  .row-is-new { background-color: #fff1f2 !important; }

  .badge { padding: 2px 7px; border-radius: 999px; font-size: 0.68rem; font-weight: 800; }
  .b-ok { background: #d3f9d8; color: #1f7a3d; }
  .b-wait { background: #fff3bf; color: #9c6f00; }
  .b-blk { background: #ffe3e3; color: #b41e2d; }
  .b-can { background: #f1f3f5; color: #495057; }

  .btn-sm-3d {
    padding: 6px 9px;
    border-radius: 8px;
    border: none;
    cursor: pointer;
    font-size: 0.74rem;
    font-weight: 700;
    box-shadow: 0 2px 0 rgba(0,0,0,0.18);
    margin-bottom: 3px;
  }

  .btn-del { background: #ffe3e3; color: #b41e2d; }
  .btn-seen { background: #dcfce7; color: #166534; }

  .edit-svc-box {
    border: 1px solid var(--border);
    background: #fff9fb;
    border-radius: 12px;
    padding: 10px;
    margin-bottom: 10px;
    box-shadow: 0 3px 0 #ead0d7;
  }

  .client-list-item {
    border: 1.5px solid var(--border);
    background: #fff9fb;
    border-radius: 12px;
    padding: 10px 12px;
    margin-bottom: 8px;
    cursor: pointer;
  }

  .client-list-item.selected {
    border-color: var(--vishnje-bright);
    background: #fff0f4;
    box-shadow: 0 3px 10px rgba(184, 29, 61, 0.14);
  }

  .modal-overlay {
    position: fixed;
    inset: 0;
    background: rgba(20, 4, 8, 0.78);
    z-index: 9998;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
  }

  .modal-card {
    background: #ffffff;
    color: #261217;
    border-radius: 18px;
    padding: 16px;
    max-width: 365px;
    width: 100%;
    max-height: 82vh;
    overflow-y: auto;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.45);
    border: 1.5px solid #edd3da;
  }

  .row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  @media (max-width: 420px) { .row-2 { grid-template-columns: 1fr; } }
</style>
"""


def render_iphone_shell(
    title: str,
    inner_html: str,
    description: str = "Grande Studio — Rezervime online për Thonj, Qerpikë dhe Vetulla. Zgjidhni trajtimin dhe orarin tuaj me një klikim.",
    role_tag: str = "client",
    client_contact_tag: str = "",
) -> str:
    now_clock = datetime.now().strftime("%H:%M")
    base_url = request.url_root.rstrip("/") if request else ""
    canonical_url = f"{base_url}/" if base_url else "/"
    icon_url = f"{base_url}/static/icon-512.png" if base_url else "/static/icon-512.png"

    schema_json = json.dumps({
        "@context": "https://schema.org",
        "@type": "BeautySalon",
        "name": "Grande Studio",
        "description": description,
        "url": canonical_url,
        "image": icon_url,
        "sameAs": [IG_WEB_URL],
        "priceRange": "$$"
    }, ensure_ascii=False)

    push_role = "admin" if role_tag == "admin" else "client"
    safe_client_contact = (client_contact_tag or "").replace("'", "").strip().lower()

    return f"""
    <!doctype html>
    <html lang="sq">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover">
      <title>{title}</title>
      <meta name="description" content="{description}">
      <meta name="keywords" content="Grande Studio, thonj, qerpikë, vetulla, manikyr me xhel, lash lift, laminim vetullash, rezervim online, sallon bukurie">
      <meta name="robots" content="index, follow, max-image-preview:large">
      <link rel="canonical" href="{canonical_url}">

      <meta property="og:type" content="website">
      <meta property="og:site_name" content="Grande Studio">
      <meta property="og:title" content="{title}">
      <meta property="og:description" content="{description}">
      <meta property="og:url" content="{canonical_url}">
      <meta property="og:image" content="{icon_url}">

      <meta name="theme-color" content="#72091d">
      <meta name="mobile-web-app-capable" content="yes">
      <meta name="apple-mobile-web-app-capable" content="yes">
      <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
      <meta name="apple-mobile-web-app-title" content="Grande Studio">
      <link rel="apple-touch-icon" href="/static/icon-192.png">
      <link rel="icon" type="image/png" href="/static/icon-192.png">
      <link rel="manifest" href="/manifest.json">

      <script type="application/ld+json">{schema_json}</script>
      {BASE_STYLE}
    </head>
    <body>
      <div class="studio-stage-label">📱 Grande Studio — Thonj • Qerpikë • Vetulla</div>
      <div class="iphone-chassis">
        <div class="iphone-screen">
          <div class="ios-status-bar">
            <span>{now_clock}</span>
            <div class="dynamic-island"><span class="dynamic-island-cam"></span></div>
            <span>5G 100%</span>
          </div>
          <div class="app-scroll-area" id="iphoneScrollArea">
            {inner_html}
          </div>
          <div class="ios-home-indicator"><span></span></div>
        </div>
      </div>
      <script>
        const CURRENT_ROLE = '{role_tag}';
        const PUSH_SUB_ROLE = '{push_role}';
        const PUSH_CLIENT_CONTACT = '{safe_client_contact}';
        const SEEN_EVENT_IDS = new Set();

        function unlockAudioContext() {{
          try {{
            const AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (!window.__gsAudioCtx) {{
              window.__gsAudioCtx = new AudioCtx();
            }}
            if (window.__gsAudioCtx.state === 'suspended') {{
              window.__gsAudioCtx.resume().catch(() => {{}});
            }}
          }} catch (e) {{}}
        }}

        function playAutoAlertSound() {{
          try {{
            unlockAudioContext();
            const ctx = window.__gsAudioCtx || new (window.AudioContext || window.webkitAudioContext)();
            const chimeSeq = [
              {{ freq: 659.25, start: 0.00, dur: 0.16 }},
              {{ freq: 880.00, start: 0.15, dur: 0.18 }},
              {{ freq: 1174.66, start: 0.31, dur: 0.30 }},
              {{ freq: 880.00, start: 0.58, dur: 0.16 }},
              {{ freq: 1174.66, start: 0.72, dur: 0.38 }}
            ];
            chimeSeq.forEach((n) => {{
              const osc = ctx.createOscillator();
              const gain = ctx.createGain();
              osc.type = 'triangle';
              const t0 = ctx.currentTime + n.start;
              osc.frequency.setValueAtTime(n.freq, t0);
              gain.gain.setValueAtTime(0.001, t0);
              gain.gain.exponentialRampToValueAtTime(0.75, t0 + 0.02);
              gain.gain.exponentialRampToValueAtTime(0.001, t0 + n.dur);
              osc.connect(gain);
              gain.connect(ctx.destination);
              osc.start(t0);
              osc.stop(t0 + n.dur + 0.03);
            }});
          }} catch (e) {{}}
        }}

        function triggerLockScreenAlertFeedback(pattern) {{
          const vibPattern = Array.isArray(pattern) && pattern.length ? pattern : [450, 140, 450, 140, 550];
          try {{
            if (navigator.vibrate) {{
              navigator.vibrate(vibPattern);
            }}
          }} catch (e) {{}}
          playAutoAlertSound();
        }}

        async function showSystemBannerFromPage(titleText, bodyText, tagName, urlTarget) {{
          try {{
            if ('Notification' in window && Notification.permission === 'default') {{
              await Notification.requestPermission().catch(() => {{}});
            }}
            if ('Notification' in window && Notification.permission === 'granted') {{
              if ('serviceWorker' in navigator) {{
                const reg = await navigator.serviceWorker.ready;
                if (reg && reg.showNotification) {{
                  await reg.showNotification(titleText, {{
                    body: bodyText,
                    icon: '/static/icon-192.png',
                    badge: '/static/icon-192.png',
                    vibrate: [450, 140, 450, 140, 550],
                    silent: false,
                    tag: tagName || ('gs-' + Date.now()),
                    renotify: true,
                    requireInteraction: true,
                    data: {{ url: urlTarget || '/' }}
                  }});
                  return;
                }}
              }}
              new Notification(titleText, {{
                body: bodyText,
                icon: '/static/icon-192.png',
                silent: false
              }});
            }}
          }} catch (e) {{}}
        }}

        function showInAppLockBanner(titleText, bodyText, apptId, isAdminToast) {{
          try {{
            if (isAdminToast) {{
              const toast = document.getElementById('liveToastBanner');
              const toastBody = document.getElementById('liveToastBody');
              const toastActions = document.getElementById('liveToastActions');
              if (toast && toastBody) {{
                toastBody.innerHTML = bodyText;
                if (toastActions && apptId) {{
                  toastActions.innerHTML = `
                    <button type="button" onclick="handleQuickApptAction(${{apptId}}, 'Konfirmuar')" class="btn-3d btn-confirm-3d" style="width:100%;">✅ Konfirmo</button>
                    <button type="button" onclick="handleQuickApptAction(${{apptId}}, 'Anuluar')" class="btn-3d btn-cancel-3d" style="width:100%;">❌ Anulo</button>
                  `;
                }}
                toast.style.display = 'block';
              }}
            }} else {{
              const banner = document.getElementById('clientLiveToastBanner');
              const titleEl = document.getElementById('clientLiveToastTitle');
              const bodyEl = document.getElementById('clientLiveToastBody');
              if (banner && titleEl && bodyEl) {{
                if (titleText) titleEl.textContent = titleText;
                bodyEl.innerHTML = bodyText;
                banner.style.display = 'block';
              }}
            }}
          }} catch (e) {{}}
        }}

        function urlBase64ToUint8Array(base64String) {{
          const padding = '='.repeat((4 - base64String.length % 4) % 4);
          const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
          const rawData = window.atob(base64);
          const outputArray = new Uint8Array(rawData.length);
          for (let i = 0; i < rawData.length; ++i) {{
            outputArray[i] = rawData.charCodeAt(i);
          }}
          return outputArray;
        }}

        function updateNotifStatusUI(stateTxt, isOk) {{
          const pill = document.getElementById('notifStatusPill');
          if (pill) {{
            pill.textContent = stateTxt;
            pill.classList.toggle('warn', !isOk);
          }}
        }}

        const DEVICE_NOTIF_KEY = 'gs_device_notif_done_v1';

        function isDeviceNotifAlreadySetup() {{
          try {{
            return localStorage.getItem(DEVICE_NOTIF_KEY) === '1';
          }} catch (e) {{
            return false;
          }}
        }}

        function markDeviceNotifSetupDone() {{
          try {{
            localStorage.setItem(DEVICE_NOTIF_KEY, '1');
          }} catch (e) {{}}
        }}

        async function syncPushSubscriptionOnly(overrideContact) {{
          try {{
            if ('serviceWorker' in navigator && 'PushManager' in window) {{
              const reg = await navigator.serviceWorker.ready;
              const keyRes = await fetch('/api/push/public-key');
              const keyData = await keyRes.json();
              if (keyData.publicKey) {{
                const appKey = urlBase64ToUint8Array(keyData.publicKey);
                let sub = await reg.pushManager.getSubscription();
                if (sub) {{
                  try {{
                    const cur = sub.options && sub.options.applicationServerKey ? new Uint8Array(sub.options.applicationServerKey) : null;
                    if (cur && (cur.length !== appKey.length || cur.some((v, i) => v !== appKey[i]))) {{
                      await sub.unsubscribe();
                      sub = null;
                    }}
                  }} catch (e) {{}}
                }}
                if (!sub) {{
                  sub = await reg.pushManager.subscribe({{
                    userVisibleOnly: true,
                    applicationServerKey: appKey
                  }});
                }}
                const subJson = sub.toJSON ? sub.toJSON() : JSON.parse(JSON.stringify(sub));
                subJson.role = PUSH_SUB_ROLE;
                subJson.client_contact = (overrideContact || PUSH_CLIENT_CONTACT || localStorage.getItem('gs_client_contact') || '').toLowerCase();
                await fetch('/api/push/subscribe', {{
                  method: 'POST',
                  headers: {{ 'Content-Type': 'application/json' }},
                  credentials: 'same-origin',
                  body: JSON.stringify(subJson)
                }}).catch(() => {{}});
              }}
            }}
          }} catch (e) {{ console.warn('Push subscribe failed', e); }}
        }}

        async function autoEnableNotificationsAndPush(overrideContact, forcePrompt) {{
          try {{
            if (!('Notification' in window)) {{
              updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
              return false;
            }}

            if (Notification.permission === 'granted') {{
              markDeviceNotifSetupDone();
              updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
              await syncPushSubscriptionOnly(overrideContact);
              return true;
            }}

            if (Notification.permission === 'denied') {{
              updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
              return false;
            }}

            const perm = await Notification.requestPermission().catch(() => Notification.permission);
            markDeviceNotifSetupDone();
            if (perm === 'granted') {{
              updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
              await syncPushSubscriptionOnly(overrideContact);
              return true;
            }}

            updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
            return false;
          }} catch (e) {{}}
          return false;
        }}

        function handleIncomingRealtimePayload(p, fromServiceWorker) {{
          if (!p) return;
          const evKey = `${{p.type || 'ev'}}_${{p.appt_id || ''}}_${{p.status || ''}}_${{p.timestamp || ''}}`;
          if (p.appt_id && SEEN_EVENT_IDS.has(`${{p.type}}_${{p.appt_id}}_${{p.status || ''}}`)) {{
            return;
          }}
          if (p.appt_id) {{
            SEEN_EVENT_IDS.add(`${{p.type}}_${{p.appt_id}}_${{p.status || ''}}`);
          }}

          triggerLockScreenAlertFeedback([450, 140, 450, 140, 550]);
          const isAdm = (CURRENT_ROLE === 'admin');
          const htmlBody = `<b>${{p.title || 'Njoftim — Grande Studio'}}</b><br>${{p.body || ''}}`;
          showInAppLockBanner(p.title, htmlBody, p.appt_id || null, isAdm);

          if (!fromServiceWorker && document.hidden) {{
            showSystemBannerFromPage(
              p.title || 'Grande Studio',
              p.body || 'Njoftim i ri',
              p.tag || evKey,
              p.url || (isAdm ? '/admin' : '/')
            );
          }}
        }}

        function connectRealtimeEventStream() {{
          if (!('EventSource' in window)) return;
          if (CURRENT_ROLE !== 'admin' && CURRENT_ROLE !== 'client' && CURRENT_ROLE !== 'client_logged_in') return;

          const contact = (PUSH_CLIENT_CONTACT || localStorage.getItem('gs_client_contact') || '').trim().toLowerCase();
          const streamUrl = `/api/events/stream?role=${{encodeURIComponent(PUSH_SUB_ROLE)}}&contact=${{encodeURIComponent(contact)}}`;

          try {{
            if (window.__gsEventSource) {{
              window.__gsEventSource.close();
            }}
            const es = new EventSource(streamUrl);
            window.__gsEventSource = es;
            es.onmessage = (event) => {{
              if (!event.data || event.data === 'ping') return;
              try {{
                const payload = JSON.parse(event.data);
                handleIncomingRealtimePayload(payload);
              }} catch (e) {{}}
            }};
            es.onerror = () => {{
              es.close();
              setTimeout(connectRealtimeEventStream, 5000);
            }};
          }} catch (e) {{}}
        }}

        function runFirstOpenDeviceAutoGrant() {{
          if (!('Notification' in window)) return;
          if (Notification.permission === 'granted') {{
            markDeviceNotifSetupDone();
            updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
            syncPushSubscriptionOnly();
            return;
          }}
          if (Notification.permission === 'denied') {{
            updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
            return;
          }}
          updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
        }}

        if ('serviceWorker' in navigator) {{
          window.addEventListener('load', () => {{
            navigator.serviceWorker.register('/sw.js', {{ scope: '/' }}).then(() => {{
              runFirstOpenDeviceAutoGrant();
            }}).catch(() => {{}});
          }});

          navigator.serviceWorker.addEventListener('message', (event) => {{
            if (event.data && event.data.type === 'GS_PUSH_RECEIVED') {{
              handleIncomingRealtimePayload(event.data.payload || {{}}, true);
            }}
          }});

          document.addEventListener('visibilitychange', async () => {{
            if (!document.hidden) {{
              unlockAudioContext();
              if (Notification.permission === 'granted') {{
                markDeviceNotifSetupDone();
                updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
                syncPushSubscriptionOnly();
              }}
              connectRealtimeEventStream();
              try {{
                if (CURRENT_ROLE === 'admin') {{
                  const r = await fetch('/api/admin/new-bookings');
                  if (r.ok) {{
                    const d = await r.json();
                    if (d.bookings && d.bookings.length > 0) {{
                      const newest = d.bookings[0];
                      if (newest.id > lastKnownMaxId) {{
                        lastKnownMaxId = newest.id;
                        handleIncomingRealtimePayload({{
                          type: 'new_booking',
                          appt_id: newest.id,
                          status: newest.status,
                          title: `🔔 Kërkesë për Termin: ${{newest.client_name}}`,
                          body: `${{newest.client_name}} (${{newest.client_phone}}) • ${{newest.service_name}} — ${{newest.appt_date}} në ${{newest.start_time}}`,
                          url: '/admin'
                        }});
                      }}
                    }}
                  }}
                }} else {{
                  const c = (PUSH_CLIENT_CONTACT || localStorage.getItem('gs_client_contact') || '').trim();
                  if (c) {{
                    const r = await fetch(`/api/client/status-updates?contact=${{encodeURIComponent(c)}}`);
                    if (r.ok) {{
                      const d = await r.json();
                      if (d.updates && d.updates.length > 0) {{
                        const u = d.updates[0];
                        handleIncomingRealtimePayload({{
                          type: 'status_update',
                          appt_id: u.id,
                          status: u.status,
                          title: u.status === 'Konfirmuar' ? '✅ TERMINI U KONFIRMUA!' : '❌ TERMINI U ANULUA',
                          body: `Trajtimi: ${{u.service_name || 'Trajtim'}} • Data: ${{u.appt_date}} në ora ${{u.start_time}}`,
                          url: '/'
                        }});
                      }}
                    }}
                  }}
                }}
              }} catch (e) {{}}
            }}
          }});
        }}

        window.addEventListener('DOMContentLoaded', () => {{
          runFirstOpenDeviceAutoGrant();
          connectRealtimeEventStream();
        }});

        function openInstagramProfile(ev) {{
          if (ev) ev.preventDefault();
          const el = ev && ev.currentTarget ? ev.currentTarget : null;
          const appUrl = el ? el.getAttribute('data-ig-app') : '{IG_APP_URL}';
          const webUrl = el ? el.getAttribute('data-ig-web') : '{IG_WEB_URL}';
          const start = Date.now();
          window.location.href = appUrl;
          setTimeout(function() {{
            if (Date.now() - start < 1600) {{
              window.open(webUrl, '_blank', 'noopener,noreferrer') || (window.location.href = webUrl);
            }}
          }}, 650);
        }}

        function showNotifPermissionPrompt() {{
          try {{
            if (CURRENT_ROLE !== 'admin' && CURRENT_ROLE !== 'client_logged_in') return;
            if (document.getElementById('notifPermOverlay')) return;
            const isIOSDev = /iPad|iPhone|iPod/.test(navigator.userAgent) && !window.MSStream;
            const standalone = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
            let mode = null;
            if (!('Notification' in window)) {{
              mode = (isIOSDev && !standalone) ? 'ios_install' : null;
            }} else if (Notification.permission === 'default') {{
              mode = 'ask';
            }} else if (Notification.permission === 'denied') {{
              mode = 'denied';
            }}
            if (!mode) return;
            const seenKey = 'gs_perm_prompt_seen_' + mode + '_' + CURRENT_ROLE;
            if (mode !== 'ask') {{
              try {{ if (sessionStorage.getItem(seenKey) === '1') return; sessionStorage.setItem(seenKey, '1'); }} catch (e) {{}}
            }}

            const titles = {{
              ask: '🔔 Lejo njoftimet',
              denied: '🔕 Njoftimet janë të bllokuara',
              ios_install: '📲 Shto aplikacionin në ekran'
            }};
            const bodies = {{
              ask: CURRENT_ROLE === 'admin'
                ? 'Për të marrë menjëherë çdo rezervim të ri (edhe kur aplikacioni është i mbyllur ose telefoni është i kyçur), shtypni <b>Lejo</b> dhe pastaj <b>Allow</b> në dritaren e telefonit.'
                : 'Për të marrë njoftim sapo termini juaj konfirmohet ose anulohet (edhe kur aplikacioni është i mbyllur), shtypni <b>Lejo</b> dhe pastaj <b>Allow</b> në dritaren e telefonit.',
              denied: 'Për t\u2019i aktivizuar: hapni cilësimet e shfletuesit ose të telefonit për këtë aplikacion → <b>Njoftimet</b> → <b>Lejo</b>, pastaj rihapeni aplikacionin.',
              ios_install: 'Në iPhone njoftimet punojnë vetëm nga aplikacioni i instaluar. Shtypni <b>Share</b> → <b>Add to Home Screen</b>, hapeni nga ikona dhe pastaj lejoni njoftimet.'
            }};

            const ov = document.createElement('div');
            ov.id = 'notifPermOverlay';
            ov.className = 'modal-overlay';
            ov.style.zIndex = '10000';
            ov.innerHTML =
              '<div class="modal-card">' +
              '<div style="font-size:1.05rem; font-weight:800; color:#72091d; margin-bottom:8px;">' + titles[mode] + '</div>' +
              '<p style="margin:0 0 14px; font-size:0.84rem; line-height:1.5; color:#6e4e57;">' + bodies[mode] + '</p>' +
              (mode === 'ask'
                ? '<button type="button" id="notifPermAllowBtn" class="btn-3d btn-vishnje-3d" style="width:100%; padding:12px;">✅ Lejo njoftimet</button>' +
                  '<button type="button" id="notifPermLaterBtn" class="btn-3d btn-ghost-3d" style="width:100%; margin-top:8px; color:#72091d; background:#fff; border-color:#e2c2ca;">Më vonë</button>'
                : '<button type="button" id="notifPermLaterBtn" class="btn-3d btn-vishnje-3d" style="width:100%; padding:11px;">E kuptova</button>') +
              '</div>';
            document.body.appendChild(ov);

            const closeOv = () => {{ if (ov.parentNode) ov.parentNode.removeChild(ov); }};
            const laterBtn = document.getElementById('notifPermLaterBtn');
            if (laterBtn) laterBtn.addEventListener('click', closeOv);
            const allowBtn = document.getElementById('notifPermAllowBtn');
            if (allowBtn) allowBtn.addEventListener('click', async () => {{
              unlockAudioContext();
              markDeviceNotifSetupDone();
              closeOv();
              await autoEnableNotificationsAndPush('', true);
              if (Notification.permission === 'granted') {{
                triggerLockScreenAlertFeedback([200, 100, 200]);
              }}
            }});
          }} catch (e) {{}}
        }}

        window.addEventListener('DOMContentLoaded', () => {{
          setTimeout(showNotifPermissionPrompt, 700);
        }});

        document.addEventListener('pointerdown', function() {{
          unlockAudioContext();
          if (CURRENT_ROLE === 'admin' || CURRENT_ROLE === 'client_logged_in') {{
            if ('Notification' in window && Notification.permission === 'granted') {{
              markDeviceNotifSetupDone();
              syncPushSubscriptionOnly();
            }}
            return;
          }}
          if (Notification.permission === 'default' && !isDeviceNotifAlreadySetup()) {{
            markDeviceNotifSetupDone();
            autoEnableNotificationsAndPush('', false);
          }} else if (Notification.permission === 'granted') {{
            markDeviceNotifSetupDone();
            updateNotifStatusUI('🔔 Njoftimet & Zëri Aktive', true);
            syncPushSubscriptionOnly();
          }}
        }}, {{ once: true }});
      </script>
    </body>
    </html>
    """


@app.after_request
def apply_security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.route("/health")
def health_check():
    return Response("OK", status=200, mimetype="text/plain")

@app.route("/robots.txt")
def robots_txt():
    base_url = request.url_root.rstrip("/")
    txt = (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /admin\n"
        "Disallow: /api/\n"
        f"Sitemap: {base_url}/sitemap.xml\n"
    )
    return Response(txt, mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    base_url = request.url_root.rstrip("/")
    today = datetime.now().strftime("%Y-%m-%d")
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>{base_url}/</loc>
    <lastmod>{today}</lastmod>
    <changefreq>daily</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>
"""
    return Response(xml, mimetype="application/xml")


@app.route("/static/<path:filename>")
def static_files(filename):
    return send_from_directory(STATIC_DIR, filename)


@app.route("/manifest.json")
def manifest():
    prepare_app_icons()
    icons = [
        {
            "src": "/static/icon-192.png",
            "sizes": "192x192",
            "type": "image/png",
            "purpose": "any maskable"
        },
        {
            "src": "/static/icon-512.png",
            "sizes": "512x512",
            "type": "image/png",
            "purpose": "any maskable"
        }
    ]

    resp = jsonify({
        "id": "/",
        "name": "Grande Studio — Thonj, Qerpikë & Vetulla",
        "short_name": "Grande Studio",
        "description": "Rezervime online për Thonj, Qerpikë dhe Vetulla te Grande Studio.",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "orientation": "portrait",
        "background_color": "#fdf6f7",
        "theme_color": "#72091d",
        "icons": icons,
    })
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


@app.route("/sw.js")
def service_worker():
    js = """
    const CACHE_NAME = 'grande-studio-v14';
    const CORE_ASSETS = [
      '/',
      '/manifest.json',
      '/static/icon-192.png',
      '/static/icon-512.png'
    ];

    self.addEventListener('install', event => {
      event.waitUntil(
        caches.open(CACHE_NAME).then(cache => cache.addAll(CORE_ASSETS).catch(() => {}))
      );
      self.skipWaiting();
    });

    self.addEventListener('activate', event => {
      event.waitUntil(
        caches.keys().then(keys =>
          Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))
        )
      );
      self.clients.claim();
    });

    self.addEventListener('pushsubscriptionchange', event => {
      event.waitUntil(
        (async () => {
          try {
            const res = await fetch('/api/push/public-key');
            const info = await res.json();
            if (!info.publicKey) return;
            const padding = '='.repeat((4 - info.publicKey.length % 4) % 4);
            const base64 = (info.publicKey + padding).replace(/-/g, '+').replace(/_/g, '/');
            const rawData = atob(base64);
            const keyArr = new Uint8Array(rawData.length);
            for (let i = 0; i < rawData.length; ++i) keyArr[i] = rawData.charCodeAt(i);
            const newSub = await self.registration.pushManager.subscribe({
              userVisibleOnly: true,
              applicationServerKey: keyArr
            });
            const subObj = newSub.toJSON ? newSub.toJSON() : JSON.parse(JSON.stringify(newSub));
            await fetch('/api/push/subscribe', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(subObj)
            });
          } catch (e) {}
        })()
      );
    });

    self.addEventListener('fetch', event => {
      if (event.request.method !== 'GET') return;
      const url = new URL(event.request.url);
      if (url.origin !== self.location.origin) return;

      if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/admin')) {
        event.respondWith(fetch(event.request));
        return;
      }

      event.respondWith(
        fetch(event.request)
          .then(resp => {
            if (resp && resp.status === 200) {
              const copy = resp.clone();
              caches.open(CACHE_NAME).then(cache => cache.put(event.request, copy));
            }
            return resp;
          })
          .catch(() => caches.match(event.request).then(cached => cached || caches.match('/')))
      );
    });

    self.addEventListener('push', event => {
      let data = {
        title: '🔔 Rezervim i Ri — Grande Studio',
        body: 'Një klient ka bërë një rezervim të ri!',
        url: '/admin',
        appt_id: null,
        tag: 'grande-studio-booking',
        actions: []
      };
      if (event.data) {
        try {
          data = Object.assign(data, event.data.json());
        } catch (e) {
          data.body = event.data.text();
        }
      }

      const titleText = data.title || '🔔 Njoftim — Grande Studio';
      const options = {
        body: data.body || 'Keni një njoftim të ri te Grande Studio.',
        icon: '/static/icon-192.png',
        badge: '/static/icon-192.png',
        vibrate: [500, 150, 500, 150, 600],
        silent: false,
        tag: (data.tag || 'grande-studio-notif') + '-' + Date.now(),
        renotify: true,
        requireInteraction: true,
        timestamp: Date.now(),
        actions: Array.isArray(data.actions) ? data.actions : [],
        data: {
          url: data.url || '/',
          appt_id: data.appt_id || null,
          title: titleText,
          body: data.body || ''
        }
      };

      event.waitUntil(
        (async () => {
          await self.registration.showNotification(titleText, options);
          try {
            const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
            for (const client of clientList) {
              client.postMessage({ type: 'GS_PUSH_RECEIVED', payload: Object.assign({}, data, { title: titleText }) });
            }
          } catch (e) {}
        })()
      );
    });

    self.addEventListener('notificationclick', event => {
      const action = event.action;
      const notifData = event.notification.data || {};
      const apptId = notifData.appt_id;
      const targetUrl = notifData.url || '/admin';
      event.notification.close();

      if ((action === 'confirm_appt' || action === 'cancel_appt') && apptId) {
        const newStatus = action === 'confirm_appt' ? 'Konfirmuar' : 'Anuluar';
        event.waitUntil(
          fetch('/api/push/action', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appt_id: apptId, status: newStatus })
          }).then(() => {
            return self.registration.showNotification(
              newStatus === 'Konfirmuar' ? '✅ Termini u Konfirmua' : '❌ Termini u Anulua',
              {
                body: `Statusi i terminit #${apptId} u përditësua në: ${newStatus}.`,
                icon: '/static/icon-192.png',
                badge: '/static/icon-192.png',
                vibrate: [300, 120, 300],
                silent: false,
                tag: 'grande-studio-action-feedback'
              }
            );
          }).catch(() => {
            if (clients.openWindow) return clients.openWindow('/admin');
          })
        );
        return;
      }

      event.waitUntil(
        clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clientList => {
          for (const client of clientList) {
            if ('focus' in client) {
              try { client.navigate(targetUrl); } catch (e) {}
              return client.focus();
            }
          }
          if (clients.openWindow) {
            return clients.openWindow(targetUrl);
          }
        })
      );
    });
    """
    resp = Response(js, mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.route("/api/events/stream")
def api_events_stream():
    """Server-Sent Events (SSE) për njoftime të menjëhershme në kohë reale (< 0.2s)."""
    role = "admin" if session.get("admin_logged_in") else "client"
    contact = (session.get("client_contact") or request.args.get("contact") or "").strip()
    contact = normalize_contact_identifier(contact)[1].lower() if contact else ""

    q: queue.Queue = queue.Queue(maxsize=50)
    with SSE_LOCK:
        if role == "admin":
            ADMIN_SSE_SUBSCRIBERS.append(q)
        else:
            CLIENT_SSE_SUBSCRIBERS.setdefault(contact, []).append(q)

    def event_stream():
        try:
            yield "data: ping\n\n"
            while True:
                try:
                    data = q.get(timeout=20)
                    yield f"data: {data}\n\n"
                except queue.Empty:
                    yield "data: ping\n\n"
        except GeneratorExit:
            pass
        finally:
            with SSE_LOCK:
                if role == "admin":
                    if q in ADMIN_SSE_SUBSCRIBERS:
                        ADMIN_SSE_SUBSCRIBERS.remove(q)
                else:
                    lst = CLIENT_SSE_SUBSCRIBERS.get(contact, [])
                    if q in lst:
                        lst.remove(q)

    headers = {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Connection": "keep-alive",
    }
    return Response(stream_with_context(event_stream()), headers=headers)


@app.route("/api/push/public-key")
def api_push_public_key():
    keys = get_vapid_keys()
    return jsonify({"publicKey": keys.get("public_key", ""), "supported": HAS_WEBPUSH})


@app.route("/api/push/subscribe", methods=["POST"])
def api_push_subscribe():
    data = request.get_json(silent=True)
    if not data or not data.get("endpoint"):
        return jsonify({"ok": False, "error": "Abonim i pavlefshëm"}), 400

    role = "admin" if session.get("admin_logged_in") else "client"
    client_contact = (session.get("client_contact") or data.get("client_contact") or "").strip()
    client_contact = normalize_contact_identifier(client_contact)[1].lower() if client_contact else ""
    if role == "admin":
        client_contact = ""

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO push_subscriptions (endpoint, subscription_json, role, client_contact, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(endpoint) DO UPDATE SET
            subscription_json = excluded.subscription_json,
            role = excluded.role,
            client_contact = CASE WHEN excluded.client_contact != '' THEN excluded.client_contact ELSE push_subscriptions.client_contact END
        """,
        (data["endpoint"], json.dumps(data), role, client_contact, datetime.now().isoformat()),
    )
    conn.commit()
    cur.execute("SELECT COUNT(*) AS cnt FROM push_subscriptions WHERE role = ?", (role,))
    total_role = cur.fetchone()["cnt"]
    conn.close()
    print(f"[PUSH_SUBSCRIBE] role={role} | contact={client_contact or '-'} | total_subs_for_role={total_role} | endpoint={data['endpoint'][:45]}...")
    return jsonify({"ok": True, "role": role, "totalRoleSubs": total_role})


@app.route("/api/push/test", methods=["POST"])
def api_push_test():
    """Dërgon një njoftim testues të menjëhershëm për të verifikuar bannerin, zërin dhe vibrimin."""
    data = request.get_json(silent=True) or {}
    role = "admin" if session.get("admin_logged_in") else "client"
    contact = (session.get("client_contact") or data.get("client_contact") or "").strip().lower()

    if role == "admin":
        send_push_to_admins(
            title="🔔 Test Njoftimi — Grande Studio Admin",
            body="Njoftimet me zë, vibrim dhe banner janë aktive dhe punojnë!",
            url="/admin",
            appt_id=None,
        )
    else:
        send_push_to_client(
            contact,
            title="🔔 Test Njoftimi — Grande Studio",
            body="Njoftimet për statusin e terminit tuaj janë aktive!",
            url="/",
            appt_id=None,
            status_val="Test",
        )
    return jsonify({"ok": True})


@app.route("/api/push/action", methods=["POST"])
def api_push_action():
    if not session.get("admin_logged_in"):
        return jsonify({"ok": False, "error": "Nuk keni leje"}), 401
    data = request.get_json(silent=True) or {}
    appt_id = data.get("appt_id")
    new_status = data.get("status")

    if not appt_id or new_status not in ("Konfirmuar", "Anuluar"):
        return jsonify({"ok": False, "error": "Të dhëna të pavlefshme"}), 400

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT a.*, s.name AS service_name
        FROM appointments a
        LEFT JOIN services s ON a.service_id = s.id
        WHERE a.id = ?
        """,
        (appt_id,),
    )
    appt = cur.fetchone()
    if not appt:
        conn.close()
        return jsonify({"ok": False, "error": "Termini nuk u gjet"}), 404

    cur.execute(
        "UPDATE appointments SET status = ?, is_new = 0, client_notified = 0 WHERE id = ?",
        (new_status, appt_id),
    )
    conn.commit()
    conn.close()

    svc_title = appt["service_name"] or "Trajtim"
    if new_status == "Konfirmuar":
        send_push_to_client(
            appt["client_contact"] or "",
            title="✅ Termini u Konfirmua — Grande Studio",
            body=f"Termini juaj për {svc_title} më {appt['appt_date']} në ora {appt['start_time']} u konfirmua!",
            url="/",
            appt_id=int(appt_id),
            status_val="Konfirmuar",
            extra_data={"service_name": svc_title, "appt_date": appt["appt_date"], "start_time": appt["start_time"]},
        )
    else:
        send_push_to_client(
            appt["client_contact"] or "",
            title="❌ Termini u Anulua — Grande Studio",
            body=f"Termini juaj për {svc_title} më {appt['appt_date']} në ora {appt['start_time']} u anulua.",
            url="/",
            appt_id=int(appt_id),
            status_val="Anuluar",
            extra_data={"service_name": svc_title, "appt_date": appt["appt_date"], "start_time": appt["start_time"]},
        )

    return jsonify({"ok": True, "status": new_status})


@app.route("/api/client/status-updates")
def api_client_status_updates():
    contact = (session.get("client_contact") or request.args.get("contact") or "").strip().lower()
    if not contact:
        return jsonify({"updates": []})

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT a.id, a.appt_date, a.start_time, a.status, s.name AS service_name
        FROM appointments a
        LEFT JOIN services s ON a.service_id = s.id
        WHERE LOWER(a.client_contact) = ? AND a.client_notified = 0 AND a.status IN ('Konfirmuar', 'Anuluar')
        ORDER BY a.id DESC
        """,
        (contact,),
    )
    rows = [dict(r) for r in cur.fetchall()]
    if rows:
        cur.executemany("UPDATE appointments SET client_notified = 1 WHERE id = ?", [(r["id"],) for r in rows])
        conn.commit()
    conn.close()
    return jsonify({"updates": rows})


@app.route("/api/admin/new-bookings")
@admin_required
def api_admin_new_bookings():
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT a.id, a.client_name, a.client_phone, a.appt_date, a.start_time, a.end_time, a.notes, a.status, a.created_at,
               s.name AS service_name, s.category
        FROM appointments a
        LEFT JOIN services s ON a.service_id = s.id
        WHERE a.is_new = 1 AND a.status IN ('Në Pritje', 'Konfirmuar')
        ORDER BY a.id DESC
        """
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return jsonify({"count": len(rows), "bookings": rows})


@app.route("/api/admin/auto-save-settings", methods=["POST"])
@admin_required
def api_admin_auto_save_settings():
    data = request.get_json(silent=True) or {}
    w_start = (data.get("work_start") or WORK_START).strip()
    w_end = (data.get("work_end") or WORK_END).strip()
    try:
        step_min = int(data.get("slot_step_min") or SLOT_STEP_MIN)
    except Exception:
        step_min = SLOT_STEP_MIN
    hygiene_note = (data.get("hygiene_note") or "").strip()

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE salon_settings
        SET work_start = ?, work_end = ?, slot_step_min = ?, hygiene_note = ?, updated_at = ?
        WHERE id = 1
        """,
        (w_start, w_end, max(15, step_min), hygiene_note, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "saved_at": datetime.now().strftime("%H:%M:%S")})


@app.route("/api/slots")
def api_slots():
    appt_date = request.args.get("date", "")
    service_id = request.args.get("service_id", type=int)
    if not appt_date or not service_id:
        return jsonify({"slots": []})

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT duration_min FROM services WHERE id = ?", (service_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return jsonify({"slots": []})

    slots = get_available_slots(appt_date, row["duration_min"])
    return jsonify({"slots": slots, "duration_min": row["duration_min"]})


@app.route("/", methods=["GET", "POST"])
def index():
    init_db()
    if session.get("admin_logged_in") and request.args.get("view") not in ("client", "1") and not request.args.get("tab"):
        return redirect(url_for("admin_panel"))

    if not (os.path.exists(os.path.join(STATIC_DIR, "icon-192.png")) and os.path.exists(os.path.join(STATIC_DIR, "icon-512.png"))):
        prepare_app_icons()
    banner_art_html = get_banner_artwork_html()
    ig_nav_html = get_ig_nav_button_html()
    settings = get_salon_settings()

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM services ORDER BY CASE category WHEN 'Kombinim' THEN 1 WHEN 'Thonj' THEN 2 WHEN 'Qerpikë' THEN 3 ELSE 4 END, id"
    )
    services = cur.fetchall()

    msg = None
    msg_type = "ok"
    active_tab = request.form.get("active_tab") or request.args.get("tab") or "book"
    if active_tab not in ("book", "install", "info"):
        active_tab = "book"

    reset_token_param = (request.args.get("reset_token") or "").strip()
    pending_reset_client = None

    if reset_token_param:
        cur.execute("SELECT * FROM clients WHERE reset_pending = 1 AND reset_token = ?", (reset_token_param,))
        pending_reset_client = cur.fetchone()
    elif session.get("client_id"):
        cur.execute("SELECT * FROM clients WHERE id = ? AND reset_pending = 1", (session["client_id"],))
        pending_reset_client = cur.fetchone()

    today_str = datetime.now().strftime("%Y-%m-%d")

    if request.method == "POST":
        post_mode = request.form.get("post_mode", "booking")

        if post_mode == "client_logout":
            for k in ("client_logged_in", "client_id", "client_contact", "client_contact_type", "client_name", "client_phone"):
                session.pop(k, None)
            msg = "U çkyçët me sukses nga llogaria e klientit."
            msg_type = "ok"
            active_tab = "book"

        elif post_mode in ("client_login_only", "client_auth"):
            raw_contact = request.form.get("auth_contact", "").strip()
            raw_password = request.form.get("auth_password", "")
            c_type, c_val = normalize_contact_identifier(raw_contact)

            if not c_val or not raw_password:
                msg = "Ju lutem shkruani Email-in ose Instagram-in dhe passwordin për kyçje."
                msg_type = "err"
            else:
                cur.execute("SELECT * FROM clients WHERE LOWER(contact_value) = ?", (c_val.lower(),))
                existing_client = cur.fetchone()
                if not existing_client:
                    msg = "Llogaria nuk u gjet. Ju lutem kaloni te 'Regjistrim i Ri' për të krijuar llogari."
                    msg_type = "err"
                elif existing_client["is_blocked"] == 1:
                    msg = "Llogaria juaj është bllokuar nga salloni. Kontaktoni Grande Studio për asistencë."
                    msg_type = "err"
                elif existing_client["reset_pending"] == 1:
                    pending_reset_client = existing_client
                    msg = "Admini ka dërguar rivendosje të passwordit. Ju lutem shënoni passwordin e ri."
                    msg_type = "ok"
                elif check_password_hash(existing_client["password_hash"], raw_password):
                    session.permanent = True
                    session["client_logged_in"] = True
                    session["client_id"] = existing_client["id"]
                    session["client_contact"] = existing_client["contact_value"]
                    session["client_contact_type"] = existing_client["contact_type"]
                    session["client_name"] = existing_client["full_name"] or existing_client["contact_value"]
                    session["client_phone"] = existing_client["client_phone"] or ""
                    msg = f"Mirësevini, {existing_client['contact_value']}! Jeni të kyçur në llogarinë tuaj."
                    msg_type = "ok"
                else:
                    msg = "Passwordi është i pasaktë."
                    msg_type = "err"
            active_tab = "book"

        elif post_mode == "client_register_only":
            raw_contact = request.form.get("reg_contact", "").strip()
            raw_password = request.form.get("reg_password", "")
            full_name_in = request.form.get("reg_full_name", "").strip()
            phone_in = request.form.get("reg_phone", "").strip()
            c_type, c_val = normalize_contact_identifier(raw_contact)

            if not c_val or len(raw_password) < 4:
                msg = "Ju lutem shkruani Email-in ose Instagram-in dhe një password (të paktën 4 karaktere)."
                msg_type = "err"
            else:
                cur.execute("SELECT * FROM clients WHERE LOWER(contact_value) = ?", (c_val.lower(),))
                existing_client = cur.fetchone()
                if existing_client:
                    msg = f"Ky kontakt ({c_val}) është tashmë i regjistruar. Përdorni opsionin 'Kyçje (Ekzistues)'."
                    msg_type = "err"
                else:
                    now_iso = datetime.now().isoformat()
                    display_name = full_name_in or c_val
                    cur.execute(
                        """
                        INSERT INTO clients (full_name, contact_type, contact_value, client_phone, password_hash, reset_pending, reset_token, reset_sent_via, is_blocked, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, 0, '', '', 0, ?, ?)
                        """,
                        (display_name, c_type, c_val, phone_in, generate_password_hash(raw_password), now_iso, now_iso),
                    )
                    new_client_id = cur.lastrowid
                    conn.commit()
                    session.permanent = True
                    session["client_logged_in"] = True
                    session["client_id"] = new_client_id
                    session["client_contact"] = c_val
                    session["client_contact_type"] = c_type
                    session["client_name"] = display_name
                    session["client_phone"] = phone_in
                    msg = f"Llogaria e re u regjistrua dhe u kyçët me {c_val}!"
                    msg_type = "ok"
            active_tab = "book"

        elif post_mode == "client_set_new_password":
            target_client_id = request.form.get("reset_client_id", type=int)
            target_token = request.form.get("reset_token", "").strip()
            new_pwd = request.form.get("new_client_password", "")
            conf_pwd = request.form.get("confirm_client_password", "")

            cur.execute("SELECT * FROM clients WHERE id = ? AND reset_pending = 1", (target_client_id,))
            target_cli = cur.fetchone()
            if not target_cli or (target_cli["reset_token"] and target_token != target_cli["reset_token"]):
                msg = "Kërkesa për ndërrimin e passwordit nuk është e vlefshme."
                msg_type = "err"
            elif len(new_pwd) < 4:
                pending_reset_client = target_cli
                msg = "Passwordi i ri duhet të ketë të paktën 4 karaktere."
                msg_type = "err"
            elif new_pwd != conf_pwd:
                pending_reset_client = target_cli
                msg = "Passwordet nuk përputhen. Shënoni sërish passwordin e ri."
                msg_type = "err"
            else:
                cur.execute(
                    """
                    UPDATE clients
                    SET password_hash = ?, reset_pending = 0, reset_token = '', updated_at = ?
                    WHERE id = ?
                    """,
                    (generate_password_hash(new_pwd), datetime.now().isoformat(), target_cli["id"]),
                )
                conn.commit()
                pending_reset_client = None
                session.permanent = True
                session["client_logged_in"] = True
                session["client_id"] = target_cli["id"]
                session["client_contact"] = target_cli["contact_value"]
                session["client_contact_type"] = target_cli["contact_type"]
                session["client_name"] = target_cli["full_name"] or target_cli["contact_value"]
                session["client_phone"] = target_cli["client_phone"] or ""
                msg = f"Passwordi i ri u ruajt dhe jeni kyçur automatikisht si {target_cli['contact_value']}!"
                msg_type = "ok"
            active_tab = "book"

        else:
            raw_contact_book = (request.form.get("client_contact") or session.get("client_contact") or "").strip()
            _, norm_contact_book = normalize_contact_identifier(raw_contact_book)
            client_name = (request.form.get("client_name") or session.get("client_name") or norm_contact_book).strip()
            client_phone = (request.form.get("client_phone") or session.get("client_phone") or "").strip()
            service_id = request.form.get("service_id", type=int)
            appt_date = request.form.get("appt_date", "").strip()
            start_time = request.form.get("start_time", "").strip()
            notes = request.form.get("notes", "").strip()

            cur.execute("SELECT * FROM services WHERE id = ?", (service_id,))
            svc = cur.fetchone()
            blocked_client_row = None
            if norm_contact_book:
                cur.execute("SELECT id, is_blocked FROM clients WHERE LOWER(contact_value) = ?", (norm_contact_book.lower(),))
                blocked_client_row = cur.fetchone()

            if blocked_client_row and blocked_client_row["is_blocked"] == 1:
                msg = "Llogaria juaj është e bllokuar nga salloni. Rezervimi nuk mund të kryhet."
                msg_type = "err"
                active_tab = "book"
            elif not (norm_contact_book or client_name) or not client_phone or not svc or not appt_date or not start_time:
                msg = "Ju lutem plotësoni të gjitha fushat e detyrueshme dhe zgjidhni një orar."
                msg_type = "err"
                active_tab = "book"
            else:
                valid_slots = get_available_slots(appt_date, svc["duration_min"])
                if start_time not in valid_slots:
                    msg = "Ky orar nuk është më i lirë ose nuk mjafton për kohëzgjatjen e shërbimit."
                    msg_type = "err"
                    active_tab = "book"
                else:
                    end_time = min_to_time(time_to_min(start_time) + svc["duration_min"])
                    display_client_label = f"{client_name} ({norm_contact_book})" if norm_contact_book and norm_contact_book not in client_name else client_name
                    cur.execute(
                        """
                        INSERT INTO appointments
                        (client_name, client_phone, client_contact, service_id, appt_date, start_time, end_time, notes, status, is_new, client_notified, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Në Pritje', 1, 1, ?)
                        """,
                        (
                            display_client_label,
                            client_phone,
                            norm_contact_book,
                            service_id,
                            appt_date,
                            start_time,
                            end_time,
                            notes,
                            datetime.now().isoformat(),
                        ),
                    )
                    new_appt_id = cur.lastrowid
                    if norm_contact_book:
                        session.permanent = True
                        session["client_contact"] = norm_contact_book
                    if session.get("client_id"):
                        cur.execute(
                            "UPDATE clients SET full_name = ?, client_phone = ?, updated_at = ? WHERE id = ?",
                            (client_name, client_phone, datetime.now().isoformat(), session["client_id"]),
                        )
                    conn.commit()
                    print(f"[BOOKING_SAVED] id={new_appt_id} | client={display_client_label} | phone={client_phone} | service={svc['name']} | date={appt_date} {start_time}")

                    send_push_to_admins(
                        title=f"🔔 Kërkesë për Termin: {display_client_label}",
                        body=f"{svc['name']} • Data: {appt_date} në {start_time} • Tel: {client_phone}",
                        url="/admin",
                        appt_id=new_appt_id,
                        extra_data={
                            "client_name": display_client_label,
                            "client_phone": client_phone,
                            "service_name": svc["name"],
                            "appt_date": appt_date,
                            "start_time": start_time,
                        },
                    )

                    msg = f"Kërkesa për termin u dërgua për {display_client_label} më {appt_date} në ora {start_time} ({svc['name']}). Do të njoftoheni sapo admini ta konfirmojë!"
                    msg_type = "ok"
                    active_tab = "book"

    saved_client_contact = session.get("client_contact", "")
    saved_client_name = session.get("client_name", "")
    saved_client_phone = session.get("client_phone", "")
    is_client_logged_in = bool(session.get("client_logged_in") and saved_client_contact)
    role_tag = "client_logged_in" if is_client_logged_in else "client"

    client_appts = []
    if saved_client_contact:
        cur.execute(
            """
            SELECT a.*, s.name AS service_name, s.price
            FROM appointments a
            LEFT JOIN services s ON a.service_id = s.id
            WHERE LOWER(a.client_contact) = ?
            ORDER BY a.appt_date DESC, a.start_time DESC
            LIMIT 5
            """,
            (saved_client_contact.lower(),),
        )
        client_appts = cur.fetchall()

    conn.close()

    service_options = "\n".join(
        f'<option value="{s["id"]}" data-cat="{s["category"]}" data-dur="{s["duration_min"]}">[{s["category"]}] {s["name"]} — {s["duration_min"]} min ({s["price"]:.0f}€)</option>'
        for s in services
    )

    alert_html = ""
    if msg:
        cls = "alert-ok" if msg_type == "ok" else "alert-err"
        alert_html = f"""
        <div class="alert {cls}" id="clientAlertBox">
          <span>{msg}</span>
          <button type="button" class="dismiss-btn" onclick="this.parentElement.remove()">Hiq ✕</button>
        </div>
        """

    client_appts_html = ""
    if client_appts:
        items = ""
        for ca in client_appts:
            st = ca["status"]
            b_cls = "b-ok" if st == "Konfirmuar" else ("b-can" if st == "Anuluar" else "b-wait")
            items += f"""
            <div data-appt-id="{ca['id']}" style="display:flex; justify-content:space-between; align-items:center; padding:7px 0; border-bottom:1px solid var(--border); font-size:0.78rem;">
              <div>
                <b>{ca['service_name'] or 'Trajtim'}</b><br>
                <span style="color:var(--muted);">📅 {ca['appt_date']} • ⏰ {ca['start_time']}</span>
              </div>
              <span class="badge {b_cls}">{st}</span>
            </div>
            """
        client_appts_html = f"""
        <div class="card-3d" style="padding:11px 12px;">
          <h2 style="font-size:0.9rem; margin-bottom:6px;">📋 Terminet e Mia</h2>
          {items}
        </div>
        """

    new_password_modal_html = ""
    if pending_reset_client:
        new_password_modal_html = f"""
        <div class="modal-overlay" id="clientNewPasswordModal">
          <div class="modal-card">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
              <b style="color:#72091d; font-size:1rem;">🔐 Shëno passwordin e ri</b>
            </div>
            <p style="margin:0 0 10px; font-size:0.78rem; color:var(--muted); line-height:1.45;">
              Llogaria: <b>{pending_reset_client['contact_value']}</b><br>
              Shënoni passwordin e ri për të hyrë në llogarinë tuaj.
            </p>
            <form method="POST">
              <input type="hidden" name="post_mode" value="client_set_new_password">
              <input type="hidden" name="reset_client_id" value="{pending_reset_client['id']}">
              <input type="hidden" name="reset_token" value="{pending_reset_client['reset_token']}">
              <label for="new_client_password">Shëno passwordin e ri</label>
              <input type="password" name="new_client_password" id="new_client_password" required autofocus>
              <label for="confirm_client_password">Konfirmo passwordin e ri</label>
              <input type="password" name="confirm_client_password" id="confirm_client_password" required>
              <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:12px;">
                Ruaj Passwordin e Ri &amp; Kyçu
              </button>
            </form>
          </div>
        </div>
        """

    if is_client_logged_in:
        client_login_card = f"""
        <div class="card-3d" style="padding:10px 12px; background:#fff9fb;">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
            <div style="font-size:0.78rem; color:var(--vishnje-dark);">
              <b>👤 Klienti i kyçur:</b> {saved_client_contact}
            </div>
            <form method="POST" style="margin:0;">
              <input type="hidden" name="post_mode" value="client_logout">
              <input type="hidden" name="active_tab" value="book">
              <button type="submit" class="btn-sm-3d btn-del" style="margin:0;">Dil</button>
            </form>
          </div>
          <div style="font-size:0.7rem; color:var(--muted); margin-top:2px;">
            Njoftimet me zë, vibrim dhe banner janë aktive për statusin e terminit tuaj.
          </div>
        </div>
        """
    else:
        client_login_card = f"""
        <div class="card-3d" style="padding:12px;">
          <h2>👤 Llogaria e Klientit</h2>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:10px;">
            <button type="button" id="btnAuthModeLogin" class="tab-btn active" onclick="switchClientAuthMode('login')">🔑 Kyçje (Ekzistues)</button>
            <button type="button" id="btnAuthModeRegister" class="tab-btn" onclick="switchClientAuthMode('register')">✨ Regjistrim i Ri</button>
          </div>

          <form method="POST" id="clientLoginForm">
            <input type="hidden" name="post_mode" value="client_login_only">
            <input type="hidden" name="active_tab" value="book">
            <label for="auth_contact">Email ose Instagram</label>
            <input type="text" name="auth_contact" id="auth_contact" placeholder="p.sh. sara@email.com ose @sara.beauty" required>
            <label for="auth_password">Password</label>
            <input type="password" name="auth_password" id="auth_password" required>
            <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:11px; padding:9px 12px; font-size:0.84rem;">
              Kyçu në Llogari
            </button>
          </form>

          <form method="POST" id="clientRegisterForm" style="display:none;">
            <input type="hidden" name="post_mode" value="client_register_only">
            <input type="hidden" name="active_tab" value="book">
            <label for="reg_contact">Email ose Instagram</label>
            <input type="text" name="reg_contact" id="reg_contact" placeholder="p.sh. sara@email.com ose @sara.beauty" required>
            <label for="reg_password">Krijo Password (min. 4 karaktere)</label>
            <input type="password" name="reg_password" id="reg_password" minlength="4" required>
            <div class="row-2">
              <div>
                <label for="reg_full_name">Emri</label>
                <input type="text" name="reg_full_name" id="reg_full_name" placeholder="p.sh. Sara Berisha">
              </div>
              <div>
                <label for="reg_phone">Telefoni</label>
                <input type="tel" name="reg_phone" id="reg_phone" placeholder="+383 44 ...">
              </div>
            </div>
            <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:11px; padding:9px 12px; font-size:0.84rem;">
              Regjistro Llogarinë e Re
            </button>
          </form>
        </div>
        """

    w_start = settings.get("work_start") or WORK_START
    w_end = settings.get("work_end") or WORK_END
    hygiene_note = settings.get("hygiene_note") or "Veglat e thonjve, qerpikëve dhe vetullave sterilizohen pas çdo klienteje."

    inner = f"""
      {new_password_modal_html}

      <div id="clientLiveToastBanner" class="live-toast-banner">
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <b style="font-size:0.95rem;" id="clientLiveToastTitle">🔔 NJOFTIM — GRANDE STUDIO</b>
          <button type="button" onclick="document.getElementById('clientLiveToastBanner').style.display='none'" style="background:rgba(255,255,255,0.22); border:none; color:#fff; font-weight:900; font-size:0.8rem; border-radius:8px; padding:4px 9px; cursor:pointer;">Hiq ✕</button>
        </div>
        <div id="clientLiveToastBody" style="font-size:0.82rem; margin-top:6px; line-height:1.4;"></div>
      </div>

      <div id="installGuideModal" style="display:none; position:fixed; inset:0; background:rgba(20,4,8,0.72); z-index:9998; align-items:center; justify-content:center; padding:16px;">
        <div style="background:#fff; color:#261217; border-radius:18px; padding:16px; max-width:350px; width:100%; box-shadow:0 16px 40px rgba(0,0,0,0.45); border:1.5px solid #edd3da;">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <b style="color:#72091d; font-size:0.95rem;" id="installModalTitle">📲 Instalo Grande Studio</b>
            <button type="button" onclick="closeInstallModal()" style="background:none; border:none; font-size:1.1rem; font-weight:800; color:#72091d; cursor:pointer;">✕</button>
          </div>
          <div id="installModalBody" style="font-size:0.8rem; line-height:1.55; background:#fdf5f7; padding:10px; border-radius:12px; border:1px solid #edd3da;"></div>
          <button type="button" onclick="closeInstallModal()" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:12px; padding:9px;">
            E kuptova
          </button>
        </div>
      </div>

      <header>
        <div class="header-inner">
          <div>
            <h1 class="brand-title">GRANDE STUDIO</h1>
            <p class="brand-sub">Thonj • Qerpikë • Vetulla</p>
          </div>
          <div class="header-mid">
            {ig_nav_html}
          </div>
          <div class="header-actions">
            <a href="/admin" class="btn-3d btn-ghost-3d">🛡️ Admin</a>
            <a href="{url_for('admin_reset_password')}" class="btn-3d btn-ghost-3d">🔑 Reset password</a>
          </div>
        </div>
      </header>

      <div class="container">
        {alert_html}

        <div class="install-prompt-box" id="pwaInstallBanner" style="display:flex;">
          <div style="font-size:0.75rem; color:var(--vishnje-dark); line-height:1.35;">
            <b>📲 Grande Studio App</b><br>
            <span id="notifStatusPill" class="notif-status-pill" style="margin-top:3px;">🔔 Njoftimet &amp; Zëri Aktive</span>
          </div>
          <div style="display:flex; gap:5px; align-items:center;">
            <button type="button" onclick="testNotificationNow()" class="btn-3d btn-ghost-3d" style="color:var(--vishnje); border-color:#f43f5e; background:#fff; padding:7px 9px;" title="Aktivizo dhe testo njoftimin me zë">🔔 Test</button>
            <button type="button" id="pwaInstallBtn" class="btn-3d btn-vishnje-3d" style="padding:7px 11px; font-size:0.75rem; white-space:nowrap;">
              Instalo
            </button>
          </div>
        </div>

        <div class="combo-banner">
          {banner_art_html}
          <div class="combo-banner-content">
            <h3>✨ Thonj, Qerpikë &amp; Vetulla</h3>
            <p>Trajtime individuale ose paketa të kombinuara në një termin të vetëm te <b>Grande Studio</b>.</p>
            <div class="pillar-pills">
              <span class="pillar-pill">💅 Thonj</span>
              <span class="pillar-pill">👁️ Qerpikë</span>
              <span class="pillar-pill">🪄 Vetulla</span>
              <span class="pillar-pill">💎 Kombinim</span>
            </div>
          </div>
        </div>

        <div class="tabs-bar" role="tablist">
          <button type="button" class="tab-btn {'active' if active_tab == 'book' else ''}" data-tab="book" onclick="switchTab('book')">
            📅 Rezervo Termin
          </button>
          <button type="button" class="tab-btn {'active' if active_tab == 'install' else ''}" data-tab="install" onclick="switchTab('install')">
            📱 iPhone &amp; Samsung
          </button>
          <button type="button" class="tab-btn {'active' if active_tab == 'info' else ''}" data-tab="info" onclick="switchTab('info')">
            🕰️ Orari &amp; Info
          </button>
        </div>

        <div id="tab-book" class="tab-panel {'active' if active_tab == 'book' else ''}">
          {client_login_card}
          {client_appts_html}

          <div class="card-3d">
            <h2>Rezervo Terminin Tënd</h2>

            <label>Filtro sipas Zonës</label>
            <div class="cat-filter-row" id="categoryFilterRow">
              <button type="button" class="cat-chip-3d active" data-cat="ALL" onclick="filterServicesByCat('ALL')">Të gjitha</button>
              <button type="button" class="cat-chip-3d" data-cat="Kombinim" onclick="filterServicesByCat('Kombinim')">Kombinim</button>
              <button type="button" class="cat-chip-3d" data-cat="Thonj" onclick="filterServicesByCat('Thonj')">Thonj</button>
              <button type="button" class="cat-chip-3d" data-cat="Qerpikë" onclick="filterServicesByCat('Qerpikë')">Qerpikë</button>
              <button type="button" class="cat-chip-3d" data-cat="Vetulla" onclick="filterServicesByCat('Vetulla')">Vetulla</button>
            </div>

            <form method="POST" id="bookingForm">
              <input type="hidden" name="post_mode" value="booking">
              <input type="hidden" name="active_tab" value="book">

              <label for="service_id">1. Zgjidh Shërbimin / Paketën</label>
              <select name="service_id" id="service_id" required>
                {service_options}
              </select>

              <label for="appt_date">2. Zgjidh Datën</label>
              <input type="date" name="appt_date" id="appt_date" value="{today_str}" min="{today_str}" required>

              <label>3. Zgjidh Orarin e Lirë</label>
              <div id="slotsContainer" class="slots">Duke ngarkuar oraret...</div>
              <input type="hidden" name="start_time" id="start_time" required>

              <div class="row-2">
                <div>
                  <label for="client_contact">Email ose Instagram</label>
                  <input type="text" name="client_contact" id="client_contact" value="{saved_client_contact}" placeholder="p.sh. sara@email.com ose @sara.beauty" required>
                </div>
                <div>
                  <label for="client_phone">Numri i Telefonit</label>
                  <input type="tel" name="client_phone" id="client_phone" value="{saved_client_phone}" placeholder="p.sh. +383 44 ..." required>
                </div>
              </div>

              <label for="notes">Detaje për Thonj, Qerpikë ose Vetulla</label>
              <textarea name="notes" id="notes" rows="2" placeholder="p.sh. thonj mandorle vishnje, lash lift, laminim vetullash..."></textarea>

              <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:14px;">
                ✨ Dërgo Kërkesën për Termin
              </button>
            </form>
          </div>
        </div>

        <div id="tab-install" class="tab-panel {'active' if active_tab == 'install' else ''}">
          <div class="card-3d">
            <h2>Instalimi në iPhone &amp; Samsung</h2>
            <div class="svc-grid">
              <div class="svc-card-3d">
                <div>
                  <span class="svc-tag">iOS / iPhone</span>
                  <div class="svc-title">Instalimi në Safari</div>
                  <div class="svc-desc">
                    1. Hap linkun e <b>Grande Studio</b> në <b>Safari</b>.<br>
                    2. Shtyp ikonën <b>Share</b> (katrori me shigjetë).<br>
                    3. Zgjidh <b>Add to Home Screen</b> dhe shtyp <b>Add</b>.
                  </div>
                </div>
              </div>
              <div class="svc-card-3d">
                <div>
                  <span class="svc-tag">Android / Samsung</span>
                  <div class="svc-title">Instalimi në Chrome / Samsung Internet</div>
                  <div class="svc-desc">
                    1. Hap linkun në <b>Google Chrome</b> ose <b>Samsung Internet</b>.<br>
                    2. Shtyp menynë <b>⋮</b> (ose <b>≡</b>).<br>
                    3. Zgjidh <b>Install app</b> ose <b>Add to Home screen</b>.
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div id="tab-info" class="tab-panel {'active' if active_tab == 'info' else ''}">
          <div class="card-3d">
            <h2>Orari &amp; Standardet — Grande Studio</h2>
            <p style="margin:0; color:var(--muted); font-size:0.84rem; line-height:1.55;">
              • <b>Orari i rezervimeve:</b> {w_start} – {w_end} (llogaritja e kohëzgjatjes bëhet automatikisht).<br>
              • <b>Higjiena &amp; Sterilizimi:</b> {hygiene_note}<br>
              • <b>Instagram:</b> <a href="{IG_WEB_URL}" data-ig-app="{IG_APP_URL}" data-ig-web="{IG_WEB_URL}" onclick="openInstagramProfile(event)" style="color:var(--vishnje);font-weight:700;">@{IG_USERNAME}</a>
            </p>
          </div>
        </div>
      </div>

      <script>
        let deferredPrompt = null;
        const installBanner = document.getElementById('pwaInstallBanner');
        const installBtn = document.getElementById('pwaInstallBtn');
        const installModal = document.getElementById('installGuideModal');
        const installModalTitle = document.getElementById('installModalTitle');
        const installModalBody = document.getElementById('installModalBody');

        const isStandalone = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
        const isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent) && !window.MSStream;

        window.addEventListener('beforeinstallprompt', (e) => {{
          e.preventDefault();
          deferredPrompt = e;
          if (!isStandalone && installBtn) {{
            installBtn.style.display = 'inline-flex';
          }}
        }});

        window.addEventListener('appinstalled', () => {{
          deferredPrompt = null;
          if (installBtn) installBtn.style.display = 'none';
          closeInstallModal();
        }});

        function closeInstallModal() {{
          if (installModal) installModal.style.display = 'none';
        }}

        async function testNotificationNow() {{
          unlockAudioContext();
          const c = (PUSH_CLIENT_CONTACT || localStorage.getItem('gs_client_contact') || '').trim().toLowerCase();
          await autoEnableNotificationsAndPush(c, true);
          triggerLockScreenAlertFeedback([350, 120, 350]);
          showInAppLockBanner(
            '🔔 Test Njoftimi — Grande Studio',
            '<b>Njoftimet & Zëri punojnë!</b><br>Do të njoftoheni menjëherë sapo admini të konfirmojë terminin.',
            null,
            false
          );
          showSystemBannerFromPage(
            '🔔 Test Njoftimi — Grande Studio',
            'Njoftimet me banner, zë dhe vibrim janë aktive!',
            'gs-test-client',
            '/'
          );
        }}

        if (installBtn) {{
          if (isStandalone) {{
            installBtn.style.display = 'none';
          }}
          installBtn.addEventListener('click', async () => {{
            if (deferredPrompt) {{
              deferredPrompt.prompt();
              const choice = await deferredPrompt.userChoice;
              deferredPrompt = null;
              if (choice && choice.outcome === 'accepted') {{
                installBtn.style.display = 'none';
              }}
              return;
            }}

            if (isIOS) {{
              installModalTitle.textContent = '📲 Instalo në iPhone (Safari)';
              installModalBody.innerHTML =
                '1. Shtypni butonin <b>Share</b> (katrori me shigjetë lart) në Safari.<br>' +
                '2. Zgjidhni <b>Add to Home Screen</b>.<br>' +
                '3. Shtypni <b>Add</b> lart djathtas.';
            }} else {{
              installModalTitle.textContent = '📲 Instalo në Samsung / Android';
              installModalBody.innerHTML =
                '1. Shtypni menynë <b>⋮</b> lart djathtas në Chrome (ose <b>≡</b> në Samsung Internet).<br>' +
                '2. Zgjidhni <b>Install app</b> ose <b>Add to Home screen</b>.<br>' +
                '3. Konfirmoni me <b>Install / Add</b>.';
            }}
            if (installModal) installModal.style.display = 'flex';
          }});
        }}

        function switchClientAuthMode(mode) {{
          const loginForm = document.getElementById('clientLoginForm');
          const regForm = document.getElementById('clientRegisterForm');
          const bLogin = document.getElementById('btnAuthModeLogin');
          const bReg = document.getElementById('btnAuthModeRegister');
          if (!loginForm || !regForm) return;
          if (mode === 'register') {{
            loginForm.style.display = 'none';
            regForm.style.display = 'block';
            if (bLogin) bLogin.classList.remove('active');
            if (bReg) bReg.classList.add('active');
          }} else {{
            loginForm.style.display = 'block';
            regForm.style.display = 'none';
            if (bLogin) bLogin.classList.add('active');
            if (bReg) bReg.classList.remove('active');
          }}
        }}

        function enableSwipeRightToDelete(selector, contactVal) {{
          document.querySelectorAll(selector).forEach(el => {{
            let startX = 0, currentX = 0, tracking = false;
            el.style.touchAction = 'pan-y';
            el.addEventListener('touchstart', e => {{
              if (!e.touches || !e.touches.length) return;
              startX = e.touches[0].clientX;
              currentX = startX;
              tracking = true;
              el.style.transition = 'none';
            }}, {{ passive: true }});
            el.addEventListener('touchmove', e => {{
              if (!tracking || !e.touches || !e.touches.length) return;
              currentX = e.touches[0].clientX;
              const dx = currentX - startX;
              if (dx > 0) {{
                el.style.transform = `translateX(${{Math.min(dx, 140)}}px)`;
                el.style.opacity = String(Math.max(0.35, 1 - dx / 220));
              }}
            }}, {{ passive: true }});
            let mouseDown = false;
            el.addEventListener('mousedown', e => {{
              if (e.button !== 0 || e.target.closest('button, a, form')) return;
              mouseDown = true;
              startX = e.clientX;
              currentX = startX;
              el.style.transition = 'none';
            }});
            window.addEventListener('mousemove', e => {{
              if (!mouseDown) return;
              currentX = e.clientX;
              const dx = currentX - startX;
              if (dx > 0) {{
                el.style.transform = `translateX(${{Math.min(dx, 140)}}px)`;
                el.style.opacity = String(Math.max(0.35, 1 - dx / 220));
              }}
            }});
            window.addEventListener('mouseup', async () => {{
              if (!mouseDown) return;
              mouseDown = false;
              const dx = currentX - startX;
              el.style.transition = 'transform 0.2s ease, opacity 0.2s ease';
              if (dx > 75) {{
                const apptId = el.getAttribute('data-appt-id');
                el.style.transform = 'translateX(100%)';
                el.style.opacity = '0';
                try {{
                  const r = await fetch('/api/appointments/swipe-delete', {{
                    method: 'POST',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify({{ id: apptId, contact: contactVal || '' }})
                  }});
                  const d = await r.json();
                  if (d.ok) {{
                    setTimeout(() => el.remove(), 180);
                    return;
                  }}
                }} catch (err) {{}}
              }}
              el.style.transform = 'translateX(0)';
              el.style.opacity = '1';
            }});

            el.addEventListener('touchend', async () => {{
              if (!tracking) return;
              tracking = false;
              const dx = currentX - startX;
              el.style.transition = 'transform 0.2s ease, opacity 0.2s ease';
              if (dx > 75) {{
                const apptId = el.getAttribute('data-appt-id');
                el.style.transform = 'translateX(100%)';
                el.style.opacity = '0';
                try {{
                  const r = await fetch('/api/appointments/swipe-delete', {{
                    method: 'POST',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify({{ id: apptId, contact: contactVal || '' }})
                  }});
                  const d = await r.json();
                  if (d.ok) {{
                    setTimeout(() => el.remove(), 180);
                    return;
                  }}
                }} catch (err) {{}}
              }}
              el.style.transform = 'translateX(0)';
              el.style.opacity = '1';
            }});
          }});
        }}

        window.addEventListener('DOMContentLoaded', () => {{
          enableSwipeRightToDelete('[data-appt-id]', '{saved_client_contact.lower()}');
        }});

        function switchTab(tabName) {{
          try {{ localStorage.setItem('grande_studio_client_tab', tabName); }} catch (e) {{}}
          document.querySelectorAll('.tab-btn').forEach(btn => {{
            btn.classList.toggle('active', btn.getAttribute('data-tab') === tabName);
          }});
          document.querySelectorAll('.tab-panel').forEach(panel => {{
            panel.classList.toggle('active', panel.id === 'tab-' + tabName);
          }});
        }}

        try {{
          const urlParams = new URLSearchParams(window.location.search);
          const forcedTab = urlParams.get('tab');
          const savedTab = localStorage.getItem('grande_studio_client_tab');
          if (forcedTab && ['book', 'install', 'info'].includes(forcedTab)) {{
            switchTab(forcedTab);
          }} else if (savedTab && ['book', 'install', 'info'].includes(savedTab)) {{
            switchTab(savedTab);
          }}
        }} catch (e) {{}}

        const svcEl = document.getElementById('service_id');
        const dateEl = document.getElementById('appt_date');
        const slotsEl = document.getElementById('slotsContainer');
        const startInput = document.getElementById('start_time');
        const clientContactInput = document.getElementById('client_contact');

        if (clientContactInput) {{
          if (clientContactInput.value) {{
            try {{ localStorage.setItem('gs_client_contact', clientContactInput.value.trim().toLowerCase()); }} catch (e) {{}}
          }} else {{
            try {{
              const storedC = localStorage.getItem('gs_client_contact');
              if (storedC) clientContactInput.value = storedC;
            }} catch (e) {{}}
          }}
          clientContactInput.addEventListener('blur', () => {{
            const val = clientContactInput.value.trim().toLowerCase();
            if (val) {{
              try {{ localStorage.setItem('gs_client_contact', val); }} catch (e) {{}}
              autoEnableNotificationsAndPush(val);
              connectRealtimeEventStream();
            }}
          }});
        }}

        const allOptions = Array.from(svcEl.options).map(opt => ({{
          value: opt.value,
          cat: opt.getAttribute('data-cat'),
          text: opt.text
        }}));

        function filterServicesByCat(cat) {{
          document.querySelectorAll('#categoryFilterRow .cat-chip-3d').forEach(b => {{
            b.classList.toggle('active', b.getAttribute('data-cat') === cat);
          }});
          const filtered = cat === 'ALL' ? allOptions : allOptions.filter(o => o.cat === cat);
          svcEl.innerHTML = '';
          filtered.forEach(o => {{
            const opt = document.createElement('option');
            opt.value = o.value;
            opt.setAttribute('data-cat', o.cat);
            opt.textContent = o.text;
            svcEl.appendChild(opt);
          }});
          loadSlots();
        }}

        async function loadSlots() {{
          startInput.value = '';
          if (!svcEl.value) {{
            slotsEl.innerHTML = '<span style="color:#b41e2d;font-size:0.82rem;">Nuk ka shërbim të zgjedhur.</span>';
            return;
          }}
          slotsEl.innerHTML = '<span style="color:#6e4e57;font-size:0.82rem;">Po kontrollohen oraret e lira...</span>';
          const res = await fetch(`/api/slots?date=${{encodeURIComponent(dateEl.value)}}&service_id=${{encodeURIComponent(svcEl.value)}}`);
          const data = await res.json();
          slotsEl.innerHTML = '';

          if (!data.slots || data.slots.length === 0) {{
            slotsEl.innerHTML = '<span style="color:#b41e2d;font-size:0.82rem;">Nuk ka orare të lira për këtë datë dhe kohëzgjatje.</span>';
            return;
          }}

          data.slots.forEach(slot => {{
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'slot-3d';
            btn.textContent = slot;
            btn.onclick = () => {{
              document.querySelectorAll('.slot-3d').forEach(b => b.classList.remove('active'));
              btn.classList.add('active');
              startInput.value = slot;
            }};
            slotsEl.appendChild(btn);
          }});
        }}

        const PENDING_BOOKING_KEY = 'gs_pending_booking_retry_v1';

        async function flushPendingBookingRetry() {{
          try {{
            const raw = localStorage.getItem(PENDING_BOOKING_KEY);
            if (!raw) return;
            const item = JSON.parse(raw);
            if (!item || !item.fields) return;
            const params = new URLSearchParams(item.fields);
            const resp = await fetch('/', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' }},
              body: params.toString(),
              keepalive: true
            }});
            if (resp && resp.ok) {{
              localStorage.removeItem(PENDING_BOOKING_KEY);
            }}
          }} catch (e) {{}}
        }}

        svcEl.addEventListener('change', loadSlots);
        dateEl.addEventListener('change', loadSlots);
        const bookingFormEl = document.getElementById('bookingForm');
        bookingFormEl.addEventListener('submit', (e) => {{
          if (!startInput.value) {{
            e.preventDefault();
            alert('Ju lutem zgjidhni një orar të lirë!');
            return;
          }}
          if (clientContactInput && clientContactInput.value) {{
            const v = clientContactInput.value.trim().toLowerCase();
            try {{ localStorage.setItem('gs_client_contact', v); }} catch (err) {{}}
          }}
        }});

        window.addEventListener('online', flushPendingBookingRetry);
        window.addEventListener('DOMContentLoaded', flushPendingBookingRetry);

        // Backup polling çdo 3 sekonda nëse SSE ndërpritet nga rrjeti
        setInterval(async () => {{
          try {{
            const c = (PUSH_CLIENT_CONTACT || localStorage.getItem('gs_client_contact') || '').trim();
            if (!c) return;
            const res = await fetch(`/api/client/status-updates?contact=${{encodeURIComponent(c)}}`);
            if (!res.ok) return;
            const data = await res.json();
            if (data.updates && data.updates.length > 0) {{
              const u = data.updates[0];
              handleIncomingRealtimePayload({{
                type: 'status_update',
                appt_id: u.id,
                status: u.status,
                title: u.status === 'Konfirmuar' ? '✅ TERMINI U KONFIRMUA!' : '❌ TERMINI U ANULUA',
                body: `Trajtimi: ${{u.service_name || 'Trajtim'}} • Data: ${{u.appt_date}} në ora ${{u.start_time}}`,
                url: '/'
              }});
            }}
          }} catch (e) {{}}
        }}, 4000);

        loadSlots();
      </script>
    """
    return render_iphone_shell(
        "Grande Studio — Thonj, Qerpikë & Vetulla",
        inner,
        role_tag=role_tag,
        client_contact_tag=saved_client_contact,
    )


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    init_db()
    if session.get("admin_logged_in"):
        return redirect(url_for("admin_panel"))

    acc = get_admin_account()
    ig_nav_html = get_ig_nav_button_html()
    err = None
    client_ip = request.remote_addr or "local"

    if acc is None:
        if request.method == "POST":
            email = request.form.get("reg_email", "").strip()
            pwd = request.form.get("reg_password", "")
            pwd2 = request.form.get("reg_password_confirm", "")

            if not email or "@" not in email:
                err = "Ju lutem shkruani një adresë të vlefshme emaili."
            elif len(pwd) < 6:
                err = "Fjalëkalimi duhet të ketë të paktën 6 karaktere."
            elif pwd != pwd2:
                err = "Fjalëkalimet nuk përputhen."
            else:
                conn = get_db()
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO admin_account (id, email, password_hash, updated_at)
                    VALUES (1, ?, ?, ?)
                    """,
                    (email, generate_password_hash(pwd), datetime.now().isoformat()),
                )
                conn.commit()
                conn.close()
                session.clear()
                session.permanent = True
                session["admin_logged_in"] = True
                return redirect(url_for("admin_panel"))

        alert_html = f'<div class="alert alert-err"><span>{err}</span><button type="button" class="dismiss-btn" onclick="this.parentElement.remove()">Hiq ✕</button></div>' if err else ""
        inner = f"""
          <header>
            <div class="header-inner">
              <div>
                <h1 class="brand-title">GRANDE STUDIO</h1>
                <p class="brand-sub">Regjistrim Admin</p>
              </div>
              <div class="header-mid">{ig_nav_html}</div>
              <div class="header-actions">
                <a href="/?view=client" class="btn-3d btn-ghost-3d">← Klienti</a>
              </div>
            </div>
          </header>
          <div class="container">
            {alert_html}
            <div class="card-3d">
              <h2>Regjistrimi i Pronarit (Admin)</h2>
              <form method="POST">
                <label for="reg_email">Emaili i Pronarit</label>
                <input type="email" name="reg_email" id="reg_email" required>
                <label for="reg_password">Fjalëkalimi</label>
                <input type="password" name="reg_password" id="reg_password" required>
                <label for="reg_password_confirm">Konfirmo Fjalëkalimin</label>
                <input type="password" name="reg_password_confirm" id="reg_password_confirm" required>
                <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:14px;">Ruaj Llogarinë &amp; Hyj</button>
              </form>
            </div>
          </div>
        """
        return render_iphone_shell("Regjistrim Admin — Grande Studio", inner, role_tag="admin_login")

    if request.method == "POST":
        locked, wait_sec = is_login_locked(client_ip)
        if locked:
            err = f"Shumë tentativa të dështuara. Provoni sërish pas {wait_sec} sekondash."
        else:
            email_in = request.form.get("email", "").strip().lower()
            pwd_in = request.form.get("password", "")
            if email_in == acc["email"].strip().lower() and check_password_hash(acc["password_hash"], pwd_in):
                clear_failed_login(client_ip)
                session.clear()
                session.permanent = True
                session["admin_logged_in"] = True
                return redirect(url_for("admin_panel"))
            record_failed_login(client_ip)
            err = "Emaili ose fjalëkalimi është i pasaktë."

    err_html = f'<div class="alert alert-err"><span>{err}</span><button type="button" class="dismiss-btn" onclick="this.parentElement.remove()">Hiq ✕</button></div>' if err else ""
    inner = f"""
      <header>
        <div class="header-inner">
          <div>
            <h1 class="brand-title">GRANDE STUDIO</h1>
            <p class="brand-sub">Hyrja e pronarit</p>
          </div>
          <div class="header-mid">{ig_nav_html}</div>
          <div class="header-actions">
            <a href="/?view=client" class="btn-3d btn-ghost-3d">← Klienti</a>
            <a href="{url_for('admin_reset_password')}" class="btn-3d btn-ghost-3d">🔑 Reset password</a>
          </div>
        </div>
      </header>
      <div class="container">
        {err_html}
        <div class="card-3d">
          <h2>Kyçu në Panelin e Adminit</h2>
          <form method="POST">
            <label for="email">Emaili i Regjistruar</label>
            <input type="email" name="email" id="email" required>
            <label for="password">Fjalëkalimi</label>
            <input type="password" name="password" id="password" required>
            <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:14px;">Kyçu</button>
          </form>
        </div>
      </div>
    """
    return render_iphone_shell("Hyrja Admin — Grande Studio", inner, role_tag="admin_login")


@app.route("/admin/reset-password", methods=["GET", "POST"])
def admin_reset_password():
    init_db()
    acc = get_admin_account()
    ig_nav_html = get_ig_nav_button_html()
    msg = None
    msg_type = "ok"

    if acc is None:
        return redirect(url_for("admin_login"))

    if request.method == "POST":
        entered_email = request.form.get("reset_email", "").strip().lower()
        if entered_email != acc["email"].strip().lower():
            msg = "Ky email nuk përputhet me emailin e regjistruar të pronarit."
            msg_type = "err"
        else:
            new_pwd = generate_temp_password(12)
            conn = get_db()
            cur = conn.cursor()
            cur.execute(
                "UPDATE admin_account SET password_hash = ?, updated_at = ? WHERE id = 1",
                (generate_password_hash(new_pwd), datetime.now().isoformat()),
            )
            conn.commit()
            conn.close()
            session.pop("admin_logged_in", None)
            sent, info_txt = send_reset_email(acc["email"], new_pwd)
            msg = info_txt
            msg_type = "ok" if sent else "err"

    alert_html = ""
    if msg:
        cls = "alert-ok" if msg_type == "ok" else "alert-err"
        alert_html = f'<div class="alert {cls}"><span>{msg}</span><button type="button" class="dismiss-btn" onclick="this.parentElement.remove()">Hiq ✕</button></div>'

    inner = f"""
      <header>
        <div class="header-inner">
          <div>
            <h1 class="brand-title">GRANDE STUDIO</h1>
            <p class="brand-sub">Reset fjalëkalimi</p>
          </div>
          <div class="header-mid">{ig_nav_html}</div>
          <div class="header-actions">
            <a href="/?view=client" class="btn-3d btn-ghost-3d">← Klienti</a>
            <a href="{url_for('admin_login')}" class="btn-3d btn-ghost-3d">🔒 Admin</a>
          </div>
        </div>
      </header>
      <div class="container">
        {alert_html}
        <div class="card-3d">
          <h2>Reset Password në Email</h2>
          <form method="POST">
            <label for="reset_email">Emaili i Regjistruar</label>
            <input type="email" name="reset_email" id="reset_email" value="{acc['email']}" required>
            <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:14px;">Dërgo Fjalëkalimin e Ri në Email</button>
          </form>
        </div>
      </div>
    """
    return render_iphone_shell("Reset Password — Grande Studio", inner, role_tag="reset")


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/admin", methods=["GET", "POST"])
def admin_panel():
    init_db()
    if not session.get("admin_logged_in"):
        client_contact = (session.get("client_contact") or "").strip().lower()
        adm_login_url = url_for("admin_login")
        idx_url = url_for("index")
        login_btn = "" if client_contact else f'<a class="btn btn-primary" href="{adm_login_url}">Kyçu si Admin</a>'
        denied_html = (
            "<!doctype html><html lang=\"sq\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>Qasja e Kufizuar — Grande Studio</title>"
            "<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
            "background:linear-gradient(135deg,#2b0714,#5c102a);color:#fff;font-family:-apple-system,BlinkMacSystemFont,sans-serif;padding:20px}"
            ".box{max-width:440px;width:100%;background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.18);"
            "border-radius:18px;padding:28px 24px;text-align:center;box-shadow:0 18px 45px rgba(0,0,0,0.35)}"
            "h2{margin:0 0 12px;font-size:20px}p{margin:0 0 20px;line-height:1.5;color:#ffe6ee;font-size:15px}"
            ".btns{display:flex;gap:10px;justify-content:center;flex-wrap:wrap}"
            "a.btn{display:inline-block;padding:11px 18px;border-radius:10px;text-decoration:none;font-weight:700;font-size:14px}"
            ".btn-primary{background:#e11d48;color:#fff}.btn-sec{background:rgba(255,255,255,0.16);color:#fff}</style></head>"
            f"<body><div class=\"box\"><h2>Qasja e Kufizuar</h2>"
            "<p>Kërkojmë ndjesë, nuk keni të drejt administratori ne kete faqe</p>"
            f"<div class=\"btns\"><a class=\"btn btn-sec\" href=\"{idx_url}\">Kthehu te Klienti</a>{login_btn}</div>"
            "</div></body></html>"
        )
        return Response(denied_html, status=403, mimetype="text/html")
    init_db()
    acc = get_admin_account()
    if acc is None:
        session.clear()
        return redirect(url_for("admin_login"))

    ig_nav_html = get_ig_nav_button_html()
    settings = get_salon_settings()
    conn = get_db()
    cur = conn.cursor()
    today_str = datetime.now().strftime("%Y-%m-%d")
    feedback_msg = None
    feedback_type = "ok"
    external_reset_link = ""
    external_reset_label = ""
    show_clients_modal = False

    if request.method == "POST":
        action = request.form.get("action")

        if action == "refresh_client_password":
            client_id = request.form.get("client_id", type=int)
            show_clients_modal = True
            if client_id:
                cur.execute("SELECT * FROM clients WHERE id = ?", (client_id,))
                cli = cur.fetchone()
                if cli:
                    token = secrets.token_urlsafe(16)
                    channel_label, ext_url = send_client_password_reset_notification(
                        cli,
                        f"{request.url_root.rstrip('/')}/?reset_token={token}",
                    )
                    cur.execute(
                        """
                        UPDATE clients
                        SET reset_pending = 1, reset_token = ?, reset_sent_via = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (token, channel_label, datetime.now().isoformat(), client_id),
                    )
                    conn.commit()
                    external_reset_link = ext_url
                    external_reset_label = channel_label
                    feedback_msg = f"Njoftimi për rivendosjen e passwordit u dërgua te {channel_label}."
                    feedback_type = "ok"

        elif action == "mark_seen":
            appt_id = request.form.get("appt_id", type=int)
            if appt_id:
                cur.execute("UPDATE appointments SET is_new = 0 WHERE id = ?", (appt_id,))
                conn.commit()
                feedback_msg = "Njoftimi u hoq."

        elif action == "mark_all_seen":
            cur.execute("UPDATE appointments SET is_new = 0 WHERE is_new = 1")
            conn.commit()
            feedback_msg = "Të gjitha njoftimet u hoqën."

        elif action == "change_password":
            curr_pwd = request.form.get("current_password", "")
            new_pwd = request.form.get("new_password", "")
            conf_pwd = request.form.get("confirm_password", "")

            if not check_password_hash(acc["password_hash"], curr_pwd):
                feedback_msg = "Fjalëkalimi aktual është i pasaktë."
                feedback_type = "err"
            elif len(new_pwd) < 6:
                feedback_msg = "Fjalëkalimi i ri duhet të ketë të paktën 6 karaktere."
                feedback_type = "err"
            elif new_pwd != conf_pwd:
                feedback_msg = "Konfirmimi i fjalëkalimit të ri nuk përputhet."
                feedback_type = "err"
            else:
                cur.execute(
                    "UPDATE admin_account SET password_hash = ?, updated_at = ? WHERE id = 1",
                    (generate_password_hash(new_pwd), datetime.now().isoformat()),
                )
                conn.commit()
                acc = get_admin_account()
                feedback_msg = "Fjalëkalimi u ndryshua dhe u ruajt automatikisht."

        elif action == "update_service":
            svc_id = request.form.get("svc_id", type=int)
            s_cat = request.form.get("s_cat", "Thonj").strip()
            s_name = request.form.get("s_name", "").strip()
            s_dur = request.form.get("s_dur", type=int) or 60
            s_price = request.form.get("s_price", type=float) or 0.0
            s_desc = request.form.get("s_desc", "").strip()
            if svc_id and s_name:
                cur.execute(
                    """
                    UPDATE services
                    SET category = ?, name = ?, duration_min = ?, price = ?, description = ?
                    WHERE id = ?
                    """,
                    (s_cat, s_name, s_dur, s_price, s_desc, svc_id),
                )
                conn.commit()
                feedback_msg = f"Shërbimi '{s_name}' u ruajt automatikisht."

        elif action == "add_service":
            s_cat = request.form.get("s_cat", "Thonj").strip()
            s_name = request.form.get("s_name", "").strip()
            s_dur = request.form.get("s_dur", type=int) or 60
            s_price = request.form.get("s_price", type=float) or 0.0
            s_desc = request.form.get("s_desc", "").strip()
            if s_name:
                cur.execute(
                    "INSERT INTO services (category, name, duration_min, price, description) VALUES (?, ?, ?, ?, ?)",
                    (s_cat, s_name, s_dur, s_price, s_desc),
                )
                conn.commit()
                feedback_msg = f"Shërbimi i ri '{s_name}' u shtua dhe u ruajt."

        elif action == "delete_service":
            svc_id = request.form.get("svc_id", type=int)
            if svc_id:
                cur.execute("DELETE FROM services WHERE id = ?", (svc_id,))
                conn.commit()
                feedback_msg = "Shërbimi u hoq."

        elif action == "block_slot":
            b_date = request.form.get("block_date", today_str)
            b_start = request.form.get("block_start", "09:00")
            b_end = request.form.get("block_end", "10:00")
            b_reason = request.form.get("block_reason", "Bllokuar nga Grande Studio").strip() or "Bllokuar"
            cur.execute("SELECT id FROM services LIMIT 1")
            first_svc = cur.fetchone()
            svc_id = first_svc["id"] if first_svc else None
            cur.execute(
                """
                INSERT INTO appointments
                (client_name, client_phone, client_contact, service_id, appt_date, start_time, end_time, notes, status, is_new, client_notified, created_at)
                VALUES (?, '-', '', ?, ?, ?, ?, ?, 'Bllokuar', 0, 1, ?)
                """,
                (b_reason, svc_id, b_date, b_start, b_end, "Orar i bllokuar", datetime.now().isoformat()),
            )
            conn.commit()
            feedback_msg = "Orari u bllokua dhe u ruajt automatikisht."

        elif action == "set_status":
            appt_id = request.form.get("appt_id", type=int)
            new_status = request.form.get("status", "Konfirmuar")
            if appt_id and new_status in ("Konfirmuar", "Anuluar", "Bllokuar"):
                cur.execute(
                    """
                    SELECT a.*, s.name AS service_name
                    FROM appointments a
                    LEFT JOIN services s ON a.service_id = s.id
                    WHERE a.id = ?
                    """,
                    (appt_id,),
                )
                appt_row = cur.fetchone()
                cur.execute(
                    "UPDATE appointments SET status = ?, is_new = 0, client_notified = 0 WHERE id = ?",
                    (new_status, appt_id),
                )
                conn.commit()

                if appt_row and new_status in ("Konfirmuar", "Anuluar"):
                    svc_title = appt_row["service_name"] or "Trajtim"
                    if new_status == "Konfirmuar":
                        send_push_to_client(
                            appt_row["client_contact"] or "",
                            title="✅ Termini u Konfirmua — Grande Studio",
                            body=f"Termini juaj për {svc_title} më {appt_row['appt_date']} në ora {appt_row['start_time']} u konfirmua!",
                            url="/",
                            appt_id=appt_id,
                            status_val="Konfirmuar",
                            extra_data={"service_name": svc_title, "appt_date": appt_row["appt_date"], "start_time": appt_row["start_time"]},
                        )
                    else:
                        send_push_to_client(
                            appt_row["client_contact"] or "",
                            title="❌ Termini u Anulua — Grande Studio",
                            body=f"Termini juaj për {svc_title} më {appt_row['appt_date']} në ora {appt_row['start_time']} u anulua.",
                            url="/",
                            appt_id=appt_id,
                            status_val="Anuluar",
                            extra_data={"service_name": svc_title, "appt_date": appt_row["appt_date"], "start_time": appt_row["start_time"]},
                        )

                feedback_msg = f"Termini u {new_status.lower()} dhe klienti u njoftua!"

        elif action == "toggle_block_client":
            client_id = request.form.get("client_id", type=int)
            show_clients_modal = True
            if client_id:
                cur.execute("SELECT id, contact_value, is_blocked FROM clients WHERE id = ?", (client_id,))
                cli = cur.fetchone()
                if cli:
                    new_blk = 0 if cli["is_blocked"] else 1
                    cur.execute(
                        "UPDATE clients SET is_blocked = ?, updated_at = ? WHERE id = ?",
                        (new_blk, datetime.now().isoformat(), client_id),
                    )
                    conn.commit()
                    feedback_msg = (
                        f"Klienti {cli['contact_value']} u bllokua dhe u çkyç automatikisht."
                        if new_blk == 1
                        else f"Klienti {cli['contact_value']} u zhbllokua."
                    )
                    feedback_type = "ok"

        elif action == "delete_client_account":
            client_id = request.form.get("client_id", type=int)
            show_clients_modal = True
            if client_id:
                cur.execute("SELECT id, contact_value FROM clients WHERE id = ?", (client_id,))
                cli = cur.fetchone()
                if cli:
                    cur.execute("DELETE FROM clients WHERE id = ?", (client_id,))
                    conn.commit()
                    feedback_msg = f"Llogaria e klientit {cli['contact_value']} u fshi."
                    feedback_type = "ok"

        elif action == "add_closed_day":
            c_date = (request.form.get("closed_date") or "").strip()
            c_reason = (request.form.get("closed_reason") or "Ditë pushimi / Festë").strip()
            if c_date:
                cur.execute(
                    """
                    INSERT INTO closed_days (closed_date, reason, created_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(closed_date) DO UPDATE SET reason = excluded.reason
                    """,
                    (c_date, c_reason, datetime.now().isoformat()),
                )
                conn.commit()
                feedback_msg = f"Data {c_date} u shënua si ditë pushimi ({c_reason})."
                feedback_type = "ok"

        elif action == "remove_closed_day":
            c_id = request.form.get("closed_day_id", type=int)
            if c_id:
                cur.execute("DELETE FROM closed_days WHERE id = ?", (c_id,))
                conn.commit()
                feedback_msg = "Dita e pushimit u hoq."
                feedback_type = "ok"

        elif action == "add_closed_slot":
            cs_date = (request.form.get("closed_slot_date") or today_str).strip()
            cs_start = (request.form.get("closed_slot_start") or "12:00").strip()
            cs_end = (request.form.get("closed_slot_end") or "13:00").strip()
            cs_reason = (request.form.get("closed_slot_reason") or "Orar i mbyllur").strip()
            if cs_date and cs_start and cs_end:
                cur.execute(
                    """
                    INSERT INTO closed_slots (closed_date, start_time, end_time, reason, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (cs_date, cs_start, cs_end, cs_reason, datetime.now().isoformat()),
                )
                conn.commit()
                feedback_msg = f"Orari {cs_start}-{cs_end} më {cs_date} u mbyll."
                feedback_type = "ok"

        elif action == "remove_closed_slot":
            cs_id = request.form.get("closed_slot_id", type=int)
            if cs_id:
                cur.execute("DELETE FROM closed_slots WHERE id = ?", (cs_id,))
                conn.commit()
                feedback_msg = "Orari i mbyllur u hoq."
                feedback_type = "ok"

        elif action == "delete_appt":
            appt_id = request.form.get("appt_id", type=int)
            if appt_id:
                cur.execute("DELETE FROM appointments WHERE id = ?", (appt_id,))
                conn.commit()
                feedback_msg = "Termini u fshi."

    cur.execute("SELECT * FROM clients ORDER BY id DESC")
    registered_clients = cur.fetchall()

    cur.execute(
        """
        SELECT a.*, s.name AS service_name, s.category, s.price
        FROM appointments a
        LEFT JOIN services s ON a.service_id = s.id
        WHERE a.is_new = 1 AND a.status IN ('Në Pritje', 'Konfirmuar')
        ORDER BY a.id DESC
        """
    )
    new_appts = cur.fetchall()

    cur.execute(
        """
        SELECT a.*, s.name AS service_name, s.category, s.price
        FROM appointments a
        LEFT JOIN services s ON a.service_id = s.id
        ORDER BY a.is_new DESC, a.appt_date ASC, a.start_time ASC
        """
    )
    appts = cur.fetchall()

    
    cur.execute("SELECT * FROM closed_days ORDER BY closed_date ASC")
    closed_days_rows = cur.fetchall()
    cur.execute("SELECT * FROM closed_slots ORDER BY closed_date ASC, start_time ASC")
    closed_slots_rows = cur.fetchall()
    cur.execute("SELECT * FROM services ORDER BY id")
    services = cur.fetchall()
    conn.close()

    registered_clients_html = ""
    if registered_clients:
        for rc in registered_clients:
            badge_channel = "📧 Email" if rc["contact_type"] == "email" else "📸 Instagram"
            pending_badge = '<span class="badge-new-live" style="font-size:0.62rem; margin-left:5px;">Në pritje të passwordit të ri</span>' if rc["reset_pending"] == 1 else ""
            phone_txt = f" • Tel: {rc['client_phone']}" if rc["client_phone"] else ""
            name_txt = f" ({rc['full_name']})" if rc["full_name"] and rc["full_name"] != rc["contact_value"] else ""
            registered_clients_html += f"""
            <div class="client-list-item" onclick="selectRegisteredClient({rc['id']}, this)">
              <div style="display:flex; justify-content:space-between; align-items:center;">
                <b style="font-size:0.84rem; color:var(--vishnje-dark);">{rc['contact_value']}{name_txt}</b>
                <span class="svc-tag">{badge_channel}</span>
              </div>
              <div style="font-size:0.72rem; color:var(--muted); margin-top:3px;">
                Regjistruar: {rc['created_at'][:10]}{phone_txt} {pending_badge}
              </div>
              <div class="refresh-pwd-form" style="display:none; margin-top:8px;" onclick="event.stopPropagation();">
                <form method="POST" style="margin-bottom:6px;">
                  <input type="hidden" name="action" value="refresh_client_password">
                  <input type="hidden" name="client_id" value="{rc['id']}">
                  <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; padding:7px 10px; font-size:0.78rem;">
                    🔄 Reseto Passwordin
                  </button>
                </form>
                <div style="display:grid; grid-template-columns:1fr 1fr; gap:6px;">
                  <form method="POST" style="margin:0;">
                    <input type="hidden" name="action" value="toggle_block_client">
                    <input type="hidden" name="client_id" value="{rc['id']}">
                    <button type="submit" class="btn-sm-3d" style="width:100%; background:#fef3c7; color:#92400e;">
                      {'🔓 Zhblloko' if rc['is_blocked'] else '🔒 Blloko'}
                    </button>
                  </form>
                  <form method="POST" style="margin:0;">
                    <input type="hidden" name="action" value="delete_client_account">
                    <input type="hidden" name="client_id" value="{rc['id']}">
                    <button type="submit" class="btn-sm-3d btn-del" style="width:100%;">
                      🗑️ Fshi
                    </button>
                  </form>
                </div>
              </div>
            </div>
            """
    else:
        registered_clients_html = '<p style="font-size:0.8rem; color:var(--muted);">Nuk ka ende klientë të regjistruar.</p>'

    ext_link_banner = ""
    if external_reset_link:
        ext_link_banner = f"""
        <div style="background:#fff0f4; border:1px solid #fda4af; border-radius:10px; padding:8px 10px; margin-bottom:10px; font-size:0.76rem;">
          <b>Kanali: {external_reset_label}</b><br>
          <a href="{external_reset_link}" target="_blank" rel="noopener noreferrer" style="color:#be123c; font-weight:800; text-decoration:underline;">
            ↗ Hap direkt {external_reset_label} për t'ia dërguar klientit
          </a>
        </div>
        """

    new_bookings_section = ""
    if new_appts:
        cards = ""
        for na in new_appts:
            notes_line = f"<div style='font-size:0.76rem; color:#881337; margin-top:4px;'>📝 <i>{na['notes']}</i></div>" if na["notes"] else ""
            cards += f"""
            <div class="new-booking-card" id="newBookingCard_{na['id']}">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                <span class="badge-new-live">🔔 NJOFTIM I RI</span>
                <span style="font-size:0.78rem; font-weight:800; color:#9f1239;">{na['appt_date']} • {na['start_time']} - {na['end_time']}</span>
              </div>
              <div style="font-size:0.95rem; font-weight:800; color:#4c0519;">{na['client_name']}</div>
              <div style="font-size:0.82rem; font-weight:700; color:#881337; margin-top:2px;">
                📞 <a href="tel:{na['client_phone']}" style="color:#be123c; text-decoration:underline;">{na['client_phone']}</a>
              </div>
              <div style="font-size:0.8rem; color:#261217; margin-top:4px;">
                💅 <b>[{na['category'] or '-'}] {na['service_name'] or '-'}</b> ({na['price'] or 0:.0f}€)
              </div>
              {notes_line}
              <div style="display:grid; grid-template-columns: 1fr 1fr; gap:6px; margin-top:10px;">
                <form method="POST">
                  <input type="hidden" name="action" value="set_status">
                  <input type="hidden" name="appt_id" value="{na['id']}">
                  <input type="hidden" name="status" value="Konfirmuar">
                  <button type="submit" class="btn-3d btn-confirm-3d" style="width:100%;">✅ Konfirmo</button>
                </form>
                <form method="POST">
                  <input type="hidden" name="action" value="set_status">
                  <input type="hidden" name="appt_id" value="{na['id']}">
                  <input type="hidden" name="status" value="Anuluar">
                  <button type="submit" class="btn-3d btn-cancel-3d" style="width:100%;">❌ Anulo</button>
                </form>
              </div>
            </div>
            """

        new_bookings_section = f"""
        <div class="card-3d" style="border: 2px solid #e11d48; background: #fff8f9;">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
            <h2 style="margin:0; color:#be123c;">🚨 Njoftime të Reja ({len(new_appts)})</h2>
            <form method="POST">
              <input type="hidden" name="action" value="mark_all_seen">
              <button type="submit" class="btn-sm-3d btn-seen">Hiq të gjitha ✕</button>
            </form>
          </div>
          {cards}
        </div>
        """

    rows_html = ""
    for a in appts:
        is_new = a["is_new"] == 1 and a["status"] in ("Në Pritje", "Konfirmuar")
        row_cls = "row-is-new" if is_new else ""
        new_tag = '<span class="badge-new-live" style="font-size:0.6rem; padding:1px 5px; margin-bottom:3px;">I RI</span><br>' if is_new else ""
        badge_cls = "b-ok" if a["status"] == "Konfirmuar" else ("b-wait" if a["status"] == "Në Pritje" else ("b-blk" if a["status"] == "Bllokuar" else "b-can"))

        confirm_btn = ""
        if a["status"] != "Konfirmuar":
            confirm_btn = f"""
            <form method="POST" style="display:inline;">
              <input type="hidden" name="action" value="set_status">
              <input type="hidden" name="appt_id" value="{a["id"]}">
              <input type="hidden" name="status" value="Konfirmuar">
              <button class="btn-sm-3d btn-seen" type="submit">Konfirmo</button>
            </form>
            """

        rows_html += f"""
        <tr class="{row_cls}" data-appt-id="{a['id']}">
          <td>{new_tag}<b>{a["appt_date"]}</b><br>{a["start_time"]}-{a["end_time"]}</td>
          <td><b>{a["client_name"]}</b><br><a href="tel:{a["client_phone"]}" style="color:#6e4e57; text-decoration:none;">{a["client_phone"]}</a></td>
          <td><span class="svc-tag">{a["category"] or "-"}</span><br><b>{a["service_name"] or "-"}</b></td>
          <td><span class="badge {badge_cls}">{a["status"]}</span></td>
          <td>
            {confirm_btn}
            <form method="POST" style="display:inline;">
              <input type="hidden" name="action" value="set_status">
              <input type="hidden" name="appt_id" value="{a["id"]}">
              <input type="hidden" name="status" value="Anuluar">
              <button class="btn-sm-3d" type="submit">Anulo</button>
            </form>
            <form method="POST" style="display:inline;">
              <input type="hidden" name="action" value="delete_appt">
              <input type="hidden" name="appt_id" value="{a["id"]}">
              <button class="btn-sm-3d btn-del" type="submit">Fshi</button>
            </form>
          </td>
        </tr>
        """


    closed_days_list_html = ""
    for cd in closed_days_rows:
        closed_days_list_html += f'''
        <div style="display:flex; justify-content:space-between; align-items:center; padding:6px 0; border-bottom:1px solid var(--border); font-size:0.78rem;">
          <div><b>📅 {cd['closed_date']}</b> — {cd['reason']}</div>
          <form method="POST" style="margin:0;">
            <input type="hidden" name="action" value="remove_closed_day">
            <input type="hidden" name="closed_day_id" value="{cd['id']}">
            <button type="submit" class="btn-sm-3d btn-del" style="margin:0;">Hiq</button>
          </form>
        </div>
        '''

    closed_slots_list_html = ""
    for cs in closed_slots_rows:
        closed_slots_list_html += f'''
        <div style="display:flex; justify-content:space-between; align-items:center; padding:6px 0; border-bottom:1px solid var(--border); font-size:0.78rem;">
          <div><b>⏰ {cs['closed_date']} ({cs['start_time']}-{cs['end_time']})</b> — {cs['reason']}</div>
          <form method="POST" style="margin:0;">
            <input type="hidden" name="action" value="remove_closed_slot">
            <input type="hidden" name="closed_slot_id" value="{cs['id']}">
            <button type="submit" class="btn-sm-3d btn-del" style="margin:0;">Hiq</button>
          </form>
        </div>
        '''

    editable_services_html = ""
    for s in services:
        sel_thonj = "selected" if s["category"] == "Thonj" else ""
        sel_qerp = "selected" if s["category"] == "Qerpikë" else ""
        sel_vet = "selected" if s["category"] == "Vetulla" else ""
        sel_komb = "selected" if s["category"] == "Kombinim" else ""
        editable_services_html += f"""
        <div class="edit-svc-box">
          <form method="POST" class="auto-save-form">
            <input type="hidden" name="action" value="update_service">
            <input type="hidden" name="svc_id" value="{s['id']}">
            <div class="row-2">
              <div>
                <label>Kategoria</label>
                <select name="s_cat">
                  <option value="Thonj" {sel_thonj}>Thonj</option>
                  <option value="Qerpikë" {sel_qerp}>Qerpikë</option>
                  <option value="Vetulla" {sel_vet}>Vetulla</option>
                  <option value="Kombinim" {sel_komb}>Kombinim</option>
                </select>
              </div>
              <div>
                <label>Çmimi (€)</label>
                <input type="number" name="s_price" value="{s['price']:.2f}" min="0" step="0.5" required>
              </div>
            </div>
            <label>Emri i shërbimit</label>
            <input type="text" name="s_name" value="{s['name']}" required>
            <label>Kohëzgjatja (minuta)</label>
            <input type="number" name="s_dur" value="{s['duration_min']}" min="15" step="15" required>
            <label>Përshkrimi</label>
            <input type="text" name="s_desc" value="{s['description'] or ''}">
          </form>
          <form method="POST" style="margin-top:6px;">
            <input type="hidden" name="action" value="delete_service">
            <input type="hidden" name="svc_id" value="{s['id']}">
            <button type="submit" class="btn-sm-3d btn-del" style="width:100%;">🗑️ Hiq Shërbimin</button>
          </form>
        </div>
        """

    alert_html = ""
    if feedback_msg:
        cls = "alert-ok" if feedback_type == "ok" else "alert-err"
        alert_html = f"""
        <div class="alert {cls}">
          <span>{feedback_msg}</span>
          <button type="button" class="dismiss-btn" onclick="this.parentElement.remove()">Hiq ✕</button>
        </div>
        """

    max_existing_id = max([a["id"] for a in appts], default=0)
    w_start = settings.get("work_start") or WORK_START
    w_end = settings.get("work_end") or WORK_END
    step_min = int(settings.get("slot_step_min") or SLOT_STEP_MIN)
    hygiene_note = settings.get("hygiene_note") or "Veglat e thonjve, qerpikëve dhe vetullave sterilizohen pas çdo klienteje."

    inner = f"""
      <div id="registeredClientsModal" class="modal-overlay" style="display:{'flex' if show_clients_modal else 'none'};">
        <div class="modal-card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <b style="color:#72091d; font-size:0.96rem;">👥 Klientët e Regjistruar ({len(registered_clients)})</b>
            <button type="button" onclick="closeRegisteredClientsModal()" style="background:none; border:none; font-size:1.1rem; font-weight:800; color:#72091d; cursor:pointer;">✕</button>
          </div>
          <p style="margin:0 0 10px; font-size:0.75rem; color:var(--muted);">
            Prekni një klient për të shfaqur butonin <b>Refresko Password</b>.
          </p>
          {ext_link_banner}
          {registered_clients_html}
        </div>
      </div>

      <div id="liveToastBanner" class="live-toast-banner">
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <b style="font-size:0.95rem;">🔔 NJOFTIM I RI — GRANDE STUDIO</b>
          <button type="button" onclick="dismissLiveToast()" style="background:rgba(255,255,255,0.22); border:none; color:#fff; font-weight:900; font-size:0.8rem; border-radius:8px; padding:4px 9px; cursor:pointer;">Hiq ✕</button>
        </div>
        <div id="liveToastBody" style="font-size:0.82rem; margin-top:6px; line-height:1.4;"></div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-top:10px;" id="liveToastActions"></div>
      </div>

      <header>
        <div class="header-inner">
          <div>
            <h1 class="brand-title">GRANDE STUDIO</h1>
            <p class="brand-sub">{acc['email']}</p>
          </div>
          <div class="header-mid">{ig_nav_html}</div>
          <div class="header-actions">
            <a href="/?view=client" class="btn-3d btn-ghost-3d">← Klienti</a>
            <a href="{url_for('admin_reset_password')}" class="btn-3d btn-ghost-3d">🔑 Reset password</a>
            <a href="{url_for('admin_logout')}" class="btn-3d btn-ghost-3d">Dil</a>
          </div>
        </div>
      </header>

      <div class="container">
        {alert_html}

        <div class="card-3d" style="padding:11px 12px; background:#fff9fb;">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:8px;">
            <a href="/?view=client" class="btn-3d btn-ghost-3d" style="color:var(--vishnje); border-color:#e2c2ca; background:#fff; padding:6px 10px;">← Kalo te Klienti</a>
            <span style="font-size:0.72rem; color:var(--muted);">Pamja: <b>Admin</b></span>
          </div>
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
            <div style="font-size:0.74rem; font-weight:700; color:var(--vishnje);">
              <span id="notifStatusPill" class="notif-status-pill">🔔 Njoftimet &amp; Zëri Aktive</span>
              <span id="autoSaveIndicator" style="display:block; margin-top:4px; color:var(--muted);">Ruajtje automatike</span>
            </div>
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              <button type="button" onclick="testAdminNotificationNow()" class="btn-3d btn-ghost-3d" style="color:var(--vishnje); border-color:#f43f5e; background:#fff; padding:7px 9px;">
                🔔 Test Njoftimin
              </button>
              <button type="button" onclick="openRegisteredClientsModal()" class="btn-3d btn-vishnje-3d" style="padding:7px 11px; font-size:0.76rem;">
                👥 Klientët ({len(registered_clients)})
              </button>
            </div>
          </div>
        </div>

        <div class="card-3d" id="salonSettingsBox">
          <h2>⚙️ Cilësimet e Sallonit (Ruajtje Automatike)</h2>
          <div class="row-2">
            <div>
              <label for="cfg_work_start">Hapja e Orarit</label>
              <input type="time" id="cfg_work_start" class="salon-cfg-input" value="{w_start}">
            </div>
            <div>
              <label for="cfg_work_end">Mbyllja e Orarit</label>
              <input type="time" id="cfg_work_end" class="salon-cfg-input" value="{w_end}">
            </div>
          </div>
          <label for="cfg_slot_step">Hapi i Orareve (minuta)</label>
          <input type="number" id="cfg_slot_step" class="salon-cfg-input" value="{step_min}" min="15" step="15">
          <label for="cfg_hygiene_note">Shënimi i Higjienës &amp; Sterilizimit</label>
          <input type="text" id="cfg_hygiene_note" class="salon-cfg-input" value="{hygiene_note}">
        </div>

        {new_bookings_section}

        <div class="card-3d">
          <h2>Terminet &amp; Bllokimet</h2>
          <div style="overflow-x:auto;">
            <table>
              <thead>
                <tr>
                  <th>Data/Ora</th>
                  <th>Klienti</th>
                  <th>Shërbimi</th>
                  <th>Statusi</th>
                  <th>Veprime</th>
                </tr>
              </thead>
              <tbody>
                {rows_html if rows_html else '<tr><td colspan="5">Nuk ka termine ende.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card-3d">
          <h2>➕ Shto Shërbim të Ri (Thonj, Qerpikë, Vetulla, Kombinim)</h2>
          <form method="POST">
            <input type="hidden" name="action" value="add_service">
            <div class="row-2">
              <div>
                <label>Kategoria</label>
                <select name="s_cat">
                  <option value="Thonj">Thonj</option>
                  <option value="Qerpikë">Qerpikë</option>
                  <option value="Vetulla">Vetulla</option>
                  <option value="Kombinim">Kombinim</option>
                </select>
              </div>
              <div>
                <label>Çmimi (€)</label>
                <input type="number" name="s_price" value="25" min="0" step="0.5" required>
              </div>
            </div>
            <label>Emri i shërbimit</label>
            <input type="text" name="s_name" placeholder="p.sh. Laminim Vetullash + Xhel" required>
            <label>Kohëzgjatja (minuta)</label>
            <input type="number" name="s_dur" value="60" min="15" step="15" required>
            <label>Përshkrim i shkurtër</label>
            <input type="text" name="s_desc" placeholder="p.sh. Rezultat natyral dhe afatgjatë">
            <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:12px;">Shto Shërbimin</button>
          </form>
        </div>

        <div class="card-3d">
          <h2>✏️ Ndrysho ose Hiq Shërbimet Ekzistuese</h2>
          {editable_services_html if editable_services_html else '<p style="font-size:0.82rem;color:var(--muted);">Nuk ka shërbime aktualisht.</p>'}
        </div>

        <div class="card-3d">
          <h2>Blloko Orar / Pushim</h2>
          <form method="POST">
            <input type="hidden" name="action" value="block_slot">
            <label>Data</label>
            <input type="date" name="block_date" value="{today_str}" required>
            <label>Arsyeja</label>
            <input type="text" name="block_reason" placeholder="p.sh. Pushim / Trajnim">
            <label>Nga ora</label>
            <input type="time" name="block_start" value="12:00" required>
            <label>Deri në orë</label>
            <input type="time" name="block_end" value="13:00" required>
            <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:12px;">Blloko Orarin</button>
          </form>
        </div>

        <div class="card-3d">
          <h2>Ndrysho Fjalëkalimin e Adminit</h2>
          <form method="POST">
            <input type="hidden" name="action" value="change_password">
            <label for="current_password">Fjalëkalimi Aktual</label>
            <input type="password" name="current_password" id="current_password" required>
            <label for="new_password">Fjalëkalimi i Ri</label>
            <input type="password" name="new_password" id="new_password" required>
            <label for="confirm_password">Konfirmo Fjalëkalimin e Ri</label>
            <input type="password" name="confirm_password" id="confirm_password" required>
            <button type="submit" class="btn-3d btn-vishnje-3d" style="width:100%; margin-top:12px;">Ndrysho Fjalëkalimin</button>
          </form>
        </div>
      </div>

      <script>
        let lastKnownMaxId = {max_existing_id};
        const saveIndicator = document.getElementById('autoSaveIndicator');

        async function testAdminNotificationNow() {{
          unlockAudioContext();
          await autoEnableNotificationsAndPush('', true);
          triggerLockScreenAlertFeedback([450, 140, 450, 140, 550]);
          showInAppLockBanner(
            '🔔 Test Njoftimi — Admin',
            '<b>Njoftimet & Zëri punojnë!</b><br>Do të njoftoheni në sekondë sapo një klient bën rezervim.',
            null,
            true
          );
          showSystemBannerFromPage(
            '🔔 Test Njoftimi — Grande Studio Admin',
            'Njoftimet me banner, zë dhe vibrim janë aktive!',
            'gs-test-admin',
            '/admin'
          );
        }}

        function openRegisteredClientsModal() {{
          const m = document.getElementById('registeredClientsModal');
          if (m) m.style.display = 'flex';
        }}

        function closeRegisteredClientsModal() {{
          const m = document.getElementById('registeredClientsModal');
          if (m) m.style.display = 'none';
        }}

        function selectRegisteredClient(clientId, cardEl) {{
          document.querySelectorAll('.client-list-item').forEach(el => {{
            el.classList.remove('selected');
            const f = el.querySelector('.refresh-pwd-form');
            if (f) f.style.display = 'none';
          }});
          if (cardEl) {{
            cardEl.classList.add('selected');
            const form = cardEl.querySelector('.refresh-pwd-form');
            if (form) form.style.display = 'block';
          }}
        }}

        function dismissLiveToast() {{
          const toast = document.getElementById('liveToastBanner');
          if (toast) toast.style.display = 'none';
        }}

        async function handleQuickApptAction(apptId, status) {{
          try {{
            const res = await fetch('/api/push/action', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ appt_id: apptId, status: status }})
            }});
            const data = await res.json();
            if (data.ok) {{
              dismissLiveToast();
              window.location.reload();
            }}
          }} catch (e) {{}}
        }}

        async function pushSalonSettingsAuto() {{
          const payload = {{
            work_start: document.getElementById('cfg_work_start').value,
            work_end: document.getElementById('cfg_work_end').value,
            slot_step_min: document.getElementById('cfg_slot_step').value,
            hygiene_note: document.getElementById('cfg_hygiene_note').value
          }};
          try {{
            const res = await fetch('/api/admin/auto-save-settings', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify(payload)
            }});
            const data = await res.json();
            if (data.ok && saveIndicator) {{
              saveIndicator.textContent = 'U ruajt automatikisht në ' + data.saved_at;
            }}
          }} catch (e) {{}}
        }}

        let cfgTimer = null;
        document.querySelectorAll('.salon-cfg-input').forEach(inp => {{
          inp.addEventListener('change', () => {{
            if (cfgTimer) clearTimeout(cfgTimer);
            cfgTimer = setTimeout(pushSalonSettingsAuto, 250);
          }});
          inp.addEventListener('input', () => {{
            if (cfgTimer) clearTimeout(cfgTimer);
            cfgTimer = setTimeout(pushSalonSettingsAuto, 550);
          }});
        }});

        const svcTimers = new Map();
        document.querySelectorAll('.auto-save-form').forEach((form, idx) => {{
          const triggerSave = () => {{
            if (svcTimers.has(idx)) clearTimeout(svcTimers.get(idx));
            const t = setTimeout(async () => {{
              try {{
                const fd = new FormData(form);
                await fetch('/admin', {{ method: 'POST', body: fd }});
                if (saveIndicator) {{
                  saveIndicator.textContent = 'Shërbimi u ruajt automatikisht';
                }}
              }} catch (e) {{}}
            }}, 450);
            svcTimers.set(idx, t);
          }};
          form.querySelectorAll('input, select').forEach(el => {{
            el.addEventListener('change', triggerSave);
            el.addEventListener('input', triggerSave);
          }});
        }});

        // Backup polling çdo 3 sekonda nëse SSE ndërpritet nga rrjeti
        setInterval(async () => {{
          try {{
            const res = await fetch('/api/admin/new-bookings');
            if (!res.ok) return;
            const data = await res.json();
            if (data.bookings && data.bookings.length > 0) {{
              const newest = data.bookings[0];
              if (newest.id > lastKnownMaxId) {{
                lastKnownMaxId = newest.id;
                handleIncomingRealtimePayload({{
                  type: 'new_booking',
                  appt_id: newest.id,
                  status: newest.status,
                  title: `🔔 Kërkesë për Termin: ${{newest.client_name}}`,
                  body: `${{newest.client_name}} (${{newest.client_phone}}) • ${{newest.service_name}} — ${{newest.appt_date}} në ${{newest.start_time}}`,
                  url: '/admin'
                }});
              }}
            }}
          }} catch (e) {{}}
        }}, 4000);
      </script>
    """
    return render_iphone_shell("Paneli i Adminit — Grande Studio", inner, role_tag="admin")


if __name__ == "__main__":
    init_db()
    prepare_clean_nails_asset()
    prepare_ig_avatar_asset()
    prepare_app_icons()
    get_vapid_keys()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)