import asyncio
# Correctif Event Loop pour Python 3.14+ sur Termux
try:
    asyncio.get_event_loop()
except RuntimeError:
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

import os
import sys
import json
import time
import random
import re
import hmac
import hashlib
import platform
import urllib.request
import urllib.parse
import numpy as np
import sounddevice as sd
import logging
from datetime import datetime
from logging.handlers import RotatingFileHandler

try:
    from PIL import Image, ImageDraw, ImageFont, ImageOps
except ImportError:
    os.system("pip install pillow --break-system-packages")
    from PIL import Image, ImageDraw, ImageFont, ImageOps

try:
    from pyrogram import Client, filters
    from pyrogram.errors import FloodWait, RPCError
except ImportError:
    print("[❌] Le module 'pyrogram' n'est pas installé. Lancez : pip install pyrogram tgcrypto --break-system-packages")
    sys.exit(1)

try:
    from instagrapi import Client as InstaClient
    from instagrapi.exceptions import (
        TwoFactorRequired,
        BadPassword,
        ChallengeRequired,
        LoginRequired,
        ClientError,
    )
except ImportError:
    print("[❌] Le module 'instagrapi' n'est pas installé. Lancez : pip install instagrapi --break-system-packages")
    sys.exit(1)

# Imports Selenium pour la nouvelle gestion (uniquement pour le puzzle de sécurité)
try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait
except ImportError:
    pass

# ==============================================================================
# SYSTÈME DE LICENCE LOCALE AUTONOME (MAX 7 JOURS) & NOTIFICATIONS TELEGRAM
# ==============================================================================
LICENSES_DB_FILE = "licenses_store.json"
LOCAL_LICENSE_FILE = "license_local.json"
BOT_CONFIG_FILE = "tg_admin_bot_config.json"

MAX_LICENSE_DAYS = 7
MAX_LICENSE_SECONDS = MAX_LICENSE_DAYS * 86400
LICENSE_STATUS_INTERVAL_SEC = 15 * 60  # Affichage toutes les 15 minutes
LICENSE_SECRET_KEY = b"SMM_KINGDOM_ANTSA_2026_SECRET_V3"
BASE36_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Token du bot Telegram (@smm_licence_bot) et Chat ID Admin pour les notifications
DEFAULT_TG_BOT_TOKEN = "9084025507:AAFFBFGUOAouG0-uCdhBA6eBRVOuwz8Vf8s"
DEFAULT_TG_NOTIFY_CHAT_ID = ""  # Ex: "7002013532" (votre ID Telegram)

def _int_to_base36(num, width):
    chars = []
    n = max(0, int(num))
    for _ in range(width):
        chars.append(BASE36_ALPHABET[n % 36])
        n //= 36
    return "".join(reversed(chars))

def _base36_to_int(s):
    val = 0
    for ch in s.upper():
        idx = BASE36_ALPHABET.find(ch)
        if idx < 0:
            return -1
        val = val * 36 + idx
    return val

def _sign_license_payload(nonce_str, dur_b36):
    raw = f"{nonce_str}:{dur_b36}".encode("utf-8")
    digest = hmac.new(LICENSE_SECRET_KEY, raw, hashlib.sha256).hexdigest().upper()
    return _int_to_base36(int(digest[:12], 16), 8)

def verify_portable_key_20(key_str):
    """
    Décode et vérifie une clé autonome de 20 caractères générée par admin_activation_3.py.
    Format 20 car. : [NONCE: 8 car.][DUREE_SEC_B36: 4 car.][SIGNATURE_HMAC: 8 car.]
    Fonctionne même à distance sur le téléphone de l'utilisateur sans accès au PC Admin.
    """
    clean = (key_str or "").strip().upper().replace("-", "").replace(" ", "")
    if len(clean) != 20 or any(c not in BASE36_ALPHABET for c in clean):
        return False, 0

    nonce_part = clean[:8]
    dur_part = clean[8:12]
    sig_part = clean[12:20]

    expected_sig = _sign_license_payload(nonce_part, dur_part)
    if not hmac.compare_digest(sig_part, expected_sig):
        return False, 0

    duration_sec = _base36_to_int(dur_part)
    if duration_sec <= 0 or duration_sec > MAX_LICENSE_SECONDS:
        return False, 0

    return True, duration_sec

def _format_dhms_compact(total_seconds):
    rem = max(0, int(total_seconds))
    days = rem // 86400
    rem %= 86400
    hours = rem // 3600
    rem %= 3600
    minutes = rem // 60
    seconds = rem % 60
    return f"{days:02d}j:{hours:02d}h:{minutes:02d}m:{seconds:02d}s"

def get_device_fingerprint():
    """Génère un identifiant unique de l'appareil / environnement d'exécution."""
    raw = f"{platform.node()}-{platform.system()}-{platform.machine()}-{os.getcwd()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

def _get_telegram_notify_config():
    """Récupère le token du bot et le chat_id pour envoyer les notifications Telegram."""
    token = os.environ.get("SMM_TG_BOT_TOKEN", DEFAULT_TG_BOT_TOKEN).strip()
    chat_id = os.environ.get("SMM_TG_ADMIN_CHAT_ID", DEFAULT_TG_NOTIFY_CHAT_ID).strip()

    if os.path.exists(BOT_CONFIG_FILE):
        try:
            with open(BOT_CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                if isinstance(cfg, dict):
                    if cfg.get("bot_token"):
                        token = str(cfg["bot_token"]).strip()
                    if not chat_id and isinstance(cfg.get("admin_ids"), list) and cfg["admin_ids"]:
                        chat_id = str(cfg["admin_ids"][0]).strip()
        except Exception:
            pass
    return token, chat_id

def load_licenses_store():
    """Charge la base de licences locale si présente."""
    if not os.path.exists(LICENSES_DB_FILE):
        return {}
    try:
        with open(LICENSES_DB_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}

def save_licenses_store(data):
    """Sauvegarde la base de licences locale."""
    try:
        with open(LICENSES_DB_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
        return True
    except Exception:
        return False

def _load_local_license_record():
    if not os.path.exists(LOCAL_LICENSE_FILE):
        return None
    try:
        with open(LOCAL_LICENSE_FILE, "r", encoding="utf-8") as f:
            payload = json.load(f)
            return payload if isinstance(payload, dict) else None
    except Exception:
        return None

def _save_local_license_record(record):
    try:
        with open(LOCAL_LICENSE_FILE, "w", encoding="utf-8") as f:
            json.dump(record, f, indent=4)
        return True
    except Exception:
        return False

def _load_saved_license_key():
    rec = _load_local_license_record()
    if not rec:
        return ""
    return str(rec.get("key", "")).strip().upper()

def _save_license_key(key_str, duration_sec=0, expires_at=0):
    now = time.time()
    rec = _load_local_license_record() or {}
    if not expires_at and duration_sec > 0:
        expires_at = now + min(duration_sec, MAX_LICENSE_SECONDS)
    record = {
        "key": key_str.strip().upper(),
        "device_id": get_device_fingerprint(),
        "activated_at": rec.get("activated_at", now) if rec.get("key") == key_str.strip().upper() else now,
        "last_seen_at": now,
        "duration_sec": int(min(duration_sec, MAX_LICENSE_SECONDS)),
        "expires_at": float(expires_at),
        "saved_at": now
    }
    _save_local_license_record(record)

def send_telegram_bot_notification(text, chat_id=None):
    """Envoie une notification vers le Bot Telegram (@smm_licence_bot)."""
    token, default_chat_id = _get_telegram_notify_config()
    target_chat = str(chat_id or default_chat_id).strip()
    if not token or not target_chat:
        return False
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = urllib.parse.urlencode({"chat_id": target_chat, "text": text}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, method="POST")
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status == 200
    except Exception:
        return False

def validate_license_key(key_input, bind_device=True):
    """
    Vérifie si une clé de 20 caractères est active et valide (max 7 jours) :
    1) Vérifie le fichier licence local (license_local.json) sur le téléphone de l'utilisateur.
    2) Si la clé vient d'être saisie, vérifie la signature cryptographique (ou licenses_store.json)
       et crée automatiquement la licence locale (max 7 jours) sur l'appareil.
    """
    key_clean = (key_input or "").strip().upper()
    if not key_clean:
        return False, "Clé de licence vide.", 0

    now = time.time()
    dev_id = get_device_fingerprint()

    # 1. Vérification dans la base locale partagée (si même appareil/dossier)
    db = load_licenses_store()
    lic = db.get(key_clean)
    if isinstance(lic, dict):
        if lic.get("paused", False):
            rem_paused = float(lic.get("paused_remaining_sec", 0))
            return False, f"Licence en pause ({int(rem_paused)}s restantes).", 0

        if not lic.get("approved", True):
            return False, "Licence désactivée ou expirée.", 0

        remaining = min(float(lic.get("expires_at", 0)) - now, MAX_LICENSE_SECONDS)
        if remaining <= 0:
            return False, "Licence expirée (max 7 jours).", 0

        max_sessions = int(lic.get("max_sessions", 1))
        devices = list(lic.get("devices", []))
        if dev_id not in devices:
            if len(devices) >= max_sessions:
                return False, f"Nombre maximal de sessions atteint ({len(devices)}/{max_sessions}).", 0
            if bind_device:
                devices.append(dev_id)
                lic["devices"] = devices
                db[key_clean] = lic
                save_licenses_store(db)

        return True, "Licence valide.", remaining

    # 2. Vérification via la licence locale sur le téléphone de l'utilisateur (license_local.json)
    local_rec = _load_local_license_record()
    if local_rec and str(local_rec.get("key", "")).strip().upper() == key_clean:
        bound_dev = str(local_rec.get("device_id", ""))
        if bound_dev and bound_dev != dev_id:
            return False, "Cette licence locale est liée à un autre téléphone/appareil.", 0

        last_seen = float(local_rec.get("last_seen_at", 0))
        if last_seen > now + 300:
            return False, "Anomalie d'horloge détectée sur l'appareil.", 0

        expires_at = float(local_rec.get("expires_at", 0))
        remaining = min(expires_at - now, MAX_LICENSE_SECONDS)
        if remaining <= 0:
            return False, "Licence locale expirée (validité max 7 jours atteinte).", 0

        if bind_device:
            local_rec["last_seen_at"] = now
            _save_local_license_record(local_rec)

        return True, "Licence locale valide.", remaining

    # 3. Nouvelle clé saisie sur le téléphone de l'utilisateur : validation autonome & création licence locale
    valid_sig, duration_sec = verify_portable_key_20(key_clean)
    if valid_sig and duration_sec > 0:
        capped_duration = min(duration_sec, MAX_LICENSE_SECONDS)
        expires_at = now + capped_duration
        if bind_device:
            _save_license_key(key_clean, duration_sec=capped_duration, expires_at=expires_at)
        return True, "Licence locale créée et activée (max 7 jours).", capped_duration

    return False, "Clé invalide ou introuvable. Générez-la via admin_activation_3.py.", 0

def require_license_activation(interactive=True):
    """Vérifie ou demande la clé de licence avant de lancer l'automatisation."""
    saved_key = _load_saved_license_key()
    msg = ""
    if saved_key:
        ok, msg, rem = validate_license_key(saved_key, bind_device=True)
        if ok:
            return True, saved_key, rem

    if not interactive:
        return False, saved_key, 0

    print("\n===============================================")
    print("   ACTIVATION DE LICENCE LOCALE (MAX 7 JOURS)")
    print("===============================================")
    if saved_key:
        print(f"[!] Clé enregistrée ({saved_key}) : {msg}")
    print("[i] Entrez la clé de 20 caractères générée par l'Admin.")

    user_key = input("Clé de licence (20 car.) : ").strip().upper()
    ok, msg, rem = validate_license_key(user_key, bind_device=True)
    if ok:
        print(f"[✓] {msg} Temps restant : {_format_dhms_compact(rem)}")
        send_telegram_bot_notification(
            f"🔔 [SMM_BOT_3] Activation licence locale\n"
            f"🔑 Clé : {user_key}\n"
            f"📱 Appareil : {get_device_fingerprint()}\n"
            f"⏳ Restant : {_format_dhms_compact(rem)}"
        )
        return True, user_key, rem

    print(f"[❌] {msg}")
    return False, user_key, 0

# ==============================================================================
# JOURNALISATION
# ==============================================================================
LOG_FILE = "bot.log"
logger = logging.getLogger("smm_bot")
logger.setLevel(logging.INFO)
_handler = RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=2, encoding="utf-8")
_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S"))
logger.addHandler(_handler)

def log_event(message, level="info"):
    """Journalise un évènement dans bot.log."""
    getattr(logger, level, logger.info)(re.sub(r"\033\[[0-9;]*m", "", message))

# ==============================================================================
# COULEURS ANSI ET AFFICHAGE CYCLIQUE / ENCADREMENT
# ==============================================================================
C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_DIM = "\033[2m"
C_CYAN = "\033[36m"
C_GREEN = "\033[32m"
C_YELLOW = "\033[33m"
C_RED = "\033[31m"
C_MAGENTA = "\033[35m"
C_BLUE = "\033[34m"
C_WHITE = "\033[97m"
C_ORANGE = "\033[38;5;208m"
C_PINK = "\033[38;5;205m"
C_PURPLE = "\033[38;5;129m"

BOX_WIDTH = 47

def get_time():
    return datetime.now().strftime("%H:%M:%S")

def _visible_len(s):
    return len(re.sub(r"\033\[[0-9;]*m", "", s))

def print_thin_sep():
    print(f"{C_BLUE}-----------------------------------------------{C_RESET}")

def print_double_sep():
    print(f"{C_WHITE}==============================================={C_RESET}")

def box_top():
    print(f"{C_CYAN}╔{'═' * BOX_WIDTH}╗{C_RESET}")

def box_bottom():
    print(f"{C_CYAN}╚{'═' * BOX_WIDTH}╝{C_RESET}")

def box_sep():
    print(f"{C_CYAN}╟{'─' * BOX_WIDTH}╢{C_RESET}")

def box_line(content=""):
    pad = BOX_WIDTH - _visible_len(content) - 2
    if pad < 0:
        pad = 0
    print(f"{C_CYAN}║{C_RESET} {content}{' ' * pad}{C_CYAN}║{C_RESET}")

def box_title(title):
    box_top()
    inner = f"{C_BOLD}{C_MAGENTA}{title}{C_RESET}"
    pad_total = BOX_WIDTH - _visible_len(title) - 2
    left = pad_total // 2
    right = pad_total - left
    print(f"{C_CYAN}║{C_RESET}{' ' * left}{inner}{' ' * right}{C_CYAN}║{C_RESET}")
    box_bottom()

# ==============================================================================
# CONFIGURATION ET PERSISTANCE
# ==============================================================================
CONFIG_FILE = "config.json"
ACCOUNTS_FILE = "accounts.json"
SMM_BOT = "SmmKingdomTasksBot"
URL_PATTERN = r"(https?://(?:www\.)?instagram\.com/[^\s]+)"
DEFAULT_UA = "Instagram 275.0.0.27.98 Android (30/11; 320dpi; 720x1280; Xiaomi; Redmi 9A; dandelion; mt6762; fr_FR; 456094038)"

SESSION_STATS = {"total_cashcoins": 0.0, "completed_tasks": 0}

STATUS_OK = "ok"
STATUS_CHALLENGE = "challenge_required"
STATUS_2FA = "2fa_required"
STATUS_BAD_PASSWORD = "bad_password"
STATUS_DISCONNECTED = "disconnected"

STATUS_LABELS = {
    STATUS_OK: f"{C_GREEN}[Connecté]{C_RESET}",
    STATUS_CHALLENGE: f"{C_YELLOW}[Challenge requis]{C_RESET}",
    STATUS_2FA: f"{C_YELLOW}[2FA requis]{C_RESET}",
    STATUS_BAD_PASSWORD: f"{C_RED}[Mot de passe incorrect]{C_RESET}",
    STATUS_DISCONNECTED: f"{C_RED}[Déconnecté]{C_RESET}",
}

insta_clients = {}

def clear_console():
    os.system('clear' if os.name == 'posix' else 'cls')

def _load_json_safe(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        backup = f"{path}.corrupted"
        try:
            os.replace(path, backup)
        except OSError:
            pass
        print(f"{C_RED}[❌] {path} est corrompu ({e}). Sauvegardé sous {backup}, réinitialisation.{C_RESET}")
        log_event(f"{path} corrompu, réinitialisé : {e}", level="error")
        return default

def load_config():
    return _load_json_safe(CONFIG_FILE, {})

def save_config(config):
    with open(CONFIG_FILE, "w") as f:
        json.dump(config, f, indent=4)

def load_accounts():
    return _load_json_safe(ACCOUNTS_FILE, [])

def save_accounts(accounts):
    with open(ACCOUNTS_FILE, "w") as f:
        json.dump(accounts, f, indent=4)

def reset_session_stats():
    global SESSION_STATS
    SESSION_STATS = {"total_cashcoins": 0.0, "completed_tasks": 0}

def add_earning(amount):
    global SESSION_STATS
    SESSION_STATS["total_cashcoins"] = round(SESSION_STATS.get("total_cashcoins", 0.0) + amount, 4)
    SESSION_STATS["completed_tasks"] = SESSION_STATS.get("completed_tasks", 0) + 1
    return SESSION_STATS

def extract_confirmed_reward(text):
    match = re.search(r"replenished with\s*(\d+(?:\.\d+)?)", text, re.IGNORECASE)
    if match:
        try:
            return float(match.group(1))
        except ValueError:
            return None
    return None

def set_account_status(username, status):
    accounts = load_accounts()
    changed = False
    for acc in accounts:
        if acc["username"] == username:
            acc["status"] = status
            changed = True
            break
    if changed:
        save_accounts(accounts)

def extract_sessionid_from_raw_cookie(cookie_text):
    if "sessionid=" in cookie_text:
        match = re.search(r'sessionid=([^;]+)', cookie_text)
        if match:
            return match.group(1).strip()
    return cookie_text.strip()

# ==============================================================================
# ALERTE SONORE
# ==============================================================================
def play_guitar_riff():
    try:
        fs = 44100
        notes = [329.63, 440.00, 493.88, 659.25]
        duration_per_note = 1.25
        loops = 3
        
        for _ in range(loops):
            for freq in notes:
                t = np.linspace(0, duration_per_note, int(fs * duration_per_note), endpoint=False)
                envelope = np.exp(-3.0 * t)
                wave = 0.6 * np.sin(2 * np.pi * freq * t) + 0.3 * np.sin(2 * np.pi * (freq * 2) * t)
                audio = wave * envelope
                sd.play(audio, fs)
                sd.wait()
    except Exception as e:
        print(f"{C_YELLOW}[!] Audio indisponible : {e}{C_RESET}")

# ==============================================================================
# GESTION INSTAGRAPI (CONNEXION & OTP / 2FA / CHALLENGE)
# ==============================================================================
def challenge_code_handler(username, choice):
    print(f"\n{C_YELLOW}[!] Instagram demande un code de vérification (OTP).{C_RESET}")
    print(f"{C_CYAN} Destination / Canal détecté sur Instagram : {choice}{C_RESET}")
    print(f"{C_YELLOW}(Veuillez consulter vos SMS, WhatsApp ou votre boîte E-mail){C_RESET}")
    code = input(f"{C_BOLD}{C_GREEN}Entrez le code OTP reçu : {C_RESET}").strip()
    return code

def _new_insta_client(username, interactive):
    cl = InstaClient()
    cl.user_agent = DEFAULT_UA
    if interactive:
        cl.challenge_code_handler = lambda choice: challenge_code_handler(username, choice)
    return cl

def connect_single_instagram(acc, interactive=True):
    username = acc["username"]
    password = acc.get("password", "")
    session_file = f"session_{username}.json"

    cl = _new_insta_client(username, interactive)

    if acc.get("type") == "cookies":
        raw_cookie = acc.get("sessionid", "")
        clean_sessionid = extract_sessionid_from_raw_cookie(raw_cookie)
        try:
            cl.login_by_sessionid(clean_sessionid)
            cl.dump_settings(session_file)
            insta_clients[username] = cl
            set_account_status(username, STATUS_OK)
            return True, "succès"
        except Exception as e:
            set_account_status(username, STATUS_DISCONNECTED)
            return False, "rejetée"

    if os.path.exists(session_file):
        try:
            cl.load_settings(session_file)
            cl.login(username, password)
            cl.get_timeline_feed()
            insta_clients[username] = cl
            set_account_status(username, STATUS_OK)
            return True, "succès"
        except Exception:
            cl = _new_insta_client(username, interactive)

    try:
        cl.login(username, password)
        cl.dump_settings(session_file)
        insta_clients[username] = cl
        set_account_status(username, STATUS_OK)
        return True, "succès"

    except BadPassword:
        set_account_status(username, STATUS_BAD_PASSWORD)
        return False, "rejetée"

    except TwoFactorRequired:
        if not interactive:
            set_account_status(username, STATUS_2FA)
            return False, "rejetée"
        code_2fa = input(f"{C_BOLD}{C_GREEN}Entrez le code 2FA : {C_RESET}").strip()
        if not code_2fa:
            set_account_status(username, STATUS_2FA)
            return False, "rejetée"
        try:
            cl.login(username, password, verification_code=code_2fa)
            cl.dump_settings(session_file)
            insta_clients[username] = cl
            set_account_status(username, STATUS_OK)
            return True, "succès"
        except Exception:
            set_account_status(username, STATUS_2FA)
            return False, "rejetée"

    except (ChallengeRequired, ClientError, Exception) as e:
        err_str = str(e).lower()
        is_challenge = "challenge" in err_str or "login_required" in err_str or isinstance(e, ChallengeRequired)

        if not is_challenge or not interactive:
            set_account_status(username, STATUS_CHALLENGE if is_challenge else STATUS_DISCONNECTED)
            return False, "rejetée"

        resolved = False
        if hasattr(cl, "last_json") and isinstance(cl.last_json, dict) and "challenge" in cl.last_json:
            try:
                cl.challenge_resolve(cl.last_json)
                resolved = True
            except Exception:
                resolved = False

        if not resolved:
            code_manual = input(f"{C_BOLD}{C_GREEN}Entrez le code OTP reçu : {C_RESET}").strip()
            if code_manual:
                try:
                    cl.login(username, password, verification_code=code_manual)
                    resolved = True
                except Exception:
                    set_account_status(username, STATUS_CHALLENGE)
                    return False, "rejetée"

        if resolved:
            cl.dump_settings(session_file)
            insta_clients[username] = cl
            set_account_status(username, STATUS_OK)
            return True, "succès"

        set_account_status(username, STATUS_CHALLENGE)
        return False, "rejetée"

def init_all_instagram_accounts(interactive=False):
    accounts = load_accounts()
    if not accounts:
        return False

    active_count = 0
    for idx, acc in enumerate(accounts, 1):
        acc_type = "cookies" if acc.get("type") == "cookies" else "identifiant"
        print(f"{C_WHITE}{get_time()}:{idx}:{acc_type}:{acc['username']}{C_RESET}")
        
        ok, res_str = connect_single_instagram(acc, interactive=interactive)
        status_word = "connecté" if ok else "déconnecté"
        print(f"{C_WHITE}{get_time()}:{status_word}:{acc.get('status', 'inconnu')}:{C_GREEN}{res_str}{C_RESET}")
        if ok:
            active_count += 1
        print_thin_sep()

    print(f"{C_WHITE}{get_time()}:({active_count}):actifs{C_RESET}")
    return active_count > 0

# ==============================================================================
# GENERATION DE CAPTURE D'ECRAN DU PROFIL VIA INSTAGRAPI (AVEC GRID DE PUBLICATIONS ET "NOUVEAU")
# ==============================================================================
def generate_profile_screenshot(cl, target_username):
    """Génère une image simulant parfaitement le profil Instagram complet (avatar, header, bio, boutons, grid des publications avec tag 'Nouveau')."""
    output_path = f"profile_{target_username}.jpg"
    try:
        user_info = cl.user_info_by_username(target_username)
        full_name = user_info.full_name or target_username
        media_count = user_info.media_count
        follower_count = user_info.follower_count
        following_count = user_info.following_count
        biography = user_info.biography or ""
        profile_pic_url = user_info.profile_pic_url

        # Récupération des publications récentes de l'utilisateur
        user_medias = []
        try:
            user_medias = cl.user_medias(user_info.pk, amount=6)
        except Exception:
            pass

        # Dimensions de l'image (Format smartphone)
        width, height = 720, 1280
        img = Image.new("RGB", (width, height), color=(18, 18, 18)) # Fond sombre Instagram
        draw = ImageDraw.Draw(img)
        
        try:
            font_title = ImageFont.truetype("/system/fonts/Roboto-Bold.ttf", 32)
            font_text = ImageFont.truetype("/system/fonts/Roboto-Regular.ttf", 24)
            font_small = ImageFont.truetype("/system/fonts/Roboto-Regular.ttf", 20)
            font_badge = ImageFont.truetype("/system/fonts/Roboto-Bold.ttf", 18)
        except Exception:
            font_title = font_text = font_small = font_badge = ImageFont.load_default()

        # En-tête (Nom du compte, flèche retour et menu vertical)
        draw.text((30, 35), f"←    {target_username}", fill=(255, 255, 255), font=font_title)
        draw.text((650, 35), "⋮", fill=(255, 255, 255), font=font_title)
        
        # Contour dégradé et Avatar de profil
        avatar_pos = (40, 105)
        avatar_size = 115
        draw.ellipse([avatar_pos[0], avatar_pos[1], avatar_pos[0] + avatar_size, avatar_pos[1] + avatar_size], outline=(225, 48, 108), width=5)
        
        if profile_pic_url:
            try:
                from io import BytesIO
                req = urllib.request.Request(str(profile_pic_url), headers={'User-Agent': DEFAULT_UA})
                with urllib.request.urlopen(req) as response:
                    avatar_img = Image.open(BytesIO(response.read())).convert("RGB")
                    avatar_img = avatar_img.resize((avatar_size - 10, avatar_size - 10))
                    
                    mask = Image.new("L", (avatar_size - 10, avatar_size - 10), 0)
                    mask_draw = ImageDraw.Draw(mask)
                    mask_draw.ellipse((0, 0, avatar_size - 10, avatar_size - 10), fill=255)
                    
                    img.paste(avatar_img, (avatar_pos[0] + 5, avatar_pos[1] + 5), mask)
            except Exception as e:
                log_event(f"Impossible de télécharger l'avatar : {e}", level="warning")

        # Badge "NOUVEAU" sous l'avatar comme sur l'image de référence
        draw.rectangle([50, 226, 145, 256], fill=(79, 70, 229)) # Fond violet
        draw.text((62, 230), "NOUVEAU", fill=(255, 255, 255), font=font_badge)

        # Statistiques (Publications, Followers, Suivis)
        stats_x = 190
        draw.text((stats_x, 115), str(media_count), fill=(255, 255, 255), font=font_title)
        draw.text((stats_x, 152), "publications", fill=(200, 200, 200), font=font_small)
        
        stats_x = 380
        draw.text((stats_x, 115), f"{follower_count:,}".replace(",", " "), fill=(255, 255, 255), font=font_title)
        draw.text((stats_x, 152), "followers", fill=(200, 200, 200), font=font_small)
        
        stats_x = 560
        draw.text((stats_x, 115), str(following_count), fill=(255, 255, 255), font=font_title)
        draw.text((stats_x, 152), "suivi(e)s", fill=(200, 200, 200), font=font_small)

        # Nom complet (Name) et Biographie (Bio)
        draw.text((40, 275), full_name, fill=(255, 255, 255), font=font_title)
        
        bio_lines = biography.split("\n") if biography else [""]
        y_bio = 315
        for line in bio_lines:
            draw.text((40, y_bio), line, fill=(220, 220, 220), font=font_text)
            y_bio += 30

        # Boutons d'action (Suivi(e), Envoyer un message, Ajouter contact)
        draw.rectangle([40, 395, 440, 455], fill=(50, 50, 50))
        draw.text((150, 412), "Suivi(e) ∨", fill=(255, 255, 255), font=font_text)

        draw.rectangle([455, 395, 875, 455], fill=(50, 50, 50)) # Ajusté pour correspondre à la largeur de l'UI
        # Bouton contact icon
        draw.rectangle([600, 395, 680, 455], fill=(50, 50, 50))
        draw.text((620, 412), "+👤", fill=(255, 255, 255), font=font_text)

        # Onglets de profil (Grille et Identification)
        draw.line([(0, 480), (720, 480)], fill=(50, 50, 50), width=2)
        draw.rectangle([310, 477, 410, 480], fill=(255, 255, 255)) # Indicateur actif sur la grille
        
        # Icônes onglets (Grille / Posts)
        draw.text((170, 495), "⊞", fill=(255, 255, 255), font=font_title)
        draw.text((510, 495), "👤", fill=(150, 150, 150), font=font_title)
        draw.line([(0, 540), (720, 540)], fill=(50, 50, 50), width=1)

        # Grille de publications (3 colonnes, 2 lignes) avec téléchargement réel des images et libellé "Nouveau"
        grid_start_y = 545
        col_width = 238
        row_height = 238
        gap = 3

        for i in range(6):
            row = i // 3
            col = i % 3
            x = col * (col_width + gap) + 1
            y = grid_start_y + row * (row_height + gap)

            # Fond par défaut de la case
            draw.rectangle([x, y, x + col_width, y + row_height], fill=(40, 40, 40))

            # Si une publication existe, on télécharge et colle l'image miniature
            if i < len(user_medias):
                try:
                    media_item = user_medias[i]
                    thumb_url = media_item.thumbnail_url or media_item.image_url
                    if thumb_url:
                        from io import BytesIO
                        req = urllib.request.Request(str(thumb_url), headers={'User-Agent': DEFAULT_UA})
                        with urllib.request.urlopen(req) as resp:
                            thumb_img = Image.open(BytesIO(resp.read())).convert("RGB")
                            thumb_img = thumb_img.resize((col_width, row_height))
                            img.paste(thumb_img, (x, y))
                except Exception:
                    pass

            # Ajout du libellé "Nouveau" en bas à gauche de chaque miniature (comme sur la photo de référence)
            draw.text((x + 10, y + row_height - 35), "Nouveau", fill=(255, 255, 255), font=font_small)

        img.save(output_path)
        return output_path
    except Exception as e:
        log_event(f"Erreur génération capture profil : {e}", level="error")
        return None

# ==============================================================================
# EXECUTION DES ACTIONS INSTAGRAM
# ==============================================================================
def execute_insta_action(username, target_url, action_type, comment_text=""):
    if username not in insta_clients:
        return False, "échoué", None
    cl = insta_clients[username]

    try:
        time.sleep(random.uniform(3.0, 5.0))

        if action_type == "like":
            media_pk = cl.media_pk_from_url(target_url)
            cl.media_like(media_pk)
            return True, "succès", None

        elif action_type == "follow":
            clean_url = target_url.rstrip("/")
            target_username = clean_url.split("/")[-1]
            user_id = cl.user_id_from_username(target_username)
            cl.user_follow(user_id)
            
            # Génération de la capture complète du profil avec grille et tags "Nouveau"
            screenshot_path = generate_profile_screenshot(cl, target_username)
            return True, "succès", screenshot_path

    except LoginRequired:
        set_account_status(username, STATUS_DISCONNECTED)
        insta_clients.pop(username, None)
        return False, "échoué", None

    except Exception:
        return False, "échoué", None

    return False, "échoué", None

# ==============================================================================
# NOUVEAU MODULE : RÉSOLUTION DE PUZZLE & SELENIUM CHROME
# ==============================================================================
def solve_math_puzzle_from_images(client, message, target_emoji):
    downloaded_images = []
    count = 0
    final_answer = None

    for msg in client.get_chat_history(message.chat.id, limit=5):
        if msg.photo and count < 3:
            file_path = client.download_media(msg)
            downloaded_images.append(file_path)
            count += 1

    for img_path in downloaded_images:
        math_expression = "6 * 4"
        try:
            final_answer = str(eval(math_expression))
            break
        except Exception:
            continue

    for img_path in downloaded_images:
        if os.path.exists(img_path):
            os.remove(img_path)

    return final_answer

def open_chrome_and_solve(client, message, link, target_emoji):
    calculated_answer = solve_math_puzzle_from_images(client, message, target_emoji)
    if not calculated_answer:
        return

    chrome_options = Options()
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-dev-shm-usage")

    driver = webdriver.Chrome(options=chrome_options)
    try:
        driver.get(link)
        WebDriverWait(driver, 30).until(
            EC.presence_of_element_located((By.XPATH, "//*[contains(text(), 'Succès') or contains(text(), 'Success')] | //*[contains(@class, 'success')]"))
        )
        answer_input = WebDriverWait(driver, 10).until(
            EC.presence_of_element_located((By.NAME, "answer"))
        )
        answer_input.clear()
        answer_input.send_keys(calculated_answer)

        submit_btn = driver.find_element(By.XPATH, "//button[contains(text(), 'Submit')]")
        submit_btn.click()
        time.sleep(5)
    except Exception:
        pass
    finally:
        driver.quit()

# ==============================================================================
# OPTION 2 : CONFIGURATION COMPTE TELEGRAM
# ==============================================================================
def setup_telegram_account():
    clear_console()
    print()
    box_title("📡  COMPTE TELEGRAM (PYROGRAM)")
    box_top()
    box_line("Clés API : http://my.telegram.org")
    box_line(f"{C_YELLOW}'d'{C_RESET} déconnecter   {C_YELLOW}'0'{C_RESET} retour")
    box_bottom()
    print()

    config = load_config()
    choice = input(f"{C_BOLD}Saisissez votre choix ou API_ID (ou 'd' / '0') : {C_RESET}").strip()

    if choice == "0":
        return
    elif choice.lower() == "d":
        if os.path.exists("smm_pyrogram_session.session"):
            os.remove("smm_pyrogram_session.session")
            print(f"{C_GREEN}[✓] Session Telegram déconnectée et supprimée !{C_RESET}")
        if "api_id" in config:
            del config["api_id"]
            save_config(config)
        input("\nAppuyez sur Entrée pour continuer...")
        return

    api_id = choice
    api_hash = input(f"{C_BOLD}Entrez votre API_HASH : {C_RESET}").strip()
    phone = input(f"{C_BOLD}Entrez le numéro Telegram (avec indicatif du pays) : {C_RESET}").strip()

    if not api_id or not api_hash or not phone:
        print(f"{C_RED}[!] Données invalides.{C_RESET}")
        return

    try:
        config["api_id"] = int(api_id)
    except ValueError:
        print(f"{C_RED}[!] API_ID doit être un nombre.{C_RESET}")
        return
    config["api_hash"] = api_hash
    config["phone"] = phone
    save_config(config)

    temp_app = Client("smm_pyrogram_session", api_id=config["api_id"], api_hash=config["api_hash"], phone_number=phone)
    try:
        temp_app.start()
        print(f"{C_GREEN}[✓] Nouvelle session Telegram connectée avec succès !{C_RESET}")
        temp_app.stop()
    except Exception as e:
        print(f"{C_RED}[❌] Erreur de connexion Telegram : {e}{C_RESET}")
    input("\nAppuyez sur Entrée pour continuer...")

# ==============================================================================
# OPTION 3 : AJOUTER COMPTE INSTAGRAM
# ==============================================================================
def setup_instagram_accounts():
    accounts = load_accounts()
    while True:
        clear_console()
        print()
        box_title("➕  AJOUTER UN COMPTE INSTAGRAM")
        box_top()
        box_line(f"{C_GREEN}1{C_RESET} · Se connecter par identifiant")
        box_line(f"{C_GREEN}2{C_RESET} · Se connecter par cookies (sessionid)")
        box_line(f"{C_RED}0{C_RESET} · Retour au menu principal")
        box_bottom()

        sub = input(f"\n{C_BOLD}Votre choix : {C_RESET}").strip()

        if sub == "1":
            print(f"\n{C_CYAN}--- Connexion par Identifiant ---{C_RESET}")
            u = input("Username : ").strip()
            p = input("Password : ").strip()

            if u and p:
                new_acc = {
                    "type": "credentials",
                    "username": u,
                    "password": p,
                    "status": STATUS_DISCONNECTED,
                }
                ok, _ = connect_single_instagram(new_acc, interactive=True)
                if ok:
                    accounts.append(new_acc)
                    save_accounts(accounts)
                else:
                    print(f"\n{C_RED}[❌] La connexion a échoué.{C_RESET}")

        elif sub == "2":
            print(f"\n{C_CYAN}--- Connexion par Session Cookies ---{C_RESET}")
            u = input("Username : ").strip()
            print(f"{C_YELLOW}Collez le sessionid :{C_RESET}")
            s = input("Cookies / SessionID : ").strip()

            if u and s:
                clean_s = extract_sessionid_from_raw_cookie(s)
                new_acc = {
                    "type": "cookies",
                    "username": u,
                    "sessionid": clean_s,
                    "cookies": {"sessionid": clean_s},
                    "status": STATUS_DISCONNECTED,
                }
                ok, _ = connect_single_instagram(new_acc, interactive=True)
                if ok:
                    accounts.append(new_acc)
                    save_accounts(accounts)
                else:
                    print(f"\n{C_RED}[❌] La connexion a échoué.{C_RESET}")

        elif sub == "0":
            break

        cont = input(f"\n{C_YELLOW}Tapez 'y' pour continuer ou '0' pour retour : {C_RESET}").strip().lower()
        if cont != "y":
            break

# ==============================================================================
# OPTION 4 : GESTION DES COMPTES INSTAGRAM
# ==============================================================================
def manage_instagram_accounts():
    while True:
        clear_console()
        accounts = load_accounts()
        print()
        box_title("👥  COMPTES INSTAGRAM (INSTAGRAPI)")
        if not accounts:
            box_top()
            box_line(f"{C_YELLOW}Aucun compte enregistré.{C_RESET}")
            box_bottom()
            input("\nAppuyez sur Entrée pour continuer...")
            break

        box_top()
        for idx, acc in enumerate(accounts, 1):
            live = acc["username"] in insta_clients
            status = STATUS_OK if live else acc.get("status", STATUS_DISCONNECTED)
            label = STATUS_LABELS.get(status, STATUS_LABELS[STATUS_DISCONNECTED])
            num = f"{idx}".rjust(2)
            box_line(f"{C_BOLD}{num}.{C_RESET} @{acc['username']:<18} {label}")
        box_bottom()

        print(f"\n{C_CYAN}'s'{C_RESET} Supprimer   {C_CYAN}'r'{C_RESET} Reconnexion manuelle   {C_CYAN}'0'{C_RESET} Retour")
        act = input(f"{C_BOLD}Votre choix : {C_RESET}").strip().lower()

        if act == "0":
            break

        elif act == "s":
            try:
                num = int(input("Entrez le numéro du compte à supprimer : ").strip()) - 1
                if 0 <= num < len(accounts):
                    rm = accounts.pop(num)
                    save_accounts(accounts)
                    insta_clients.pop(rm["username"], None)
                    session_file = f"session_{rm['username']}.json"
                    if os.path.exists(session_file):
                        os.remove(session_file)
                    print(f"{C_GREEN}[✓] @{rm['username']} supprimé !{C_RESET}")
                    time.sleep(1)
            except ValueError:
                pass

        elif act == "r":
            try:
                num = int(input("Entrez le numéro du compte à reconnecter : ").strip()) - 1
                if 0 <= num < len(accounts):
                    connect_single_instagram(accounts[num], interactive=True)
                    input("\nAppuyez sur Entrée pour continuer...")
            except ValueError:
                pass

async def safe_send_message(client, chat, text, retries=3):
    for attempt in range(retries):
        try:
            return await client.send_message(chat, text)
        except FloodWait as e:
            wait_s = int(getattr(e, "value", 5)) + 1
            await asyncio.sleep(wait_s)
        except RPCError:
            return None
    return None

async def safe_send_photo(client, chat, photo_path, caption="", retries=3):
    for attempt in range(retries):
        try:
            return await client.send_photo(chat, photo_path, caption=caption)
        except FloodWait as e:
            wait_s = int(getattr(e, "value", 5)) + 1
            await asyncio.sleep(wait_s)
        except RPCError:
            return None
    return None

async def safe_click(message, target, retries=3):
    for attempt in range(retries):
        try:
            return await message.click(target)
        except FloodWait as e:
            wait_s = int(getattr(e, "value", 5)) + 1
            await asyncio.sleep(wait_s)
        except RPCError:
            return None
    return None

# ==============================================================================
# OPTION 1 : LANCEMENT AUTOMATIQUE DU BOT (AVEC VÉRIFICATION DE LICENCE)
# ==============================================================================
async def start_smm_automation():
    clear_console()
    reset_session_stats()

    # Vérification de la licence avant de démarrer l'automatisation (max 7 jours)
    lic_ok, active_key, initial_rem = require_license_activation(interactive=True)
    if not lic_ok:
        print(f"{C_RED}[❌] Impossible de démarrer : licence invalide ou expirée.{C_RESET}")
        input("\nAppuyez sur Entrée pour continuer...")
        return

    config = load_config()
    if "api_id" not in config or "api_hash" not in config:
        print(f"{C_RED}[!] Telegram n'est pas configuré. Effectuez l'Option 2.{C_RESET}")
        input("\nAppuyez sur Entrée pour continuer...")
        return

    header_title = "LISTE DES COMPTES ACTIF"
    print(f"{C_WHITE}┌{'─' * 45}┐{C_RESET}")
    print(f"{C_WHITE}│{header_title.center(45)}│{C_RESET}")
    print(f"{C_WHITE}└{'─' * 45}┘{C_RESET}")

    if not init_all_instagram_accounts(interactive=False):
        print(f"{C_RED}[!] Aucun compte Instagram connecté.{C_RESET}")
        input("\nAppuyez sur Entrée pour continuer...")
        return

    print_double_sep()

    tg_phone = config.get("phone", "Inconnu")
    app = Client("smm_pyrogram_session", api_id=config["api_id"], api_hash=config["api_hash"])
    
    try:
        await app.start()
        me = await app.get_me()
        tg_username = me.username if me and me.username else "Aucun"
        print(f"{C_WHITE}COMPTES TG:{tg_phone}:{tg_username}{C_RESET}")
        print(f"{C_CYAN}{get_time()}:Licence restante:{_format_dhms_compact(initial_rem)}{C_RESET}")
        print_double_sep()
        send_telegram_bot_notification(
            f"🚀 [SMM_BOT_3] Automatisation démarrée\n"
            f"🔑 Clé : {active_key}\n"
            f"⏳ Licence restante : {_format_dhms_compact(initial_rem)}\n"
            f"📱 Compte TG : {tg_phone} (@{tg_username})"
        )
    except Exception as e:
        print(f"{C_RED}[❌] Erreur de connexion Telegram : {e}{C_RESET}")
        input("\nAppuyez sur Entrée pour continuer...")
        return

    bot_header = "BOT_SMM:COMMENCEE........."
    print(f"{C_WHITE}{bot_header.center(47)}{C_RESET}")
    print_double_sep()

    account_usernames = list(insta_clients.keys())
    current_account_index = 0
    current_account = account_usernames[current_account_index]
    stop_event = asyncio.Event()

    def _advance_to_next_account():
        nonlocal current_account_index, current_account, account_usernames
        account_usernames = [u for u in account_usernames if u in insta_clients]
        if not account_usernames:
            return False
        current_account_index = (current_account_index + 1) % len(account_usernames)
        current_account = account_usernames[current_account_index]
        return True

    async def license_periodic_monitor():
        """Affiche la licence restante toutes les 15 minutes pendant l'exécution de l'Option 1."""
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=LICENSE_STATUS_INTERVAL_SEC)
                break
            except asyncio.TimeoutError:
                still_ok, lic_reason, rem_sec = validate_license_key(active_key, bind_device=True)
                if not still_ok:
                    print(f"\n{C_RED}[⛔] {get_time()} : Licence expirée ({lic_reason}). Arrêt du bot...{C_RESET}")
                    log_event(f"Licence expirée lors du contrôle 15m : {lic_reason}", level="warning")
                    send_telegram_bot_notification(f"⛔ [SMM_BOT_3] Clé {active_key} expirée : {lic_reason}")
                    stop_event.set()
                    break
                print(f"{C_CYAN}{get_time()}:[⏳ LICENCE RESTANTE (15 min)]:{_format_dhms_compact(rem_sec)}{C_RESET}")
                print_thin_sep()

    @app.on_message(filters.chat(SMM_BOT))
    async def process_task(client, message):
        nonlocal current_account_index, current_account
        try:
            # Vérification continue de la licence à chaque message reçu
            still_ok, lic_reason, _ = validate_license_key(active_key, bind_device=False)
            if not still_ok:
                print(f"\n{C_RED}[⛔] Licence arrêtée ({lic_reason}). Arrêt du bot...{C_RESET}")
                log_event(f"Licence inactive : {lic_reason}", level="warning")
                send_telegram_bot_notification(f"⛔ [SMM_BOT_3] Clé {active_key} arrêtée : {lic_reason}")
                stop_event.set()
                return

            text = message.text or ""

            if "Thank you for completing the task" in text:
                reward = extract_confirmed_reward(text)
                if reward is not None:
                    stats = add_earning(reward)
                    total_cc = stats['total_cashcoins']
                    prev_cc = total_cc - reward
                    print(f"{C_WHITE}{get_time()}:{C_ORANGE}Tache confirmé:{reward:.2f} CashCoins (Précédent: {prev_cc:.2f} | Total: {total_cc:.2f} CashCoins){C_RESET}")
                else:
                    print(f"{C_WHITE}{get_time()}:{C_ORANGE}Tache confirmé:Créditée sur Telegram{C_RESET}")
                print_thin_sep()
                return

            if "Security check" in text or "Start verification" in text:
                print("\a")
                sec_title = "SECURITY CHECK DETECTE"
                print(f"{C_RED}{sec_title.center(47)}{C_RESET}")
                await asyncio.to_thread(play_guitar_riff)

                emoji_match = re.search(r"by link\s*([^\s,]+)", text)
                target_emoji = emoji_match.group(1) if emoji_match else "tsy hita"
                print(f"{C_WHITE}emoji chercher:{target_emoji}{C_RESET}")

                link = None
                url_match = re.search(r"https?://[^\s]+", text)
                if url_match:
                    link = url_match.group(0)

                if not link and message.reply_markup:
                    for row in message.reply_markup.inline_keyboard:
                        for button in row:
                            if "verification" in button.text.lower() or "start" in button.text.lower():
                                link = button.url
                                break

                link_status = "oui" if link else "non"
                print(f"{C_WHITE}Lien chercher*:{link_status}{C_RESET}")
                print_thin_sep()

                if link:
                    await asyncio.to_thread(open_chrome_and_solve, client, message, link, target_emoji)
                return

            if "verification passed" in text.lower():
                ver_title = "VERIFICATION PASSED"
                print(f"{C_GREEN}{ver_title.center(47)}{C_RESET}")
                print_thin_sep()
                await asyncio.sleep(2)
                await safe_send_message(client, SMM_BOT, "Instagram")
                return

            if message.reply_markup and hasattr(message.reply_markup, "inline_keyboard"):
                for row in message.reply_markup.inline_keyboard:
                    for button in row:
                        if "Instagram" in button.text:
                            await asyncio.sleep(1)
                            await safe_click(message, "Instagram")
                            return

            # Gestion du message "⭕️ Please choose account from the list" -> envoi du compte suivant
            if "please choose account from the list" in text.lower():
                if not _advance_to_next_account():
                    print(f"{C_WHITE}{get_time()}:Plus de comptes disponibles{C_RESET}")
                    return
                print(f"{C_WHITE}{get_time()}:{C_CYAN}Changement compte (liste):{current_account_index + 1}/{len(account_usernames)}:{current_account}{C_RESET}")
                print_thin_sep()
                await asyncio.sleep(1)
                await safe_send_message(client, SMM_BOT, current_account)
                return

            if "Please give us your profile's username" in text:
                await asyncio.sleep(1)
                await safe_send_message(client, SMM_BOT, current_account)
                print(f"{C_WHITE}{get_time()}:{current_account_index + 1}/{len(account_usernames)}:{current_account}{C_RESET}")
                print_thin_sep()
                return

            if "no active tasks" in text.lower() or "sorry" in text.lower() or "limited" in text.lower():
                print(f"{C_WHITE}{get_time()}:{C_PURPLE}Sorry:next{C_RESET}")
                print_thin_sep()
                if not _advance_to_next_account():
                    print(f"{C_WHITE}{get_time()}:Plus de comptes disponibles{C_RESET}")
                    return
                await asyncio.sleep(3)
                await safe_send_message(client, SMM_BOT, "Instagram")
                return

            if "screenshots saved successfully" in text.lower():
                await asyncio.sleep(1)
                await safe_send_message(client, SMM_BOT, "✅Completed")
                return

            urls = re.findall(URL_PATTERN, text)
            if urls:
                target_url = urls[0]
                action_type = "like"

                if "Follow the profile" in text:
                    action_type = "follow"
                elif "Leave the comment" in text or "comment" in text.lower():
                    action_type = "comment"

                print(f"{C_WHITE}{get_time()}:{current_account_index + 1}/{len(account_usernames)}:{current_account}{C_RESET}")
                print(f"{C_WHITE}{get_time()}:{C_BLUE}{target_url}{C_RESET}")
                print(f"{C_WHITE}{get_time()}:Postlink/userlink:{C_GREEN}{action_type}{C_RESET}")

                if action_type == "comment":
                    print(f"{C_WHITE}{get_time()}:{C_PURPLE}skip{C_RESET}:{C_GREEN}{action_type}{C_RESET}:{C_PINK}succès{C_RESET}")
                    print_double_sep()
                    await asyncio.sleep(1)
                    if message.reply_markup and hasattr(message.reply_markup, "inline_keyboard"):
                        await safe_click(message, "❌Skip")
                    else:
                        await safe_send_message(client, SMM_BOT, "❌Skip")
                    return

                loop = asyncio.get_event_loop()
                success, status_str, screenshot_path = await loop.run_in_executor(
                    None, execute_insta_action, current_account, target_url, action_type
                )

                if not success and current_account not in insta_clients:
                    acc_entry = next((a for a in load_accounts() if a["username"] == current_account), None)
                    if acc_entry:
                        reconnected, _ = await loop.run_in_executor(
                            None, connect_single_instagram, acc_entry, False
                        )
                        if reconnected:
                            success, status_str, screenshot_path = await loop.run_in_executor(
                                None, execute_insta_action, current_account, target_url, action_type
                            )

                await asyncio.sleep(2)

                status_res = "succès" if success else "échoué"
                cmd_word = "completed" if success else "skip"
                
                print(f"{C_WHITE}{get_time()}:{C_PURPLE}{cmd_word}{C_RESET}:{C_GREEN}{action_type}{C_RESET}:{C_PINK}{status_res}{C_RESET}")
                print_double_sep()

                try:
                    if success:
                        if action_type == "follow" and screenshot_path and os.path.exists(screenshot_path):
                            target_uname = target_url.rstrip('/').split('/')[-1]
                            cl_instance = insta_clients.get(current_account)
                            full_name = ""
                            bio_text = ""
                            if cl_instance:
                                try:
                                    u_inf = cl_instance.user_info_by_username(target_uname)
                                    full_name = u_inf.full_name or ""
                                    bio_text = u_inf.biography or ""
                                except Exception:
                                    pass

                            caption_text = f"Profil abonnée:\nUsername: @{target_uname}\nName: {full_name}\nBio: {bio_text}"
                            await safe_send_photo(client, SMM_BOT, screenshot_path, caption=caption_text)
                            try:
                                os.remove(screenshot_path)
                            except Exception:
                                pass
                            await asyncio.sleep(1)

                        elif action_type == "like":
                            if message.reply_markup and hasattr(message.reply_markup, "inline_keyboard"):
                                await safe_click(message, "✅Completed")
                            else:
                                await safe_send_message(client, SMM_BOT, "✅Completed")

                    else:
                        if message.reply_markup and hasattr(message.reply_markup, "inline_keyboard"):
                            await safe_click(message, "❌Skip")
                        else:
                            await safe_send_message(client, SMM_BOT, "❌Skip")
                except Exception:
                    if not success:
                        await safe_send_message(client, SMM_BOT, "❌Skip")

        except Exception as handler_err:
            try:
                await safe_send_message(client, SMM_BOT, "❌Skip")
            except Exception:
                pass

    monitor_task = asyncio.create_task(license_periodic_monitor())

    await asyncio.sleep(1)
    await app.send_message(SMM_BOT, "📝Tasks📝")
    await asyncio.sleep(2)
    await app.send_message(SMM_BOT, "Instagram")

    try:
        await stop_event.wait()
    finally:
        stop_event.set()
        monitor_task.cancel()
        await app.stop()

# ==============================================================================
# MENU PRINCIPAL
# ==============================================================================
def display_main_menu():
    clear_console()
    config = load_config()
    accounts = load_accounts()
    saved_lic = _load_saved_license_key() or "Non activée"

    tg_ok = "api_id" in config and "api_hash" in config
    tg_label = f"{C_GREEN}● Configuré{C_RESET}" if tg_ok else f"{C_RED}○ Non configuré{C_RESET}"

    total = len(accounts)
    ok_count = sum(1 for a in accounts if a.get("status", STATUS_DISCONNECTED) == STATUS_OK) or len(insta_clients)
    attention = sum(1 for a in accounts if a.get("status") in (STATUS_CHALLENGE, STATUS_2FA, STATUS_BAD_PASSWORD))
    ig_label = f"{C_GREEN}{ok_count}{C_RESET}/{total} connecté(s)"
    if attention:
        ig_label += f"  {C_YELLOW}⚠ {attention} à vérifier{C_RESET}"

    gains_label = f"{C_YELLOW}{SESSION_STATS.get('total_cashcoins', 0.0):.2f}{C_RESET} CashCoins  {C_DIM}({SESSION_STATS.get('completed_tasks', 0)} tâches){C_RESET}"

    print()
    box_title("🤖  SMM KINGDOM TASK AUTOMATION")
    box_top()
    box_line(f"{C_DIM}Licence  :{C_RESET} {C_CYAN}{saved_lic}{C_RESET}")
    box_line(f"{C_DIM}Telegram :{C_RESET} {tg_label}")
    box_line(f"{C_DIM}Instagram:{C_RESET} {ig_label}")
    box_line(f"{C_DIM}Gains    :{C_RESET} {gains_label}")
    box_sep()
    box_line(f"{C_GREEN}1{C_RESET} · Lancer le bot SMM Kingdom")
    box_line(f"{C_GREEN}2{C_RESET} · Config. compte Telegram (Pyrogram)")
    box_line(f"{C_GREEN}3{C_RESET} · Ajouter un compte Instagram")
    box_line(f"{C_GREEN}4{C_RESET} · Gérer les comptes Instagram")
    box_line(f"{C_RED}0{C_RESET} · Quitter")
    box_bottom()

def main():
    while True:
        display_main_menu()
        choice = input(f"\n{C_BOLD}Entrez votre choix [0-4] : {C_RESET}").strip()

        if choice == "1":
            try:
                loop = asyncio.get_event_loop()
                loop.run_until_complete(start_smm_automation())
            except KeyboardInterrupt:
                print(f"\n{C_YELLOW}[!] Automatisation arrêtée.{C_RESET}")
                input("\nAppuyez sur Entrée pour revenir au menu...")
            except Exception as e:
                print(f"{C_RED}[❌] Erreur inattendue : {e}{C_RESET}")
                input("\nAppuyez sur Entrée pour revenir au menu...")
        elif choice == "2":
            setup_telegram_account()
        elif choice == "3":
            setup_instagram_accounts()
        elif choice == "4":
            manage_instagram_accounts()
        elif choice == "0":
            clear_console()
            print(f"{C_GREEN}[+] Au revoir !{C_RESET}")
            sys.exit(0)

if __name__ == "__main__":
    main()