#!/usr/bin/env python3
"""Web UI to place equity orders through a pluggable broker adapter (see brokers/) (regular or Super Order with TP/SL).

Env (via .env, all optional; the secrets are generated on first start): UI_SECRET_KEY, POSTBACK_SECRET
Optional: APP_NAME (title shown in the UI), BROKER (first-run default, else dhan), UI_PORT (8081), UI_HOST (127.0.0.1)
Run behind a TLS reverse proxy only; session cookies are Secure.
"""
import csv
import datetime
import hashlib
import hmac
import re
import secrets
import json
import math
import os
import sys
import threading
import time
import urllib.parse
import uuid
import contextlib
import zoneinfo

import requests
from dotenv import load_dotenv
from flask import Flask, g, has_request_context, jsonify, make_response, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

import db
from brokers import OPEN_STATUSES, REGISTRY, BrokerError, available, get_broker, load_saved_config
from brokers.dhan_feed import DhanFeed

HERE = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(HERE, ".env"))
LIMITS_FILE = os.path.join(HERE, "limits.json")
ACTIVE_FILE = os.path.join(HERE, "active_broker.json")  # broker chosen in the UI
CREDS_DIR = os.path.join(HERE, "creds")  # per-broker credential files, 0600 inside a 0700 dir
HOOKS_FILE = os.path.join(HERE, "webhooks.json")
IST = zoneinfo.ZoneInfo("Asia/Kolkata")
DEFAULT_LIMITS = {"max_capital": 100.0, "trading_enabled": False}

app = Flask(__name__, static_folder=None)
app.config.update(
    SECRET_KEY=os.environ.get("UI_SECRET_KEY") or "unset",  # replaced by _init_secrets() below
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=8 * 3600,
    MAX_CONTENT_LENGTH=65536,
)

_lock = threading.Lock()  # guards limits file, audit log, order placement, login counters


# ---------- helpers ----------
def load_limits():
    try:
        with open(LIMITS_FILE) as f:
            return {**DEFAULT_LIMITS, **json.load(f)}
    except (OSError, ValueError):
        return dict(DEFAULT_LIMITS)


def audit(event, **kw):
    db.add_audit(event, **kw)


def cpath(fname, name=None):
    """Credential file for a broker: the one named, else the one a request targets, else the active one."""
    name = name or (g.get("bname") if has_request_context() else None) or broker.name
    d = os.path.join(CREDS_DIR, name)
    os.makedirs(d, mode=0o700, exist_ok=True)
    return os.path.join(d, fname)


def get_token(name):
    m = auth_mode(name)
    if m["oauth"]:
        t = read_json(cpath("oauth_token.json", name))
        return t.get("token", "") if t.get("expiry", 0) > time.time() else ""
    if not m["token"]:
        return ""
    return read_json(cpath("token.json", name)).get("token") or get_instance(name).env_token()


_pending = {}  # (broker, pending id) -> created ts; the callback only accepts a login we started


_instances = {}  # name -> Broker; all brokers can be live at once, `broker` is the one used for trading


def token_expired(name):
    """True when an OAuth token is saved but past its expiry time (so get_token gives nothing): renew, not add."""
    if not auth_mode(name)["oauth"]:
        return False
    t = read_json(cpath("oauth_token.json", name))
    return bool(t.get("token")) and t.get("expiry", 0) <= time.time()


def make_broker(name):
    tp = lambda: get_token(name)
    tp.expired = lambda: token_expired(name)  # lets the broker say "expired" rather than "missing"
    return get_broker(name, config=load_saved_config(HERE, name), token_provider=tp)


def get_instance(name):
    if name not in _instances:
        _instances[name] = make_broker(name)
    return _instances[name]


def tgt():
    """The broker a credential request is about (?broker= / body "broker"), default the active one."""
    return get_instance(g.get("bname") or broker.name)


_scrips = []
_nse = {}  # trading symbol -> scrip, NSE equity only (alerts are matched on NSE); the active broker's
_nse_by_broker = {}  # name -> the same map for a webhook bound to another broker (loaded from that broker's saved list)


def nse_map():
    """Symbol map of the broker in the current context (see use_broker)."""
    cur = getattr(_ctx, "b", None)
    if cur is None or cur.name == _active.name:
        return _nse
    m = _nse_by_broker.get(cur.name)
    if m is None:
        m = {r["symbol"]: r for r in cur.load_instruments(HERE) if r["exchange"] == "NSE_EQ"}
        if m:  # an empty list (not downloaded yet) is looked up again next time
            _nse_by_broker[cur.name] = m
    return m




def load_scrips(refresh=False):
    """Equity instruments from the broker's instrument master (downloaded only when refresh=True)."""
    global _scrips
    rows = broker.load_instruments(HERE, refresh=refresh)
    _nse_by_broker.clear()
    _scrips = rows
    _nse.clear()
    _nse.update({r['symbol']: r for r in rows if r['exchange'] == 'NSE_EQ'})


MAX_QUOTE_AGE = 120  # seconds; older quotes (e.g. delayed BSE data) are not trusted for sizing


def bad(msg, code=400):
    return jsonify(error=msg), code


@app.errorhandler(requests.RequestException)
def broker_unreachable(e):
    """A broker call that could not reach the broker (down, refused, timed out): a clear 502 the page can show."""
    app.logger.warning("broker unreachable on %s: %s", request.path, type(e).__name__)
    if request.path.startswith("/api/"):
        return jsonify(error="Broker connection not available", unreachable=True), 502
    return "Internal Server Error", 500


@app.before_request
def guard():
    if request.path.startswith("/api/") and request.path not in ("/api/login", "/api/login/status", "/api/account/status", "/api/account/create"):
        if not session.get("auth"):
            return bad("not logged in", 401)
    p = request.path
    if p.startswith(("/api/auth", "/api/broker-config", "/api/instruments", "/auth/callback/")) or p == "/dhan/callback":
        n = p.rsplit("/", 1)[1] if p.startswith("/auth/callback/") else "dhan" if p == "/dhan/callback" else (
            request.args.get("broker") or (request.get_json(silent=True) or {}).get("broker") or broker.name)
        if n not in REGISTRY:
            return bad("unknown broker")
        g.bname = n
    if request.method == "POST" and not request.is_json and not request.path.startswith("/alert/"):
        return bad("JSON body required", 415)  # also blocks cross-site form posts


@app.after_request
def headers(resp):
    resp.headers.setdefault("Cache-Control", "no-store")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
    return resp


# ---------- auth ----------
ACCOUNT_FILE = os.path.join(HERE, "account.json")  # the UI password hash; null/absent = no account yet


def password_hash():
    """The login password hash, or None when there is no account (deleted, or never set up)."""
    return read_json(ACCOUNT_FILE).get("hash") or None


@app.get("/api/account/status")
def account_status():
    return jsonify(exists=bool(password_hash()))


@app.post("/api/account/create")
def create_account():
    """First-run / after-delete setup: choose the password. Only possible while there is no account."""
    pw = str((request.get_json(silent=True) or {}).get("password", ""))
    if len(pw) < 8:
        return bad("password must be at least 8 characters")
    with _lock:
        if password_hash():
            return bad("an account already exists", 409)
        write_private(ACCOUNT_FILE, {"hash": generate_password_hash(pw, method="pbkdf2:sha256:600000")})
        _new_secrets()  # secrets exist only once there is an account
    session.clear()
    session["auth"] = True
    session.permanent = True
    audit("account_created", ip=request.remote_addr)
    return jsonify(ok=True)


def locked(until):
    secs = max(1, int(until - time.time() + 0.999))
    r = jsonify(error=f"too many attempts, try again in {secs // 60}:{secs % 60:02d}", retry_after=secs)
    r.status_code = 429
    return r


@app.get("/api/login/status")
def login_status():
    """Is login locked out for this visitor right now (and for how long)? `unlocked` is true after a lockout
    has ended and until the next successful login, so the page can keep saying so."""
    now = time.time()
    untils = [db.lock_get(k)[1] for k in ("ip:" + str(request.remote_addr), "*")]
    until = max(untils)
    return jsonify(locked=until > now, retry_after=max(0, int(until - now + 0.999)) if until > now else 0,
                   unlocked=until <= now and until > 0)


LOCK_RULES = (("ip", 5), ("*", 20))  # (scope, failures allowed): per address, and all addresses together
LOCK_SECS, LOCK_WINDOW = 300, 900  # lock length; failures older than this no longer count


@app.post("/api/login")
def login():
    keys = {"ip": "ip:" + str(request.remote_addr), "*": "*"}
    with _lock:
        now = time.time()
        for k in keys.values():
            until = db.lock_get(k)[1]
            if until > now:
                return locked(until)
    pw = str((request.get_json(silent=True) or {}).get("password", ""))
    ph = password_hash()
    if ph and check_password_hash(ph, pw):
        with _lock:
            db.lock_clear(*keys.values())
        session.clear()
        session["auth"] = True
        session.permanent = True
        return jsonify(ok=True)
    until_max = 0
    with _lock:
        now = time.time()
        for scope, limit in LOCK_RULES:  # persisted, so restarting the server doesn't unlock anyone
            count, _, last = db.lock_get(keys[scope])
            count = 1 if now - last > LOCK_WINDOW else count + 1
            until = now + LOCK_SECS if count >= limit else 0
            db.lock_set(keys[scope], count, until, now)
            until_max = max(until_max, until)
    audit("login_failed", ip=request.remote_addr)
    time.sleep(1)
    if until_max:
        return locked(until_max)
    return bad("wrong password", 401)


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


def _rewrite_env(drop=(), set_=None):
    """Edit .env in place: remove the `drop` keys, replace/append the `set_` ones (keeps the file's mode)."""
    set_ = dict(set_ or {})
    path = os.path.join(HERE, ".env")
    try:
        with open(path) as f:
            lines = f.readlines()
    except OSError:
        lines = []
    out = []
    for ln in lines:
        k = ln.split("=", 1)[0].strip()
        if k in drop:
            continue
        if k in set_ and "=" in ln:
            ln = f"{k}={set_.pop(k)}\n"
        out.append(ln)
    if out and not out[-1].endswith("\n"):
        out[-1] += "\n"
    out += [f"{k}={v}\n" for k, v in set_.items()]
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        mode = 0o600
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.writelines(out)
    os.replace(path + ".tmp", path)


def _new_secrets():
    """Generate the session key and postback secret (written to .env) when an account is created."""
    new = {"UI_SECRET_KEY": secrets.token_hex(24), "POSTBACK_SECRET": secrets.token_urlsafe(24)}
    _rewrite_env(drop=("UI_PASSWORD_HASH", "ALERT_SECRET"), set_=new)
    os.environ.update(new)
    app.secret_key = new["UI_SECRET_KEY"]


def _clear_secrets():
    """Account deleted: remove the secrets from .env (none exist until a new account is created). Sessions use a
    throwaway in-memory key meanwhile, so every old login cookie is invalid."""
    _rewrite_env(drop=("UI_SECRET_KEY", "POSTBACK_SECRET", "UI_PASSWORD_HASH", "ALERT_SECRET"))
    for k in ("UI_SECRET_KEY", "POSTBACK_SECRET", "UI_PASSWORD_HASH", "ALERT_SECRET"):
        os.environ.pop(k, None)
    app.secret_key = secrets.token_hex(24)


def _init_secrets():
    """Start-up: with an account, make sure its secrets exist; without one, create nothing."""
    if password_hash():
        if not (os.environ.get("UI_SECRET_KEY") and os.environ.get("POSTBACK_SECRET")):
            _new_secrets()
        app.secret_key = os.environ["UI_SECRET_KEY"]
    else:  # no account: nothing should be left over from a previous one
        _clear_secrets()


EXPORT_FILES = ("limits.json", "webhooks.json", "added_brokers.json", "active_broker.json")
CRED_FILE = re.compile(r"^[a-z0-9_]+\.json$")
MAX_IMPORT = 64 * 1024 * 1024


def _confirm_password(d):
    """True if the request body's password is the password of one of the account's users."""
    if check_password_hash(password_hash() or "", str(d.get("password", ""))):
        return True
    time.sleep(1)
    return False


@app.post("/api/account/password")
def change_password():
    d = request.get_json(silent=True) or {}
    new = str(d.get("new", ""))
    if not check_password_hash(password_hash() or "", str(d.get("current", ""))):
        time.sleep(1)
        return bad("current password is wrong", 401)
    if len(new) < 8:
        return bad("new password must be at least 8 characters")
    with _lock:
        write_private(ACCOUNT_FILE, {"hash": generate_password_hash(new, method="pbkdf2:sha256:600000")})
    audit("password_changed", ip=request.remote_addr)
    return jsonify(ok=True)


@app.post("/api/account/export")
def export_account():
    """Everything the app stored for this account as one JSON file. It contains broker logins and webhook
    URLs (secrets), so it needs the password. The password itself and the .env secrets are not included."""
    if not _confirm_password(request.get_json(silent=True) or {}):
        return bad("wrong password", 401)
    with _lock:
        files = {n: read_json(os.path.join(HERE, n)) for n in EXPORT_FILES if os.path.exists(os.path.join(HERE, n))}
        creds = {}
        for b in REGISTRY:
            dd = os.path.join(CREDS_DIR, b)
            if os.path.isdir(dd):
                creds[b] = {f: read_json(os.path.join(dd, f)) for f in sorted(os.listdir(dd)) if CRED_FILE.match(f)}
        bundle = {"format": "flash-export", "version": 1, "exported": time.time(), "files": files, "creds": creds,
                  "db": db.export_all()}
    audit("account_exported", ip=request.remote_addr)
    resp = jsonify(bundle)
    resp.headers["Content-Disposition"] = "attachment; filename=flash-export-%s.json" % time.strftime("%Y%m%d-%H%M")
    return resp


def _check_bundle(b):
    """Validate an export file completely before anything is touched. Raises ValueError."""
    if not isinstance(b, dict) or b.get("format") != "flash-export" or b.get("version") != 1:
        raise ValueError("not a Flash export file")
    files, creds = b.get("files"), b.get("creds")
    if not isinstance(files, dict) or not isinstance(creds, dict):
        raise ValueError("export file is malformed")
    for n, v in files.items():
        if n not in EXPORT_FILES or not isinstance(v, dict):
            raise ValueError(f"unexpected file {str(n)[:40]}")
    for h in files.get("webhooks.json", {}).get("hooks", []):
        if not (isinstance(h, dict) and all(isinstance(h.get(k), str) and h[k] for k in ("id", "name", "secret"))
                and isinstance(h.get("rules"), dict)):
            raise ValueError("a webhook in the file is malformed")
    for br, fl in creds.items():
        if br not in REGISTRY or not isinstance(fl, dict):
            raise ValueError(f"unknown broker {str(br)[:40]}")
        for n, v in fl.items():
            if not CRED_FILE.match(n) or not isinstance(v, dict):
                raise ValueError(f"unexpected credential file {str(n)[:40]}")
    db.check_export(b.get("db"))


@app.post("/api/account/import")
def import_account():
    """Replace ALL current data with the contents of an export file (the password and .env secrets stay)."""
    global _active
    request.max_content_length = MAX_IMPORT  # exports can be big (they include the order history)
    d = request.get_json(silent=True) or {}
    if not _confirm_password(d):
        return bad("wrong password", 401)
    b = d.get("bundle")
    try:
        _check_bundle(b)
    except ValueError as e:
        return bad(str(e))
    import shutil
    with _auto_lock, _lock:
        for n in EXPORT_FILES:
            try:
                os.remove(os.path.join(HERE, n))
            except OSError:
                pass
        shutil.rmtree(CREDS_DIR, ignore_errors=True)
        for n, v in b["files"].items():
            write_private(os.path.join(HERE, n), v)
        for br, fl in b["creds"].items():
            os.makedirs(os.path.join(CREDS_DIR, br), mode=0o700, exist_ok=True)
            for n, v in fl.items():
                write_private(os.path.join(CREDS_DIR, br, n), v)
        db.import_all(b["db"])
        _instances.clear()
        _pending.clear()
        _perf_cache["data"] = None
        _active = _initial_broker()
    try:
        load_scrips()
    except Exception:  # noqa: BLE001 - the saved instrument list may belong to another broker
        pass
    audit("account_imported", ip=request.remote_addr)
    return jsonify(ok=True)


@app.post("/api/account/delete")
def delete_account():
    """Wipe everything the app stored (brokers + logins, webhooks, limits, logs, order history) and log out.
    The password is erased too: the next visitor creates a new account (and password)."""
    global _active
    import shutil
    d = request.get_json(silent=True) or {}
    pw = str(d.get("password", ""))
    if d.get("confirm") != "I want to DELETE MY ACCOUNT":
        return bad("confirmation text missing")
    if not check_password_hash(password_hash() or "", pw):
        time.sleep(1)
        return bad("wrong password", 401)
    with _auto_lock, _lock:
        for f in (LIMITS_FILE, ACTIVE_FILE, ADDED_FILE, HOOKS_FILE):
            try:
                os.remove(f)
            except OSError:
                pass
        shutil.rmtree(CREDS_DIR, ignore_errors=True)
        db.reset()
        _instances.clear()
        _pending.clear()
        _perf_cache["data"] = None
        _active = _initial_broker()
        write_private(ACCOUNT_FILE, {"hash": None})  # no account until a new one is created
        _clear_secrets()
        for cls in REGISTRY.values():
            try:
                os.remove(os.path.join(HERE, cls.instrument_file))  # may be stale; a new account downloads its own
            except OSError:
                pass
        _scrips.clear()
        _nse.clear()
        _nse_by_broker.clear()
        _opt_cache.clear()
        for log in ("ui.log", "postback.log"):  # the processes' stdout logs can hold order lines
            try:
                os.truncate(os.path.join(HERE, log), 0)
            except OSError:
                pass
    session.clear()
    return jsonify(ok=True)


# ---------- read-only ----------
@app.get("/api/instruments")
def instruments_info():
    """The instrument list of one broker (?broker=, default the active one); each broker keeps its own saved copy."""
    b = tgt()
    path = os.path.join(HERE, b.instrument_file)
    try:
        updated, size = os.path.getmtime(path), os.path.getsize(path)
    except OSError:
        updated, size = None, 0
    try:
        count = len(_scrips) if b.name == broker.name else (len(b.load_instruments(HERE)) if updated else 0)
    except Exception:  # noqa: BLE001 - an unreadable saved copy counts as none
        count = 0
    return jsonify(count=count, updated=updated, file=b.instrument_file, size=size, can_download=b.name in added_brokers())


@app.post("/api/instruments/refresh")
def instruments_refresh():
    """Download one broker's instrument master now. Only ever runs because the user clicked the button."""
    b = tgt()
    if b.name not in added_brokers():
        return bad("verify this broker's login first", 409)
    with _lock:
        try:
            if b.name == broker.name:
                load_scrips(refresh=True)  # the active broker's list is also the one in memory
            else:
                b.load_instruments(HERE, refresh=True)  # saved for when it becomes active
        except (requests.RequestException, OSError, KeyError, ValueError, BrokerError) as e:
            return bad(f"download failed: {e}", 502)
    audit("instruments_refreshed", broker=b.name, count=len(_scrips), ip=request.remote_addr)
    return instruments_info()


@app.get("/api/search")
def search():
    q = request.args.get("q", "").strip().upper()
    if len(q) < 2:
        return jsonify([])
    starts = [s for s in _scrips if s["symbol"].startswith(q)]
    contains = [s for s in _scrips if s not in starts and (q in s["symbol"] or q in s["name"].upper())]
    return jsonify((starts + contains)[:20])


@app.get("/api/quote")
def quote():
    sid, exch = request.args.get("security_id", ""), request.args.get("exchange", "")
    scrip = next((x for x in _scrips if x["security_id"] == sid and x["exchange"] == exch), None)
    if not scrip:
        return bad("unknown symbol")
    q = get_ltp(exch, sid)
    if not q:
        return bad("quote unavailable", 502)
    return jsonify(**q, stale=q["age"] > MAX_QUOTE_AGE, source="Dhan live feed")


def write_private(path, obj):  # caller holds _lock
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f)
    os.replace(path + ".tmp", path)


def read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _initial_broker():
    saved = read_json(ACTIVE_FILE).get("name")
    name = saved if saved in REGISTRY else (os.environ.get("BROKER") or "dhan").lower()
    return get_instance(name)


_active = _initial_broker()  # the broker chosen in the UI (Brokers page)
_ctx = threading.local()


class _BrokerProxy:
    """`broker` is "the broker for the current context": the one a webhook is bound to while its alert, exit or TP/SL
    check runs (see use_broker), otherwise the active broker. Every `broker.xxx(...)` in this file goes through it."""

    def __getattr__(self, name):
        return getattr(getattr(_ctx, "b", None) or _active, name)


broker = _BrokerProxy()


@contextlib.contextmanager
def use_broker(b):
    """Run the block against broker `b` (None = the active one). Per thread, so requests are not affected."""
    prev = getattr(_ctx, "b", None)
    _ctx.b = b
    try:
        yield
    finally:
        _ctx.b = prev


_init_secrets()  # needs read_json/write_private, defined above


def clean_name(v):
    v = " ".join(str(v or "").split())
    if len(v) > 60 or not v.isprintable():
        raise ValueError("app name too long or has invalid characters")
    return v


def _is_key(v, lo, hi):
    return lo <= len(v) <= hi and v.replace("-", "").replace("_", "").replace(".", "").isalnum()


@app.get("/api/broker-config")
def get_broker_config():
    fields = [{"name": f["name"], "label": f["label"], "value": tgt().config.get(f["name"], "")} for f in tgt().config_fields]
    return jsonify(fields=fields, configured=type(tgt()).is_configured(tgt().config))


@app.post("/api/broker-config")
def set_broker_config():
    global _active
    d = request.get_json(silent=True) or {}
    new = {}
    for f in tgt().config_fields:
        v = str(d.get(f["name"], "")).strip()
        if f.get("kind") == "url":
            if not (v.startswith(("http://", "https://")) and len(v) <= 200 and v.isprintable() and " " not in v):
                return bad(f"invalid {f['label']}: it must start with http:// or https://")
        elif not _is_key(v, 1, 128):
            return bad(f"invalid {f['label']}")
        new[f["name"]] = v
    name = tgt().name
    with _lock:
        write_private(cpath("config.json"), new)
        _instances.pop(name, None)  # picks up the new settings
        if name == broker.name:
            _active = get_instance(name)
    audit("broker_config_updated", broker=name, ip=request.remote_addr)
    return jsonify(ok=True)


@app.get("/api/auth")
def auth_info():
    """Describes the active broker so the UI can label and show the right credential sections."""
    return jsonify(broker=tgt().name, display_name=tgt().display_name or tgt().name, kinds=list(tgt().auth_kinds),
                   token_label=tgt().token_label, oauth_label=tgt().oauth_label, oauth_help=tgt().oauth_help,
                   login_first=tgt().verify_requires_login,
                   redirect_url=f"{public_base()}/auth/callback/{tgt().name}" if "oauth" in tgt().auth_kinds else "",
                   postback_url=postback_url(tgt()) if tgt().supports_postback else "")


def postback_url(b):
    return f"{public_base()}/postback/{b.name}/{os.environ.get('POSTBACK_SECRET', '')}"


ADDED_FILE = os.path.join(HERE, "added_brokers.json")  # brokers listed in the UI (credentials stay in creds/)


def added_brokers():
    return [n for n in read_json(ADDED_FILE).get("names", []) if n in REGISTRY]


def _add_broker(name):  # caller holds _lock
    names = added_brokers()
    if name not in names:
        write_private(ADDED_FILE, {"names": names + [name]})


@app.get("/api/brokers")
def list_brokers():
    info = {b["name"]: b for b in available(HERE)}
    def mk(n):
        g.bname = n  # _fingerprint() reads this broker's saved credentials
        v = read_json(cpath("verified.json", n))
        ok = any(v.get(src) and v.get(src) == _fingerprint(src) for src in ("token", "oauth"))
        g.bname = None
        return {**info[n], "active": n == broker.name, "verified": ok}
    return jsonify(active=broker.name, added=[mk(n) for n in added_brokers()],
                   addable=[info[n] for n in REGISTRY if n not in added_brokers()])


def _register_broker(name):  # caller holds _lock
    """List a broker in the UI. The first one listed becomes the active broker."""
    global _active
    first = not added_brokers()
    _add_broker(name)
    if first:
        if name != broker.name:
            _active = get_instance(name)
        write_private(ACTIVE_FILE, {"name": name})


@app.post("/api/brokers/remove")
def remove_broker():
    """Delete a broker from the list together with its saved logins and settings."""
    import shutil
    name = str((request.get_json(silent=True) or {}).get("name", "")).lower()
    if name not in REGISTRY:
        return bad("unknown broker")
    global _active
    with _lock:
        if name == broker.name and (load_limits()["trading_enabled"] or any(h["rules"].get("enabled") for h in load_hooks())):
            return bad("turn off Trading (Limits) and disable all webhooks before deleting the active broker", 409)
        rest = [n for n in added_brokers() if n != name]
        write_private(ADDED_FILE, {"names": rest})
        if name == broker.name and rest:  # hand over to the next listed broker
            _instances.pop(name, None)
            _active = get_instance(rest[0])
            write_private(ACTIVE_FILE, {"name": rest[0]})
        shutil.rmtree(os.path.join(CREDS_DIR, name), ignore_errors=True)
        _instances.pop(name, None)
    audit("broker_deleted", name=name, ip=request.remote_addr)
    return jsonify(ok=True)


@app.post("/api/brokers")
def select_broker():
    global _active
    name = str((request.get_json(silent=True) or {}).get("name", "")).lower()
    if name not in REGISTRY:
        return bad("unknown broker")
    if name == broker.name:
        return jsonify(active=name)
    with _lock:
        # never switch accounts underneath live trading: orders, positions and TP/SL tracking belong to one broker
        if load_limits()["trading_enabled"] or any(h["rules"].get("enabled") for h in load_hooks()):
            return bad("turn off Trading (Limits) and disable all webhooks before switching broker", 409)
        _active = get_instance(name)
        _add_broker(name)
        write_private(ACTIVE_FILE, {"name": name})
    audit("broker_selected", name=name, ip=request.remote_addr)
    try:
        load_scrips()
    except Exception as e:  # noqa: BLE001 - report instead of leaving the UI half-switched
        return bad(f"switched to {name}, but loading its instruments failed: {e}", 502)
    return jsonify(active=name)


@app.get("/api/auth/token")
def get_saved_token():
    t = read_json(cpath("token.json"))
    return jsonify(app_name=t.get("app_name", ""), has_token=bool(get_token(tgt().name)), updated=t.get("ts"))


@app.post("/api/auth/token")
def set_saved_token():
    if "token" not in tgt().auth_kinds:
        return bad("this broker has no access-token login", 400)
    d = request.get_json(silent=True) or {}
    tok = str(d.get("token", "")).strip()
    try:
        name = clean_name(d.get("app_name"))
    except ValueError as e:
        return bad(str(e))
    old = read_json(cpath("token.json"))
    if not tok:  # name-only update keeps the stored token
        if not old.get("token"):
            return bad("token required")
        with _lock:
            write_private(cpath("token.json"), {**old, "app_name": name})
        return jsonify(ok=True)
    if not _is_key(tok, 20, 4096):
        return bad("invalid token format")
    code, body = tgt().funds(token=tok)  # verify with the broker before saving
    if code != 200:
        audit("token_rejected", broker=tgt().name, ip=request.remote_addr)
        if body.get("token_invalid"):
            return bad(f"{tgt().display_name} rejected this token: {body.get('detail') or 'no reason given'}", 400)
        return bad(f"could not verify token (HTTP {code}): {str(body)[:200]}", 400)
    with _lock:
        write_private(cpath("token.json"), {"token": tok, "app_name": name, "ts": time.time()})
    audit("token_updated", broker=tgt().name, ip=request.remote_addr)
    return jsonify(ok=True)


def auth_mode(name=None):
    m = read_json(cpath("auth_mode.json", name))
    return {"oauth": bool(m.get("oauth", False)), "token": bool(m.get("token", False))}


@app.get("/api/auth/mode")
def get_auth_mode():
    return jsonify(auth_mode())


@app.post("/api/auth/mode")
def set_auth_mode():
    d = request.get_json(silent=True) or {}
    src, on = d.get("source"), d.get("enabled")
    if src not in ("oauth", "token") or not isinstance(on, bool):
        return bad("source (oauth|token) and enabled (bool) required")
    names = {"oauth": tgt().oauth_label, "token": tgt().token_label}
    other = "token" if src == "oauth" else "oauth"
    if on and not auth_mode()[src]:  # switching on re-checks the saved credentials right now (outside _lock)
        ok, err, _ = verify_source(src)
        if not ok:
            return bad(f"{names[src]} is not verified: {err}", 403)
    with _lock:
        m = auth_mode()
        if on and m[other]:
            return bad(f"{names[other]} is ON. Switch it off first, then switch on {names[src]}.", 409)
        m[src] = on
        write_private(cpath("auth_mode.json"), m)
    audit("auth_mode", broker=tgt().name, **m)
    return jsonify(m)


def public_base():
    return "https://" + request.host


@app.get("/api/auth/app")
def get_app_creds():
    b = read_json(cpath("app.json"))
    return jsonify(app_name=b.get("app_name", ""), api_key=b.get("api_key", ""), has_secret=bool(b.get("api_secret")))


@app.post("/api/auth/app")
def set_app_creds():
    d = request.get_json(silent=True) or {}
    try:
        name = clean_name(d.get("app_name"))
    except ValueError as e:
        return bad(str(e))
    key = str(d.get("api_key", "")).strip()
    secret = str(d.get("api_secret", "")).strip()
    if not _is_key(key, 8, 256):
        return bad("invalid API key")
    old = read_json(cpath("app.json"))
    if secret and not _is_key(secret, 8, 256):
        return bad("invalid API secret")
    if not (secret or old.get("api_secret")):
        return bad("API secret required")
    with _lock:
        write_private(cpath("app.json"), {"app_name": name, "api_key": key, "api_secret": secret or old.get("api_secret")})
    audit("app_creds_updated", broker=tgt().name, ip=request.remote_addr)
    return jsonify(ok=True)


_ip_cache = (0, "")


@app.get("/api/server-ip")
def server_ip():
    global _ip_cache
    if time.time() - _ip_cache[0] > 600 or request.args.get("fresh"):
        try:
            ip = requests.get("https://api.ipify.org", timeout=5).text.strip()
            if not ip.replace(".", "").isdigit():
                raise ValueError
            _ip_cache = (time.time(), ip)
        except (requests.RequestException, ValueError):
            if not _ip_cache[1]:
                return bad("could not determine public IP", 502)
    return jsonify(ip=_ip_cache[1])


@app.post("/api/auth/login")
def oauth_login():
    if not auth_mode()["oauth"] and not tgt().verify_requires_login:  # such brokers log in first, then verify
        return bad("Switch on the API key login first")
    b = read_json(cpath("app.json"))
    if not (b.get("api_key") and b.get("api_secret")):
        return bad("save the API key and secret first")
    try:
        url, pid = tgt().oauth_start(b["api_key"], b["api_secret"])
    except BrokerError as e:
        return bad(f"{tgt().display_name} refused to start login: {e}", e.status if e.status >= 500 else 502)
    except requests.RequestException as e:
        return bad(f"could not reach {tgt().display_name}: {e}", 502)
    with _lock:
        now = time.time()
        for k in [k for k, t in _pending.items() if now - t > 600]:
            del _pending[k]
        _pending[(tgt().name, pid)] = now
    return jsonify(url=url)


def _fingerprint(src):
    """Changes whenever the saved credentials (or the login token) change."""
    if src == "token":
        parts = [read_json(cpath("token.json")).get("token") or tgt().env_token()]
    else:
        b, t = read_json(cpath("app.json")), read_json(cpath("oauth_token.json"))
        parts = [b.get("api_key", ""), b.get("api_secret", ""), t.get("token", "")]
    return hashlib.sha256("\0".join(map(str, parts)).encode()).hexdigest() if any(parts) else ""


def _mark_verified(src):
    with _lock:
        v = read_json(cpath("verified.json"))
        v[src] = _fingerprint(src)
        write_private(cpath("verified.json"), v)
        _register_broker(g.get("bname") or broker.name)  # a broker is listed only once its credentials verify


@app.get("/api/auth/verified")
def get_verified():
    v = read_json(cpath("verified.json"))
    return jsonify({s: bool(v.get(s)) and v.get(s) == _fingerprint(s) for s in ("token", "oauth")})


def verify_source(src):
    """Check the SAVED credentials against the broker, independent of which source is switched on.
    Returns (ok, error, http_status). A failed check also clears any earlier 'verified' mark."""
    ok, err, st = _verify_source(src)
    if not ok and src in ("token", "oauth"):
        with _lock:
            v = read_json(cpath("verified.json"))
            if v.pop(src, None) is not None:
                write_private(cpath("verified.json"), v)
    return ok, err, st


def _verify_source(src):
    if src == "token":
        t = read_json(cpath("token.json")).get("token") or tgt().env_token()
        if not t:
            return (False, "no token saved", 400)
        code, body = tgt().funds(token=t)
        if code != 200:
            return (False, f"{tgt().display_name} rejected the token: {body.get('detail') or str(body)[:200]}", 400)
        _mark_verified("token")
        return (True, "", 200)
    if src == "oauth":
        b = read_json(cpath("app.json"))
        if not (b.get("api_key") and b.get("api_secret")):
            return (False, "save the API key and secret first", 400)
        try:
            tgt().oauth_start(b["api_key"], b["api_secret"])  # a successful start proves the key/secret
        except BrokerError as e:
            return (False, str(e), e.status)
        except requests.RequestException:
            return (False, f"could not reach {tgt().display_name}", 502)
        t = read_json(cpath("oauth_token.json"))
        if tgt().verify_requires_login and not (t.get("token") and t.get("expiry", 0) > time.time()):
            return (False, f"log in to {tgt().display_name} first: the API key can only be checked by a login", 400)
        if t.get("token") and t.get("expiry", 0) > time.time():
            code, body = tgt().funds(token=t["token"])
            if code != 200:
                return (False, "API key is valid, but the stored login token was rejected - log in again", 400)
        _mark_verified("oauth")
        return (True, "", 200)
    return (False, "source (oauth|token) required", 400)


@app.post("/api/auth/verify")
def verify():
    ok, err, st = verify_source((request.get_json(silent=True) or {}).get("source"))
    return jsonify(ok=True) if ok else bad(err, st)


@app.get("/api/auth/status")
def oauth_status():
    t = read_json(cpath("oauth_token.json"))
    exp = t.get("expiry", 0)
    return jsonify(has_token=bool(t.get("token")), valid=exp > time.time(), expiry=exp or None, issued=t.get("ts"))


@app.get("/dhan/callback", defaults={"name": "dhan"})  # URL registered before the adapter layer
@app.get("/auth/callback/<name>")
def oauth_callback(name):
    # The broker redirects the browser here after login. Cross-site, so the session cookie is not sent;
    # instead only accept a callback while a login we started is pending. The app secret stays server-side.
    txt = {"Content-Type": "text/plain"}
    b = read_json(cpath("app.json"))
    with _lock:
        fresh = any(time.time() - t < 600 for (n, _), t in _pending.items() if n == name)
        for k in [k for k in _pending if k[0] == name]:
            del _pending[k]
    if not (name == tgt().name and fresh and (auth_mode()["oauth"] or tgt().verify_requires_login) and b.get("api_key")):
        return "No login is pending. Start it from the dashboard.", 400, txt
    try:
        tok, exp = tgt().oauth_finish(b["api_key"], b["api_secret"], request.args.to_dict())
    except (BrokerError, requests.RequestException):
        audit("oauth_login_failed", broker=name, ip=request.remote_addr)
        return "The broker did not return a token. Try again from the dashboard.", 502, txt
    with _lock:
        write_private(cpath("oauth_token.json"), {"token": tok, "expiry": exp, "ts": time.time()})
    audit("oauth_login_ok", broker=name, ip=request.remote_addr)
    verify_source("oauth")  # a fresh login that works counts as verified (and lists the broker)
    return "Login complete. You can close this tab and return to the dashboard.", 200, txt


@app.get("/api/funds")
def funds():
    code, body = broker.funds()
    return jsonify(body), code


def _paper_today():
    today = datetime.datetime.now(IST).strftime("%Y-%m-%d")
    return [t for t in paper_trades() if t["day"] == today]


def _paper_position(t):
    """A paper trade in the broker's position shape. Open: unrealised P&L at the current quote; closed: realised."""
    long_ = t["side"] == "BUY"
    px = t.get("exit")
    if t["status"] == "open":
        q = paper_quote(t)
        px = q["price"] if q else None
    pl = round((1 if long_ else -1) * (px - t["entry"]) * t["qty"], 2) if px else 0.0
    closed = t["status"] == "closed"
    return {"symbol": t["symbol"], "product": "INTRADAY", "mode": "paper", "id": t["id"], "alert": t.get("name", ""),
            "net_qty": 0 if closed else t["qty"] * (1 if long_ else -1),
            "buy_qty": t["qty"] if long_ or closed else 0, "sell_qty": t["qty"] if not long_ or closed else 0,
            "buy_avg": t["entry"] if long_ else (px or 0) if closed else 0,
            "sell_avg": (px or 0) if long_ and closed else 0 if long_ else t["entry"],
            "realized_pnl": pl if closed else 0.0, "unrealized_pnl": 0.0 if closed else pl, "last_price": px}


def _paper_orders(t):
    iso = lambda ts: datetime.datetime.fromtimestamp(ts, IST).strftime("%Y-%m-%dT%H:%M:%S")
    o = lambda oid, ts, side, why: {"order_id": oid, "time": iso(ts), "symbol": t["symbol"], "side": side, "order_type": "MARKET",
                                    "qty": t["qty"], "price": 0, "status": "FILLED", "message": why, "mode": "paper"}
    out = [o(f"paper-{t['id']}-in", t["ts"], t["side"], f"price {t['entry']}")]
    if t["status"] == "closed":
        out.append(o(f"paper-{t['id']}-out", t["exit_ts"], "SELL" if t["side"] == "BUY" else "BUY", f"{t['reason']} @ {t['exit']}"))
    return out


def _pick_broker(name):
    """Broker instance for a page's broker picker ("" = the active broker); None if it is not in the Brokers list."""
    name = str(name or "").strip().lower()
    if not name or name == _active.name:
        return _active
    return get_instance(name) if name in added_brokers() else None


def _paper_for(b):
    """Today's paper trades that were made on broker `b` (older ones without a broker belong to the active broker)."""
    return [t for t in _paper_today() if t["status"] != "expired" and (t.get("broker") or _active.name) == b.name]


@app.get("/api/positions")
def positions():
    b = _pick_broker(request.args.get("broker"))
    if b is None:
        return bad("unknown broker")
    with use_broker(b):
        code, body = broker.positions()
    if code == 200 and isinstance(body, list):
        today = datetime.datetime.now(IST).strftime("%Y-%m-%d")
        owner = {}  # symbol -> the alert (webhook) that placed it today
        for e in _read_auto_log(today):
            for d in e.get("decisions", []):
                if d.get("action") == "PLACED" and e.get("webhook"):
                    owner[d.get("symbol")] = e["webhook"]
        body = [{**p, "mode": "live", "alert": owner.get(p["symbol"], "")} for p in body] + [_paper_position(t) for t in _paper_for(b)]
    return jsonify(body), code


@app.post("/api/position/exit")
def position_exit():
    """Square off one open position now: a live one with a MARKET order, a paper one at the current quote."""
    d = request.get_json(silent=True) or {}
    if d.get("mode") == "paper":
        with _auto_lock:
            st = paper_load()
            t = next((x for x in st["trades"] if x["id"] == d.get("id") and x["status"] == "open"), None)
            if not t:
                return bad("no such open paper position", 404)
            q = paper_quote(t)
            if not q:
                return bad("no live price (quote fetch failed)", 502)
            _paper_close(t, q["price"], "MANUAL")
            db.set_state(PAPER_SCOPE, st)
            auto_log(event="tpsl_exit", webhook=t["name"], mode="dry", symbol=t["symbol"], reason="MANUAL", price=q["price"],
                     avg=t["entry"], tp=t["tp"], sl=t["sl"], http=200, response={"demo": True, "pnl": t["pnl"]})
        return jsonify(status="closed", price=q["price"], pnl=t["pnl"])
    symbol, product = str(d.get("symbol", "")), str(d.get("product", ""))
    b = _pick_broker(d.get("broker"))
    if b is None:
        return bad("unknown broker")
    with use_broker(b):
        return _exit_live_position(symbol, product)


def _exit_live_position(symbol, product):
    code, pos = broker.positions()
    if code != 200 or not isinstance(pos, list):
        return bad(f"positions unavailable ({code})", 502)
    p = next((x for x in pos if x["symbol"] == symbol and x["product"] == product and x["net_qty"]), None)
    if not p:
        return bad("no such open position", 404)
    cid = uuid.uuid4().hex[:20]
    order = broker.make_order(side="SELL" if p["net_qty"] > 0 else "BUY", exchange=p["exchange"], product=p["product"],
                              order_type="MARKET", security_id=p["security_id"], qty=abs(p["net_qty"]), correlation_id=cid)
    with _lock:  # square-off reduces risk, so it works even with the master Trading switch off
        audit("position_exit_submit", order=order)
        code, body = broker.place_order(order)
        audit("position_exit_result", code=code, body=body, correlationId=cid)
    return jsonify(body), code


@app.get("/api/orders")
def orders():
    b = _pick_broker(request.args.get("broker"))
    if b is None:
        return bad("unknown broker")
    with use_broker(b):
        code, body = broker.orders()
    if code == 200 and isinstance(body, list):
        body = [{**o, "mode": "live"} for o in body] + [x for t in _paper_for(b) for x in _paper_orders(t)]
        body.sort(key=lambda o: o.get("time") or "", reverse=True)
    return jsonify(body), code


STUCK_EXIT_SECS = 90  # an exit still not done this long after it first went out is "stuck"


def _stuck_exits(label, state, pos):
    """Notices for positions whose TP/SL exit went out long ago and which are still open."""
    open_syms = {p["symbol"] for p in pos if p.get("net_qty")}
    out = []
    for sym, o in state.get("opened", {}).items():
        ft = o.get("exit_first_ts")
        if ft and sym in open_syms and time.time() - ft >= STUCK_EXIT_SECS:
            mins = int((time.time() - ft) // 60)
            out.append({"level": "bad", "text": f"{label}: {sym} exit not filled for {mins} min ({o.get('exit_tries', 1)} attempt(s)). The position is still open, check the broker."})
    return out


def _hook_pos(posmap, h):
    """The positions list of the broker webhook `h` trades on (None if unreadable or its broker is gone)."""
    hb = hook_broker(h)
    return posmap.get(hb.name) if hb is not None else None


def _notices(today, posmap):
    """Important messages for the Home page that no card already shows: live webhooks blocked by the Trading switch,
    and TP/SL exits that are stuck. (The daily limits have their own bars on each webhook's card.)
    `posmap` maps broker name -> its positions list (None when unreadable; the stuck-exit check is then skipped)."""
    out = []
    hooks = [h for h in load_hooks() if h["rules"]["enabled"]]
    if any(h["rules"]["mode"] == "live" for h in hooks) and not load_limits()["trading_enabled"]:
        out.append({"level": "warn", "text": "Trading is switched off in Settings, so live webhooks will not place orders."})
    for h in load_hooks():  # stuck TP/SL exits, for every webhook (even a disabled one still has positions)
        pos = _hook_pos(posmap, h)
        if pos is not None:
            out += _stuck_exits(h["name"], auto_state(today, h), pos)
    if posmap.get(_active.name) is not None:  # and manual orders (they use the active broker)
        out += _stuck_exits("Manual", manual_state(today), posmap[_active.name])
    return out


def hook_held(hook, pos):
    """The positions in `pos` that this webhook itself opened today (its placed entries), so another webhook's
    position does not count against this one's max positions. Paper positions are counted separately."""
    today = datetime.datetime.now(IST).strftime("%Y-%m-%d")
    own = {d.get("symbol") for e in _read_auto_log(today) if e.get("webhook") == hook["name"]
           for d in e.get("decisions", []) if d.get("action") == "PLACED"}
    return {p["symbol"] for p in pos if p.get("net_qty") and p["symbol"] in own}


def _limits(today, posmap):
    """Progress of each enabled webhook's daily limits, for the Home bars: {name, bars: [{label, used, max, money}]}.
    `max` includes anything added for today. The broker-based bars (positions, loss) are left out when the webhook's
    broker positions are None. `posmap` maps broker name -> positions list."""
    out = []
    for h in load_hooks():
        r = h["rules"]
        if not r["enabled"]:
            continue
        pos = _hook_pos(posmap, h)
        held = len(hook_held(h, pos)) if pos is not None else 0
        lost = max(0.0, -_hook_pnl(h, today, pos if r["mode"] == "live" else None)[0]) if pos is not None else 0.0  # this webhook's own loss
        st = auto_state(today, h)

        steps = {"trades": 1, "positions": 1, "capital": max(100, round(r["capital_per_stock"])), "loss": 100}  # what one + / - tap changes

        def bar(label, what, used, money):
            return {"label": label, "key": what, "used": used, "max": day_limit(r, st, what), "extra": st.get("extra_" + what, 0),
                    "money": money, "step": steps[what]}
        bars = [bar("Daily trades", "trades", st["trades"], False), bar("Daily capital", "capital", round(st["capital"], 2), True)]
        if pos is not None:
            bars += [bar("Open positions", "positions", held, False), bar("Daily loss", "loss", round(lost, 2), True)]
        out.append({"id": h["id"], "name": h["name"], "bars": bars})
    return out


@app.get("/api/today")
def today_summary():
    """Home-page totals for today: alerts received, orders, the gross profit / loss over the positions, and notices."""
    day = datetime.datetime.now(IST).strftime("%Y-%m-%d")
    out = {"alerts": db.count_alerts_day(day), "orders": None, "profit": None, "loss": None, "net": None}
    pos = None
    try:
        code, body = broker.orders()
        if code == 200 and isinstance(body, list):
            out["orders"] = len(body)
        code, p = broker.positions()
        if code == 200 and isinstance(p, list):
            pos = p
            pl = [x["realized_pnl"] + x["unrealized_pnl"] for x in pos]
            out["profit"] = round(sum(x for x in pl if x > 0), 2)
            out["loss"] = round(-sum(x for x in pl if x < 0), 2)
            out["net"] = round(sum(pl), 2)
    except (requests.RequestException, BrokerError, KeyError, TypeError):
        pass  # the broker part stays null ("-" on the page); the alert count is local
    posmap = {_active.name: pos}  # positions of every broker a webhook is bound to (the active one is read above)
    for h in load_hooks():
        hb = hook_broker(h)
        if hb is not None and hb.name not in posmap:
            try:
                with use_broker(hb):
                    code, p = broker.positions()
                posmap[hb.name] = p if code == 200 and isinstance(p, list) else None
            except (requests.RequestException, BrokerError, KeyError, TypeError):
                posmap[hb.name] = None
    out["notices"] = _notices(day, posmap)
    out["limits"] = _limits(day, posmap)
    return jsonify(out)


@app.get("/api/limits")
def get_limits():
    return jsonify(load_limits())


# ---------- limits ----------
@app.post("/api/limits")
def set_limits():
    d = request.get_json(silent=True) or {}
    try:
        new = {
            "max_capital": float(d["max_capital"]),
            "trading_enabled": bool(d["trading_enabled"]),
        }
    except (KeyError, TypeError, ValueError):
        return bad("max_capital, trading_enabled required")
    if not (0 < new["max_capital"] <= 10_000_000):
        return bad("limits out of range")
    with _lock:
        write_private(LIMITS_FILE, new)  # atomic: temp file + rename
        audit("limits", **new)
    return jsonify(new)


# ---------- orders ----------
def build_order(d):
    """Validate user input against hard limits. Returns (order_dict, summary) or raises ValueError."""
    lim = load_limits()
    side = d.get("side")
    otype = d.get("order_type")
    product = d.get("product")
    exch = d.get("exchange")
    sid = str(d.get("security_id", ""))
    if side not in ("BUY", "SELL"):
        raise ValueError("bad side")
    if otype not in ("LIMIT", "MARKET"):
        raise ValueError("bad order type")
    if product not in ("CNC", "INTRADAY", "MARGIN", "MTF"):
        raise ValueError("bad product")
    if exch not in ("NSE_EQ", "BSE_EQ"):
        raise ValueError("bad exchange")
    scrip = next((s for s in _scrips if s["security_id"] == sid and s["exchange"] == exch), None)
    if not scrip:
        raise ValueError("unknown symbol")

    def num(key, required=False):
        v = d.get(key)
        if v in (None, ""):
            if required:
                raise ValueError(f"{key} required")
            return 0.0
        try:
            v = float(v)
        except (TypeError, ValueError):
            raise ValueError(f"{key} must be a number")
        if not math.isfinite(v) or v < 0:
            raise ValueError(f"{key} invalid")
        return v

    # LIMIT: price is the order price. MARKET: ref_price is only used for the capital check/sizing.
    price = num("price", required=True) if otype == "LIMIT" else 0.0
    live = None
    if otype == "LIMIT":
        ref = price
    else:
        q = get_ltp(exch, scrip["security_id"])
        if q and q["age"] <= MAX_QUOTE_AGE:
            live = ref = q["price"]  # trust the server's own fresh quote over the client's number
        else:
            ref = num("ref_price", required=True)  # no fresh quote: fall back to the user's price
    if ref <= 0:
        raise ValueError("price must be > 0")
    tp, sl = num("tp"), num("sl")
    if bool(tp) != bool(sl):
        raise ValueError("provide both TP and SL, or neither")
    raw_tp, raw_sl, unit = tp, sl, d.get("tp_unit", "INR")
    tick = scrip["tick"]
    for name, unit in (("tp", d.get("tp_unit", "INR")), ("sl", d.get("sl_unit", "INR"))):
        if unit not in ("INR", "PCT"):
            raise ValueError(f"bad {name} unit")
        v = tp if name == "tp" else sl
        if v and unit == "PCT":
            if v >= 100:
                raise ValueError(f"{name} percent must be below 100")
            up = (name == "tp") == (side == "BUY")  # TP above for BUY, SL above for SELL
            v = ref * (1 + v / 100 if up else 1 - v / 100)
        if v:
            v = round(round(v / tick) * tick, 2)
        if name == "tp":
            tp = v
        else:
            sl = v
    if tp:
        if side == "BUY" and not (sl < ref < tp):
            raise ValueError(f"BUY needs SL < price < TP, got SL {sl} / price {ref} / TP {tp} (check the \u20b9/% selector)")
        if side == "SELL" and not (tp < ref < sl):
            raise ValueError(f"SELL needs TP < price < SL, got TP {tp} / price {ref} / SL {sl} (check the \u20b9/% selector)")

    cap = num("max_capital", required=True)  # required; with no qty it sizes the order, with a qty it is a ceiling
    if cap <= 0:
        raise ValueError("max capital must be > 0")
    if cap > lim["max_capital"]:
        raise ValueError(f"max capital {cap} exceeds the global max capital {lim['max_capital']}")
    if d.get("qty") in (None, "", 0, "0"):
        qty = int(cap // ref)
    else:
        try:
            qty = int(d["qty"])
        except (TypeError, ValueError):
            raise ValueError("qty must be an integer")
    if qty < 1:
        raise ValueError(f"{cap} is not enough for 1 share at {ref}")
    if qty * ref > cap:
        raise ValueError(f"order value {qty * ref:.2f} exceeds the max capital {cap} you entered")
    if qty * ref > lim["max_capital"]:
        raise ValueError(f"order value {qty * ref:.2f} exceeds max capital {lim['max_capital']}")

    cid = uuid.uuid4().hex[:20]
    order = broker.make_order(side=side, exchange=exch, product=product, order_type=otype, security_id=sid,
                              qty=qty, price=price if otype == "LIMIT" else 0.0, correlation_id=cid)
    # TP/SL are not sent to the broker: tpsl_loop() watches the position and sends a MARKET exit itself
    watch = None
    if tp:
        watch = {"tp_pct": raw_tp, "sl_pct": raw_sl} if unit == "PCT" else {"tp": tp, "sl": sl}
        watch.update(tick=tick, product=product)
    summary = {"qty": qty, "ref_price": ref, "value": round(qty * ref, 2), "super": False, "internal_tpsl": bool(tp), "as_limit": False, "live": live is not None, "tp": tp, "sl": sl, "enabled": lim["trading_enabled"]}
    summary["_watch"] = watch  # server-side only; stripped before the summary is returned to the client
    summary["_symbol"] = scrip["symbol"]
    summary["_cid"] = cid
    summary["_intent"] = {"side": side, "qty": qty, "price": price if otype == "LIMIT" else None,
                          "order_type": otype, "security_id": sid, "exchange": exch}
    return order, summary


@app.post("/api/preview")
def preview():
    try:
        order, summary = build_order(request.get_json(silent=True) or {})
    except ValueError as e:
        return bad(str(e))
    order.pop("correlationId", None)
    summary = {k: v for k, v in summary.items() if not k.startswith("_")}
    return jsonify(order=order, **summary)


@app.post("/api/order")
def place():
    d = request.get_json(silent=True) or {}
    if d.get("confirm") is not True:
        return bad("confirmation required")
    try:
        order, summary = build_order(d)
    except ValueError as e:
        return bad(str(e))
    with _lock:
        if not load_limits()["trading_enabled"]:
            return bad("trading is disabled (enable it in Limits)", 403)
        path = "/orders"
        audit("order_submit", path=path, order=order, intent=summary["_intent"], ref_price=summary["ref_price"], tp=summary["tp"], sl=summary["sl"])
        try:
            code, body = broker.place_order(order)
        except requests.RequestException as e:
            audit("order_error", error=str(e), correlationId=summary["_cid"])
            return bad(f"network error talking to the broker; check the Orders tab before retrying ({e})", 502)
        audit("order_result", code=code, body=body, correlationId=summary["_cid"])
        if code == 200 and summary["_watch"] and isinstance(body, dict) and body.get("order_id"):
            with _auto_lock:  # arm the internal TP/SL for this symbol
                st = manual_state(datetime.datetime.now(IST).strftime("%Y-%m-%d"))
                st["opened"][summary["_symbol"]] = {"order_ids": [str(body["order_id"])], "tick": summary["_watch"]["tick"],
                                                    "tpsl": {k: v for k, v in summary["_watch"].items() if k != "tick"}}
                db.set_state(MANUAL_SCOPE, st)
                _tpsl_idle_until.pop("Manual", None)  # watch the new position straight away
                _pos_cache.pop(_active.name, None); _refresh_next.pop(_active.name, None)  # and read positions afresh
    return jsonify(body), code


@app.post("/api/cancel")
def cancel():
    d = request.get_json(silent=True) or {}
    oid = str(d.get("order_id", ""))
    if not oid.isalnum():
        return bad("bad order id")
    b = _pick_broker(d.get("broker"))
    if b is None:
        return bad("unknown broker")
    with use_broker(b):
        code, body = broker.cancel_entry_leg(oid) if d.get("super") else broker.cancel_order(oid)
    audit("cancel", order_id=oid, code=code, body=body, broker=b.name)
    return jsonify(body), code



# ---------- webhook automation ----------
DEFAULT_AUTO = {
    "enabled": False, "mode": "dry", "side": "BUY", "product": "INTRADAY", "order_type": "MARKET",
    "stocks_per_alert": 1, "max_positions": 1, "max_daily_trades": 3,
    "capital_per_stock": 100.0, "max_daily_capital": 200.0, "max_qty": 10,
    "tp_pct": 1.0, "sl_pct": 0.5, "max_daily_loss": 50.0, "cooldown_minutes": 30,
    "window_start": "09:20", "window_end": "15:10", "exit_time": "15:15", "exit_timeout": 60,
    "order_method": "market_resend", "limit_buffer": 0.0,
    "broker": "",  # "" = the active broker; else the name of a listed broker this webhook trades on (e.g. "dhan-sandbox")
    "instrument": "equity", "lots": 1, "strike_offset": 0,  # instrument "nifty_option": buy one Nifty option per alert (see run_auto)
}
_auto_lock = threading.Lock()  # serialises alerts so concurrent ones can't overshoot the caps


MAX_HOOKS = 10


def load_hooks():
    """Named webhooks, each with its own secret URL and rules. None exist until the user adds one."""
    h = read_json(HOOKS_FILE).get("hooks") or []
    return [{**x, "rules": {**DEFAULT_AUTO, **x["rules"]}} for x in h]


def load_defaults():
    """Rules a new webhook starts with: the user's saved defaults over the built-in ones."""
    return {**DEFAULT_AUTO, **read_json(HOOKS_FILE).get("defaults", {})}


def save_hooks(h):  # caller holds _lock
    write_private(HOOKS_FILE, {**read_json(HOOKS_FILE), "hooks": h})


def hook_broker(hook):
    """The broker a webhook trades on: its own `broker` setting, or the active broker when that is blank.
    None when the chosen broker is no longer in the Brokers list."""
    name = hook["rules"].get("broker") or ""
    if not name:
        return _active
    return get_instance(name) if name in added_brokers() else None


def hook_scope(hook):  # key of this webhook's daily state row
    return f"hook:{hook['id']}"


TERMINAL = ("FILLED", "CANCELLED", "REJECTED")


def postback_status(oid):
    """Newest pushed update for an order (this broker only), or None."""
    return db.latest_postback(broker.name, oid)


def order_status(oid, confirm=False):
    """Status of one of our orders without polling the broker when a postback already told us.
    A pushed final status (filled / cancelled / rejected) is trusted. A pushed "still open" is trusted too unless
    `confirm` (used right before cancelling or re-sending, so a lost postback can never cause a duplicate order);
    with no postback at all we ask the broker. Returns None if unknown."""
    ev = postback_status(oid)
    if ev and (ev["status"] in TERMINAL or not confirm):
        return ev["status"]
    c, b = broker.get_order(oid)
    if c == 200 and isinstance(b, dict):
        return b.get("status")
    return ev["status"] if ev else None


ORDER_METHODS = ("market", "market_resend", "limit")
MAX_RESENDS = 5  # re-sends after the first attempt, per symbol; then the exit-time square-off takes over


def limit_price(side, ref, buffer_pct, tick):
    """Worst price we accept: above the reference for a BUY, below for a SELL, on the tick grid, toward the market."""
    p = ref * (1 + buffer_pct / 100) if side == "BUY" else ref * (1 - buffer_pct / 100)
    n = math.ceil(p / tick - 1e-9) if side == "BUY" else math.floor(p / tick + 1e-9)
    return round(n * tick, 2)


def exit_order(rules, side, p, qty, tick, cid):
    """Exit order for a position: a buffered LIMIT for the limit method, otherwise MARKET."""
    if rules["order_method"] == "limit" and p.get("last_price"):
        return broker.make_order(side=side, exchange=p["exchange"], product=p["product"], order_type="LIMIT",
                                 security_id=p["security_id"], qty=qty, price=limit_price(side, p["last_price"], rules["limit_buffer"], tick),
                                 correlation_id=cid)
    return broker.make_order(side=side, exchange=p["exchange"], product=p["product"], order_type="MARKET",
                             security_id=p["security_id"], qty=qty, correlation_id=cid)


def validate_auto(d):
    def f(k, lo, hi, cast=float):
        try:
            v = cast(d[k])
        except (KeyError, TypeError, ValueError):
            raise ValueError(f"{k} required")
        if not (lo <= v <= hi):
            raise ValueError(f"{k} must be between {lo} and {hi}")
        return v

    out = {
        "enabled": bool(d.get("enabled")),
        "mode": d.get("mode"), "side": d.get("side"), "product": d.get("product"),
        "stocks_per_alert": f("stocks_per_alert", 1, 10, int),
        "max_positions": f("max_positions", 1, 20, int),
        "max_daily_trades": f("max_daily_trades", 1, 100, int),
        "capital_per_stock": f("capital_per_stock", 1, 1_000_000),
        "max_daily_capital": f("max_daily_capital", 1, 10_000_000),
        "max_qty": 0 if str(d.get("max_qty") or "").strip() in ("", "0") else f("max_qty", 1, 1_000_000, int),  # optional: 0 = no cap
        "tp_pct": f("tp_pct", 0, 50), "sl_pct": f("sl_pct", 0, 50),
        "max_daily_loss": f("max_daily_loss", 1, 10_000_000),
        "cooldown_minutes": f("cooldown_minutes", 0, 1440, int),
    }
    if out["mode"] not in ("dry", "live") or out["side"] not in ("BUY", "SELL") \
            or out["product"] not in ("CNC", "INTRADAY", "MARGIN", "MTF"):
        raise ValueError("bad mode/side/product")
    out["order_method"] = "market_resend"  # the only method now: market order, cancelled and re-sent up to 5 times if unfilled at the timeout
    out["order_type"] = "MARKET"
    out["limit_buffer"] = 0.0
    if str(d.get("exit_timeout") or "").strip() in ("", "0"):
        raise ValueError("exit_timeout required")
    out["exit_timeout"] = f("exit_timeout", 5, 3600, int)
    if bool(out["tp_pct"]) != bool(out["sl_pct"]):
        raise ValueError("set both TP% and SL%, or set both to 0")
    for k in ("window_start", "window_end"):
        try:
            datetime.datetime.strptime(str(d[k]), "%H:%M")
        except (KeyError, ValueError):
            raise ValueError(f"{k} must be HH:MM")
        out[k] = d[k]
    if out["window_start"] >= out["window_end"]:
        raise ValueError("window_start must be before window_end")
    et = str(d.get("exit_time") or "").strip()
    if not et:
        raise ValueError("exit_time required")
    try:
        datetime.datetime.strptime(et, "%H:%M")
    except ValueError:
        raise ValueError("exit_time must be HH:MM")
    if et <= out["window_start"]:
        raise ValueError("exit_time must be after window_start")
    out["exit_time"] = et
    bname = str(d.get("broker") or "").strip().lower()
    if bname and bname not in added_brokers():
        raise ValueError("that broker is not in the Brokers list")
    out["broker"] = bname
    inst = d.get("instrument") or "equity"
    if inst not in ("equity", "nifty_option"):
        raise ValueError("bad instrument")
    out["instrument"] = inst
    blank_lots = str(d.get("lots") or "").strip() in ("", "0")  # options: blank = as many lots as the max capital allows
    out["lots"] = (0 if blank_lots else f("lots", 1, 100, int)) if inst == "nifty_option" else int(DEFAULT_AUTO["lots"])
    out["strike_offset"] = f("strike_offset", -10, 10, int) if inst == "nifty_option" else 0
    if inst == "nifty_option" and out["product"] not in ("INTRADAY", "MARGIN"):
        raise ValueError("FnO: product must be INTRADAY or MARGIN")
    return out


def auto_state(today, hook):
    st = db.get_state(hook_scope(hook))
    if st and st.get("date") == today:
        return st
    return {"date": today, "trades": 0, "capital": 0.0, "last": {}, "opened": {}, "exit_attempts": 0, "exit_done": False}


LIMIT_RULES = {"trades": "max_daily_trades", "capital": "max_daily_capital", "positions": "max_positions", "loss": "max_daily_loss"}


def day_limit(rules, state, what):
    """One of today's limits: the webhook's saved limit plus whatever was added (or taken off) for today from the Home page.
    The extras live in today's state row, so they disappear on their own when the day changes."""
    return rules[LIMIT_RULES[what]] + state.get("extra_" + what, 0)


def day_limits(rules, state):
    return day_limit(rules, state, "trades"), day_limit(rules, state, "capital")


def auto_log(**kw):
    db.add_auto_log(**kw)


# ---------- paper trading (DEMO webhooks) ----------
# A demo alert places no order, so it is tracked here as a virtual position: filled at the quote price, closed by the
# same TP/SL and exit-time rules as a live trade, and fed into the webhook's performance numbers. One state row.
PAPER_SCOPE = "paper"
PAPER_MAX_QUOTE_AGE = 300  # seconds; TP/SL is not judged on a quote older than this (market closed / feed stale)


def paper_load():
    return db.get_state(PAPER_SCOPE) or {"trades": []}


def paper_trades(hook_id=None):
    return [t for t in paper_load()["trades"] if hook_id is None or t["hook"] == hook_id]


def paper_open_symbols(hook):
    return {t["symbol"] for t in paper_trades(hook["id"]) if t["status"] == "open"}


def paper_quote(t):
    """Current price of a paper trade's instrument from the Dhan live feed."""
    if t.get("exchange") == "NSE_FNO":
        with use_broker(get_instance(t["broker"]) if t.get("broker") else None):  # the broker the trade was priced on
            return get_ltp(t["exchange"], t["security_id"])
    sc = nse_map().get(t["symbol"])
    return get_ltp(sc["exchange"], sc["security_id"]) if sc else None


def paper_open(hook, d, side, tick, now):
    st = paper_load()
    st["trades"].append({"id": uuid.uuid4().hex[:12], "hook": hook["id"], "name": hook["name"], "symbol": d["symbol"],
                         "side": side, "qty": d["qty"], "entry": d["price"], "tp": d.get("tp"), "sl": d.get("sl"),
                         "tick": tick, "day": now.strftime("%Y-%m-%d"), "ts": time.time(), "status": "open",
                         "broker": broker.name,
                         **({"exchange": d["exchange"], "security_id": d["security_id"]} if d.get("exchange") else {})})
    db.set_state(PAPER_SCOPE, st)


def _paper_close(t, px, reason):
    sgn = 1 if t["side"] == "BUY" else -1
    t.update(status="closed", exit=px, reason=reason, exit_ts=time.time(), pnl=round(sgn * (px - t["entry"]) * t["qty"], 2))


def paper_scan(hook, now):
    """Close this webhook's open paper positions that hit TP/SL. Positions from an earlier day are expired (never judged)."""
    st = paper_load()
    today, dirty = now.strftime("%Y-%m-%d"), False
    for t in st["trades"]:
        if t["hook"] != hook["id"] or t["status"] != "open":
            continue
        if t["day"] != today:
            t["status"] = "expired"
            dirty = True
            continue
        if not t.get("tp"):
            continue
        q = paper_quote(t)
        if not q or q["age"] > PAPER_MAX_QUOTE_AGE:
            continue
        px, long_ = q["price"], t["side"] == "BUY"
        hit = ("TP" if px >= t["tp"] else "SL" if px <= t["sl"] else None) if long_ else \
              ("TP" if px <= t["tp"] else "SL" if px >= t["sl"] else None)
        if not hit:
            continue
        _paper_close(t, px, hit)
        auto_log(event="tpsl_exit", webhook=hook["name"], mode="dry", symbol=t["symbol"], reason=hit, price=px,
                 avg=t["entry"], tp=t["tp"], sl=t["sl"], http=200, response={"demo": True, "pnl": t["pnl"]})
        dirty = True
    if dirty:
        db.set_state(PAPER_SCOPE, st)


def paper_square_off(hook, now):
    """Exit time: close every open paper position of today at the current quote. Returns (log steps, all closed)."""
    st = paper_load()
    today, steps, ok, dirty = now.strftime("%Y-%m-%d"), [], True, False
    for t in st["trades"]:
        if t["hook"] != hook["id"] or t["status"] != "open":
            continue
        if t["day"] != today:
            t["status"] = "expired"
            dirty = True
            continue
        q = paper_quote(t)
        if not q:
            steps.append(f"no price for {t['symbol']}; will retry")
            ok = False
            continue
        _paper_close(t, q["price"], "EXIT")
        side = "SELL" if t["side"] == "BUY" else "BUY"
        steps.append(f"DEMO would {side} {t['qty']} {t['symbol']} @ {q['price']} (P&L {t['pnl']})")
        dirty = True
    if dirty:
        db.set_state(PAPER_SCOPE, st)
    return steps, ok


# ---------- Nifty index options ----------
# A hook with instrument "nifty_option" trades ONE option per alert, on the index the alert names (NIFTY or BANKNIFTY): side BUY buys the
# call (CE), SELL buys the put (PE). The contract is the nearest expiry, strike = ATM (spot rounded to the index step: 50 NIFTY, 100 BANKNIFTY) moved
# `strike_offset` steps out of the money (negative = in the money). Quantity = lots x the contract's lot size.
# The index to trade comes from the alert's symbol: underlying -> (Dhan index security id for the spot price, strike step).
OPTION_INDEXES = {"NIFTY": ("13", 50), "BANKNIFTY": ("25", 100)}
INDEX_ALIASES = {"NIFTY50": "NIFTY", "NIFTY 50": "NIFTY", "NIFTYBANK": "BANKNIFTY", "NIFTY BANK": "BANKNIFTY"}


def alert_index(symbols):
    """The first index in the alert's symbols that has options here (NIFTY, BANKNIFTY), or None."""
    for x in symbols:
        x = INDEX_ALIASES.get(x, x)
        if x in OPTION_INDEXES:
            return x
_opt_cache = {}  # broker name -> {"day", "rows"}
_ltp_cache = {}  # (broker name, exchange, security_id) -> (fetched_at, quote)


def option_chain(now, underlying="NIFTY"):
    """The broker's unexpired `underlying` index option contracts, loaded once a day (an empty answer is not cached)."""
    day, c = now.strftime("%Y-%m-%d"), _opt_cache.setdefault((broker.name, underlying), {"day": None, "rows": []})
    if c["day"] != day or not c["rows"]:
        try:
            rows = broker.load_index_options(HERE, underlying)
        except Exception as e:  # a broker error must not break alert handling
            print("option chain error:", repr(e), flush=True)
            rows = []
        c.update(day=day if rows else None, rows=rows)
    return c["rows"]


_feeds = {}


def dhan_feed():
    """The Dhan live market feed of the account in the current context, or None for other brokers."""
    b = getattr(_ctx, "b", None) or _active
    if b.name != "dhan" or not getattr(b, "client_id", None):
        return None
    if b.client_id not in _feeds:
        _feeds[b.client_id] = DhanFeed(b.client_id, b.token_provider)
    return _feeds[b.client_id]


def get_ltp(exchange, security_id):
    """The last traded price as a quote {price, age}, or None. Dhan: from the live market feed (WebSocket), no REST call."""
    feed = dhan_feed()
    if feed is not None:
        return feed.quote(exchange, str(security_id))
    key = (broker.name, exchange, str(security_id))
    hit = _ltp_cache.get(key)
    if hit and time.time() - hit[0] < 1:
        return hit[1]
    try:
        code, body = broker.ltp(exchange, security_id)
    except requests.RequestException:
        return None
    if code != 200 or not isinstance(body, dict) or not body.get("price"):
        return None
    q = {"price": float(body["price"]), "age": 0}
    _ltp_cache[key] = (time.time(), q)
    return q


def pick_option(rules, now, name):
    """(contract, None) on index `name` for this hook's rules right now, or (None, reason)."""
    spot_id, step = OPTION_INDEXES[name]
    rows = option_chain(now, name)
    if not rows:
        return None, f"no {name} option contracts (download the broker's instrument list, or this broker has none)"
    q = get_ltp("IDX_I", spot_id)  # the index spot from the Dhan feed
    if not q or q["age"] > 300:
        return None, f"no live {name} price (quote fetch failed)"
    today = now.strftime("%Y-%m-%d")
    expiries = sorted({r["expiry"] for r in rows if r["expiry"] >= today})
    if not expiries:
        return None, f"no unexpired {name} contracts in the instrument list"
    call = rules["side"] == "BUY"
    atm = round(q["price"] / step) * step
    strike = atm + (1 if call else -1) * rules["strike_offset"] * step
    opt = "CE" if call else "PE"
    for r in rows:
        if r["expiry"] == expiries[0] and r["opt"] == opt and r["strike"] == strike:
            return r, None
    return None, f"no {name} {int(strike)} {opt} contract for {expiries[0]}"


def parse_alert(payload):
    """Chartink sends {"stocks": "A,B,C", "trigger_prices": "1,2,3", "scan_name": ...}."""
    raw = payload.get("stocks", payload.get("symbol", ""))
    items = raw if isinstance(raw, list) else str(raw).split(",")
    seen, out = set(), []
    for x in items:
        x = str(x).strip().upper()
        if x and x not in seen and len(x) <= 30:
            seen.add(x)
            out.append(x)
    return out[:50]


def run_auto(payload, hook, webhook_body=None):
    """Handle one alert for `hook`, against the broker the hook is bound to."""
    with use_broker(hook_broker(hook)):
        return _run_auto(payload, hook, webhook_body)


def _run_auto(payload, hook, webhook_body=None):
    """webhook_body: the request body exactly as received (kept verbatim in the alert log so the Alerts page can show it as is)."""
    rules, scope = hook["rules"], hook_scope(hook)
    symbols = parse_alert(payload)
    alert = {"scan": str(payload.get("scan_name") or payload.get("alert_name") or "")[:80], "symbols": symbols}
    now = datetime.datetime.now(IST)
    live = rules["mode"] == "live"

    def done(status, decisions=(), **kw):
        raw = json.dumps(payload)
        extra = {} if webhook_body is None else {"raw": webhook_body if len(webhook_body) <= 4000 else webhook_body[:4000] + "...(truncated)"}
        auto_log(event="alert", webhook=hook["name"], status=status, mode=rules["mode"], decisions=list(decisions),
                 payload=payload if len(raw) <= 4000 else raw[:4000] + "...(truncated)", **extra, **alert, **kw)
        return {"status": status, "mode": rules["mode"], "decisions": list(decisions), **kw}

    if not rules["enabled"]:
        return done("ignored: automation disabled")
    if hook_broker(hook) is None:
        return done(f"blocked: broker {rules['broker']} is not in the Brokers list")
    if not symbols:
        return done("ignored: no symbols in alert")
    if not (rules["window_start"] <= now.strftime("%H:%M") <= rules["window_end"]):
        return done(f"ignored: outside window {rules['window_start']}-{rules['window_end']} IST (now {now:%H:%M})")
    if rules["exit_time"] and now.strftime("%H:%M") >= rules["exit_time"]:
        return done(f"ignored: past exit time {rules['exit_time']} IST")
    if live and not load_limits()["trading_enabled"]:
        return done("blocked: master Trading switch is off")

    try:  # fail closed: without positions we can't enforce max positions or daily loss
        code, pos = broker.positions()
        if code != 200 or not isinstance(pos, list):
            return done(f"blocked: positions unavailable ({code})")
    except requests.RequestException as e:
        return done(f"blocked: positions unavailable ({e})")
    held = hook_held(hook, pos)
    if not live:
        held |= paper_open_symbols(hook)  # virtual positions count against max positions / duplicates
    # daily loss is this webhook's own: its paper trades, or (live) only the positions it placed today, so another
    # webhook's loss on the shared broker account never blocks this one
    pnl = _hook_pnl(hook, now.strftime("%Y-%m-%d"), pos if live else None)[0]
    state = auto_state(now.strftime("%Y-%m-%d"), hook)
    max_loss = day_limit(rules, state, "loss")
    if pnl <= -max_loss:
        return done(f"blocked: daily loss {pnl:.2f} reached limit -{max_loss}", pnl=pnl)

    decisions, placed = [], 0
    option = rules.get("instrument") == "nifty_option"
    oside = "BUY" if option else rules["side"]  # an option is always bought; SELL in the rules means "buy the put"
    targets = symbols
    if option:
        index = alert_index(symbols)
        contract, why = pick_option(rules, now, index) if index else (None, "no NIFTY or BANKNIFTY in the alert")
        if not contract:
            decisions.append({"symbol": index or (symbols[0] if symbols else "?"), "action": "skip", "reason": why, "option": True})
            return done("processed: 0 order(s)", decisions, pnl=round(pnl, 2))
        targets = [contract["symbol"]]
    for sym in targets:
        if placed >= rules["stocks_per_alert"]:
            break
        max_pos = day_limit(rules, state, "positions")
        if len(held) >= max_pos:
            decisions.append({"symbol": sym, "action": "stop", "reason": f"max positions ({max_pos}) reached", **({"option": True} if option else {})})
            break
        max_trades, max_capital = day_limits(rules, state)
        if state["trades"] >= max_trades:
            decisions.append({"symbol": sym, "action": "stop", "reason": f"max daily trades ({max_trades}) reached", **({"option": True} if option else {})})
            break

        def skip(reason):
            decisions.append({"symbol": sym, "action": "skip", "reason": reason, **({"option": True} if option else {})})

        sc = contract if option else nse_map().get(sym)
        if not sc:
            skip("not an NSE EQ symbol")
            continue
        if sym in held:
            skip("already holding a position")
            continue
        last = state["last"].get(sym)
        if last and time.time() - last < rules["cooldown_minutes"] * 60:
            skip(f"cooldown ({rules['cooldown_minutes']} min)")
            continue
        q = get_ltp(sc["exchange"], sc["security_id"])
        if not q:  # an old quote (e.g. market closed) is still used for sizing; only a missing one skips
            skip("no live price (quote fetch failed)")
            continue
        tick = sc["tick"]
        price = round(round(q["price"] / tick) * tick, 2)
        lp = limit_price(oside, price, rules["limit_buffer"], tick) if rules["order_method"] == "limit" else None
        sp = max(lp, price) if lp else price  # size on the worst price we could pay
        if option:  # whole lots: the fixed number asked for, or as many as the max capital per order buys
            lot = sc["lot"]
            if lot < 1:
                skip("lot size unknown for this contract")
                continue
            cap = rules["capital_per_stock"]
            if rules["lots"]:
                qty = rules["lots"] * lot
                if qty * sp > cap:
                    skip(f"{rules['lots']} lot(s) cost {qty * sp:.0f}, above max capital per order {cap:.0f}")
                    continue
            else:
                n = int(cap // (sp * lot))
                if n < 1:
                    skip(f"one lot costs {sp * lot:.0f}, above max capital per order {cap:.0f}")
                    continue
                qty = n * lot
        else:
            qty = int(rules["capital_per_stock"] // sp)
            if rules["max_qty"]:
                qty = min(rules["max_qty"], qty)
            if qty < 1:
                skip(f"price {sp} exceeds capital per stock {rules['capital_per_stock']}")
                continue
        value = qty * sp
        if state["capital"] + value > max_capital:
            skip(f"would exceed max daily capital ({state['capital']:.0f}+{value:.0f} > {max_capital:.0f})")
            continue
        cid = uuid.uuid4().hex[:20]
        exch = sc["exchange"] if option else "NSE_EQ"
        order = broker.make_order(
            side=oside, exchange=exch, product=rules["product"], order_type=rules["order_type"],
            security_id=sc["security_id"], qty=qty, price=lp or 0.0,
            correlation_id=cid)
        # TP/SL are NOT sent to the broker: tpsl_loop() watches the price and sends a MARKET exit itself
        use_tpsl = rules["tp_pct"] > 0
        tp = sl = None
        if use_tpsl:
            sgn = 1 if oside == "BUY" else -1
            tp = round(round(price * (1 + sgn * rules["tp_pct"] / 100) / tick) * tick, 2)
            sl = round(round(price * (1 - sgn * rules["sl_pct"] / 100) / tick) * tick, 2)
            if not (sl < price < tp if sgn == 1 else tp < price < sl):
                skip(f"TP/SL collapse onto price {price} at tick {tick}")
                continue
        d = {"symbol": sym, "price": price, "qty": qty, "value": round(value, 2), "super": False,
             "internal_tpsl": use_tpsl, "tp": tp, "sl": sl, "limit": lp}
        if option:
            d.update(option=True, exchange=exch, security_id=sc["security_id"], lots=qty // sc["lot"], expiry=sc["expiry"])
        if not live:
            decisions.append({**d, "action": "DRY-RUN would place"})
            paper_open(hook, d, oside, tick, now)
            state["trades"] += 1  # simulate caps within this alert only; not saved
            state["capital"] += value
            held.add(sym)
            placed += 1
            continue
        state["trades"] += 1  # reserve before sending so a crash or retry can't double-spend the caps
        state["capital"] += value
        state["last"][sym] = time.time()
        db.set_state(scope, state)
        path = "/orders"
        audit("auto_order_submit", path=path, order=order)
        try:
            code, body = broker.place_order(order)
        except requests.RequestException as e:
            code, body = 0, {"error": str(e)}
        audit("auto_order_result", code=code, body=body, correlationId=cid)
        if code == 200 and isinstance(body, dict):
            o = state.setdefault("opened", {}).setdefault(sym, {"security_id": sc["security_id"], "order_ids": []})
            o["order_ids"].append(str(body.get("order_id", "")))
            o["entry_ts"], o["entry_cancelled"], o["entry_sent"] = time.time(), False, 1
            o["entry_params"] = {"side": oside, "exchange": exch, "product": rules["product"],
                                 "security_id": sc["security_id"], "qty": qty, "tick": tick, "price": price}
            o["tick"] = tick
            o["tpsl"] = {"side": oside, "tp_pct": rules["tp_pct"], "sl_pct": rules["sl_pct"],
                         "product": rules["product"], "ref": price, "ts": time.time()} if use_tpsl else None
            o.pop("tpsl_exit", None)  # new entry: re-arm
            o.pop("exit_first_ts", None), o.pop("exit_tries", None)
            _tpsl_idle_until.pop(hook["name"], None)  # watch the new position straight away
            _pos_cache.pop(broker.name, None); _refresh_next.pop(broker.name, None)  # and read positions afresh
            db.set_state(scope, state)
        decisions.append({**d, "action": "PLACED" if code == 200 else "REJECTED", "http": code, "response": body})
        held.add(sym)
        placed += 1
    return done(f"processed: {placed} order(s)", decisions, pnl=round(pnl, 2))


EXIT_STALE_SECS = 60  # seconds before the square-off cancels its own unfilled exit when no timeout is configured


def run_exit(now, hook):
    """Cancel leftover TP/SL/pending orders and square off positions the automation opened today."""
    rules = hook["rules"]
    state = auto_state(now.strftime("%Y-%m-%d"), hook)
    tracked = state.get("opened", {})
    if state.get("exit_done"):
        return
    log = {"event": "exit", "webhook": hook["name"], "mode": rules["mode"], "time": now.strftime("%H:%M"), "steps": []}
    if rules["mode"] != "live":  # demo: square off the virtual positions at the current quote
        log["steps"], ok = paper_square_off(hook, now)
        return _exit_finish(state, log, hook, retry=not ok)
    try:
        code, pos = broker.positions()
        if code != 200 or not isinstance(pos, list):
            log["steps"].append(f"positions unavailable ({code}); will retry")
            return _exit_finish(state, log, hook, retry=True)
        # only INTRADAY positions the automation opened; anything else in the account is left alone
        open_pos = [p for p in pos if p["symbol"] in tracked and p["net_qty"] and p["product"] == "INTRADAY"]
        ids = {i for t in tracked.values() for i in t["order_ids"] if i}
        # 1) cancel leftover super-order legs and pending plain orders that belong to the automation
        code, sup = broker.super_orders()
        for so in sup if code == 200 and isinstance(sup, list) else []:
            if so["order_id"] not in ids:
                continue
            for leg in so["legs"]:
                if leg["status"] in OPEN_STATUSES:
                    c, b = broker.cancel_super_leg(so["order_id"], leg["leg"])
                    log["steps"].append(f"cancel {leg['leg']} of {so['order_id']}: {c} {b}")
        code, od = broker.orders()
        status = {o["order_id"]: o["status"] for o in od} \
            if code == 200 and isinstance(od, list) else None
        if status is None:
            log["steps"].append(f"orders unavailable ({code}); will retry")
            return _exit_finish(state, log, hook, retry=True)
        for oid, st in status.items():
            if oid in ids and st in OPEN_STATUSES:
                c, b = broker.cancel_order(oid)
                log["steps"].append(f"cancel order {oid}: {c} {b}")
        # 2) square off, at most one exit order per symbol in flight (a retry must not double up)
        sent = state.setdefault("exit_orders", {})
        for p in open_pos:
            sym, qty = p["symbol"], abs(p["net_qty"])
            prev = sent.get(sym)
            if prev and status.get(prev["order_id"]) in (*OPEN_STATUSES, "FILLED"):
                if status[prev["order_id"]] != "FILLED" and time.time() - prev["ts"] > (rules["exit_timeout"] or EXIT_STALE_SECS):
                    c, b = broker.cancel_order(prev['order_id'])  # stale; next attempt re-sends
                    log["steps"].append(f"cancel stale exit order {prev['order_id']} for {sym}: {c} {b}")
                else:
                    log["steps"].append(f"exit order {prev['order_id']} for {sym} is {status[prev['order_id']]}; waiting")
                continue
            cid = uuid.uuid4().hex[:20]
            side = "SELL" if p["net_qty"] > 0 else "BUY"
            order = exit_order(rules, side, p, qty, tracked.get(sym, {}).get("tick") or 0.05, cid)
            if rules["mode"] != "live":
                log["steps"].append(f"DRY-RUN would {side} {qty} {sym}")
                continue
            audit("auto_exit_submit", order=order)
            c, b = broker.place_order(order)
            audit("auto_exit_result", code=c, body=b, correlationId=cid)
            log["steps"].append(f"{side} {qty} {sym}: {c} {b}")
            if c == 200 and isinstance(b, dict) and b.get("order_id"):
                sent[sym] = {"order_id": b["order_id"], "ts": time.time()}
        if rules["mode"] != "live":
            state["exit_done"] = True
            return _exit_finish(state, log, hook, retry=False)
        # 3) verify; exit orders can sit PENDING for a few seconds, so poll before declaring failure
        left = ["?"]
        for _ in range(5):
            time.sleep(3)
            code, pos2 = broker.positions()
            left = [p["symbol"] for p in pos2 if p["symbol"] in tracked and p["net_qty"]
                    and p["product"] == "INTRADAY"] if code == 200 and isinstance(pos2, list) else ["?"]
            if not left:
                break
        log["still_open"] = left
        return _exit_finish(state, log, hook, retry=bool(left))
    except requests.RequestException as e:
        log["steps"].append(f"network error: {e}; will retry")
        return _exit_finish(state, log, hook, retry=True)


def _exit_finish(state, log, hook, retry, save=True):
    state["exit_attempts"] = state.get("exit_attempts", 0) + 1
    if not retry or state["exit_attempts"] >= 5:
        state["exit_done"] = True
        if retry:
            state["exit_gave_up"] = True  # TP/SL keeps watching these positions (see tpsl_check) until they close
            log["steps"].append("GAVE UP after 5 attempts - positions may still be open, check the broker; TP/SL keeps watching them")
    if save:
        db.set_state(hook_scope(hook), state)
    auto_log(**log)


def exit_loop():
    while True:
        time.sleep(30)
        try:
            now = datetime.datetime.now(IST)
            for hook in load_hooks():
                try:
                    et = hook["rules"]["exit_time"]
                    hb = hook_broker(hook)  # (a paper hook needs no broker to square off, so it runs even if its broker was removed)
                    if et and now.strftime("%H:%M") >= et and (hb is not None or hook["rules"]["mode"] != "live"):
                        with _auto_lock, use_broker(hb):
                            run_exit(now, hook)
                except Exception as e:  # one webhook failing must not stop the others
                    print("exit loop error:", hook["name"], repr(e), flush=True)
        except Exception as e:  # keep the scheduler alive no matter what
            print("exit loop error:", repr(e), flush=True)


_tpsl_idle_until = {}  # webhook name -> time before which tpsl_scan skips the broker call (no open tracked position)
_pos_cache = {}  # broker name -> {"ts", "pos"}: positions kept fresh by pos_refresh_loop, so the TP/SL check never waits on the broker
_refresh_next = {}  # broker name -> when pos_refresh_loop next reads it (every 2 s while a tracked position is open, else 15 s)
TPSL_EXIT_TIMEOUT = 5  # seconds a TP/SL exit may stay unfilled before it is cancelled and sent afresh
TPSL_RETRY_WAIT = 3  # seconds after an exit before another may go out (only if the previous one died: rejected / cancelled)
POS_MAX_AGE = 20  # seconds; an older (or missing) snapshot makes tpsl_scan ask the broker itself, as before


def _positions_cached():
    """Positions of the broker in the current context: the background snapshot when it is fresh, else a direct call."""
    c = _pos_cache.get(broker.name)
    if c and time.time() - c["ts"] < POS_MAX_AGE:
        return 200, c["pos"]
    code, pos = broker.positions()
    if code == 200 and isinstance(pos, list):
        _pos_cache[broker.name] = {"ts": time.time(), "pos": pos}
    return code, pos


def _feed_price(p):
    """The live price of a position from the market feed (WebSocket, no REST call, never waits), or None."""
    f = dhan_feed()
    if f is None:
        return None
    try:
        q = f.quote(p["exchange"], p["security_id"], wait=0)
    except Exception:
        return None
    return q["price"] if q and q.get("price") else None


def pos_refresh_loop():
    """Every 2 s, refresh the positions of each broker that has a TP/SL-tracked position open (live webhooks and
    manual orders). Runs outside _auto_lock, so a slow broker reply only delays this snapshot, never a TP/SL check."""
    while True:
        time.sleep(2)
        try:
            today = datetime.datetime.now(IST).strftime("%Y-%m-%d")
            need = {}
            for h in load_hooks():
                if h["rules"]["mode"] != "live":
                    continue
                hb = hook_broker(h)
                if hb is not None and any(o.get("tpsl") for o in auto_state(today, h).get("opened", {}).values()):
                    need[hb.name] = hb
            if any(o.get("tpsl") for o in manual_state(today).get("opened", {}).values()):
                need[_active.name] = _active
            for b in need.values():
                if time.time() < _refresh_next.get(b.name, 0):
                    continue
                try:
                    with use_broker(b):
                        code, pos = broker.positions()
                    if code == 200 and isinstance(pos, list):
                        _pos_cache[b.name] = {"ts": time.time(), "pos": pos}
                        held = any(p.get("net_qty") for p in pos)
                        _refresh_next[b.name] = time.time() + (0 if held else 13)  # nothing open: every 15 s is enough
                except Exception as e:
                    print("positions refresh error:", b.name, repr(e), flush=True)
        except Exception as e:
            print("positions refresh loop error:", repr(e), flush=True)


def tpsl_scan(state, label, rules):
    """Internal TP/SL: compare the live price with the filled average price and square off with a MARKET order.
    An exit order still unfilled after `timeout` seconds (0 = never) is cancelled; the next scan re-reads the
    position and sends a fresh exit if the TP/SL is still hit. Returns True if `state` changed and must be saved."""
    watch = {s: o for s, o in state.get("opened", {}).items() if o.get("tpsl")}
    if not watch or time.time() < _tpsl_idle_until.get(label, 0):
        return False
    code, pos = _positions_cached()  # the background snapshot: the check itself makes no broker call
    if code != 200 or not isinstance(pos, list):
        return False
    # nothing open to guard: pause briefly
    live = any(p["symbol"] in watch and p["net_qty"] and p["product"] == watch[p["symbol"]]["tpsl"]["product"] for p in pos)
    _tpsl_idle_until[label] = 0 if live else time.time() + 3  # the check no longer calls the broker, so a short pause is enough
    dirty = False
    timeout = TPSL_EXIT_TIMEOUT  # its own, short: the webhook's exit_timeout is for entries and the square-off
    for p in pos:
        sym, o = p["symbol"], watch.get(p["symbol"])
        net = p["net_qty"]
        if o and not net and (o.pop("exit_first_ts", None) is not None):  # closed: no longer a stuck exit
            o.pop("exit_tries", None)
            dirty = True
        if not o or not net or p["product"] != o["tpsl"]["product"]:
            continue
        w = o["tpsl"]
        # the live market-feed price first (fresh every tick); the broker's own price from the snapshot only as a fallback
        avg, px = p["avg_price"], _feed_price(p) or p["last_price"]
        if avg <= 0 or px is None or px <= 0:
            continue
        long_ = net > 0
        tick = o.get("tick") or 0.05
        if "tp_pct" in w:  # percentages are applied to the actual fill price
            tp_p = round(round(avg * (1 + (1 if long_ else -1) * w["tp_pct"] / 100) / tick) * tick, 2)
            sl_p = round(round(avg * (1 - (1 if long_ else -1) * w["sl_pct"] / 100) / tick) * tick, 2)
        else:  # absolute prices given by the user
            tp_p, sl_p = w["tp"], w["sl"]
        prev = o.get("tpsl_exit")
        if prev and timeout and time.time() - prev["ts"] > timeout:
            if order_status(prev["order_id"], confirm=True) in OPEN_STATUSES:
                cc, cb = broker.cancel_order(prev["order_id"])
                auto_log(event="tpsl_exit_timeout", webhook=label, symbol=sym, order_id=prev["order_id"],
                         after=timeout, http=cc, response=cb, gave_up=False)
                if cc == 200:  # the next scan re-reads the position (it may have part-filled) and sends a fresh exit if the TP/SL is still hit
                    o.pop("tpsl_exit", None)
                    dirty = True
                continue
        hit = ("TP" if px >= tp_p else "SL" if px <= sl_p else None) if long_ else \
              ("TP" if px <= tp_p else "SL" if px >= sl_p else None)
        if not hit:
            continue
        if prev:  # one exit order in flight at a time; resend only if the previous one died
            if time.time() - prev["ts"] < TPSL_RETRY_WAIT:
                continue
            st = order_status(prev["order_id"])
            if st is None or st in (*OPEN_STATUSES, "FILLED"):
                continue
        try:  # the snapshot can be a few seconds old: confirm the position is still open (and its size) before exiting
            fc, fresh = broker.positions()
        except requests.RequestException:
            fc, fresh = 0, None
        if fc == 200 and isinstance(fresh, list):
            _pos_cache[broker.name] = {"ts": time.time(), "pos": fresh}
            fp = next((x for x in fresh if x["symbol"] == sym and x["product"] == p["product"]), None)
            if not fp or not fp["net_qty"] or (fp["net_qty"] > 0) != long_:
                continue  # already closed (e.g. by hand): sending an exit now would open a new position
            net = fp["net_qty"]
        # (if the broker can't be reached, exit with the snapshot's quantity: protecting the position comes first)
        cid = uuid.uuid4().hex[:20]
        order = exit_order(rules, "SELL" if long_ else "BUY", p, abs(net), tick, cid)
        audit("auto_tpsl_submit", reason=hit, price=px, avg=avg, tp=tp_p, sl=sl_p, order=order)
        o.setdefault("exit_first_ts", time.time())  # when this position's exit first went out: the Home page warns if it is still open long after
        o["exit_tries"] = o.get("exit_tries", 0) + 1
        dirty = True
        try:
            c, b = broker.place_order(order)
        except requests.RequestException as e:  # a network error is a failed attempt, retried on the next scan
            c, b = 599, {"error": f"network error: {e}"}
        audit("auto_tpsl_result", code=c, body=b, correlationId=cid)
        auto_log(event="tpsl_exit", webhook=label, symbol=sym, reason=hit, price=px, avg=avg,
                 tp=tp_p, sl=sl_p, http=c, response=b)
        if c == 200 and isinstance(b, dict) and b.get("order_id"):
            o["tpsl_exit"] = {"order_id": b["order_id"], "ts": time.time(), "reason": hit}
            o["exit_sent"] = o.get("exit_sent", 0) + 1
            dirty = True
    return dirty


def entry_timeout_scan(state, label, rules):
    """Cancel an entry still unfilled after the timeout. Market / limit: that is all (a missed entry is just no
    position). Market + cancel & resend: if nothing at all filled, place a fresh market order, up to MAX_RESENDS.
    A part-filled entry keeps its filled part (TP/SL keeps watching it) and is never re-sent."""
    timeout = rules["exit_timeout"]
    if not timeout:
        return False
    resend = rules["order_method"] == "market_resend"
    dirty = False
    for sym, o in state.get("opened", {}).items():
        if o.get("entry_cancelled") or not o.get("entry_ts") or time.time() - o["entry_ts"] <= timeout:
            continue
        cancelled = False
        for oid in o.get("order_ids", []):
            if order_status(oid, confirm=True) in OPEN_STATUSES:
                cc, cb = broker.cancel_order(oid)
                cancelled = cancelled or cc == 200
                auto_log(event="entry_timeout", webhook=label, symbol=sym, order_id=oid, after=timeout, http=cc, response=cb)
        o["entry_cancelled"] = True
        dirty = True
        prm = o.get("entry_params")
        if not (resend and cancelled and prm and o.get("entry_sent", 1) <= MAX_RESENDS):
            continue
        code, pos = broker.positions()
        if code != 200 or not isinstance(pos, list) or any(p["symbol"] == sym and p["net_qty"] for p in pos):
            continue  # something filled (or we can't tell): never re-send on top of it
        cid = uuid.uuid4().hex[:20]
        order = broker.make_order(side=prm["side"], exchange=prm["exchange"], product=prm["product"],
                                  order_type="MARKET", security_id=prm["security_id"], qty=prm["qty"], correlation_id=cid)
        audit("auto_order_submit", path="/orders", order=order, resend=o.get("entry_sent", 1))
        c, b = broker.place_order(order)
        audit("auto_order_result", code=c, body=b, correlationId=cid)
        auto_log(event="entry_resend", webhook=label, symbol=sym, attempt=o.get("entry_sent", 1) + 1, http=c, response=b)
        if c == 200 and isinstance(b, dict) and b.get("order_id"):
            o["order_ids"].append(b["order_id"])
            o["entry_ts"], o["entry_cancelled"] = time.time(), False
            o["entry_sent"] = o.get("entry_sent", 1) + 1
    return dirty


def tpsl_check(now, hook):
    if hook["rules"]["mode"] != "live":
        paper_scan(hook, now)
        return
    hb = hook_broker(hook)
    if hb is None:  # its broker was removed: nothing to watch with
        return
    with use_broker(hb):
        _tpsl_check_live(now, hook)


def _tpsl_check_live(now, hook):
    state = auto_state(now.strftime("%Y-%m-%d"), hook)
    if state.get("exit_done") and not state.get("exit_gave_up"):  # a finished square-off has nothing left to watch; a gave-up one still does
        return
    dirty = entry_timeout_scan(state, hook["name"], hook["rules"])
    dirty = tpsl_scan(state, hook["name"], hook["rules"]) or dirty
    if dirty:
        db.set_state(hook_scope(hook), state)


MANUAL_SCOPE = "manual"
MANUAL_RULES = {"order_method": "market", "exit_timeout": 0, "limit_buffer": 0.0}  # manual orders use plain market exits


def manual_state(today):
    st = db.get_state(MANUAL_SCOPE)
    return st if st and st.get("date") == today else {"date": today, "opened": {}}


def tpsl_check_manual(now):
    state = manual_state(now.strftime("%Y-%m-%d"))
    if tpsl_scan(state, "Manual", MANUAL_RULES):
        db.set_state(MANUAL_SCOPE, state)


def tpsl_loop():
    while True:
        time.sleep(1)  # prices come from the live feed and positions from the background snapshot, so a check is cheap
        try:
            now = datetime.datetime.now(IST)  # no clock window: the watcher guards any open tracked position, whatever the hour
            for hook in load_hooks():
                try:
                    with _auto_lock:
                        tpsl_check(now, hook)
                except Exception as e:
                    print("tpsl error:", hook["name"], repr(e), flush=True)
            try:
                with _auto_lock:
                    tpsl_check_manual(now)
            except Exception as e:
                print("tpsl manual error:", repr(e), flush=True)
        except Exception as e:
            print("tpsl loop error:", repr(e), flush=True)


@app.post("/alert/<secret>")
def alert(secret):
    hook = next((h for h in load_hooks() if hmac.compare_digest(secret, h["secret"])), None)
    if not hook:
        return bad("not found", 404)
    payload = request.get_json(force=True, silent=True)
    if not isinstance(payload, dict):
        return bad("JSON object expected")
    with _auto_lock:
        return jsonify(run_auto(payload, hook, request.get_data(as_text=True)))


def _hook_pnl(h, today, pos):
    """Today's P&L of webhook `h` and the entry value it is measured against: its paper trades plus the live
    positions it placed (`pos` = its broker's positions, None when unreadable)."""
    pnl = base = 0.0
    for t in _paper_today():
        if t["hook"] == h["id"] and t["status"] != "expired":
            p = _paper_position(t)
            pnl += p["realized_pnl"] + p["unrealized_pnl"]
            base += p["buy_avg"] * p["buy_qty"] if p["buy_qty"] else p["sell_avg"] * p["sell_qty"]
    own = {d.get("symbol") for e in _read_auto_log(today) if e.get("webhook") == h["name"]
           for d in e.get("decisions", []) if d.get("action") == "PLACED"}
    for p in pos or []:
        if p.get("symbol") in own:
            pnl += p["realized_pnl"] + p["unrealized_pnl"]
            base += p["buy_avg"] * p["buy_qty"] if p["buy_qty"] > 0 else p["sell_avg"] * p["sell_qty"]
    return round(pnl, 2), round(base, 2)


def _hook_json(h, today, posmap=None):
    st = auto_state(today, h)
    pnl, base = _hook_pnl(h, today, _hook_pos(posmap, h) if posmap else None)
    alerts = sum(1 for e in _read_auto_log(today) if e.get("webhook") == h["name"] and e.get("event") == "alert"
                 for d in e.get("decisions", []) if d.get("action") in ("PLACED", "DRY-RUN would place"))  # orders today's alerts led to, paper ones too
    return {"alerts": alerts, "pnl": pnl, "pnl_pct": round(pnl / base * 100, 2) if base > 0 else 0.0,
            "id": h["id"], "name": h["name"], "url": f"{request.host_url}alert/{h['secret']}", "rules": h["rules"],
            "resets": db.resets_today(h["id"], datetime.datetime.strptime(today, "%Y-%m-%d").replace(tzinfo=IST).timestamp()),
            "today": {"trades": st["trades"], "capital": round(st["capital"], 2), "exit_done": bool(st.get("exit_done")),
                      "max_trades": day_limit(h["rules"], st, "trades"), "max_capital": day_limit(h["rules"], st, "capital")}}


def _hook_name(d, hooks, me=None):
    name = clean_name(d.get("name"))
    if not name:
        raise ValueError("name required")
    if any(h["name"].lower() == name.lower() for h in hooks if h["id"] != me):
        raise ValueError("a webhook with this name already exists")
    return name


_perf_cache = {"ts": 0, "data": None}
_perf_cache_live = {"ts": 0, "data": None}  # the same without paper trades (Analysis page)


def _log_order_ids():
    """webhook name -> set of order ids the automation placed (entries, TP/SL exits, square-off exits)."""
    import re
    ids, first = {}, None
    for e in _read_auto_log():
        name = e.get("webhook") or "Default"
        s = ids.setdefault(name, set())
        day = _log_day(e)
        first = day if first is None or day < first else first
        if e.get("event") == "alert":
            for d in e.get("decisions") or []:
                oid = (d.get("response") or {}).get("order_id") or (d.get("response") or {}).get("orderId")  # orderId: pre-adapter logs
                if d.get("action") == "PLACED" and oid:
                    s.add(str(oid))
        elif e.get("event") == "manual":  # an order from the Place order form
            b = e.get("body") or {}
            oid = b.get("order_id") or b.get("orderId")
            if oid:
                s.add(str(oid))
        elif e.get("event") == "tpsl_exit":
            oid = (e.get("response") or {}).get("order_id") or (e.get("response") or {}).get("orderId")
            if oid:
                s.add(str(oid))
        elif e.get("event") == "exit":
            for st in e.get("steps") or []:
                s.update(re.findall(r"'order(?:_id|Id)': '?(\w+)", str(st)))
    return ids, first


def _perf(with_paper=True):
    """Per-webhook realised P&L by day, from the broker's trade history matched to the order ids in the log."""
    cache = _perf_cache if with_paper else _perf_cache_live
    if cache["data"] is not None and time.time() - cache["ts"] < 60:
        return cache["data"]
    by_name, first = _log_order_ids()
    ids = {}  # hook id -> order ids, across the hook's current name and every name it used to have
    for h in load_hooks():
        names = {h["name"], *h.get("aliases", [])} | ({"Default"} if h["id"] == "default" else set())
        ids[h["id"]] = set().union(*(by_name.get(n, set()) for n in names))
    ids["manual"] = set(by_name.get("Manual", set()))  # orders placed by hand, on the broker that was active
    today = datetime.datetime.now(IST).strftime("%Y-%m-%d")
    by_broker = {}  # broker name -> its trade history, fetched once and only when a live webhook of that broker has orders

    def trades_of(b):
        if b.name in by_broker:
            return by_broker[b.name]
        trades = []
        with use_broker(b):
            for page in range(20):
                code, body = broker.trades(first or today, today, page)
                if code != 200 or not isinstance(body, list):
                    if page == 0:
                        why = body.get("error") if isinstance(body, dict) else None  # e.g. "Token expired, please renew"
                        raise RuntimeError(why or f"trade history unavailable ({b.name}, {code})")
                    break
                if not body:
                    break
                trades += body
            code, tod = broker.trades_today()  # the history endpoint may not include the current day
        seen = {(t["order_id"], t["trade_id"], t["time"]) for t in trades}
        if code == 200 and isinstance(tod, list):
            trades += [t for t in tod if (t["order_id"], t["trade_id"], t["time"]) not in seen]
        by_broker[b.name] = trades
        return trades

    hook_by_id = {h["id"]: h for h in load_hooks()}
    tagged = set().union(*ids.values())  # every order id some webhook (or a manual order) placed
    pools, used = {}, set()  # broker name -> {(day, symbol): fills nobody placed}; fills already given to a trade

    def untagged(b):
        if b.name not in pools:
            p = pools[b.name] = {}
            for t in trades_of(b):
                if t["order_id"] not in tagged:
                    p.setdefault((t["time"][:10], t["symbol"]), []).append(t)
        return pools[b.name]

    out = {}
    for name, oids in ids.items():
        paper = paper_trades(name)
        by = {}  # (day, symbol) -> [buy qty, buy value, sell qty, sell value]
        hb = (_active if name == "manual" else hook_broker(hook_by_id[name])) if oids else None
        for t in (trades_of(hb) if hb else []):
            if t["order_id"] not in oids:
                continue
            k = (t["time"][:10], t["symbol"])
            a = by.setdefault(k, [0, 0.0, 0, 0.0])
            q, v = t["qty"], t["qty"] * t["price"]
            if t["side"] == "BUY":
                a[0] += q; a[1] += v
            else:
                a[2] += q; a[3] += v
        if hb:  # an exit placed outside the automation (Positions page, broker app) is not in the log: it closes the trade
            pool = untagged(hb)  # when the same day's untagged fills in the opposite direction offset the open quantity exactly
            for k, a in by.items():
                diff = a[0] - a[2]
                if diff == 0:
                    continue
                side = "SELL" if diff > 0 else "BUY"
                fills = [t for t in pool.get(k, []) if t["side"] == side and id(t) not in used]
                if fills and sum(t["qty"] for t in fills) == abs(diff):
                    for t in fills:
                        used.add(id(t))
                        if side == "BUY":
                            a[0] += t["qty"]; a[1] += t["qty"] * t["price"]
                        else:
                            a[2] += t["qty"]; a[3] += t["qty"] * t["price"]
        closed_list, wins, closed, open_ = [], 0, 0, 0
        for (day, sym), (bq, bv, sq, sv) in sorted(by.items()):
            if bq != sq or not bq:
                open_ += 1  # not squared off yet: no realised P&L
                continue
            pnl = round(sv - bv, 2)
            closed += 1
            wins += pnl > 0
            closed_list.append((day, sym, pnl))  # one entry per closed trade, in day order
        for t in (paper if with_paper else []):  # demo (paper) trades of this webhook
            if t["status"] == "closed":
                closed += 1
                wins += t["pnl"] > 0
                closed_list.append((t["day"], t["symbol"], t["pnl"]))
            else:
                open_ += 1
        closed_list.sort(key=lambda x: x[0])
        cum, pts = 0.0, []
        for day, sym, pnl in closed_list:
            cum = round(cum + pnl, 2)
            pts.append({"date": day, "symbol": sym, "pnl": pnl, "cum": cum})
        out[name] = {"points": pts, "trades": closed, "wins": wins, "open": open_, "total": cum}
    cache.update(ts=time.time(), data=out)
    return out


@app.get("/api/webhooks/perf")
def webhooks_perf():
    try:
        data = _perf(with_paper=request.args.get("paper") != "0")
    except (RuntimeError, requests.RequestException) as e:
        return bad(str(e), 502)
    empty = {"points": [], "trades": 0, "wins": 0, "open": 0, "total": 0}
    return jsonify({k: data.get(k, empty) for k in [h["id"] for h in load_hooks()] + ["manual"]})


@app.get("/api/webhooks")
def list_webhooks():
    today = datetime.datetime.now(IST).strftime("%Y-%m-%d")
    hooks = load_hooks()
    posmap = {}
    for h in hooks:  # each broker's positions once, for the per-webhook P&L
        hb = hook_broker(h)
        if hb is not None and hb.name not in posmap:
            try:
                with use_broker(hb):
                    code, body = broker.positions()
                posmap[hb.name] = body if code == 200 and isinstance(body, list) else None
            except Exception:
                posmap[hb.name] = None
    return jsonify([_hook_json(h, today, posmap) for h in hooks])


@app.post("/api/webhooks")
def add_webhook():
    with _lock:
        hooks = load_hooks()
        if len(hooks) >= MAX_HOOKS:
            return bad(f"at most {MAX_HOOKS} webhooks")
        d = request.get_json(silent=True) or {}
        try:
            name = _hook_name(d, hooks)
            rules = validate_auto(d)
        except ValueError as e:
            return bad(str(e))
        h = {"id": uuid.uuid4().hex[:8], "name": name, "secret": secrets.token_urlsafe(24), "rules": rules}
        save_hooks(hooks + [h])
    audit("webhook_added", id=h["id"], name=name)
    return jsonify(_hook_json(h, datetime.datetime.now(IST).strftime("%Y-%m-%d")))


@app.get("/api/webhooks/defaults")
def get_defaults():
    return jsonify(load_defaults())


@app.post("/api/webhooks/defaults")
def save_defaults():
    try:
        rules = validate_auto(request.get_json(silent=True) or {})
    except ValueError as e:
        return bad(str(e))
    rules["enabled"] = False
    with _lock:
        write_private(HOOKS_FILE, {**read_json(HOOKS_FILE), "defaults": rules})
    audit("webhook_defaults", **rules)
    return jsonify(rules)


@app.post("/api/webhooks/<hid>")
def save_webhook(hid):
    d = request.get_json(silent=True) or {}
    with _lock:
        hooks = load_hooks()
        h = next((x for x in hooks if x["id"] == hid), None)
        if not h:
            return bad("not found", 404)
        try:
            old = h["name"]
            h["name"] = _hook_name(d, hooks, hid)
            if h["name"] != old:  # keep past log entries (which store the name) attached to this webhook
                h["aliases"] = sorted({*h.get("aliases", []), old})
                _perf_cache["data"] = None
            h["rules"] = validate_auto(d)
        except ValueError as e:
            return bad(str(e))
        save_hooks(hooks)
        audit("auto_rules", webhook=h["name"], **h["rules"])
    return jsonify(_hook_json(h, datetime.datetime.now(IST).strftime("%Y-%m-%d")))


@app.post("/api/webhooks/<hid>/extend")
def extend_daily(hid):
    """Raise or lower one of a webhook's limits for TODAY only (`amount` may be negative). Never changes the saved rules:
    the change sits in today's state row and is gone tomorrow."""
    d = request.get_json(silent=True) or {}
    what = d.get("what")
    if what not in LIMIT_RULES:
        return bad("what must be trades, capital, positions or loss")
    try:
        amount = float(d.get("amount"))
    except (TypeError, ValueError):
        return bad("amount must be a number")
    whole = what in ("trades", "positions")
    if amount == 0 or (whole and amount != int(amount)):
        return bad("enter a whole number, not 0" if whole else "enter an amount, not 0")
    amount = int(amount) if whole else amount
    if abs(amount) > (1000 if whole else 100_000_000):
        return bad("that is too large")
    key = "extra_" + what
    with _lock:
        h = next((x for x in load_hooks() if x["id"] == hid), None)
        if not h:
            return bad("not found", 404)
        st = auto_state(datetime.datetime.now(IST).strftime("%Y-%m-%d"), h)
        if day_limit(h["rules"], st, what) + amount < 0:
            return bad("today's limit cannot go below 0")
        was = st.get(key, 0)
        st[key] = was + amount
        db.set_state(hook_scope(h), st)
    audit("webhook_daily_limit_changed", id=hid, name=h["name"], what=what, change=amount, extra_today=st[key], ip=request.remote_addr)
    return jsonify(ok=True)


@app.post("/api/webhooks/<hid>/toggle")
def toggle_webhook(hid):
    """Switch one webhook on or off without touching its other rules. Body: {"enabled": true|false}."""
    d = request.get_json(silent=True) or {}
    if not isinstance(d.get("enabled"), bool):
        return bad("enabled must be true or false")
    with _lock:
        hooks = load_hooks()
        h = next((x for x in hooks if x["id"] == hid), None)
        if not h:
            return bad("not found", 404)
        h["rules"]["enabled"] = d["enabled"]
        save_hooks(hooks)
    audit("webhook_toggled", id=hid, name=h["name"], enabled=d["enabled"], ip=request.remote_addr)
    return jsonify(_hook_json(h, datetime.datetime.now(IST).strftime("%Y-%m-%d")))


@app.post("/api/webhooks/<hid>/reset")
def reset_limits(hid):
    """Reset today's usage for one webhook: trades and capital used back to 0, cooldowns cleared, and any
    one-day limit changes (the +/- on the Home page) dropped, so the saved limits apply in full again.
    Open positions and the exit/TP-SL tracking are left alone. The daily-loss limit follows the broker's
    real P&L, which cannot be reset."""
    with _lock:
        h = next((x for x in load_hooks() if x["id"] == hid), None)
        if not h:
            return bad("not found", 404)
        with _auto_lock:
            st = auto_state(datetime.datetime.now(IST).strftime("%Y-%m-%d"), h)
            was = {"trades": st["trades"], "capital": st["capital"]}
            st["trades"], st["capital"], st["last"] = 0, 0.0, {}
            for k in [k for k in st if k.startswith("extra_")]:
                del st[k]
            db.set_state(hook_scope(h), st)
        raw = read_json(HOOKS_FILE).get("hooks") or []  # count the reset on the saved hook
        for x in raw:
            if x["id"] == hid:
                x["resets"] = int(x.get("resets", 0)) + 1
        save_hooks(raw)
    audit("webhook_limits_reset", id=hid, name=h["name"], was=was, ip=request.remote_addr)
    return jsonify(_hook_json(h, datetime.datetime.now(IST).strftime("%Y-%m-%d")))


@app.post("/api/webhooks/<hid>/delete")
def delete_webhook(hid):
    with _lock:
        hooks = load_hooks()
        h = next((x for x in hooks if x["id"] == hid), None)
        if not h:
            return bad("not found", 404)
        save_hooks([x for x in hooks if x["id"] != hid])
    audit("webhook_deleted", id=hid, name=h["name"])
    return jsonify(ok=True)


def _log_day(e):
    return datetime.datetime.fromtimestamp(e.get("ts", 0), IST).strftime("%Y-%m-%d")


def _manual_orders():
    """Orders placed from the Place order form, rebuilt from the audit log (submit + result share a correlationId)."""
    subs = {}
    for e in db.audit_events("order_submit", "order_result", "order_error"):
        cid = (e.get("order") or {}).get("correlationId") or e.get("correlationId")
        if e.get("event") == "order_submit" and cid:
            o = e.get("intent")
            if not o:  # entry logged before the adapter layer: rebuild from the native Dhan payload
                n = e.get("order") or {}
                o = {"side": n.get("transactionType"), "qty": n.get("quantity"), "price": n.get("price"),
                     "order_type": n.get("orderType"), "security_id": n.get("securityId"),
                     "exchange": n.get("exchangeSegment")}
            sc = next((c for c in _scrips if c["security_id"] == str(o.get("security_id"))
                       and c["exchange"] == o.get("exchange")), None)
            subs[cid] = {"ts": e["ts"], "event": "manual", "webhook": "Manual", "mode": "live",
                         "symbol": sc["symbol"] if sc else str(o.get("security_id")), "order": o, "ref_price": e.get("ref_price"), "tp": e.get("tp"), "sl": e.get("sl")}
        elif e.get("event") in ("order_result", "order_error") and cid in subs:
            subs[cid].update(code=e.get("code", 0), body=e.get("body") or {"error": e.get("error")})
    return list(subs.values())


def _read_auto_log(day=None):
    """Automation log plus manual orders, oldest first; `day` (YYYY-MM-DD, IST) limits it to one day."""
    out = db.auto_log_entries(day) + _manual_orders()
    if day:
        out = [e for e in out if _log_day(e) == day]
    return sorted(out, key=lambda e: e.get("ts", 0))


@app.get("/api/auto/log")
def auto_log_tail():
    today = datetime.datetime.now(IST).strftime("%Y-%m-%d")
    day = request.args.get("date") or today
    try:
        datetime.datetime.strptime(day, "%Y-%m-%d")
    except ValueError:
        return bad("date must be YYYY-MM-DD")
    return jsonify(list(reversed(_read_auto_log(day)))[:500])


@app.get("/api/auto/alert/latest")
def auto_alert_latest():
    """Newest webhook alert's id/ts; the page polls this to play a sound when it changes.
    One DB read per second at most, however many tabs are polling."""
    now = time.monotonic()
    if now - _latest_alert[0] > 1:
        a = db.latest_alert()
        _latest_alert[:] = [now, a[0] if a else 0, a[1] if a else 0, db.latest_log_id()]
    out = {"id": _latest_alert[1], "ts": _latest_alert[2], "log": _latest_alert[3]}
    for k in ("alerts", "logs"):  # alerts since the id each nav tab was last viewed at (for the tab's number badge)
        since = request.args.get("since_" + k, type=int)
        out["new_" + k] = db.count_alerts_since(since) if since is not None and since < out["id"] else 0
    return jsonify(out)


_latest_alert = [-10, 0, 0, 0]  # [fetched_at, newest alert id, its ts, newest log row id]


@app.get("/api/auto/log/dates")
def auto_log_dates():
    days = db.auto_log_days() | {_log_day(e) for e in _manual_orders()}
    days.add(datetime.datetime.now(IST).strftime("%Y-%m-%d"))
    return jsonify(sorted(days, reverse=True))


FAVICON = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
           '<path fill="#FFC107" d="M13.5 1 4 13.5h6.2L8.8 23 20 9.5h-6.6z"/></svg>')


@app.get("/favicon.svg")
@app.get("/favicon.ico")
def favicon():
    return FAVICON, 200, {"Content-Type": "image/svg+xml"}


@app.get("/")
def index():
    return _page_response()


_page_cache = {}


def _page():
    import html
    with open(os.path.join(HERE, "ui", "index.html"), encoding="utf-8") as f:
        return f.read().replace("{{APP_NAME}}", html.escape(os.environ.get("APP_NAME", "Orders")))


def _page_response():
    """The page is the same static shell for everyone (no secrets), so it is cached in memory and the browser
    revalidates it with an ETag: an unchanged page costs a 304 with no body. Editing the file takes effect at once."""
    mtime = os.stat(os.path.join(HERE, "ui", "index.html")).st_mtime_ns
    if _page_cache.get("mtime") != mtime:
        import hashlib
        body = _page()
        _page_cache.update(mtime=mtime, body=body, etag=hashlib.sha1(body.encode()).hexdigest()[:16])
    resp = make_response(_page_cache["body"])
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    resp.headers["Cache-Control"] = "no-cache"
    resp.set_etag(_page_cache["etag"])
    return resp.make_conditional(request)


if __name__ == "__main__":
    load_scrips()
    port = int(os.environ.get("UI_PORT", 8081))
    host = os.environ.get("UI_HOST", "127.0.0.1")
    print(f"UI on {host}:{port}, {len(_scrips)} instruments", flush=True)
    threading.Thread(target=exit_loop, daemon=True).start()
    threading.Thread(target=tpsl_loop, daemon=True).start()
    threading.Thread(target=pos_refresh_loop, daemon=True).start()
    from waitress import serve

    serve(app, host=host, port=port, threads=4,
          trusted_proxy="127.0.0.1", trusted_proxy_count=1,
          trusted_proxy_headers={"x-forwarded-for", "x-forwarded-proto"},
          clear_untrusted_proxy_headers=True)
