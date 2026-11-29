import os, secrets, time
from urllib.parse import urlencode, urlsplit
import requests
from flask import Flask, session, redirect, request, jsonify, abort
from threading import Lock

app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
KEY = os.environ.get("TIKTOK_CLIENT_KEY","")
SECRET = os.environ.get("TIKTOK_CLIENT_SECRET","")
URI = os.environ.get("TIKTOK_REDIRECT_URI","")
READY = bool(KEY and SECRET and os.environ.get("SESSION_SECRET") and urlsplit(URI).scheme == "https" and urlsplit(URI).path == "/oauth/callback")
SCOPES = "user.info.basic,video.upload,video.publish"
TOKENS = {}
LOCK = Lock()
TTL = 1800

@app.after_request
def headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response

@app.get("/health")
def health():
    return {"status":"ok","oauth_configured":READY}

@app.get("/")
def home():
    return '<h1>Aiylin Creator Studio — OAuth test</h1><p>Sandbox authorization only. Publishing not implemented.</p><a href="/oauth/start">Connect TikTok</a>'

@app.get("/oauth/start")
def start():
    if not READY: abort(503,"OAuth not configured")
    state = secrets.token_urlsafe(32)
    session["state"] = state
    session["issued"] = time.time()
    return redirect("https://www.tiktok.com/v2/auth/authorize/?"+urlencode(dict(client_key=KEY,scope=SCOPES,response_type="code",redirect_uri=URI,state=state)))

@app.get("/oauth/callback")
def callback():
    if not READY: abort(503,"OAuth not configured")
    state = session.pop("state", "")
    issued = session.pop("issued", 0)
    if not state or not secrets.compare_digest(state,request.args.get("state","")) or time.time()-issued>600:
        abort(400,"Invalid or expired authorization")
    if request.args.get("error") or not request.args.get("code"):
        abort(400,"Authorization denied")
    try:
        r=requests.post("https://open.tiktokapis.com/v2/oauth/token/",data=dict(client_key=KEY,client_secret=SECRET,code=request.args["code"],grant_type="authorization_code",redirect_uri=URI),timeout=15)
        data=r.json()
        if not r.ok or not data.get("access_token"):
            abort(502,"TikTok token exchange failed")
        p=requests.get("https://open.tiktokapis.com/v2/user/info/",params={"fields":"open_id,display_name,avatar_url"},headers={"Authorization":"Bearer "+data["access_token"]},timeout=15)
        profile=p.json().get("data",{}).get("user",{})
        if not p.ok or not profile.get("open_id") or profile["open_id"]!=data.get("open_id"):
            abort(502,"TikTok profile validation failed")
    except (requests.RequestException, ValueError):
        abort(502,"TikTok connection failed")
    with LOCK:
        now=time.time()
        for k in list(TOKENS):
            if TOKENS[k]["expires"]<=now: TOKENS.pop(k,None)
        TOKENS.pop(session.get("sid"),None)
        sid=secrets.token_urlsafe(32)
        TOKENS[sid]={"token":data["access_token"],"profile":profile,"scope":data.get("scope",""),"expires":now+min(TTL,int(data.get("expires_in",TTL)))}
    session.clear()
    session["sid"]=sid
    session["csrf"]=secrets.token_urlsafe(32)
    return redirect("/account")

@app.get("/account")
def account():
    with LOCK:
        data=TOKENS.get(session.get("sid"))
        if not data or data["expires"]<=time.time(): abort(401)
        return jsonify(profile=data["profile"],scopes=data["scope"],csrf=session["csrf"])

@app.post("/disconnect")
def disconnect():
    if not session.get("csrf") or not secrets.compare_digest(session["csrf"],request.headers.get("X-CSRF-Token","")): abort(403)
    with LOCK:
        data=TOKENS.pop(session.get("sid"),None)
    session.clear()
    if data:
        try:
            r=requests.post("https://open.tiktokapis.com/v2/oauth/revoke/",data=dict(client_key=KEY,client_secret=SECRET,token=data["token"]),timeout=15)
            if not r.ok: return {"local_disconnected":True,"remote_revoked":False},502
        except requests.RequestException:
            return {"local_disconnected":True,"remote_revoked":False},502
    return {"local_disconnected":True}

