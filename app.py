"""
Objectif+ — Version Vercel / Supabase
Identique à server.py mais adapté pour le déploiement serverless.

Variables d'environnement requises (Vercel > Settings > Environment Variables) :
  SUPABASE_URL   — URL du projet Supabase
  SUPABASE_KEY   — service_role key (pas la anon key)
  OBJP_SECRET    — chaîne aléatoire secrète pour signer les tokens (≥ 32 chars)
"""

import os, json, hashlib, hmac, secrets, time, base64, html, urllib.request, urllib.error
from flask import Flask, request, jsonify, send_from_directory, make_response

# ── Supabase ───────────────────────────────────────────────────────────────────
SUPABASE_URL = os.environ.get("SUPABASE_URL", "")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "")
DEV_SECRET   = "dev-secret-change-me"
SECRET       = os.environ.get("OBJP_SECRET", DEV_SECRET)
RESEND_KEY   = os.environ.get("RESEND_API_KEY", "")
NOTIF_EMAIL  = os.environ.get("NOTIF_EMAIL", "")
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))

if SUPABASE_URL and SUPABASE_KEY:
    from supabase import create_client
    sb = create_client(SUPABASE_URL, SUPABASE_KEY)
    # En ligne, refuser de démarrer avec la clé de signature par défaut
    # (sinon n'importe qui pourrait fabriquer un jeton de connexion).
    if SECRET == DEV_SECRET:
        raise RuntimeError("OBJP_SECRET manquant : définissez-le dans les variables Vercel.")
else:
    sb = None  # mode développement local sans Supabase

app = Flask(__name__)

RESET_TTL = 30 * 60  # 30 minutes

# Rôles
STAFF_ROLES = {"superadmin", "admin", "directeur", "educateur"}
ADMIN_ROLES = {"superadmin", "admin"}
ALL_ROLES   = STAFF_ROLES | {"jeune"}

# Champs d'un compte que seuls certains rôles peuvent modifier
SENSITIVE_USER_FIELDS = {"role", "login", "actif", "structureId", "structureIds", "mustChangePassword"}

# Limites anti-essais répétés
MAX_LOGIN_FAILS  = 5          # échecs de connexion tolérés...
LOGIN_WINDOW_MS  = 15 * 60 * 1000   # ... sur 15 minutes
MAX_RESET_FAILS  = 5          # mauvais codes de réinitialisation tolérés
RESERVED_LOG_ACTIONS = {"connexion", "echec_connexion", "echec_code_reset", "code_reset_genere",
                        "réinitialisation_mdp", "création_utilisateur", "suppression_utilisateur",
                        "suppression_structure", "import_masse_educateurs", "installation_pwa"}


@app.after_request
def security_headers(resp):
    """En-têtes de sécurité ajoutés à toutes les réponses."""
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ── Mots de passe ──────────────────────────────────────────────────────────────

def hash_password(pwd: str) -> str:
    salt = secrets.token_hex(16)
    dk   = hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt.encode(), 260_000)
    return f"pbkdf2:{salt}:{dk.hex()}"

def check_password(pwd: str, hashed: str) -> bool:
    if not hashed or not hashed.startswith("pbkdf2:"):
        return False
    try:
        _, salt, stored = hashed.split(":", 2)
        dk = hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt.encode(), 260_000)
        return hmac.compare_digest(dk.hex(), stored)
    except Exception:
        return False


# ── Tokens HMAC (stateless, pas de stockage serveur) ──────────────────────────

def make_token(user_safe: dict, hours: int = 8) -> str:
    payload = {"u": user_safe, "exp": time.time() + hours * 3600}
    data    = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig     = hmac.new(SECRET.encode(), data.encode(), hashlib.sha256).hexdigest()[:24]
    return f"{data}.{sig}"

def decode_token(token: str):
    if not token:
        return None
    try:
        data, sig = token.rsplit(".", 1)
        expected  = hmac.new(SECRET.encode(), data.encode(), hashlib.sha256).hexdigest()[:24]
        if not hmac.compare_digest(sig, expected):
            return None
        padding = "=" * (-len(data) % 4)
        payload = json.loads(base64.urlsafe_b64decode(data + padding))
        if payload["exp"] < time.time():
            return None
        return payload["u"]
    except Exception:
        return None

def get_requester():
    auth  = request.headers.get("Authorization", "")
    token = auth[7:] if auth.startswith("Bearer ") else ""
    return decode_token(token)

def fresh_requester(d: dict):
    """Utilisateur connecté, relu dans la base (rôle à jour).
    Renvoie None si pas de jeton valide, compte supprimé ou désactivé."""
    tok = get_requester()
    if not tok:
        return None
    user = next((u for u in d.get("users", []) if str(u.get("id")) == str(tok.get("id"))), None)
    if not user or user.get("actif") is False:
        return None
    return {k: v for k, v in user.items() if k != "mdp"}

def recent_fails(d: dict, action: str, login: str, window_ms: int) -> int:
    """Nombre d'échecs récents (journal) pour un identifiant donné."""
    since = int(time.time() * 1000) - window_ms
    login = (login or "").lower()
    return sum(1 for e in d.get("logs", [])
               if e.get("action") == action and e.get("ts", 0) >= since
               and str(e.get("login", "")).lower() == login)


# ── Persistance Supabase ───────────────────────────────────────────────────────

def _default_data():
    return {
        "users": [{
            "id": 1,
            "login": "admin",
            "mdp": hash_password("Admin2025!"),
            "role": "admin",
            "prenom": "Administrateur",
            "structureId": None,
            "avatar": "⚙️",
            "couleur": "#7c3aed"
        }],
        "objectifs":   [],
        "recompenses": [],
        "echanges":    [],
        "structures":  [],
        "logs":        []
    }

def load_data() -> dict:
    if not sb:
        return _default_data()
    last_exc = None
    for attempt in range(3):          # 3 tentatives max
        try:
            res = sb.table("app_data").select("data").eq("id", "main").execute()
            if res.data:
                return res.data[0]["data"]
            # Première utilisation : on initialise la base
            data = _default_data()
            sb.table("app_data").insert({"id": "main", "data": data}).execute()
            return data
        except Exception as e:
            last_exc = e
            if attempt < 2:
                time.sleep(0.8 * (attempt + 1))  # 0.8s puis 1.6s avant de réessayer
    raise RuntimeError(f"Supabase indisponible après 3 tentatives : {last_exc}") from last_exc

def save_data(data: dict):
    if not sb:
        return
    sb.table("app_data").upsert({"id": "main", "data": data}).execute()

def strip_passwords(users: list) -> list:
    return [{k: v for k, v in u.items() if k != "mdp"} for u in users]


# ── Codes de réinitialisation (Supabase) ──────────────────────────────────────

def _get_reset(user_id):
    if not sb:
        return None
    res = sb.table("reset_tokens").select("*").eq("user_id", user_id).execute()
    if not res.data:
        return None
    row = res.data[0]
    if row["expires_at"] < time.time():
        sb.table("reset_tokens").delete().eq("user_id", user_id).execute()
        return None
    return row

def _set_reset(user_id, code):
    if not sb:
        return
    sb.table("reset_tokens").upsert({
        "user_id":     user_id,
        "code":        code,
        "reset_token": None,
        "expires_at":  time.time() + RESET_TTL
    }).execute()

def _update_reset_token(user_id, reset_token):
    if not sb:
        return
    sb.table("reset_tokens").update({"reset_token": reset_token}).eq("user_id", user_id).execute()

def _delete_reset(user_id):
    if not sb:
        return
    sb.table("reset_tokens").delete().eq("user_id", user_id).execute()


# ── Helpers réponses ───────────────────────────────────────────────────────────

def ok(data=None, status=200):
    return jsonify(data or {"ok": True}), status

def err(msg, status=400):
    return jsonify({"ok": False, "error": msg}), status


def log_action(d, action, requester, details=""):
    """Ajoute une entrée dans le journal d'activité (max 500 entrées)."""
    entry = {
        "ts":      int(time.time() * 1000),
        "userId":  requester.get("id"),
        "login":   requester.get("login", "?"),
        "prenom":  requester.get("prenom", ""),
        "nom":     requester.get("nom", ""),
        "role":    requester.get("role", "?"),
        "action":  action,
        "details": details,
    }
    logs = d.setdefault("logs", [])
    logs.insert(0, entry)
    if len(logs) > 500:
        d["logs"] = logs[:500]


# ── Routes statiques ───────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "V5_objectifplus.html")

@app.route("/manifest.json")
def manifest():
    return send_from_directory(BASE_DIR, "manifest.json", mimetype="application/json")

@app.route("/sw.js")
def service_worker():
    resp = make_response(send_from_directory(BASE_DIR, "sw.js"))
    resp.headers["Content-Type"] = "application/javascript"
    return resp

@app.route("/icons/<path:filename>")
def icons(filename):
    mime = "image/svg+xml" if filename.endswith(".svg") else "image/png"
    return send_from_directory(os.path.join(BASE_DIR, "icons"), filename, mimetype=mime)


# ── API : log générique (actions frontend) ───────────────────────────────────

@app.route("/api/log", methods=["POST"])
def api_log():
    requester = get_requester()
    if not requester:
        return err("Non authentifié.", 401)
    b       = request.get_json(force=True) or {}
    action  = str(b.get("action",  ""))[:80]
    details = str(b.get("details", ""))[:300]
    if not action:
        return err("action manquante.", 400)
    # Actions réservées au serveur (sécurité : comptage des échecs, connexions…)
    if action in RESERVED_LOG_ACTIONS:
        return err("action réservée.", 400)
    try:
        d = load_data()
        log_action(d, action, requester, details)
        save_data(d)
    except Exception:
        pass
    return ok()


# ── API : installation PWA ────────────────────────────────────────────────────

@app.route("/api/log-install", methods=["POST"])
def api_log_install():
    requester = get_requester()
    if not requester:
        return err("Non authentifié.", 401)
    b  = request.get_json(force=True) or {}
    ua = b.get("ua", "")[:200]  # user-agent tronqué pour ne pas saturer la base
    try:
        d = load_data()
        log_action(d, "installation_pwa", requester, ua)
        save_data(d)
    except Exception:
        pass  # ne jamais bloquer l'utilisateur pour un log non critique
    return ok()


# ── API : ping (cron quotidien Vercel — maintient Supabase éveillé) ───────────

@app.route("/api/ping", methods=["GET"])
def api_ping():
    """Endpoint appelé par le cron Vercel chaque matin à 6h UTC.
    Effectue une lecture légère sur Supabase pour éviter la mise en pause
    automatique des projets inactifs (politique Supabase free tier).
    """
    status = "ok"
    detail = "no supabase"
    if sb:
        try:
            # Lecture minimale : on récupère juste la première ligne de app_data
            sb.table("app_data").select("id").limit(1).execute()
            detail = "supabase active"
        except Exception as exc:
            status = "error"
            detail = "supabase indisponible"
            print("ping Supabase :", exc)  # visible seulement dans les logs Vercel
    return ok({"ping": status, "detail": detail, "ts": time.time()})


# ── API : données ──────────────────────────────────────────────────────────────

def _same_id(a, b) -> bool:
    return a is not None and b is not None and str(a) == str(b)


def _jeune_view(d: dict, me: dict) -> dict:
    """Données visibles par un jeune : uniquement les siennes et celles de sa structure."""
    sid = me.get("structureId")
    users = []
    for u in d.get("users", []):
        if _same_id(u.get("id"), me.get("id")):
            users.append({k: v for k, v in u.items() if k != "mdp"})
        elif u.get("role") in STAFF_ROLES and (_same_id(u.get("structureId"), sid) or u.get("role") in ADMIN_ROLES):
            # Encadrants : seulement de quoi afficher un nom
            users.append({k: u.get(k) for k in ("id", "prenom", "nom", "role", "avatar", "couleur", "structureId")})
    return {
        "users":       users,
        "objectifs":   [o for o in d.get("objectifs", []) if _same_id(o.get("jeuneId"), me.get("id"))],
        "recompenses": [r for r in d.get("recompenses", [])
                        if r.get("structureId") is None or _same_id(r.get("structureId"), sid)],
        "echanges":    [e for e in d.get("echanges", []) if _same_id(e.get("jeuneId"), me.get("id"))],
        "structures":  [s for s in d.get("structures", []) if _same_id(s.get("id"), sid)],
    }


@app.route("/api/data", methods=["GET"])
def api_data_get():
    try:
        d = load_data()
    except RuntimeError:
        return err("Service momentanément indisponible.", 503)
    me = fresh_requester(d)
    if not me:
        return err("Non authentifié.", 401)
    if me.get("role") not in STAFF_ROLES:
        return ok(_jeune_view(d, me))
    payload = {
        "users":       strip_passwords(d["users"]),
        "objectifs":   d["objectifs"],
        "recompenses": d["recompenses"],
        "echanges":    d["echanges"],
        "structures":  d["structures"],
    }
    if me.get("role") == "superadmin":
        payload["logs"] = d.get("logs", [])
    return ok(payload)


@app.route("/api/backup", methods=["GET"])
def api_backup():
    """Sauvegarde COMPLÈTE (mots de passe chiffrés, tickets, journal inclus).
    Réservée au super-administrateur — utilisée par backup_auto.py."""
    try:
        d = load_data()
    except RuntimeError:
        return err("Service momentanément indisponible.", 503)
    me = fresh_requester(d)
    if not me or me.get("role") != "superadmin":
        return err("Réservé au super-administrateur.", 403)
    return ok({"ok": True, "exported_at": int(time.time()), "data": d})


def _merge_users_staff(d: dict, incoming: list, me: dict):
    """Fusionne les modifications de comptes envoyées par un encadrant,
    en bloquant les changements de droits non autorisés."""
    role = me.get("role")
    existing = {str(u.get("id")): u for u in d["users"]}
    for u in incoming or []:
        ex = existing.get(str(u.get("id")))
        if not ex:
            continue  # la création de comptes passe par /api/users
        is_self = _same_id(ex.get("id"), me.get("id"))
        for k, v in u.items():
            if k in ("mdp", "id"):
                continue
            if k in SENSITIVE_USER_FIELDS and ex.get(k) != v:
                # Personne ne modifie ses propres droits / son identifiant
                if is_self:
                    continue
                # Un super-administrateur ne peut être modifié que par un super-administrateur
                if ex.get("role") == "superadmin" and role != "superadmin":
                    continue
                if k == "role":
                    if role not in ADMIN_ROLES or v not in ALL_ROLES:
                        continue
                    if v == "superadmin" and role != "superadmin":
                        continue
                    if ex.get("role") == "admin" and role != "superadmin":
                        continue
                elif role not in ADMIN_ROLES and ex.get("role") != "jeune":
                    # Éducateurs / directeurs : seulement les comptes jeunes
                    continue
            elif role not in ADMIN_ROLES and not is_self and ex.get("role") in ADMIN_ROLES:
                continue  # un encadrant ne modifie pas la fiche d'un administrateur
            ex[k] = v


def _merge_jeune(d: dict, b: dict, me: dict):
    """Un jeune ne peut modifier que : ses objectifs existants (commentaire,
    demande de validation), ses demandes de récompense, et son profil (avatar…)."""
    my_id = me.get("id")

    # Son profil, hors champs sensibles
    for u in b.get("users") or []:
        if _same_id(u.get("id"), my_id):
            ex = next((x for x in d["users"] if _same_id(x.get("id"), my_id)), None)
            if ex:
                for k, v in u.items():
                    if k not in SENSITIVE_USER_FIELDS and k not in ("mdp", "id", "nom", "prenom"):
                        ex[k] = v

    # Ses objectifs : commentaire + passage "en_cours" → "attente_valid" uniquement
    if "objectifs" in b:
        sent = {str(o.get("id")): o for o in b["objectifs"] or [] if _same_id(o.get("jeuneId"), my_id)}
        for o in d.get("objectifs", []):
            if not _same_id(o.get("jeuneId"), my_id):
                continue
            no = sent.get(str(o.get("id")))
            if not no:
                continue
            if "commentaireJeune" in no:
                o["commentaireJeune"] = str(no.get("commentaireJeune") or "")[:2000]
            if o.get("statut") == "en_cours" and no.get("statut") == "attente_valid":
                o["statut"] = "attente_valid"

    # Ses échanges : peut créer une demande, pas valider ni modifier les autres
    if "echanges" in b:
        known = {str(e.get("id")) for e in d.get("echanges", [])}
        rec_cost = {str(r.get("id")): r.get("cout") for r in d.get("recompenses", [])}
        for e in b["echanges"] or []:
            if str(e.get("id")) in known or not _same_id(e.get("jeuneId"), my_id):
                continue
            if str(e.get("recompenseId")) not in rec_cost:
                continue
            d.setdefault("echanges", []).append({
                "id":           e.get("id"),
                "jeuneId":      my_id,
                "recompenseId": e.get("recompenseId"),
                "pts":          rec_cost[str(e.get("recompenseId"))],
                "date":         time.strftime("%Y-%m-%d"),
                "statut":       "demande",
                "validePar":    None,
            })


@app.route("/api/data", methods=["POST"])
def api_data_post():
    b = request.get_json(force=True) or {}
    try:
        d = load_data()
    except RuntimeError:
        return err("Service momentanément indisponible.", 503)
    me = fresh_requester(d)
    if not me:
        return err("Non authentifié.", 401)

    if me.get("role") not in STAFF_ROLES:
        _merge_jeune(d, b, me)
        save_data(d)
        return ok()

    # Garde-fou : refuser un effacement complet d'une liste (bug ou malveillance)
    for k in ("objectifs", "recompenses", "echanges", "structures"):
        if k in b and isinstance(b[k], list) and not b[k] and len(d.get(k, [])) > 3:
            return err(f"Enregistrement refusé : la liste « {k} » serait entièrement effacée.", 409)

    if "users" in b:
        _merge_users_staff(d, b["users"], me)

    for k in ("objectifs", "recompenses", "echanges"):
        if k in b and isinstance(b[k], list):
            d[k] = b[k]

    if "structures" in b:
        new_structs = list(b["structures"])
        # Protection : ne jamais écraser une structure encore référencée par un utilisateur.
        # Évite l'effacement accidentel lors d'un rechargement sur Supabase dégradé.
        referenced_ids = {u.get("structureId") for u in d["users"] if u.get("structureId") is not None}
        new_ids = {s.get("id") for s in new_structs}
        for s in d.get("structures", []):
            if s.get("id") in (referenced_ids - new_ids):
                new_structs.append(s)
        d["structures"] = new_structs

    save_data(d)
    return ok()


# ── API : authentification ─────────────────────────────────────────────────────

@app.route("/api/auth", methods=["POST"])
def api_auth():
    b     = request.get_json(force=True) or {}
    login = b.get("login", "").strip().lower()
    mdp   = b.get("mdp",   "")
    try:
        d = load_data()
    except RuntimeError:
        return err("Service momentanément indisponible. Veuillez réessayer dans quelques instants.", 503)
    if recent_fails(d, "echec_connexion", login, LOGIN_WINDOW_MS) >= MAX_LOGIN_FAILS:
        return err("Trop de tentatives. Réessayez dans 15 minutes.", 429)
    user  = next((u for u in d["users"] if u["login"].lower() == login), None)
    if user and user.get("actif") is False:
        user = None  # compte désactivé : traité comme un échec
    if user and check_password(mdp, user.get("mdp", "")):
        safe  = {k: v for k, v in user.items() if k != "mdp"}
        token = make_token(safe)
        try:
            log_action(d, "connexion", safe)
            save_data(d)
        except Exception:
            pass  # Ne pas bloquer la connexion si la sauvegarde du log échoue
        return ok({"ok": True, "user": safe, "token": token})
    # Échec — on détermine la cause précise pour le journal
    try:
        if user is None:
            pseudo = {"login": login, "role": "inconnu", "prenom": "", "nom": ""}
            cause  = "Identifiant introuvable ou compte désactivé"
        else:
            pseudo = {k: v for k, v in user.items() if k != "mdp"}
            pseudo["login"] = login  # même clé que pour le comptage des échecs
            cause  = "Mot de passe incorrect"
        log_action(d, "echec_connexion", pseudo, cause)
        save_data(d)
    except Exception:
        pass
    return err("Identifiant ou mot de passe incorrect.", 401)


# ── Notifications email (Resend) ──────────────────────────────────────────────

def send_ticket_email(ticket, edu_name):
    """Envoie un email de notification à l'admin quand un nouveau ticket arrive."""
    if not RESEND_KEY or not NOTIF_EMAIL:
        return
    priorite_label = "🔴 URGENT" if ticket.get("priorite") == "urgente" else "🔵 Normale"
    subject = f"[Objectif+] {'🔴 URGENT — ' if ticket.get('priorite')=='urgente' else ''}Nouveau ticket : {ticket['titre']}"
    # Échappement : le texte saisi ne doit pas pouvoir injecter du HTML dans l'e-mail
    edu_name = html.escape(edu_name)
    ticket = dict(ticket, titre=html.escape(ticket["titre"]), message=html.escape(ticket["message"]))
    html = f"""
<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:20px">
  <div style="background:#7c3aed;padding:16px 20px;border-radius:10px 10px 0 0">
    <h2 style="color:#fff;margin:0">🎫 Nouveau ticket — Objectif+</h2>
  </div>
  <div style="background:#f9f9f9;padding:20px;border:1px solid #e5e7eb;border-radius:0 0 10px 10px">
    <p><strong>De :</strong> {edu_name}</p>
    <p><strong>Titre :</strong> {ticket['titre']}</p>
    <p><strong>Priorité :</strong> {priorite_label}</p>
    <p><strong>Message :</strong></p>
    <blockquote style="background:#fff;border-left:4px solid #7c3aed;padding:10px 16px;margin:8px 0;border-radius:4px;color:#374151">
      {ticket['message'].replace(chr(10), '<br>')}
    </blockquote>
    <a href="https://objectifplus.vercel.app" style="display:inline-block;margin-top:16px;background:#7c3aed;color:#fff;padding:10px 20px;border-radius:8px;text-decoration:none;font-weight:bold">
      Ouvrir Objectif+
    </a>
  </div>
</div>"""
    try:
        payload = json.dumps({
            "from": "Objectif+ <onboarding@resend.dev>",
            "to": [NOTIF_EMAIL],
            "subject": subject,
            "html": html
        }).encode()
        req = urllib.request.Request(
            "https://api.resend.com/emails",
            data=payload,
            headers={"Authorization": f"Bearer {RESEND_KEY}", "Content-Type": "application/json"},
            method="POST"
        )
        urllib.request.urlopen(req, timeout=8)
    except Exception:
        pass  # Ne pas bloquer si l'email échoue


# ── API : tickets ──────────────────────────────────────────────────────────────

@app.route("/api/tickets", methods=["POST"])
def api_create_ticket():
    requester = get_requester()
    if not requester or requester.get("role") not in ("superadmin", "admin", "educateur"):
        return err("Non autorisé.", 403)

    b = request.get_json(force=True) or {}
    titre   = str(b.get("titre",   "")).strip()[:200]
    message = str(b.get("message", "")).strip()[:5000]
    if not titre or not message:
        return err("Titre et message obligatoires.")

    ticket = {
        "id":           int(time.time() * 1000),
        "educateurId":  requester["id"],
        "titre":        titre,
        "message":      message,
        "priorite":     b.get("priorite", "normale"),
        "statut":       "ouvert",
        "date":         time.strftime("%Y-%m-%dT%H:%M:%S"),
        "reponse":      None,
        "reponseDate":  None,
    }

    d = load_data()
    d.setdefault("tickets", []).append(ticket)
    save_data(d)

    edu_name = f"{requester.get('prenom','')} {requester.get('nom','')}".strip() or requester.get("login", "")
    send_ticket_email(ticket, edu_name)

    return ok({"ok": True, "ticket": ticket})


# ── API : utilisateurs ─────────────────────────────────────────────────────────

@app.route("/api/users", methods=["POST"])
def api_create_user():
    d = load_data()
    requester = fresh_requester(d)
    if not requester or requester.get("role") not in ("superadmin", "admin", "educateur"):
        return err("Non autorisé.", 403)

    b = request.get_json(force=True) or {}
    role = b.get("role", "jeune")
    if role not in ALL_ROLES:
        return err("Rôle inconnu.", 400)
    if requester["role"] == "educateur" and role != "jeune":
        return err("Les éducateurs peuvent uniquement créer des comptes jeunes.", 403)
    if role in ADMIN_ROLES and requester["role"] != "superadmin":
        return err("Seul le super-administrateur peut créer un administrateur.", 403)

    login = str(b.get("login", "")).strip().lower()
    mdp   = b.get("mdp",   "")
    if not login or not mdp:
        return err("Identifiant et mot de passe obligatoires.")
    if len(mdp) < 6:
        return err("Au moins 6 caractères requis.")

    if any(u["login"].lower() == login for u in d["users"]):
        return err("Cet identifiant existe déjà.")

    nu = {
        "id":                 int(time.time() * 1000),
        "login":              login,
        "mdp":                hash_password(mdp),
        "role":               role,
        "prenom":             b.get("prenom",      ""),
        "nom":                b.get("nom",         ""),
        "age":                b.get("age")         or None,
        "avatar":             b.get("avatar",      "👤"),
        "couleur":            b.get("couleur",     "#7c3aed"),
        "structureId":        b.get("structureId") or None,
        "structureIds":       b.get("structureIds") or [],
        "mustChangePassword": bool(b.get("mustChangePassword", False)),
    }
    d["users"].append(nu)
    log_action(d, "création_utilisateur", requester,
               f"{nu['role']} {nu.get('prenom','')} {nu.get('nom','')} ({login})")
    save_data(d)
    safe = {k: v for k, v in nu.items() if k != "mdp"}
    return ok({"ok": True, "user": safe})


@app.route("/api/users/bulk", methods=["POST"])
def api_create_users_bulk():
    """Création en masse d'éducateurs (admin/superadmin)."""
    d = load_data()
    requester = fresh_requester(d)
    if not requester or requester.get("role") not in ("superadmin", "admin"):
        return err("Non autorisé.", 403)

    b = request.get_json(force=True) or {}
    users_data   = b.get("users", [])
    default_mdp  = b.get("mdp", "")
    if not users_data or not default_mdp:
        return err("Liste d'utilisateurs et mot de passe obligatoires.")
    if len(default_mdp) < 6:
        return err("Au moins 6 caractères requis.")

    existing_logins = {u["login"].lower() for u in d["users"]}

    created, skipped = [], []
    base_ts = int(time.time() * 1000)
    for i, ub in enumerate(users_data):
        prenom = ub.get("prenom", "").strip()
        nom    = ub.get("nom",    "").strip()
        if not prenom or not nom:
            skipped.append({"reason": "Prénom ou nom manquant", "data": ub})
            continue
        initial = prenom[0].lower()
        login   = f"{initial}.{nom.lower().replace(' ', '-')}"
        if login in existing_logins:
            skipped.append({"reason": f"Login '{login}' déjà existant", "login": login})
            continue
        nu = {
            "id":                 base_ts + i,
            "login":              login,
            "mdp":                hash_password(default_mdp),
            "role":               "educateur",
            "prenom":             prenom,
            "nom":                nom,
            "age":                None,
            "avatar":             ub.get("avatar", "👨‍🏫"),
            "couleur":            ub.get("couleur", "#7c3aed"),
            "structureId":        ub.get("structureId") or None,
            "structureIds":       [],
            "mustChangePassword": True,
        }
        d["users"].append(nu)
        existing_logins.add(login)
        created.append({k: v for k, v in nu.items() if k != "mdp"})

    if created:
        log_action(d, "import_masse_educateurs", requester,
                   f"{len(created)} éducateur(s) créé(s)")
        save_data(d)

    return ok({"ok": True, "created": created, "skipped": skipped})


# Qui peut agir sur le mot de passe de qui (en plus de soi-même lors du 1er changement)
_CAN_MANAGE = {
    "superadmin": {"superadmin", "admin", "directeur", "educateur", "jeune"},
    "admin":      {"directeur", "educateur", "jeune"},
    "directeur":  {"educateur", "jeune"},
    "educateur":  {"jeune"},
}


@app.route("/api/users/<int:uid>/set-password", methods=["POST"])
def api_set_password(uid):
    d = load_data()
    requester = fresh_requester(d)
    if not requester:
        return err("Non autorisé.", 403)

    b       = request.get_json(force=True) or {}
    new_mdp = b.get("newMdp", "")
    if not isinstance(new_mdp, str) or len(new_mdp) < 6:
        return err("Au moins 6 caractères requis.")

    user = next((u for u in d["users"] if _same_id(u.get("id"), uid)), None)
    if not user:
        return err("Utilisateur introuvable.", 404)

    is_self = _same_id(user.get("id"), requester.get("id"))
    if is_self:
        # Changement imposé à la première connexion uniquement
        # (sinon passer par /api/change-password avec l'ancien mot de passe)
        if not user.get("mustChangePassword"):
            return err("Utilisez « Changer mon mot de passe ».", 403)
    elif user.get("role") not in _CAN_MANAGE.get(requester.get("role"), set()):
        return err("Vous ne pouvez pas modifier le mot de passe de ce compte.", 403)

    user["mdp"] = hash_password(new_mdp)
    user["mustChangePassword"] = False
    log_action(d, "réinitialisation_mdp", requester,
               f"Cible : {user.get('prenom','')} {user.get('nom','')} ({user.get('login','')})")
    save_data(d)
    return ok()


@app.route("/api/users/<int:uid>/gen-reset-code", methods=["POST"])
def api_gen_reset_code(uid):
    d = load_data()
    requester = fresh_requester(d)
    if not requester or requester.get("role") not in STAFF_ROLES:
        return err("Non autorisé.", 403)

    user = next((u for u in d["users"] if _same_id(u.get("id"), uid)), None)
    if not user or user["role"] != "jeune":
        return err("Utilisateur introuvable ou non jeune.", 404)

    code = "RESET-" + secrets.token_hex(4).upper()
    _set_reset(user["id"], code)
    log_action(d, "code_reset_genere", requester,
               f"Cible : {user.get('prenom','')} {user.get('nom','')} ({user.get('login','')})")
    save_data(d)
    return ok({"ok": True, "code": code})


@app.route("/api/users/<int:uid>", methods=["DELETE"])
def api_delete_user(uid):
    """Supprime définitivement un utilisateur (superadmin uniquement)."""
    d = load_data()
    requester = fresh_requester(d)
    if not requester or requester.get("role") != "superadmin":
        return err("Seul le super-administrateur peut supprimer des comptes.", 403)
    if _same_id(requester.get("id"), uid):
        return err("Impossible de supprimer votre propre compte.", 400)

    target = next((u for u in d["users"] if _same_id(u.get("id"), uid)), None)
    if not target:
        return err("Utilisateur introuvable.", 404)
    if target.get("role") == "superadmin":
        return err("Impossible de supprimer un super-administrateur.", 403)

    d["users"] = [u for u in d["users"] if not _same_id(u.get("id"), uid)]
    log_action(d, "suppression_utilisateur", requester,
               f"{target.get('role','')} {target.get('prenom','')} {target.get('nom','')} ({target.get('login','')})")
    save_data(d)
    return ok()


@app.route("/api/structures/<int:sid>", methods=["DELETE"])
def api_delete_structure(sid):
    """Supprime une structure (admin/superadmin). Bloqué si des utilisateurs y sont rattachés."""
    d = load_data()
    requester = fresh_requester(d)
    if not requester or requester.get("role") not in ADMIN_ROLES:
        return err("Accès refusé.", 403)

    attached = [u for u in d["users"] if _same_id(u.get("structureId"), sid)]
    if attached:
        return err(
            f"Impossible : {len(attached)} utilisateur(s) sont encore rattachés à cette structure. "
            "Réaffectez-les avant de supprimer.",
            400
        )

    orig_len = len(d.get("structures", []))
    removed  = next((s for s in d.get("structures", []) if _same_id(s.get("id"), sid)), None)
    d["structures"] = [s for s in d.get("structures", []) if not _same_id(s.get("id"), sid)]
    if len(d["structures"]) == orig_len:
        return err("Structure introuvable.", 404)

    log_action(d, "suppression_structure", requester,
               removed.get("nom", str(sid)) if removed else str(sid))
    save_data(d)
    return ok()


# ── API : mots de passe ────────────────────────────────────────────────────────

@app.route("/api/change-password", methods=["POST"])
def api_change_password():
    b = request.get_json(force=True) or {}
    d = load_data()
    requester = fresh_requester(d)
    if not requester:
        return err("Non authentifié.", 401)

    user = next((u for u in d["users"] if _same_id(u.get("id"), requester["id"])), None)
    if not user or not check_password(b.get("currentMdp", ""), user.get("mdp", "")):
        return err("Mot de passe actuel incorrect.")

    new_mdp = b.get("newMdp", "")
    if not isinstance(new_mdp, str) or len(new_mdp) < 6:
        return err("Au moins 6 caractères requis.")

    user["mdp"] = hash_password(new_mdp)
    user["mustChangePassword"] = False
    save_data(d)
    return ok()


@app.route("/api/verify-reset-code", methods=["POST"])
def api_verify_reset():
    b     = request.get_json(force=True) or {}
    login = str(b.get("login", "")).strip().lower()
    code  = str(b.get("code",  "")).strip().upper()

    d    = load_data()
    user = next((u for u in d["users"] if u["login"].lower() == login), None)
    if not user or user["role"] != "jeune":
        return err("Identifiant introuvable ou non autorisé.")

    td = _get_reset(user["id"])
    if not td:
        return err("Code invalide ou expiré.")
    if not hmac.compare_digest(str(td["code"]), code):
        log_action(d, "echec_code_reset", {"login": login, "role": "jeune"}, "Code incorrect")
        # Trop d'essais : le code est annulé, il faudra en générer un nouveau
        if recent_fails(d, "echec_code_reset", login, RESET_TTL * 1000) >= MAX_RESET_FAILS:
            _delete_reset(user["id"])
            save_data(d)
            return err("Trop d'essais : demandez un nouveau code à votre éducateur.", 429)
        save_data(d)
        return err("Code incorrect.")

    reset_token = secrets.token_urlsafe(32)
    _update_reset_token(user["id"], reset_token)
    return ok({"ok": True, "userId": user["id"], "resetToken": reset_token, "prenom": user.get("prenom", "")})


@app.route("/api/reset-password", methods=["POST"])
def api_reset_password():
    b          = request.get_json(force=True) or {}
    uid        = b.get("userId")
    reset_tok  = b.get("resetToken", "")
    new_mdp    = b.get("newMdp",     "")

    if not isinstance(new_mdp, str) or len(new_mdp) < 6:
        return err("Au moins 6 caractères requis.")
    # Le jeton doit être une vraie chaîne non vide (bloque l'envoi de null)
    if not isinstance(reset_tok, str) or len(reset_tok) < 20:
        return err("Token invalide ou expiré.")

    td = _get_reset(uid)
    stored = td.get("reset_token") if td else None
    if not isinstance(stored, str) or not hmac.compare_digest(stored, reset_tok):
        return err("Token invalide ou expiré.")

    d    = load_data()
    user = next((u for u in d["users"] if _same_id(u.get("id"), uid)), None)
    if not user or user.get("role") != "jeune":
        return err("Utilisateur introuvable.")

    user["mdp"] = hash_password(new_mdp)
    user["mustChangePassword"] = False
    save_data(d)
    _delete_reset(uid)
    return ok()


# ── Lancement local ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(debug=True, port=5001)
