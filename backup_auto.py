"""
backup_auto.py — Sauvegarde automatique Objectif+
===================================================
Ce script se connecte à l'application en production, télécharge toutes les
données et les écrit dans un fichier JSON local.

- Garde 7 backups datés (sauvegarde_objectifplus_AAAA-MM-JJ.json)
- Écrase aussi le fichier "dernier" (sauvegarde_objectifplus.json)
- Alerte dans le log si le nombre d'objectifs chute brutalement

Exécuté automatiquement chaque soir à 23h00 par le Planificateur de tâches
Windows. Le fichier de configuration backup_config.json doit contenir les
identifiants du compte administrateur.
"""

import json
import urllib.request
import urllib.error
import os
import sys
import glob
from datetime import datetime

# ── Chemins ────────────────────────────────────────────────────────────────────
BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE   = os.path.join(BASE_DIR, "backup_config.json")
BACKUP_FILE   = os.path.join(BASE_DIR, "sauvegarde_objectifplus.json")  # toujours le "dernier"
LOG_FILE      = os.path.join(BASE_DIR, "backup.log")
MAX_LOG_LINES = 200   # on garde les 200 dernières lignes de log
MAX_BACKUPS   = 7     # nombre de backups datés à conserver


# ── Utilitaires ────────────────────────────────────────────────────────────────
def log(msg: str):
    """Affiche et enregistre un message horodaté."""
    now  = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    line = f"[{now}] {msg}"
    print(line)
    # Écriture dans le fichier de log
    lines = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, encoding="utf-8") as f:
            lines = f.readlines()
    lines.append(line + "\n")
    # On tronque pour garder uniquement les MAX_LOG_LINES dernières lignes
    if len(lines) > MAX_LOG_LINES:
        lines = lines[-MAX_LOG_LINES:]
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.writelines(lines)


def api_call(url: str, method: str = "GET", data: dict = None, token: str = None):
    """Effectue un appel HTTP vers l'API et renvoie la réponse JSON."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps(data).encode("utf-8") if data else None
    req  = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode())
            return {"error": detail.get("error", f"HTTP {e.code}")}
        except Exception:
            return {"error": f"HTTP {e.code}: {e.reason}"}
    except Exception as exc:
        return {"error": str(exc)}


# ── Programme principal ────────────────────────────────────────────────────────
def main():
    log("── Début sauvegarde Objectif+ ──────────────────────")

    # 1. Lecture de la configuration
    if not os.path.exists(CONFIG_FILE):
        log(f"❌ Fichier de config introuvable : {CONFIG_FILE}")
        log("   Créez backup_config.json avec login et password de l'admin.")
        sys.exit(1)

    with open(CONFIG_FILE, encoding="utf-8") as f:
        cfg = json.load(f)

    api_url  = cfg.get("api_url", "https://objectifplus.vercel.app").rstrip("/")
    login    = cfg.get("login", "").strip()
    password = cfg.get("password", "").strip()

    if not login or not password or login.startswith("VOTRE"):
        log("❌ Identifiants non configurés dans backup_config.json")
        log("   Remplacez VOTRE_IDENTIFIANT_ADMIN et VOTRE_MOT_DE_PASSE.")
        sys.exit(1)

    # 2. Authentification
    log(f"🔐 Authentification sur {api_url} avec le compte «{login}»…")
    auth = api_call(f"{api_url}/api/auth", "POST", {"login": login, "mdp": password})

    if not auth.get("ok"):
        log(f"❌ Authentification échouée : {auth.get('error', str(auth))}")
        sys.exit(1)

    token = auth.get("token")
    if not token:
        log("❌ Token absent dans la réponse du serveur.")
        sys.exit(1)
    log("✅ Authentification réussie.")

    # 3. Téléchargement des données
    log("📥 Téléchargement des données…")
    data = api_call(f"{api_url}/api/data", "GET", token=token)

    if "error" in data:
        log(f"❌ Erreur lors du téléchargement : {data['error']}")
        sys.exit(1)

    # 4. Construction du fichier de sauvegarde
    now    = datetime.now()
    backup = {
        "version":         "sauvegarde_auto",
        "date_sauvegarde": now.strftime("%d/%m/%Y"),
        "heure_sauvegarde": now.strftime("%H:%M:%S"),
        "source":          api_url,
    }
    backup.update(data)   # ajoute users, objectifs, structures, etc.

    nb_users  = len(data.get("users", []))
    nb_obj    = len(data.get("objectifs", []))
    nb_struct = len(data.get("structures", []))

    # 5a. Alerte si les objectifs ont brutalement disparu
    prev_nb_obj = None
    dated_pattern = os.path.join(BASE_DIR, "sauvegarde_objectifplus_????-??-??.json")
    dated_files   = sorted(glob.glob(dated_pattern))
    if dated_files:
        try:
            with open(dated_files[-1], encoding="utf-8") as f:
                prev = json.load(f)
            prev_nb_obj = len(prev.get("objectifs", []))
            if prev_nb_obj > 5 and nb_obj == 0:
                log(f"⚠️  ALERTE : {prev_nb_obj} objectifs hier → 0 aujourd'hui !")
                log("   Possible perte de données — vérifiez Supabase immédiatement.")
        except Exception:
            pass

    # 5b. Écriture du backup daté
    dated_file = os.path.join(BASE_DIR, f"sauvegarde_objectifplus_{now.strftime('%Y-%m-%d')}.json")
    with open(dated_file, "w", encoding="utf-8") as f:
        json.dump(backup, f, ensure_ascii=False, indent=2)

    # 5c. Écriture du fichier "dernier" (compatibilité)
    with open(BACKUP_FILE, "w", encoding="utf-8") as f:
        json.dump(backup, f, ensure_ascii=False, indent=2)

    # 5d. Nettoyage : on ne garde que les MAX_BACKUPS fichiers datés les plus récents
    dated_files = sorted(glob.glob(dated_pattern))
    for old in dated_files[:-MAX_BACKUPS]:
        try:
            os.remove(old)
            log(f"   🗑️  Ancien backup supprimé : {os.path.basename(old)}")
        except Exception:
            pass

    # 6. Résumé
    taille_ko = round(os.path.getsize(BACKUP_FILE) / 1024, 1)
    log(f"✅ Sauvegarde réussie !")
    log(f"   📁 Fichier  : {dated_file}")
    log(f"   👥 Comptes  : {nb_users} utilisateurs")
    log(f"   🎯 Objectifs: {nb_obj}")
    log(f"   🏛️  Structures: {nb_struct}")
    log(f"   💾 Taille   : {taille_ko} Ko")
    log("────────────────────────────────────────────────────")


if __name__ == "__main__":
    main()
