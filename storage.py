
import json
import os

# Dossier de stockage accessible pour l'utilisateur
DATA_DIR = os.path.join(
    os.environ["LOCALAPPDATA"],
    "CyberThreatIntelligence"
)

FILENAME = os.path.join(DATA_DIR, "vulnerabilities.json")


# Fonction pour lire les donnees
def load_vulnerabilities():

    if not os.path.exists(FILENAME):
        return []

    try:
        with open(FILENAME, "r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, dict):
            return data.get("vulnerabilities", [])

        elif isinstance(data, list):
            return data

        return []

    except (json.JSONDecodeError, OSError):
        print("Erreur de lecture JSON")
        return []


# Fonction pour enregistrer les donnees
def save_vulnerabilities(vulnerabilities):

    old_data = load_vulnerabilities()
    all_data = {}

    # Garder les anciennes donnees
    for v in old_data:
        identifier = (
            v.get("cveID")
            or v.get("cve_id")
            or v.get("id")
        )

        if identifier:
            all_data[identifier] = v

    # Ajouter les nouvelles donnees
    for v in vulnerabilities:
        identifier = (
            v.get("cveID")
            or v.get("cve_id")
            or v.get("id")
        )

        if identifier:
            all_data[identifier] = v

    data = {
        "project": "Cyber Threat Intelligence",
        "dataset_type": "CISA KEV and educational examples",
        "vulnerabilities": list(all_data.values())
    }

    try:
        # Creer le dossier s'il n'existe pas
        os.makedirs(DATA_DIR, exist_ok=True)

        with open(FILENAME, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=4, ensure_ascii=False)

        print("Donnees enregistrees avec succes !")
        print("Nombre total :", len(all_data))
        print("Chemin :", FILENAME)

    except OSError as e:
        print("Erreur d'enregistrement :", e)
