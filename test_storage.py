
from api import get_vulnerabilities
from storage import save_vulnerabilities, load_vulnerabilities

# Recuperer les donnees depuis CISA
vulnerabilities = get_vulnerabilities()

print("Donnees recues :", len(vulnerabilities))

# Enregistrer les donnees
save_vulnerabilities(vulnerabilities)

# Relire les donnees
data = load_vulnerabilities()

print("Donnees dans JSON :", len(data))

if data:
    print("Premiere vulnerabilite :")
    print(data[0])
