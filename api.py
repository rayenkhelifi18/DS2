import requests

URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def get_vulnerabilities():
    try:
        respone=requests.get(URL,timeout=20)
        respone.raise_for_status()
        data=respone.json()
        vulnerabilities=data["vulnerabilities"]
        return vulnerabilities
    except requests.exceptions.RequestException:
        print("Erreur de connexion a l'API")
        return []
    except (ValueError,KeyError):
        print("Erreur dans les donnees JSON")
        return []
    