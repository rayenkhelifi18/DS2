
from storage import load_vulnerabilities


# Fonction de recherche
def search_vulnerability(keyword):

    vulnerabilities = load_vulnerabilities()
    results = []

    keyword = keyword.lower()

    for v in vulnerabilities:

        cve = v.get("cveID", "").lower()
        vendor = v.get("vendorProject", "").lower()
        product = v.get("product", "").lower()
        name = v.get("vulnerabilityName", "").lower()

        if (keyword in cve or
            keyword in vendor or
            keyword in product or
            keyword in name):

            results.append(v)

    return results


# Fonction statistiques
def get_statistics():

    vulnerabilities = load_vulnerabilities()

    total = len(vulnerabilities)
    vendors = {}

    for v in vulnerabilities:

        vendor = v.get("vendorProject", "Unknown")

        if vendor in vendors:
            vendors[vendor] += 1
        else:
            vendors[vendor] = 1

    return total, vendors
