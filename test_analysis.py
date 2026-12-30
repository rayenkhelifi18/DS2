
from analysis import search_vulnerability, get_statistics

# Test recherche
print("=== RECHERCHE ===")

keyword = input("Donner CVE ou Vendor : ")

results = search_vulnerability(keyword)

print("Nombre de resultats :", len(results))

for v in results[:5]:
    print("--------------------")
    print("CVE :", v.get("cveID"))
    print("Vendor :", v.get("vendorProject"))
    print("Product :", v.get("product"))


# Test statistiques
print("\n=== STATISTIQUES ===")

total, vendors = get_statistics()

print("Total vulnerabilities :", total)

for vendor, number in sorted(
    vendors.items(),
    key=lambda item: item[1],
    reverse=True
)[:10]:

    print(vendor, ":", number)
