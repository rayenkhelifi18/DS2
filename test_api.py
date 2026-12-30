from api import get_vulnerabilities
vulnerabilities=get_vulnerabilities()
print("Nombre de vulnerabilities : ",len(vulnerabilities))
for v in vulnerabilities [:5]:
    print("-------------------------")
    print("CVE ID :", v.get("cveID"))
    print("Vendor :", v.get("vendorProject"))
    print("Product :", v.get("product"))
    print("Date :", v.get("dateAdded"))