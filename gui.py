
import tkinter as tk
from tkinter import messagebox
from analysis import search_vulnerability, get_statistics
from storage import load_vulnerabilities
from api import get_vulnerabilities
from storage import save_vulnerabilities


def create_gui():

    fen = tk.Tk()
    fen.title("Cyber Threat Intelligence")
    fen.geometry("900x600")
    fen.config(bg="#172033")

    titre = tk.Label(
        fen,
        text="CYBER THREAT INTELLIGENCE",
        font=("Arial", 22, "bold"),
        bg="#172033",
        fg="white"
    )
    titre.pack(pady=25)

    sous_titre = tk.Label(
        fen,
        text="Systeme de collecte et d'analyse des vulnerabilites",
        font=("Arial", 11),
        bg="#172033",
        fg="#9caecb"
    )
    sous_titre.pack()

    # Zone de recherche
    recherche_frame = tk.Frame(fen, bg="#172033")
    recherche_frame.pack(pady=20)

    entree = tk.Entry(recherche_frame, font=("Arial", 12), width=35)
    entree.pack(side="left", padx=5)

    resultat = tk.Text(
        fen,
        width=95,
        height=15,
        font=("Consolas", 10)
    )
    resultat.pack(pady=10)

    # Fonction afficher
    def afficher():
        resultat.delete("1.0", tk.END)
        vulnerabilities = load_vulnerabilities()

        for v in vulnerabilities[:50]:
            resultat.insert(
                tk.END,
                f"CVE : {v.get('cveID', 'N/A')}\n"
                f"Vendor : {v.get('vendorProject', 'N/A')}\n"
                f"Product : {v.get('product', 'N/A')}\n"
                "-----------------------------\n"
            )

    # Fonction recherche
    def rechercher():
        mot = entree.get().strip()

        if not mot:
            messagebox.showwarning("Attention", "Entrer un mot a rechercher")
            return

        resultat.delete("1.0", tk.END)
        results = search_vulnerability(mot)

        if not results:
            resultat.insert(tk.END, "Aucun resultat trouve.")
            return

        for v in results:
            resultat.insert(
                tk.END,
                f"CVE : {v.get('cveID', 'N/A')}\n"
                f"Vendor : {v.get('vendorProject', 'N/A')}\n"
                f"Product : {v.get('product', 'N/A')}\n"
                f"Date : {v.get('dateAdded', 'N/A')}\n"
                "-----------------------------\n"
            )

    # Fonction statistiques
    def statistiques():
        total, vendors = get_statistics()

        resultat.delete("1.0", tk.END)
        resultat.insert(tk.END, f"TOTAL VULNERABILITIES : {total}\n\n")

        for vendor, number in sorted(
            vendors.items(),
            key=lambda item: item[1],
            reverse=True
        )[:15]:
            resultat.insert(tk.END, f"{vendor} : {number}\n")

    # Fonction actualiser
    def actualiser():
        if not messagebox.askyesno(
            "Confirmation",
            "Voulez-vous recuperer les nouvelles donnees depuis CISA ?"
        ):
            return

        resultat.delete("1.0", tk.END)
        resultat.insert(tk.END, "Connexion a CISA en cours...\n")
        fen.update_idletasks()

        nouvelles = get_vulnerabilities()

        if nouvelles:
            save_vulnerabilities(nouvelles)
            resultat.delete("1.0", tk.END)
            resultat.insert(
                tk.END,
                f"Actualisation terminee !\n"
                f"{len(nouvelles)} donnees recues."
            )
        else:
            resultat.insert(tk.END, "\nImpossible de recuperer les donnees.")

    # Boutons
    boutons = tk.Frame(fen, bg="#172033")
    boutons.pack(pady=15)

    tk.Button(
        boutons, text="Afficher",
        command=afficher, width=15
    ).pack(side="left", padx=5)

    tk.Button(
        boutons, text="Rechercher",
        command=rechercher, width=15
    ).pack(side="left", padx=5)

    tk.Button(
        boutons, text="Statistiques",
        command=statistiques, width=15
    ).pack(side="left", padx=5)

    tk.Button(
        boutons, text="Actualiser CISA",
        command=actualiser, width=15
    ).pack(side="left", padx=5)

    tk.Button(
        fen, text="Quitter",
        command=fen.destroy, width=15
    ).pack(pady=10)

    fen.mainloop()
