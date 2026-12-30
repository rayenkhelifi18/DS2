
import tkinter as tk
from tkinter import ttk, messagebox

from storage import load_vulnerabilities, save_vulnerabilities
from analysis import search_vulnerability, get_statistics
from api import get_vulnerabilities

from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg


# Couleurs
BG = "#101B30"
SIDEBAR = "#14243D"
CARD = "#1B2C49"
BLUE = "#38BDF8"
WHITE = "#FFFFFF"
GRAY = "#AFC5E0"


def create_gui():

    fen = tk.Tk()
    fen.title("Cyber Threat Intelligence")
    fen.geometry("1200x750")
    fen.minsize(950, 650)
    fen.configure(bg=BG)

    # Style des boutons et tableaux
    style = ttk.Style()
    style.theme_use("clam")

    style.configure(
        "Treeview",
        background=CARD,
        foreground=WHITE,
        fieldbackground=CARD,
        rowheight=30,
        font=("Arial", 10)
    )

    style.configure(
        "Treeview.Heading",
        background=SIDEBAR,
        foreground=BLUE,
        font=("Arial", 10, "bold")
    )

    style.map(
        "Treeview",
        background=[("selected", BLUE)],
        foreground=[("selected", BG)]
    )

    # Layout principal
    sidebar = tk.Frame(fen, bg=SIDEBAR, width=220)
    sidebar.pack(side="left", fill="y")
    sidebar.pack_propagate(False)

    content = tk.Frame(fen, bg=BG)
    content.pack(side="right", fill="both", expand=True)

    # Titre Sidebar
    tk.Label(
        sidebar,
        text="CYBER\nTHREAT INTEL",
        font=("Arial", 19, "bold"),
        bg=SIDEBAR,
        fg=BLUE,
        justify="left"
    ).pack(pady=35, padx=15, anchor="w")

    tk.Label(
        sidebar,
        text="MAIN MENU",
        font=("Arial", 9, "bold"),
        bg=SIDEBAR,
        fg=GRAY
    ).pack(anchor="w", padx=20, pady=(10, 15))

    # Effacer le contenu actuel
    def clear_content():
        for widget in content.winfo_children():
            widget.destroy()

    # Bouton Sidebar
    def menu_button(text, command):
        tk.Button(
            sidebar,
            text=text,
            command=command,
            bg=SIDEBAR,
            fg=WHITE,
            activebackground=CARD,
            activeforeground=BLUE,
            font=("Arial", 11, "bold"),
            anchor="w",
            relief="flat",
            bd=0,
            padx=20,
            pady=14,
            cursor="hand2"
        ).pack(fill="x", padx=8, pady=3)

    # Header
    def create_header(title, description):
        header = tk.Frame(content, bg=BG)
        header.pack(fill="x", padx=30, pady=25)

        tk.Label(
            header,
            text=title,
            font=("Arial", 23, "bold"),
            bg=BG,
            fg=WHITE
        ).pack(anchor="w")

        tk.Label(
            header,
            text=description,
            font=("Arial", 10),
            bg=BG,
            fg=GRAY
        ).pack(anchor="w", pady=5)

    # Dashboard
    def show_dashboard():

        clear_content()

        create_header(
            "Dashboard",
            "Overview of cybersecurity vulnerabilities"
        )

        total, vendors = get_statistics()

        # Cards statistiques
        cards = tk.Frame(content, bg=BG)
        cards.pack(fill="x", padx=25, pady=10)

        def create_card(title, value):
            card = tk.Frame(cards, bg=CARD, padx=20, pady=18)
            card.pack(side="left", fill="both", expand=True, padx=7)

            tk.Label(
                card,
                text=title,
                font=("Arial", 10),
                bg=CARD,
                fg=GRAY
            ).pack(anchor="w")

            tk.Label(
                card,
                text=str(value),
                font=("Arial", 25, "bold"),
                bg=CARD,
                fg=BLUE
            ).pack(anchor="w", pady=8)

        create_card("TOTAL VULNERABILITIES", total)
        create_card("AFFECTED VENDORS", len(vendors))
        create_card("DATA SOURCE", "CISA")

        # Graphiques
        chart_frame = tk.Frame(content, bg=CARD)
        chart_frame.pack(
            fill="both",
            expand=True,
            padx=32,
            pady=20
        )

        sorted_vendors = sorted(
            vendors.items(),
            key=lambda item: item[1],
            reverse=True
        )

        top_vendors = sorted_vendors[:10]

        if not top_vendors:
            tk.Label(
                chart_frame,
                text="Aucune donnee disponible",
                bg=CARD,
                fg=WHITE
            ).pack(pady=30)
            return

        names = [item[0] for item in top_vendors]
        values = [item[1] for item in top_vendors]

        # Pie chart: Top 6 + autres
        pie_values = values[:6]
        pie_names = names[:6]

        other = sum(values[6:]) + sum(
            number for _, number in sorted_vendors[10:]
        )

        if other > 0:
            pie_values.append(other)
            pie_names.append("Others")

        fig = Figure(figsize=(11, 4.5), dpi=100)
        fig.patch.set_facecolor(CARD)

        ax1 = fig.add_subplot(121)
        ax2 = fig.add_subplot(122)

        # Bar Chart
        ax1.set_facecolor(CARD)

        ax1.barh(
            names[::-1],
            values[::-1],
            color=BLUE
        )

        ax1.set_title(
            "Top 10 Vendors",
            color=WHITE,
            fontsize=13,
            fontweight="bold"
        )

        ax1.set_xlabel("Number of vulnerabilities", color=GRAY)
        ax1.tick_params(colors=GRAY)
        ax1.grid(axis="x", alpha=0.15)

        for spine in ax1.spines.values():
            spine.set_color(CARD)

        # Pie Chart
        ax2.set_facecolor(CARD)

        ax2.pie(
            pie_values,
            labels=pie_names,
            autopct="%1.1f%%",
            startangle=90,
            textprops={"color": WHITE, "fontsize": 8},
            colors=[
                "#38BDF8",
                "#0EA5E9",
                "#0284C7",
                "#2563EB",
                "#6366F1",
                "#818CF8",
                "#64748B"
            ]
        )

        ax2.set_title(
            "Vendor Distribution",
            color=WHITE,
            fontsize=13,
            fontweight="bold"
        )

        fig.tight_layout(pad=3)

        canvas = FigureCanvasTkAgg(fig, master=chart_frame)
        canvas.draw()
        canvas.get_tk_widget().pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

    # Page vulnerabilities
    def show_vulnerabilities(keyword=""):

        clear_content()

        create_header(
            "Vulnerabilities",
            "Search and explore known exploited vulnerabilities"
        )

        search_frame = tk.Frame(content, bg=BG)
        search_frame.pack(fill="x", padx=30, pady=10)

        entry = tk.Entry(
            search_frame,
            font=("Arial", 12),
            bg=CARD,
            fg=WHITE,
            insertbackground=WHITE,
            relief="flat",
            width=40
        )
        entry.pack(side="left", ipady=9, padx=5)

        entry.insert(0, keyword)

        # Table
        table_frame = tk.Frame(content, bg=BG)
        table_frame.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=15
        )

        columns = ("CVE", "Vendor", "Product", "Date")

        tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings"
        )

        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=160)

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=tree.yview
        )

        tree.configure(yscrollcommand=scrollbar.set)

        tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        def fill_table():

            tree.delete(*tree.get_children())

            word = entry.get().strip()

            if word:
                results = search_vulnerability(word)
            else:
                results = load_vulnerabilities()

            for v in results:
                tree.insert(
                    "",
                    "end",
                    values=(
                        v.get("cveID", v.get("cve_id", "N/A")),
                        v.get("vendorProject", "N/A"),
                        v.get("product", "N/A"),
                        v.get("dateAdded", "N/A")
                    )
                )

        tk.Button(
            search_frame,
            text="Search",
            command=fill_table,
            bg=BLUE,
            fg=BG,
            font=("Arial", 10, "bold"),
            relief="flat",
            padx=18,
            pady=8,
            cursor="hand2"
        ).pack(side="left", padx=8)

        fill_table()

    # Actualiser les donnees
    def refresh_data():

        confirm = messagebox.askyesno(
            "Confirmation",
            "Voulez-vous actualiser les donnees depuis CISA ?"
        )

        if not confirm:
            return

        fen.config(cursor="wait")
        fen.update_idletasks()

        try:
            new_data = get_vulnerabilities()

            if new_data:
                save_vulnerabilities(new_data)

                messagebox.showinfo(
                    "Succes",
                    str(len(new_data)) + " vulnerabilites recues."
                )

                show_dashboard()

            else:
                messagebox.showwarning(
                    "Attention",
                    "Impossible de recuperer les donnees."
                )

        except Exception as e:
            messagebox.showerror("Erreur", str(e))

        finally:
            fen.config(cursor="")

    # Menu
    menu_button("  Dashboard", show_dashboard)
    menu_button("  Vulnerabilities", show_vulnerabilities)
    menu_button("  Refresh CISA", refresh_data)

    tk.Frame(sidebar, bg=SIDEBAR).pack(expand=True)

    menu_button("  Quitter", fen.destroy)

    # Page initiale
    show_dashboard()

    fen.mainloop()
