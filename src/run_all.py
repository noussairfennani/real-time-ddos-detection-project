"""Lance les trois composants temps réel : streamer, enrichisseur ML et dashboard Streamlit.

Sous Windows, chaque composant s'ouvre dans sa propre fenêtre de terminal.
Ailleurs, ils sont lancés en arrière-plan depuis ce terminal.
Le script utilise l'interpréteur Python courant (donc le venv actif, s'il y en a un).
"""
import os
import subprocess
import sys

SRC_DIR = os.path.dirname(os.path.abspath(__file__))


def launch(args, title):
    """Lance une commande dans SRC_DIR, dans un nouveau terminal sous Windows."""
    if sys.platform == "win32":
        quoted = " ".join(f'"{a}"' for a in args)
        return subprocess.Popen(f'start "{title}" cmd /k {quoted}', shell=True, cwd=SRC_DIR)
    return subprocess.Popen(args, cwd=SRC_DIR)


if __name__ == "__main__":
    processes = []

    print("Lancement de streamer.py...")
    processes.append(launch([sys.executable, "streamer.py"], "streamer"))

    print("Lancement de ml_enricher.py...")
    processes.append(launch([sys.executable, "ml_enricher.py"], "ml_enricher"))

    print("Lancement du dashboard Streamlit...")
    processes.append(launch([sys.executable, "-m", "streamlit", "run", "app.py"], "dashboard"))

    if sys.platform != "win32":
        print("Les 3 composants tournent. Ctrl+C pour tout arrêter.")
        try:
            for p in processes:
                p.wait()
        except KeyboardInterrupt:
            for p in processes:
                p.terminate()
