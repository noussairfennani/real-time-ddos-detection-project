"""Chemins partagés par les scripts temps réel.

Chaque valeur peut être surchargée par une variable d'environnement.
"""
import os
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
ROOT_DIR = SRC_DIR.parent

# Modèle produit par ml/notebooks/03_xgboost.ipynb
MODEL_PATH = os.environ.get(
    "DDOS_MODEL_PATH", str(ROOT_DIR / "ml" / "models" / "xgb_balanced_smote.pkl")
)

# Dossier surveillé par l'agent Wazuh (flux simulés) et où sont écrites les alertes ML
WAZUH_LOGS_DIR = Path(os.environ.get("WAZUH_LOGS_DIR", r"C:\wazuh_logs"))
FLOW_LOG_FILE = WAZUH_LOGS_DIR / "wazuh_ddos.log"
ML_ALERTS_FILE = WAZUH_LOGS_DIR / "ml_alerts.json"

# Conteneur du manager Wazuh et fichier d'alertes à suivre
WAZUH_MANAGER_CONTAINER = os.environ.get("WAZUH_MANAGER_CONTAINER", "wazuh-wazuh.manager-1")
WAZUH_ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"

# Flux rejoués par streamer.py
STREAM_CSV = SRC_DIR / "data_selection" / "ddos_features.csv"
