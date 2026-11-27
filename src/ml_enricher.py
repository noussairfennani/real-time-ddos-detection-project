from datetime import datetime
import json
import os
import subprocess
import uuid
import numpy as np
import pandas as pd
import joblib

from settings import ML_ALERTS_FILE, MODEL_PATH, WAZUH_ALERTS_FILE, WAZUH_MANAGER_CONTAINER

# Configuration
INPUT_ALERTS = WAZUH_ALERTS_FILE
OUTPUT_ML_LOG = str(ML_ALERTS_FILE)
RULE_ID = "100005"

def get_severity_and_status(prob):
    if prob >= 0.9:
        return "critical", "Alert"
    elif prob >= 0.8:
        return "high", "Alert"
    elif prob >= 0.7:
        return "medium", "Monitor"
    return "low", "Normal"

def predict_with_details(model_path, input_data, top_k_global=5):
    if not os.path.exists(model_path):
        return {"error": "Modèle non trouvé"}

    artifacts = joblib.load(model_path)
    model = artifacts['model']
    features = artifacts['features']
    global_importances = artifacts['feature_importances_sorted']
    experiment_name = artifacts['experiment_name']

    # --- Input ---
    df_input = pd.DataFrame([input_data])

    # alignement strict avec les features du modèle
    for col in features:
        if col not in df_input.columns:
            df_input[col] = 0

    df_input = df_input[features]

    # --- Prediction ---
    prob = model.predict_proba(df_input)[0][1]
    label_idx = model.predict(df_input)[0]

    label_map = {0: "Normal_Traffic", 1: "DDoS_Attack"}
    severity, status = get_severity_and_status(prob)

    # --- Explainability ---
    top_global_features = dict(list(global_importances.items())[:top_k_global])
    reason = ", ".join(top_global_features.keys())

    return {
        "label": label_map[label_idx],
        "risk_score": round(float(prob) * 100, 2),
        "severity": severity,
        "status": status,
        "top_model_features": top_global_features,
        "reason": reason,
        "model_experiment": experiment_name,
        "alert_id": str(uuid.uuid4()),
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }

def preprocess_flow_features(data):
    """
    Applique le même feature engineering que le training
    à partir d'un dictionnaire (ex: log réseau / Wazuh).
    """

    # 1. Construction du DataFrame (1 seule ligne)
    df = pd.DataFrame([{
        'Total Fwd Packets': data.get('tot_fwd_pkts'),
        'Total Backward Packets': data.get('tot_bwd_pkts'),
        'Flow Packets/s': data.get('flow_pkts_s'),
        'Flow Bytes/s': data.get('flow_bytes_s'),
        'Fwd Packets/s': data.get('fwd_pkts_s'),
        'Down/Up Ratio': data.get('down_up_ratio'),
        'SYN Flag Count': data.get('syn_flag'),
        'ACK Flag Count': data.get('ack_flag'),
        'Source Port': data.get('src_port'),
        'Destination Port': data.get('dst_port'),
        'Protocol': data.get('protocol')
    }])

    # 2. FEATURE ENGINEERING : Ports
    df['Source_Port_Is_Well_Known'] = df['Source Port'].apply(
        lambda x: 1 if x is not None and int(x) < 1024 else 0
    )
    df['Dest_Port_Is_Well_Known'] = df['Destination Port'].apply(
        lambda x: 1 if x is not None and int(x) < 1024 else 0
    )

    df.drop(['Source Port', 'Destination Port'], axis=1, inplace=True)

    # 3. ENCODAGE : Protocole (One-Hot)
    df = pd.get_dummies(df, columns=['Protocol'], prefix='Proto')

    # Conversion numérique obligatoire pour XGBoost
    num_cols = [
        'Total Fwd Packets', 'Total Backward Packets', 'Flow Packets/s',
        'Flow Bytes/s', 'Fwd Packets/s', 'Down/Up Ratio',
        'SYN Flag Count', 'ACK Flag Count'
    ]
    for col in num_cols:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors='coerce')

    # ⚠️ Colonnes attendues pour le protocole
    expected_proto_cols = ['Proto_6', 'Proto_17', 'Proto_0']
    for col in expected_proto_cols:
        if col not in df.columns:
            df[col] = 0

    # 4. Nettoyage valeurs infinies / NaN
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)

    return df

def enrich_logs():
    cmd = ['docker', 'exec', WAZUH_MANAGER_CONTAINER, 'tail', '-f', INPUT_ALERTS]
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)

    print("[*] Système de filtrage IA actif. En attente d'attaques...")

    for line in process.stdout:
        try:
            alert = json.loads(line)
            if alert.get('rule', {}).get('id') == RULE_ID:
                data = alert.get('data', {})

                # Préprocessing
                features_traitees = preprocess_flow_features(data)

                # Prédiction
                prediction = predict_with_details(
                    MODEL_PATH,
                    features_traitees.iloc[0].to_dict()
                )

                # Debug
                # print(f"[DEBUG] Prediction IA : {prediction}")

                # --- CONDITION DE FILTRAGE ---
                if prediction["label"] == "DDoS_Attack":
                    enriched_log = {
                        "ml_prediction": prediction["label"],
                        "original_src": data.get('src_ip'),
                        "original_dst": data.get('dst_ip'),
                        "ml_risk_score": prediction["risk_score"],
                        "ml_severity": prediction["severity"],
                        "ml_status": prediction["status"],
                        "ml_reason": prediction["reason"],
                        "ml_model_experiment": prediction["model_experiment"],
                        "ml_alert_id": prediction["alert_id"],
                        "ml_timestamp": prediction["timestamp"]
                    }

                    with open(OUTPUT_ML_LOG, 'a') as f:
                        f.write(json.dumps(enriched_log) + '\n')

                    print(f"[!] ALERTE : Attaque confirmée de {data.get('src_ip')}")
                else:
                    print(f"[.] Trafic normal ignoré ({data.get('src_ip')})")

        except Exception as e:
            print("[ERROR]", e)
            continue

if __name__ == "__main__":
    ML_ALERTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    enrich_logs()
