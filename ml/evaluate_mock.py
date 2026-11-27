import pandas as pd
import numpy as np
import joblib
import os
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

def generate_coherent_mock_logs(n_rows=1000):
    """
    Génère un dataset de test basé sur les signatures réelles du snippet :
    - Normal (0) : Débits faibles, ports bien connus, mix de protocoles.
    - DDoS (1) : Débits extrêmes (2M p/s), souvent TCP (Proto_6), drapeaux ACK.
    """
    np.random.seed(42)
    labels = np.random.choice([0, 1], n_rows)
    
    data = []
    for label in labels:
        if label == 0:  # TRAFIC NORMAL
            row = {
                'Total Fwd Packets': np.random.randint(1, 60),
                'Total Backward Packets': np.random.randint(0, 50),
                'Flow Packets/s': np.random.uniform(0.1, 200.0),
                'Flow Bytes/s': np.random.uniform(0, 25000),
                'Fwd Packets/s': np.random.uniform(0.1, 100.0),
                'Down/Up Ratio': np.random.choice([0.0, 1.0]),
                'SYN Flag Count': 0,
                'ACK Flag Count': np.random.choice([0, 1], p=[0.8, 0.2]),
                'Source_Port_Is_Well_Known': np.random.choice([0, 1]),
                'Dest_Port_Is_Well_Known': 1,
                'Proto_0': np.random.choice([True, False], p=[0.3, 0.7]),
                'Proto_6': np.random.choice([True, False]),
                'Proto_17': np.random.choice([True, False]),
                'Label': 0
            }
        else:  # DDoS ATTACK (Signature du snippet)
            row = {
                'Total Fwd Packets': np.random.randint(2, 10),
                'Total Backward Packets': 0,
                'Flow Packets/s': 2000000.0, 
                'Flow Bytes/s': 0.0,
                'Fwd Packets/s': np.random.choice([0.0, 2000000.0]),
                'Down/Up Ratio': 0.0,
                'SYN Flag Count': 0,
                'ACK Flag Count': 1, 
                'Source_Port_Is_Well_Known': 0,
                'Dest_Port_Is_Well_Known': 0,
                'Proto_0': False,
                'Proto_6': True, 
                'Proto_17': False,
                'Label': 1
            }
        data.append(row)
    
    return pd.DataFrame(data)

def run_test_suite(model_path):
    print(f"--- ANALYSE DE TEST COHÉRENT : {os.path.basename(model_path)} ---")
    
    if not os.path.exists(model_path):
        print(f"Erreur : Le fichier {model_path} est introuvable.")
        return

    # 1. Chargement des artefacts (Sécurisé)
    artifacts = joblib.load(model_path)
    model = artifacts['model']
    features = artifacts['features']
    
    # 2. Gestion du Scaler (Correction de l'erreur KeyError)
    scaler = artifacts.get('scaler', None)
    if scaler:
        print("[INFO] Scaler détecté. Les données seront standardisées.")
    else:
        print("[WARN] Aucun scaler trouvé dans le modèle. Utilisation des données brutes.")
    
    # 3. Génération des données cohérentes
    df_test = generate_coherent_mock_logs(1000)
    X_test_raw = df_test[features]
    y_true = df_test['Label']
    
    # 4. Prétraitement conditionnel (Application du scaler si présent)
    if scaler:
        X_final = scaler.transform(X_test_raw)
    else:
        X_final = X_test_raw
    
    # 5. Inférence
    y_pred = model.predict(X_final)
    
    # 6. Statistiques détaillées (Mapping du script ancien)
    acc = accuracy_score(y_true, y_pred)
    cm = confusion_matrix(y_true, y_pred)
    
    # Sécurité pour les cas où une seule classe serait présente
    try:
        tn, fp, fn, tp = cm.ravel()
    except ValueError:
        tn = cm[0][0] if len(cm) == 1 else 0
        fp, fn, tp = 0, 0, 0

    print(f"\n[STATISTIQUES GLOBALES]")
    print(f"{'='*30}")
    print(f"Accuracy Score      : {acc:.4%}")
    print(f"DDoS Détectés (TP)  : {tp}")
    print(f"Normal Identifiés(TN): {tn}")
    print(f"Faux Positifs (FP)  : {fp}")
    print(f"Faux Négatifs (FN)  : {fn}")
    print(f"{'='*30}")
    
    print("\n[RAPPORT DE CLASSIFICATION]")
    print(classification_report(y_true, y_pred, target_names=['Normal', 'DDoS']))
    
    # 7. Matrice de Confusion (Visuel)
    plt.figure(figsize=(8, 6))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                xticklabels=['Prédit Normal', 'Prédit DDoS'], 
                yticklabels=['Réel Normal', 'Réel DDoS'])
    plt.title(f"Test sur données cohérentes\nModèle: {artifacts.get('experiment_name', 'LR Model')}")
    plt.ylabel('Réel')
    plt.xlabel('Prédit')
    plt.show()

if __name__ == "__main__":
    # Modèle produit par notebooks/03_xgboost.ipynb (surchargeable via DDOS_MODEL_PATH)
    PATH_TO_MODEL = os.environ.get(
        "DDOS_MODEL_PATH",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "models", "xgb_balanced_smote.pkl"),
    )
    run_test_suite(PATH_TO_MODEL)