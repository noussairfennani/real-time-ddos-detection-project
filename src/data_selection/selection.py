import pandas as pd

# 1. Chargement du dataset original
# Remplacez 'votre_dataset.csv' par le nom réel de votre fichier
input_file = 'UDPLag.csv'
output_file = 'ddos_features.csv'

print(f"Chargement de {input_file}...")
df = pd.read_csv(input_file)

# 2. Nettoyage des colonnes (suppression des espaces vides autour des noms)
df.columns = df.columns.str.strip()

# 3. Liste des features cibles pour votre projet DDoS
features_to_keep = [
    'Source IP', 
    'Destination IP', 
    'Source Port', 
    'Destination Port', 
    'Protocol', 
    'Timestamp', 
    'Total Fwd Packets', 
    'Total Backward Packets', 
    'Flow Packets/s', 
    'Flow Bytes/s', 
    'Fwd Packets/s', 
    'Down/Up Ratio', 
    'SYN Flag Count', 
    'ACK Flag Count', 
    'Label'
]

# 4. Extraction et vérification
try:
    df_filtered = df[features_to_keep]
    
    # 5. Sauvegarde dans un nouveau fichier CSV
    df_filtered.to_csv(output_file, index=False)
    print(f"Extraction terminée avec succès ! Fichier créé : {output_file}")
    
    # Affichage d'un aperçu
    print("\nAperçu des données extraites :")
    print(df_filtered.head())

except KeyError as e:
    print(f"Erreur : Une ou plusieurs colonnes sont manquantes dans le dataset : {e}")