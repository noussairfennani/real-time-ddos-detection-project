import pandas as pd
import time
from datetime import datetime

from settings import FLOW_LOG_FILE, STREAM_CSV

# Configuration
INPUT_CSV = STREAM_CSV
LOG_FILE = FLOW_LOG_FILE
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

# Liste des 14 features
FEATURES = [
    'Source IP', 'Destination IP', 'Source Port', 'Destination Port', 
    'Protocol', 'Timestamp', 'Total Fwd Packets', 'Total Backward Packets', 
    'Flow Packets/s', 'Flow Bytes/s', 'Fwd Packets/s', 'Down/Up Ratio', 
    'SYN Flag Count', 'ACK Flag Count'
]

df = pd.read_csv(INPUT_CSV)
df.columns = df.columns.str.strip()

print(f"Streamer démarré avec Timestamp en temps réel...")

for index, row in df.iterrows():
    # 1. Créer le timestamp actuel au format précis attendu par votre regex
    current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')
    
    # 2. Préparer les données
    data_list = []
    for feature in FEATURES:
        if feature == 'Timestamp':
            data_list.append(current_time) # On remplace la vieille date par 'now'
        else:
            data_list.append(str(row[feature]))
    
    # 3. Créer la ligne CSV
    log_line = ",".join(data_list)
    
    # 4. Écrire dans le fichier
    with open(LOG_FILE, "a") as f:
        f.write(log_line + "\n")
    
    print(f"[{current_time}] Log envoyé.")
    time.sleep(1)