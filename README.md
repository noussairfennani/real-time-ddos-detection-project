# Real-Time DDoS Detection : Wazuh + Machine Learning

Détection d'attaques DDoS en temps réel. Le SIEM **Wazuh** collecte les flux réseau, un modèle
**XGBoost** évalue chaque flux, puis les alertes enrichies (score de risque, sévérité, explication)
s'affichent dans un dashboard **Streamlit**.

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.1-3595F6)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![XGBoost](https://img.shields.io/badge/ML-XGBoost%20%7C%20Random%20Forest-orange)
![Streamlit](https://img.shields.io/badge/Streamlit-dashboard-FF4B4B?logo=streamlit&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

---

## Sommaire

1. [Architecture](#architecture)
2. [Structure du dépôt](#structure-du-dépôt)
3. [Installation](#installation)
4. [Lancement](#lancement)
5. [Pipeline ML](#pipeline-ml)
6. [Résultats](#résultats)
7. [Configuration](#configuration)
8. [Limites](#limites)
9. [Équipe](#équipe)
10. [Licence](#licence)

---

## Architecture

![Architecture](docs/architecture.jpeg)

```
streamer.py ──► C:\wazuh_logs\wazuh_ddos.log ──► agent Wazuh ──► Wazuh Manager (règle 100005)
                                                                       │ alerts.json
                                                                       ▼
                                  ml_enricher.py  (docker exec … tail -f alerts.json)
                                   ├─ feature engineering (ports, protocole one-hot)
                                   ├─ XGBoost → probabilité, sévérité, top features
                                   └─ si attaque ──► C:\wazuh_logs\ml_alerts.json
                                                                       │
                                                                       ▼
                                                    app.py (Streamlit) : dashboard temps réel
```

| Composant | Rôle |
|-----------|------|
| `src/streamer.py` | Rejoue des flux CIC-DDoS2019 (un par seconde) avec un timestamp courant, dans un fichier lu par l'agent Wazuh |
| Wazuh (Docker) | Manager, Indexer et Dashboard en mode single-node : décode les flux et génère les alertes |
| `src/ml_enricher.py` | Suit les alertes de la règle `100005`, applique le modèle et écrit les attaques confirmées dans `ml_alerts.json` |
| `src/app.py` | Dashboard Streamlit avec trois onglets : temps réel, liste des alertes, analyse batch d'un CSV |
| `src/run_all.py` | Lance les trois scripts ci-dessus en une commande |

**Sévérité** selon la probabilité d'attaque : ≥ 0,9 `critical` · ≥ 0,8 `high` · ≥ 0,7 `medium` · sinon `low`.

---

## Structure du dépôt

```
real-time-ddos-detection-project/
├── requirements.txt
├── docs/architecture.jpeg
├── samples/test_streamlit.csv        ← exemples de flux
│
├── wazuh/                            ← déploiement Wazuh single-node (Docker)
│   ├── docker-compose.yml
│   ├── generate-indexer-certs.yml
│   └── config/                       ← manager, indexer, dashboard, certificats
│
├── src/                              ← chaîne temps réel
│   ├── settings.py                   ← chemins partagés (surchargeables par variables d'env.)
│   ├── streamer.py
│   ├── ml_enricher.py
│   ├── app.py
│   ├── run_all.py
│   └── data_selection/
│       ├── UDPLag.zip                ← extrait brut CIC-DDoS2019 (UDP-Lag)
│       ├── selection.py              ← extrait les 14 features + Label
│       └── ddos_features.csv         ← flux rejoués par streamer.py
│
└── ml/                               ← entraînement
    ├── data/ddos_features.csv        ← dataset d'entraînement (370 605 flux)
    ├── notebooks/
    │   ├── 01_data_preprocessing.ipynb
    │   ├── 02_random_forest.ipynb
    │   └── 03_xgboost.ipynb
    ├── models/                       ← .pkl générés par les notebooks (non versionnés)
    └── evaluate_mock.py              ← test du modèle sur des flux synthétiques
```

---

## Installation

### Prérequis

- Docker et Docker Compose
- Python 3.8+
- 4 Go de RAM minimum pour la pile Wazuh, 20 Go d'espace disque
- Windows pour la chaîne temps réel telle quelle (chemins `C:\wazuh_logs`, voir [Configuration](#configuration))

### 1. Dépendances Python

```bash
pip install -r requirements.txt
```

### 2. Entraîner le modèle

Exécuter dans l'ordre, depuis `ml/notebooks/` :

1. `01_data_preprocessing.ipynb` crée `ml/data/processed_non_balanced/` et `ml/data/processed_balanced/`.
2. `02_random_forest.ipynb` (optionnel, pour comparer).
3. `03_xgboost.ipynb` produit `ml/models/xgb_balanced_smote.pkl`, le modèle utilisé en temps réel.

### 3. Déployer Wazuh

Sous Linux ou WSL2, augmenter `vm.max_map_count` (requis par l'indexer) :

```bash
sudo sysctl -w vm.max_map_count=262144
```

Puis, depuis le dossier `wazuh/` :

```bash
cd wazuh
docker compose -f generate-indexer-certs.yml run --rm generator   # certificats SSL
docker compose up -d
docker compose ps
```

Le dashboard Wazuh est accessible sur `https://localhost` (port 443). Les identifiants sont ceux
de `docker-compose.yml` : changez-les avant tout usage réel.

### 4. Configurer l'agent Wazuh

L'agent doit surveiller `C:\wazuh_logs\wazuh_ddos.log`, et le manager doit disposer du décodeur
et de la règle `100005` qui extraient les champs du flux : `src_ip`, `dst_ip`, `src_port`,
`dst_port`, `protocol`, `tot_fwd_pkts`, `tot_bwd_pkts`, `flow_pkts_s`, `flow_bytes_s`,
`fwd_pkts_s`, `down_up_ratio`, `syn_flag`, `ack_flag`. Voir [Limites](#limites).

---

## Lancement

Depuis `src/` :

```bash
python run_all.py
```

Ou chaque composant séparément :

```bash
python streamer.py          # rejoue les flux
python ml_enricher.py       # enrichit les alertes Wazuh
streamlit run app.py        # dashboard sur http://localhost:8501
```

Pour régénérer le fichier de flux rejoués à partir du dataset brut :

```bash
cd src/data_selection
# extraire UDPLag.csv de UDPLag.zip, puis :
python selection.py
```

---

## Pipeline ML

Dataset : fichier **UDP-Lag** de [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html),
soit 370 605 flux (3 705 `BENIGN`, 366 461 `UDP-lag`, 439 `WebDDoS`).

1. **Features** : 11 colonnes brutes (ports, protocole, nombres de paquets, débits, ratio down/up,
   flags SYN/ACK).
2. **Feature engineering** : les ports deviennent `Source_Port_Is_Well_Known` et
   `Dest_Port_Is_Well_Known` (< 1024), et le protocole est encodé en one-hot (`Proto_0`, `Proto_6`,
   `Proto_17`).
3. **Exploration** : matrice de corrélation, PCA (8 composantes conservent 90 % de la variance),
   DBSCAN. Ce dernier se révèle peu adapté, comme l'analyse le détaille dans le notebook.
4. **Rééquilibrage** : sous-échantillonnage des attaques (ratio 1:10), puis SMOTE (ratio 1:1), ce
   qui donne 37 050 / 37 050 flux.
5. **Entraînement** : `GridSearchCV` avec validation croisée stratifiée à 5 plis (score F1), en deux
   variantes par algorithme : données déséquilibrées avec pondération des classes, et données
   rééquilibrées par SMOTE.
6. **Export** : chaque `.pkl` contient le modèle, la liste des features, l'importance des features
   (pour l'explication des alertes) et le nom de l'expérience.

---

## Résultats

Les chiffres proviennent des sorties des notebooks, sur un split test de 20 %. La classe
**0 (Normal)** est la plus informative, car elle est très minoritaire.

| Modèle | Données | Accuracy | ROC-AUC | Normal : précision | Normal : rappel | Normal : F1 |
|--------|---------|---------:|--------:|-------------------:|----------------:|------------:|
| Random Forest | déséquilibrées + `class_weight` | 99,97 % | 1,0000 | 0,97 | 0,99 | 0,98 |
| XGBoost | déséquilibrées + `scale_pos_weight` | 99,81 % | 0,9999 | 0,84 | 1,00 | 0,91 |
| Random Forest | SMOTE | 99,97 % | 0,9999 | 1,00 | 1,00 | 1,00 |
| **XGBoost** (modèle déployé) | SMOTE | 99,97 % | 1,0000 | 1,00 | 1,00 | 1,00 |

Dans les variantes SMOTE, le split train/test est fait **après** le rééquilibrage : le jeu de test
contient donc des flux bénins synthétiques. Ces scores sont plus optimistes que ceux des variantes
déséquilibrées et ne leur sont pas directement comparables.

---

## Configuration

Tous les chemins sont centralisés dans `src/settings.py` et peuvent être surchargés par des
variables d'environnement :

| Variable | Défaut | Rôle |
|----------|--------|------|
| `DDOS_MODEL_PATH` | `ml/models/xgb_balanced_smote.pkl` | modèle utilisé par l'enricher et le dashboard |
| `WAZUH_LOGS_DIR` | `C:\wazuh_logs` | dossier du fichier de flux (`wazuh_ddos.log`) et des alertes ML (`ml_alerts.json`) |
| `WAZUH_MANAGER_CONTAINER` | `wazuh-wazuh.manager-1` | conteneur interrogé par `ml_enricher.py` (vérifier avec `docker compose ps`) |

---

## Limites

- **Configuration Wazuh incomplète dans le dépôt** : le décodeur personnalisé, la règle `100005`
  et la configuration de l'agent (`<localfile>` sur `wazuh_ddos.log`) ne sont pas versionnés. Ils
  doivent être ajoutés au manager et à l'agent pour que la chaîne temps réel fonctionne.
- **Analyse batch du dashboard** : `preprocess_flow_features` attend les noms de champs décodés
  par Wazuh (`tot_fwd_pkts`, `flow_pkts_s`…), pas les en-têtes CICFlowMeter. Un CSV doit donc
  utiliser ces noms de colonnes. `samples/test_streamlit.csv` n'a pas d'en-tête.
- **Données d'un seul type d'attaque** (UDP-Lag) et peu de trafic bénin : les performances sur un
  réseau réel restent à valider.
- Les scores des variantes SMOTE sont optimistes (voir [Résultats](#résultats)).
- `run_all.py` ouvre des terminaux séparés sous Windows uniquement. Sur les autres systèmes, les
  processus tournent en arrière-plan.

---

## Équipe

- **Noussair Fennani** : ML Engineer & Data Scientist
- **Safaa Khalladi** : Security Engineer & Developer

Encadrement : **Pr. Mohamed Azmi** (encadrant) et **Pr. Mouaad Mohy-Eddine** (conseiller technique).

Projet original : [Saad-Sadki/Real-Time-DDOS-Detection](https://github.com/Saad-Sadki/Real-Time-DDOS-Detection).
Les fichiers de déploiement Wazuh sont issus de [wazuh-docker](https://github.com/wazuh/wazuh-docker)
(Wazuh Inc., GPLv2).

---

## Licence

Code du projet distribué sous licence MIT. Voir [`LICENSE`](LICENSE). Les fichiers de `wazuh/`
issus de wazuh-docker restent sous leur licence d'origine (GPLv2).
