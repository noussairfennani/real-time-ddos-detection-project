import streamlit as st
import pandas as pd
import json
import time
import os
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
from ml_enricher import preprocess_flow_features, predict_with_details
from settings import ML_ALERTS_FILE, MODEL_PATH

# =============================
# CONFIGURATION
# =============================
REALTIME_LOG_FILE = str(ML_ALERTS_FILE)
REFRESH_INTERVAL = 3

# =============================
# PAGE CONFIGURATION
# =============================
st.set_page_config(
    page_title="🛡️ DDoS Detection System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# =============================
# STYLES CSS PERSONNALISÉS
# =============================
st.markdown("""
    <style>
    .main-header {
        font-size: 3rem;
        font-weight: bold;
        color: #1f77b4;
        text-align: center;
        margin-bottom: 1rem;
        text-shadow: 2px 2px 4px rgba(0,0,0,0.1);
    }
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 20px;
        border-radius: 10px;
        color: white;
        text-align: center;
        box-shadow: 0 4px 6px rgba(0,0,0,0.1);
    }
    .alert-critical {
        background-color: #ff4444;
        color: white;
        padding: 15px;
        border-radius: 8px;
        border-left: 5px solid #cc0000;
        margin: 10px 0;
    }
    .alert-high {
        background-color: #ff8800;
        color: white;
        padding: 15px;
        border-radius: 8px;
        border-left: 5px solid #cc6600;
        margin: 10px 0;
    }
    .alert-medium {
        background-color: #ffaa00;
        color: white;
        padding: 15px;
        border-radius: 8px;
        border-left: 5px solid #cc8800;
        margin: 10px 0;
    }
    .info-box {
        background-color: #f0f2f6;
        padding: 15px;
        border-radius: 8px;
        border-left: 5px solid #1f77b4;
        margin: 10px 0;
    }
    </style>
""", unsafe_allow_html=True)

# =============================
# FONCTIONS UTILITAIRES
# =============================
def load_alerts():
    """Charge les alertes depuis le fichier JSON"""
    if not os.path.exists(REALTIME_LOG_FILE):
        return []
    try:
        with open(REALTIME_LOG_FILE, 'r') as f:
            lines = f.readlines()
            return [json.loads(line) for line in lines if line.strip()]
    except Exception as e:
        st.error(f"Erreur de lecture : {e}")
        return []

def get_severity_color(severity):
    """Retourne la couleur selon la sévérité"""
    colors = {
        "critical": "#ff4444",
        "high": "#ff8800",
        "medium": "#ffaa00",
        "low": "#00aa00"
    }
    return colors.get(severity, "#888888")

def format_alert_card(alert):
    """Formate une alerte en carte HTML"""
    severity = alert.get('ml_severity', 'low')
    return f"""
    <div class="alert-{severity}">
        <h3>🚨 Attaque DDoS Détectée</h3>
        <p><strong>Source:</strong> {alert.get('original_src', 'N/A')}</p>
        <p><strong>Destination:</strong> {alert.get('original_dst', 'N/A')}</p>
        <p><strong>Score de risque:</strong> {alert.get('ml_risk_score', 0)}%</p>
        <p><strong>Sévérité:</strong> {severity.upper()}</p>
        <p><strong>Raisons:</strong> {alert.get('ml_reason', 'N/A')}</p>
        <p><strong>Timestamp:</strong> {alert.get('ml_timestamp', 'N/A')}</p>
    </div>
    """

# =============================
# HEADER PRINCIPAL
# =============================
st.markdown('<h1 class="main-header">🛡️ Système de Détection DDoS</h1>', unsafe_allow_html=True)

# =============================
# SIDEBAR
# =============================
with st.sidebar:
    st.image("https://img.icons8.com/fluency/96/000000/security-shield-green.png", width=100)
    st.title("⚙️ Configuration")
    
    # refresh_rate = st.slider("Intervalle de rafraîchissement (s)", 1, 10, REFRESH_INTERVAL)
    max_alerts_display = st.number_input("Nombre max d'alertes", 5, 100, 50)
    
    st.divider()
    st.subheader("📊 Filtres")
    filter_severity = st.multiselect(
        "Filtrer par sévérité",
        ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium", "low"]
    )
    
    st.divider()
    st.info("💡 Les alertes sont mises à jour automatiquement")

# =============================
# ONGLETS PRINCIPAUX
# =============================
tab1, tab2, tab3 = st.tabs(["📊 Dashboard Temps Réel", "📋 Liste des Alertes", "📈 Analyse Batch"])

# =============================
# ONGLET 1: DASHBOARD TEMPS RÉEL
# =============================
with tab1:
    # Chargement des alertes
    alerts = load_alerts()
    
    if alerts:
        df_alerts = pd.DataFrame(alerts)
        
        # Filtrage par sévérité (si la colonne existe)
        if 'ml_severity' in df_alerts.columns:
            df_filtered = df_alerts[df_alerts['ml_severity'].isin(filter_severity)]
        else:
            df_filtered = df_alerts
        
        # MÉTRIQUES PRINCIPALES
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            total_attacks = len(df_filtered)
            st.metric("🚨 Total Attaques", total_attacks, delta=None)
        
        with col2:
            if 'ml_severity' in df_filtered.columns:
                critical_count = len(df_filtered[df_filtered['ml_severity'] == 'critical'])
            else:
                critical_count = 0
            st.metric("🔴 Critiques", critical_count, delta=None)
        
        with col3:
            if 'ml_risk_score' in df_filtered.columns:
                avg_risk = df_filtered['ml_risk_score'].mean()
                st.metric("📈 Score Moyen", f"{avg_risk:.1f}%", delta=None)
            else:
                st.metric("📈 Score Moyen", "N/A", delta=None)
        
        with col4:
            if 'original_src' in df_filtered.columns:
                unique_sources = df_filtered['original_src'].nunique()
            else:
                unique_sources = 0
            st.metric("🌐 Sources Uniques", unique_sources, delta=None)
        
        st.divider()
        
        if st.button("🔄 Rafraîchir", key="refresh_tab1"):
            st.rerun()

        # GRAPHIQUES
        col_graph1, col_graph2 = st.columns(2)
        
        with col_graph1:
            st.subheader("📊 Distribution par Sévérité")
            if 'ml_severity' in df_filtered.columns:
                severity_counts = df_filtered['ml_severity'].value_counts()
                fig_severity = px.pie(
                    values=severity_counts.values,
                    names=severity_counts.index,
                    color=severity_counts.index,
                    color_discrete_map={
                        'critical': '#ff4444',
                        'high': '#ff8800',
                        'medium': '#ffaa00',
                        'low': '#00aa00'
                    }
                )
                st.plotly_chart(fig_severity, use_container_width=True)
            else:
                st.info("Données de sévérité non disponibles")
        
        with col_graph2:
            st.subheader("📈 Évolution des Scores de Risque")
            if 'ml_risk_score' in df_filtered.columns and 'ml_severity' in df_filtered.columns:
                fig_risk = px.histogram(
                    df_filtered,
                    x='ml_risk_score',
                    nbins=20,
                    color='ml_severity',
                    color_discrete_map={
                        'critical': '#ff4444',
                        'high': '#ff8800',
                        'medium': '#ffaa00',
                        'low': '#00aa00'
                    }
                )
                fig_risk.update_layout(showlegend=True)
                st.plotly_chart(fig_risk, use_container_width=True)
            elif 'ml_risk_score' in df_filtered.columns:
                fig_risk = px.histogram(df_filtered, x='ml_risk_score', nbins=20)
                st.plotly_chart(fig_risk, use_container_width=True)
            else:
                st.info("Données de score de risque non disponibles")
        
        # TOP SOURCES D'ATTAQUE
        st.subheader("🎯 Top Sources d'Attaque")
        if 'original_src' in df_filtered.columns:
            top_sources = df_filtered['original_src'].value_counts().head(10)
            df_top_sources = pd.DataFrame({
                'IP Source': top_sources.index,
                'Nombre d\'attaques': top_sources.values
            })
            fig_sources = px.bar(
                df_top_sources,
                x='IP Source',
                y='Nombre d\'attaques',
                color='Nombre d\'attaques',
                color_continuous_scale='Reds'
            )
            st.plotly_chart(fig_sources, use_container_width=True)
        else:
            st.info("Données de sources non disponibles")
        
    else:
        st.info("🕐 Aucune alerte détectée pour le moment. Le système est en surveillance...")
    

    
    # st.info(f"⏱️ Auto-refresh toutes les {refresh_rate}s - Cliquez sur Rafraîchir pour mettre à jour")

# =============================
# ONGLET 2: LISTE DES ALERTES
# =============================
with tab2:
    st.header("📋 Liste Détaillée des Alertes")
    
    # Bouton de rafraîchissement
    col_btn1, col_btn2 = st.columns([1, 5])
    with col_btn1:
        if st.button("🔄 Rafraîchir", key="refresh_tab2"):
            st.rerun()
    
    alerts = load_alerts()
    
    if alerts:
        df_alerts = pd.DataFrame(alerts)
        
        # Afficher le nombre total d'alertes chargées
        st.success(f"✅ {len(df_alerts)} alertes chargées depuis {REALTIME_LOG_FILE}")
        
        # Vérifier si les colonnes de filtrage existent
        if 'ml_severity' in df_alerts.columns:
            df_filtered = df_alerts[df_alerts['ml_severity'].isin(filter_severity)]
        else:
            df_filtered = df_alerts
        
        # Tri par timestamp si disponible
        if 'ml_timestamp' in df_filtered.columns:
            df_filtered = df_filtered.sort_values(by='ml_timestamp', ascending=False).head(max_alerts_display)
        else:
            df_filtered = df_filtered.head(max_alerts_display)
        
        # Affichage sous forme de cartes
        st.subheader("🚨 Alertes d'attaques DDoS")
        for idx, alert in df_filtered.iterrows():
            # Carte simplifiée pour les alertes
            severity = alert.get('ml_severity', 'high')
            risk_score = alert.get('ml_risk_score', 'N/A')
            timestamp = alert.get('ml_timestamp', 'N/A')
            reason = alert.get('ml_reason', 'Détection par modèle ML')
            
            st.markdown(f"""
            <div class="alert-{severity}">
                <h3>🚨 Attaque DDoS Détectée</h3>
                <p><strong>🌐 Source:</strong> {alert.get('original_src', 'N/A')}</p>
                <p><strong>🎯 Destination:</strong> {alert.get('original_dst', 'N/A')}</p>
                <p><strong>📊 Score de risque:</strong> {risk_score}%</p>
                <p><strong>⚠️ Sévérité:</strong> {severity.upper()}</p>
                <p><strong>💡 Raisons:</strong> {reason}</p>
                <p><strong>🕐 Timestamp:</strong> {timestamp}</p>
            </div>
            """, unsafe_allow_html=True)
        
        st.divider()
        
        # Table exportable
        st.subheader("📊 Vue Tabulaire")
        
        # Colonnes disponibles
        available_cols = [col for col in [
            'ml_timestamp', 'original_src', 'original_dst', 'ml_prediction',
            'ml_risk_score', 'ml_severity', 'ml_status', 'ml_reason'
        ] if col in df_filtered.columns]
        
        if available_cols:
            st.dataframe(df_filtered[available_cols], use_container_width=True)
        else:
            st.dataframe(df_filtered, use_container_width=True)
        
        # Export CSV
        csv = df_filtered.to_csv(index=False)
        st.download_button(
            label="📥 Télécharger les alertes (CSV)",
            data=csv,
            file_name=f"ddos_alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv"
        )
        
        # Statistiques
        st.divider()
        col_stat1, col_stat2, col_stat3 = st.columns(3)
        with col_stat1:
            st.metric("📊 Total alertes", len(df_filtered))
        with col_stat2:
            unique_src = df_filtered['original_src'].nunique() if 'original_src' in df_filtered.columns else 0
            st.metric("🌐 Sources uniques", unique_src)
        with col_stat3:
            unique_dst = df_filtered['original_dst'].nunique() if 'original_dst' in df_filtered.columns else 0
            st.metric("🎯 Destinations uniques", unique_dst)
    else:
        st.info("Aucune alerte à afficher.")

# =============================
# ONGLET 3: ANALYSE BATCH
# =============================
with tab3:
    st.header("📈 Analyse Batch - Upload CSV")
    
    uploaded_file = st.file_uploader("📂 Choisir un fichier CSV", type="csv")
    
    if uploaded_file:
        df = pd.read_csv(uploaded_file)
        
        st.success(f"✅ Fichier chargé : {len(df)} lignes")
        
        with st.expander("👁️ Aperçu des données"):
            st.dataframe(df.head(10))
        
        if st.button("🚀 Lancer l'analyse ML"):
            progress_bar = st.progress(0)
            predictions = []
            
            for idx, row in df.iterrows():
                try:
                    features = preprocess_flow_features(row.to_dict())
                    pred = predict_with_details(MODEL_PATH, features.iloc[0].to_dict())
                    predictions.append(pred)
                    progress_bar.progress((idx + 1) / len(df))
                except Exception as e:
                    st.warning(f"Erreur ligne {idx}: {e}")
            
            if predictions:
                df_preds = pd.DataFrame(predictions)
                
                st.success("✅ Analyse terminée !")
                
                # Métriques
                col1, col2, col3 = st.columns(3)
                with col1:
                    attacks = len(df_preds[df_preds['label'] == 'DDoS_Attack'])
                    st.metric("🚨 Attaques détectées", attacks)
                with col2:
                    avg_score = df_preds['risk_score'].mean()
                    st.metric("📊 Score moyen", f"{avg_score:.1f}%")
                with col3:
                    critical = len(df_preds[df_preds['severity'] == 'critical'])
                    st.metric("🔴 Alertes critiques", critical)
                
                # Graphiques
                col_g1, col_g2 = st.columns(2)
                
                with col_g1:
                    fig1 = px.pie(df_preds, names='label', title="Distribution Labels")
                    st.plotly_chart(fig1, use_container_width=True)
                
                with col_g2:
                    fig2 = px.histogram(df_preds, x='risk_score', title="Scores de Risque")
                    st.plotly_chart(fig2, use_container_width=True)
                
                # Table résultats
                st.subheader("📋 Résultats détaillés")
                st.dataframe(df_preds, use_container_width=True)
                
                # Export
                csv_results = df_preds.to_csv(index=False)
                st.download_button(
                    "📥 Télécharger résultats",
                    csv_results,
                    f"predictions_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    "text/csv"
                )
