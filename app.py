import streamlit as st
import pandas as pd
import pickle
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns

st.set_page_config(page_title="UAV Cyber Shield PRO", page_icon="🛡️", layout="wide")

st.title("🛡️ UAV Cyber Shield: Bulk Audit Tool")
st.write("Upload a CSV file of drone network logs to detect hidden attacks.")

# 1. Assets Load karna
@st.cache_resource
def load_assets():
    with open('drone_security_brain.pkl', 'rb') as f:
        model = pickle.load(f)
    with open('label_names.pkl', 'rb') as f:
        labels = pickle.load(f)
    
    # Ye line model ke dimaag se asli feature names nikaal legi
    try:
        feature_names = model.feature_names_in_.tolist()
    except AttributeError:
        # Agar model mein names save nahi hain, toh wahi names jo error mein 'seen at fit time' mein dikh rahe hain
        feature_names = ['frame.len', 'wlan.duration', 'data.len', 'wlan.bssid', 'wlan.da', 'wlan.ra'] # Add other missing ones here
        
    return model, labels, feature_names

model, labels, feature_names = load_assets()

# 2. File Uploader
uploaded_file = st.file_uploader("Choose a CSV file", type="csv")

if uploaded_file is not None:
    # Data load karna
    test_df = pd.read_csv(uploaded_file)
    st.write("### Preview of Uploaded Data")
    st.dataframe(test_df.head())

    # Preprocessing (Sirf wahi columns nikalna jo model ko chahiye)
    try:
        # Check if all features exist
        missing = [f for f in feature_names if f not in test_df.columns]
        if missing:
            st.error(f"Missing columns in CSV: {missing}")
        else:
            # Prediction
            X_custom = test_df[feature_names]
            predictions = model.predict(X_custom)
            
            # Result ko wapas text mein badalna
            test_df['Detection_Result'] = [labels[p] for p in predictions]
            
            # --- Result Visualization ---
            st.divider()
            st.header("🔍 Analysis Summary")
            
            col1, col2 = st.columns(2)
            
            with col1:
                st.write("### Attack Counts")
                counts = test_df['Detection_Result'].value_counts()
                st.bar_chart(counts)
            
            with col2:
                st.write("### Detailed Statistics")
                st.write(counts)
                total_attacks = len(test_df) - counts.get('benign', 0)
                st.metric("Total Attacks Detected", total_attacks, delta_color="inverse")

            # Final Table with Highlights
            st.write("### Full Scanned Logs")
            st.dataframe(test_df)
            
            # Download Button for the report
            csv = test_df.to_csv(index=False).encode('utf-8')
            st.download_button("Download Security Report", csv, "uav_security_report.csv", "text/csv")

    except Exception as e:
        st.error(f"Error during processing: {e}")

else:
    st.info("Please upload a CSV file to begin analysis.")