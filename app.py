from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd
import streamlit as st

from feature__extraction import extract_url_features


st.set_page_config(
    page_title="Phishing Website Detector",
    page_icon="🛡️",
    layout="centered"
)


st.markdown("""
<style>
.stApp {
    background-color: #0b1220;
    color: white;
}
h1, h2, h3, p, label {
    color: white !important;
}
.main-title {
    text-align: center;
    color: #60a5fa;
    font-size: 34px;
    font-weight: bold;
}
.subtitle {
    text-align: center;
    color: #cbd5e1;
    font-size: 16px;
}
.result-card {
    background: #17243a;
    padding: 20px;
    border-radius: 14px;
    border: 1px solid #334155;
    margin-top: 15px;
}
div.stButton > button {
    background-color: #2563eb;
    color: white;
    border-radius: 9px;
    border: none;
    width: 100%;
    height: 45px;
    font-weight: bold;
}
div.stButton > button:hover {
    background-color: #1d4ed8;
    color: white;
}
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def load_trained_model():
    base_folder = Path(__file__).resolve().parent
    model_path = base_folder / "models" / "trained_model.joblib"

    if not model_path.exists():
        raise FileNotFoundError("Trained model file not found.")

    return joblib.load(model_path)


def main():

    st.markdown(
        '<div class="main-title">🛡️ Phishing Website Detector</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">AI-Based Website Security Analysis</div>',
        unsafe_allow_html=True
    )

    st.divider()

    st.subheader("🔍 Check Website Security")

    st.write(
        "Enter a website URL below to check whether it appears "
        "legitimate or potentially phishing."
    )

    url = st.text_input(
        "Website URL",
        placeholder="https://example.com"
    )

    if st.button("🔎 Analyze Website"):

        if not url.strip():
            st.warning("Please enter a website URL.")

        else:
            clean_url = url.strip()

            if "://" not in clean_url:
                clean_url = "http://" + clean_url

            parsed = urlparse(clean_url)

            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                st.error("Please enter a valid website URL.")

            else:
                try:
                    with st.spinner("Analyzing website..."):

                        model = load_trained_model()

                        features = extract_url_features(clean_url)

                        input_data = pd.DataFrame([features])

                        prediction = model.predict(input_data)[0]

                    st.divider()
                    st.subheader("📊 Analysis Result")

                    if int(prediction) == 1:
                        st.error("⚠️ Potentially Phishing Website")
                        st.write(
                            "The model has identified suspicious URL features."
                        )

                    else:
                        st.success("✅ Likely Legitimate Website")
                        st.write(
                            "The model did not identify suspicious URL features."
                        )

                    st.markdown(
                        '<div class="result-card">'
                        '<b>Website Analysis Information</b><br><br>'
                        f'<b>URL:</b> {clean_url}<br>'
                        f'<b>URL Length:</b> {features["url_length"]}<br>'
                        f'<b>HTTPS:</b> {"Yes" if features["uses_https"] else "No"}<br>'
                        f'<b>Suspicious Keywords:</b> '
                        f'{features["suspicious_keyword_count"]}'
                        '</div>',
                        unsafe_allow_html=True
                    )

                except Exception as exc:
                    st.error(f"Analysis failed: {exc}")

    st.divider()

   url = st.text_input(
        "Website URL",
        placeholder="https://example.com"
    )

    if st.button("🔎 Analyze Website"):

        if not url.strip():
            st.warning("Please enter a website URL.")

        else:
            clean_url = url.strip()

            if "://" not in clean_url:
                clean_url = "http://" + clean_url

            parsed = urlparse(clean_url)

            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                st.error("Please enter a valid website URL.")

            else:
                try:
                    with st.spinner("Analyzing website..."):

                        model = load_trained_model()

                        features = extract_url_features(clean_url)

                        input_data = pd.DataFrame([features])

                        prediction = model.predict(input_data)[0]

                    st.divider()
                    st.subheader("📊 Analysis Result")

                    if int(prediction) == 1:
                        st.error("⚠️ Potentially Phishing Website")
                        st.write(
                            "The model has identified suspicious URL features."
                        )

                    else:
                        st.success("✅ Likely Legitimate Website")
                        st.write(
                            "The model did not identify suspicious URL features."
                        )

                    st.markdown(
                        '<div class="result-card">'
                        '<b>Website Analysis Information</b><br><br>'
                        f'<b>URL:</b> {clean_url}<br>'
                        f'<b>URL Length:</b> {features["url_length"]}<br>'
                        f'<b>HTTPS:</b> {"Yes" if features["uses_https"] else "No"}<br>'
                        f'<b>Suspicious Keywords:</b> '
                        f'{features["suspicious_keyword_count"]}'
                        '</div>',
                        unsafe_allow_html=True
                    )

                except Exception as exc:
                    st.error(f"Analysis failed: {exc}")

    st.divider()

    st.subheader("ℹ️ About This Project")

    st.write(
        "This project uses Python, Machine Learning and Streamlit "
        "to analyze URL features and identify potentially phishing websites."
    )

    st.caption(
        "Educational project only. Predictions are not a guarantee "
        "of website safety."
    )


if __name__ == "__main__":
    main() 
    st.subheader("ℹ️ About This Project")

    st.write(
        "This project uses Python, Machine Learning and Streamlit "
        "to analyze URL features and identify potentially phishing websites."
    )

    st.caption(
        "Educational project only. Predictions are not a guarantee "
        "of website safety."
    )


if __name__ == "__main__":
    main()