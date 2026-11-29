from pathlib import Path
import sys
import hashlib
from datetime import datetime
import html

import joblib
import numpy as np
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import fusion_email as fe
import url_scanner as url_scanner


st.set_page_config(
    page_title="PhishGuard | Email Safety",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

AUDIT_PATH = ROOT / "reports" / "dashboard_audit.csv"

# ---------------------------------------------------------
# DESIGN
# ---------------------------------------------------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'DM Sans', sans-serif;
}

.stApp {
    background:
        radial-gradient(ellipse at 8% 5%, rgba(69,151,255,.20), transparent 32%),
        radial-gradient(ellipse at 95% 20%, rgba(75,190,240,.16), transparent 30%),
        radial-gradient(ellipse at 50% 100%, rgba(39,100,190,.12), transparent 38%),
        linear-gradient(135deg, #edf5ff 0%, #f7faff 48%, #e9f3ff 100%);
}

[data-testid="stHeader"] {
    background: transparent;
}

.block-container {
    max-width: 1120px;
    padding-top: 2rem;
    padding-bottom: 3rem;
}

.hero {
    position: relative;
    overflow: hidden;
    padding: 35px 38px;
    border-radius: 25px;
    color: white;
    background: linear-gradient(115deg, #102f68, #205bb0 58%, #378bd0);
    box-shadow: 0 18px 45px rgba(25,75,140,.20);
    margin-bottom: 24px;
}

.hero:after {
    content: "✉";
    position: absolute;
    right: 7%;
    top: -48px;
    font-size: 210px;
    line-height: 1;
    color: rgba(255,255,255,.075);
    transform: rotate(-12deg);
}

.hero:before {
    content: "◇";
    position: absolute;
    right: 23%;
    bottom: -85px;
    font-size: 210px;
    color: rgba(255,255,255,.07);
}

.hero-content {
    position: relative;
    z-index: 2;
    max-width: 680px;
}

.brand {
    font-size: 13px;
    letter-spacing: 3px;
    font-weight: 800;
    color: #b9e2ff;
    margin-bottom: 13px;
}

.hero h1 {
    color: white;
    font-size: clamp(32px, 5vw, 46px);
    line-height: 1.12;
    font-weight: 800;
    margin: 0 0 12px 0;
}

.hero p {
    color: #e2efff;
    font-size: 16px;
    line-height: 1.7;
    margin: 0;
}

.hero-pill {
    display: inline-block;
    margin-top: 20px;
    padding: 7px 13px;
    border: 1px solid rgba(255,255,255,.25);
    border-radius: 30px;
    color: #e8f5ff;
    background: rgba(255,255,255,.10);
    font-size: 12px;
}

.section-heading {
    color: #183b70;
    font-weight: 800;
    font-size: 23px;
    margin: 25px 0 5px 0;
}

.section-sub {
    color: #627795;
    font-size: 14px;
    margin-bottom: 16px;
}

.panel {
    background: rgba(255,255,255,.88);
    border: 1px solid #dce9f8;
    border-radius: 19px;
    padding: 23px;
    box-shadow: 0 8px 26px rgba(42,82,130,.055);
    margin-bottom: 16px;
}

.result {
    border-radius: 19px;
    padding: 23px;
    margin: 12px 0;
    border: 1px solid;
}

.result-deliver {
    background: #eaf8f0;
    border-color: #b8e5c9;
    color: #145c37;
}

.result-review {
    background: #fff7e8;
    border-color: #f1d69c;
    color: #80500a;
}

.result-quarantine {
    background: #fff0f0;
    border-color: #efc0c0;
    color: #8d2929;
}

.result-title {
    font-size: 25px;
    font-weight: 800;
    margin-bottom: 7px;
}

.result-text {
    font-size: 14px;
    line-height: 1.65;
}

.small-note {
    color: #6b7f99;
    font-size: 12px;
    line-height: 1.6;
}

div[data-testid="stTextInput"] input,
div[data-testid="stTextArea"] textarea {
    border-radius: 11px;
    border-color: #d5e3f4;
    background: #fbfdff;
}

.stButton > button,
.stFormSubmitButton > button {
    border-radius: 11px;
    font-weight: 700;
    min-height: 45px;
}

div[data-testid="stMetric"] {
    background: white;
    border: 1px solid #e0eaf6;
    border-radius: 13px;
    padding: 14px;
}

hr {
    border-color: #dce8f6;
}

footer {
    visibility: hidden;
}

#MainMenu {
    visibility: hidden;
}
</style>
""", unsafe_allow_html=True)


import base64

background_path = Path(__file__).resolve().parent / "phishguard_background.svg"
background_data = base64.b64encode(background_path.read_bytes()).decode("ascii")

with open(Path(__file__).resolve().parent / "visual_refresh.css", encoding="utf-8-sig") as css_file:
    refreshed_css = css_file.read().replace("__BACKGROUND__", background_data)
    st.markdown("<style>" + refreshed_css + "</style>", unsafe_allow_html=True)
st.markdown("""
<div class="hero">
  <div class="hero-content">
    <div class="brand">🛡 PHISHGUARD</div>
    <h1>Your inbox deserves to be safe.</h1>
    <p>
      Not sure whether an email is genuine?
      Check it before you click, reply, or share personal information.
      PhishGuard helps you spot suspicious messages.
    </p>
    <span class="hero-pill">✦ Intelligent email safety analysis</span>
  </div>
</div>
""", unsafe_allow_html=True)


# ---------------------------------------------------------
# LOAD MODELS ONCE
# ---------------------------------------------------------

@st.cache_resource
def load_runtime():
    if not fe.MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Email fusion model not found: {fe.MODEL_PATH}"
        )

    bundle = joblib.load(fe.MODEL_PATH)
    domain_bundle = fe.load_domain_model()

    required = {
        "text_model",
        "meta_model",
        "thresholds",
        "metadata",
    }

    if not isinstance(bundle, dict) or not required.issubset(bundle):
        raise ValueError("Unexpected email model bundle format.")

    return bundle, domain_bundle


try:
    model_bundle, domain_bundle = load_runtime()
    model_ready = True
except Exception as exc:
    model_ready = False
    st.error(f"PhishGuard could not load its models: {exc}")
    st.info(
        "Check that both Day 5 and Day 7 model files are present "
        "inside the project's models folder."
    )


# ---------------------------------------------------------
# AUDIT HISTORY
# ---------------------------------------------------------

def record_event(
    fingerprint,
    score,
    recommendation,
    final_decision,
    event,
    reason,
    features,
):
    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)

    row = {
        "timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "email_fingerprint": fingerprint,
        "model_risk_score": round(float(score), 6),
        "model_recommendation": recommendation,
        "final_decision": final_decision,
        "event": event,
        "override_reason": reason,
        "url_count": int(features[0]),
        "ip_url_count": int(features[1]),
        "shortener_count": int(features[2]),
    }

    frame = pd.DataFrame([row])

    if AUDIT_PATH.exists():
        frame.to_csv(
            AUDIT_PATH,
            mode="a",
            header=False,
            index=False,
        )
    else:
        frame.to_csv(AUDIT_PATH, index=False)


def read_history():
    if not AUDIT_PATH.exists():
        return pd.DataFrame()

    try:
        return pd.read_csv(AUDIT_PATH)
    except Exception:
        return pd.DataFrame()



# ---------------------------------------------------------
# PHISHGUARD NAVIGATION
# ---------------------------------------------------------

tab_email, tab_url, tab_intelligence, tab_performance, tab_audit, tab_research = st.tabs([
    "Email Analyzer",
    "URL & Domain Scanner",
    "Model Intelligence",
    "Model Performance",
    "Security Audit",
    "Research & Methodology",
])

with tab_email:
    # ---------------------------------------------------------
    # EMAIL ANALYSIS
    # ---------------------------------------------------------

    st.markdown(
        '<div class="section-heading">Check an email</div>'
        '<div class="section-sub">'
        'Paste the email details below. You do not need any technical knowledge.'
        '</div>',
        unsafe_allow_html=True,
    )

    with st.container(border=True):
        with st.form("email_analysis_form"):
            subject = st.text_input(
                "Email subject",
                placeholder="Example: Your account needs verification",
            )

            body = st.text_area(
                "Email message",
                height=220,
                placeholder=(
                    "Paste the email message here, including any links "
                    "you want PhishGuard to inspect..."
                ),
            )

            save_history = st.checkbox(
                "Save this analysis in local history "
                "(email contents will not be saved)",
                value=True,
            )

            submitted = st.form_submit_button(
                "🔍  Check this email",
                type="primary",
                use_container_width=True,
            )

    if submitted:
        combined_text = (subject + " " + body).strip()

        if not combined_text:
            st.warning("Please enter an email subject or message first.")
        elif not model_ready:
            st.error("The trained models are not available.")
        else:
            with st.spinner("Checking the message and its links..."):
                try:
                    # Match the exact training-time subject + body format.
                    text_probability = fe.positive_probabilities(
                        model_bundle["text_model"],
                        [combined_text],
                    )

                    # URL features are extracted from the body only,
                    # matching the training pipeline.
                    url_features = fe.extract_url_features(
                        body,
                        domain_bundle,
                    ).reshape(1, -1)

                    fusion_probability = fe.predict_fusion_probabilities(
                        model_bundle["meta_model"],
                        text_probability,
                        url_features,
                    )

                    score = float(fusion_probability[0])

                    recommendation = str(
                        fe.assign_zones(
                            np.array([score]),
                            model_bundle["thresholds"],
                        )[0]
                    )

                    fingerprint = hashlib.sha256(
                        combined_text.encode("utf-8")
                    ).hexdigest()

                    result = {
                        "score": score,
                        "recommendation": recommendation,
                        "features": url_features[0].tolist(),
                        "fingerprint": fingerprint,
                        "text_probability": float(text_probability[0]),
                        "thresholds": model_bundle["thresholds"],
                    }

                    st.session_state["last_result"] = result
                    st.session_state["last_subject"] = subject
                    st.session_state["override_saved"] = False

                    if save_history:
                        record_event(
                            fingerprint,
                            score,
                            recommendation,
                            recommendation,
                            "Model analysis",
                            "",
                            result["features"],
                        )

                except Exception as exc:
                    st.error(f"Email analysis failed: {exc}")


    # ---------------------------------------------------------
    # DISPLAY RESULTS
    # ---------------------------------------------------------

    result = st.session_state.get("last_result")

    if result:
        score = result["score"]
        recommendation = result["recommendation"]
        features = result["features"]

        st.markdown("---")
        st.markdown(
            '<div class="section-heading">Your email safety result</div>'
            '<div class="section-sub">'
            'Here is what our analysis found and what you should do next.'
            '</div>',
            unsafe_allow_html=True,
        )

        if recommendation == "Deliver":
            css_class = "result-deliver"
            icon = "✓"
            title = "No major warning found"
            explanation = (
                "Our model placed this email in its lower-risk category. "
                "That does not guarantee the message is safe. "
                "Stay careful with unexpected requests and links."
            )
            advice = "You can continue with caution. Never share passwords or OTPs through email links."

        elif recommendation == "Quarantine":
            css_class = "result-quarantine"
            icon = "!"
            title = "High-risk email — do not trust it"
            explanation = (
                "Our model placed this message in its highest-risk category. "
                "It may be malicious or unwanted."
            )
            advice = "Do not click its links, download attachments, reply, or share personal information. Verify through an official channel."

        else:
            css_class = "result-review"
            icon = "?"
            title = "Take a closer look"
            explanation = (
                "Our model could not confidently place this message "
                "in the lower-risk or highest-risk category. "
                "It needs human attention."
            )
            advice = "Avoid clicking links or opening attachments until you verify who sent the message."

        st.markdown(
            f"""
            <div class="result {css_class}">
              <div style="font-size:14px;font-weight:700;letter-spacing:1px;">
                PHISHGUARD RECOMMENDATION
              </div>
              <div class="result-title">{icon} {title}</div>
              <div class="result-text">{explanation}</div>
              <hr style="border-color:rgba(80,80,80,.15)">
              <div class="result-text"><b>What should you do?</b><br>{advice}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        left, right = st.columns(2)

        with left:
            st.metric(
                "Model risk score",
                f"{score * 100:.1f}/100",
            )
            st.progress(min(max(score, 0.0), 1.0))

        with right:
            st.metric(
                "Links found in message",
                int(features[0]),
            )
            st.caption(
                "The score is a model signal, not a guaranteed "
                "real-world probability."
            )

        st.markdown("#### What did PhishGuard check?")

        c1, c2, c3 = st.columns(3)

        c1.metric("Links using IP addresses", int(features[1]))
        c2.metric("Known shortened links", int(features[2]))
        c3.metric("Links with an @ symbol", int(features[3]))

        if features[0] == 0:
            st.info(
                "No links were detected in the message body. "
                "The email text was still analysed."
            )
        else:
            st.caption(
                "Links were checked for structural signals and their "
                "registered domains were assessed using the Day 5 domain model."
            )

        if features[4] > 0.5:
            st.warning(
                "At least one link domain received a higher suspiciousness "
                "score from the domain model. Check the website carefully."
            )

        with st.expander("How does the model make its decision?"):
            st.write(
                "PhishGuard analyses the email subject and message using "
                "its trained text model. It also checks links found in the "
                "message body. A second model combines these signals to "
                "produce the final recommendation."
            )
            st.write(
                "The model was trained on 81,890 unique emails from six "
                "email datasets. Its results can vary across email sources "
                "and types. It can make mistakes."
            )

        # -----------------------------------------------------
        # HUMAN REVIEW AND OVERRIDE
        # -----------------------------------------------------

        st.markdown("---")
        st.markdown("#### Your decision")

        st.write(
            "You can keep the model's recommendation or choose a different "
            "decision after reviewing the email."
        )

        choices = [
            "Use PhishGuard recommendation",
            "Deliver",
            "Review",
            "Quarantine",
        ]

        selected = st.selectbox(
            "Final decision",
            choices,
            key="human_decision",
        )

        if selected == "Use PhishGuard recommendation":
            final_decision = recommendation
        else:
            final_decision = selected

        override_reason = ""

        if final_decision != recommendation:
            override_reason = st.text_area(
                "Why are you changing the recommendation?",
                placeholder="Enter a short reason for this decision...",
            )

        if st.button(
            "Save final decision",
            type="primary",
            use_container_width=True,
        ):
            if final_decision != recommendation and not override_reason.strip():
                st.warning("Please provide a reason for changing the recommendation.")
            elif final_decision == recommendation:
                st.success("The original PhishGuard recommendation is retained.")
            else:
                record_event(
                    result["fingerprint"],
                    score,
                    recommendation,
                    final_decision,
                    "Human override",
                    override_reason.strip(),
                    features,
                )
                st.session_state["override_saved"] = True
                st.success(
                    f"Your decision has been recorded: {final_decision}."
                )

        if st.session_state.get("override_saved"):
            st.caption(
                "Your human override is recorded separately from the "
                "original model recommendation."
            )



with tab_url:
    st.markdown(
        '<div class="section-heading">URL & Domain Scanner</div>'
        '<div class="section-sub">Inspect a URL independently without opening or visiting it.</div>',
        unsafe_allow_html=True,
    )

    @st.cache_resource
    def load_url_scanner():
        return url_scanner.load_scanner()

    with st.container(border=True):
        with st.form("standalone_url_form"):
            url_input = st.text_input(
                "Enter a URL or domain",
                placeholder="https://example.com/login",
            )
            scan_submitted = st.form_submit_button(
                "?? Scan URL",
                type="primary",
                use_container_width=True,
            )

    if scan_submitted:
        if not url_input.strip():
            st.warning("Enter a URL before scanning.")
        else:
            try:
                scanner_bundle, scanner_thresholds = load_url_scanner()
                scan_result = url_scanner.inspect_url(
                    url_input, scanner_bundle, scanner_thresholds
                )
                st.session_state["last_url_scan"] = scan_result
            except Exception as exc:
                st.error(f"URL inspection failed: {exc}")

    scan_result = st.session_state.get("last_url_scan")

    if scan_result:
        st.markdown("### Inspection result")
        st.write("**Hostname:**", scan_result["hostname"])
        st.write(
            "**Registered domain:**",
            scan_result["registered_domain"] or "Not available",
        )

        c1, c2, c3 = st.columns(3)

        if scan_result["domain_score"] is None:
            c1.metric("Domain model score", "N/A")
        else:
            c1.metric(
                "Domain model score",
                f'{scan_result["domain_score"] * 100:.1f}/100',
            )

        c2.metric("Domain recommendation", scan_result["recommendation"])
        c3.metric(
            "IP address host",
            "Yes" if scan_result["is_ip_host"] else "No",
        )

        features = scan_result["features"]

        if features.get("is_shortener", 0):
            st.warning("This URL uses a recognised URL-shortening domain.")

        if features.get("has_at_symbol", 0):
            st.warning("An @ symbol was detected in the URL.")

        st.markdown("### URL structure inspection")
        st.caption(
            "Structural indicators are shown separately from the domain model score."
        )

        feature_groups = {
            "Host indicators": [
                "host_len", "domain_len", "tld_len", "subdomain_count",
                "is_ip_host", "has_port", "dots_in_host",
                "hyphens_in_host", "digits_in_host", "digit_ratio_host",
                "host_entropy", "has_punycode", "is_shortener",
            ],
            "Path and query indicators": [
                "url_len", "path_len", "query_len", "path_depth",
                "num_params", "url_entropy", "has_at_symbol",
                "suspicious_words", "is_https",
            ],
        }

        for group_name, names in feature_groups.items():
            with st.expander(group_name, expanded=True):
                group_data = [
                    {"Feature": name, "Value": features[name]}
                    for name in names
                ]
                st.dataframe(
                    pd.DataFrame(group_data),
                    use_container_width=True,
                    hide_index=True,
                )

        st.caption(
            "IP hosts and domains without a recognised suffix are not scored "
            "by the registered-domain model. No network request is made."
        )


with tab_intelligence:
    st.markdown(
        '<div class="section-heading">Model Intelligence</div>'
        '<div class="section-sub">How PhishGuard analyses messages and links.</div>',
        unsafe_allow_html=True,
    )

    st.markdown("""
    <div class="ph-info-grid">
      <div class="ph-info-card"><h3>Email text model</h3><p>Word-level TF-IDF features with unigram and bigram patterns feed a Logistic Regression classifier.</p></div>
      <div class="ph-info-card"><h3>Registered-domain model</h3><p>A character n-gram TF-IDF Logistic Regression model assesses registered-domain strings. Its output is a learned risk score, not a verified reputation or real-world probability.</p></div>
      <div class="ph-info-card"><h3>URL structural features</h3><p>The email pipeline extracts URL count, IP-host URL count, shortened URL count, presence of an @ symbol, and maximum registered-domain model score.</p></div>
      <div class="ph-info-card"><h3>Fusion and decision</h3><p>A stacking Logistic Regression meta-model combines email text probability with URL features. Its output is assigned to Deliver, Review or Quarantine using trained decision thresholds.</p></div>
      <div class="ph-info-card"><h3>Human-in-the-loop review</h3><p>A reviewer can retain or override the recommendation. An override requires a reason and is recorded separately in the audit history.</p></div>
    </div>
    """, unsafe_allow_html=True)

    if model_ready:
        st.success("Both trained model bundles are loaded.")
    else:
        st.warning("One or more trained models could not be loaded.")


with tab_performance:
    st.markdown(
        '<div class="section-heading">Model Performance</div>'
        '<div class="section-sub">Source-aware evaluation results from saved project reports.</div>',
        unsafe_allow_html=True,
    )

    mixed_path = ROOT / "reports" / "day7_checkpoints" / "mixed_loco.csv"
    positive_path = ROOT / "reports" / "day7_checkpoints" / "positive_holdouts.csv"

    if mixed_path.exists():
        mixed = pd.read_csv(mixed_path)

        st.markdown("### Source-wise mixed holdout evaluation")
        st.caption(
            "Leave-one-source-out evaluation comparing text-only and fusion models."
        )

        if {"text_roc_auc", "fusion_roc_auc", "source"}.issubset(mixed.columns):
            st.bar_chart(
                mixed.set_index("source")[["text_roc_auc", "fusion_roc_auc"]]
            )

        display_cols = [
            col for col in [
                "source", "test_rows", "text_roc_auc", "fusion_roc_auc",
                "text_recall_at_1pct_fpr", "fusion_recall_at_1pct_fpr",
                "threshold_fallback",
            ] if col in mixed.columns
        ]

        st.dataframe(
            mixed[display_cols],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.warning("The mixed holdout report was not found.")

    if positive_path.exists():
        positive = pd.read_csv(positive_path)

        st.markdown("### Positive-only holdout evaluation")
        st.caption(
            "These datasets contain positive examples only. Detection rate "
            "is reported; FPR, specificity, accuracy and ROC-AUC cannot "
            "be calculated from these holdouts."
        )
        st.dataframe(
            positive,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.warning("The positive-only holdout report was not found.")

    st.info(
        "Performance varies by source. Fusion is not uniformly better than "
        "the text-only baseline. These results do not guarantee real-world "
        "phishing detection."
    )


with tab_audit:
    # ---------------------------------------------------------
    # HISTORY
    # ---------------------------------------------------------

    st.markdown("---")
    st.markdown(
        '<div class="section-heading">Recent analysis history</div>'
        '<div class="section-sub">'
        'A local record of previous analyses and human decisions.'
        '</div>',
        unsafe_allow_html=True,
    )

    history = read_history()

    if history.empty:
        st.info(
            "No analysis history yet. Check your first email to create a record."
        )
    else:
        display_columns = [
            "timestamp",
            "model_risk_score",
            "model_recommendation",
            "final_decision",
            "event",
        ]

        available_columns = [
            col for col in display_columns if col in history.columns
        ]

        st.dataframe(
            history[available_columns].tail(10).iloc[::-1],
            use_container_width=True,
            hide_index=True,
        )

        st.caption(
            "History is stored locally in reports/dashboard_audit.csv. "
            "Email subjects and message contents are not stored."
        )



with tab_research:
    st.markdown(
        '<div class="section-heading">Research & Methodology</div>'
        '<div class="section-sub">Datasets, experimental design and limitations.</div>',
        unsafe_allow_html=True,
    )

    st.markdown("""
    <div class="ph-info-grid">
      <div class="ph-info-card"><h3>Dataset sources</h3><p>The email experiments use six source corpora: CEAS_08, Enron, Ling, Nazario, Nigerian_Fraud and SpamAssasin. Exact normalized duplicates were removed before evaluation.</p></div>
      <div class="ph-info-card"><h3>Learning approach</h3><p>The project evaluates an email text baseline, a registered-domain classifier, and a stacked fusion model combining email text and URL signals. Source-aware leave-one-corpus-out evaluation examines performance across different data sources.</p></div>
      <div class="ph-info-card"><h3>Decision policy</h3><p>The system uses Deliver, Review and Quarantine decision zones. Thresholds are selected using training-side out-of-fold predictions, rather than tuning against the held-out evaluation source.</p></div>
      <div class="ph-info-card"><h3>Research limitations</h3><ul><li>The training target combines spam, phishing and fraud; a high score does not establish that a message is specifically phishing.</li><li>Model performance varies across email sources and data styles.</li><li>Positive-only holdouts cannot establish false-positive rates or overall classification accuracy.</li><li>URL inspection is static. The scanner does not visit websites, follow redirects or inspect page content.</li><li>PhishGuard is a research prototype, not a live inbox integration or automatic email-blocking service.</li></ul></div>
      <div class="ph-info-card"><h3>Project reports and audit</h3><p>Evaluation files are stored in the project's reports directory. The audit log stores email fingerprints and decision metadata, not the original subject or message body.</p></div>
    </div>
    """, unsafe_allow_html=True)


# ---------------------------------------------------------
# FOOTER
# ---------------------------------------------------------

st.markdown("---")
st.markdown(
    """
    <div style="text-align:center;padding:12px 0 4px 0;">
      <div style="font-weight:800;color:#234e85;letter-spacing:2px;">
        PHISHGUARD
      </div>
      <div style="color:#7185a0;font-size:12px;margin-top:6px;">
        Intelligent email threat analysis · Human-guided decisions
      </div>
      <div style="color:#8495aa;font-size:11px;margin-top:10px;">
        Prototype version · Not connected to a live email inbox
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)


