import streamlit as st
import pandas as pd
from main import analyze_docs, from_db, live_lookup

st.set_page_config(page_title="LeakGuard", page_icon="🛡️", layout="wide")
st.markdown("<h1 style='color:#7B1E2B'>🛡️ LeakGuard</h1>", unsafe_allow_html=True)
st.caption("Understand what an online store's Terms & Privacy Policy really say about your data")

q = st.text_input("Enter a website", placeholder="e.g. sapphire, daraz.pk, khaadi")
with st.expander("Or paste policy text manually"):
    txt = st.text_area("Policy text", height=120)

if st.button("Analyze", type="primary"):
    if not q.strip() and not txt.strip():
        st.warning("Please enter a website name or paste policy text.")
        st.stop()

    with st.spinner("Fetching and analyzing policies... (new sites can take up to 30 seconds)"):
        if txt.strip():
            site, source, docs = "Pasted text", "pasted text", [("pasted", "pasted text", txt)]
        else:
            site, docs = from_db(q)
            source = "stored dataset"
            if not docs:
                site, docs = live_lookup(q)
                source = "fetched live"

    if not docs:
        st.error("Could not find a Terms or Privacy Policy for this site. "
                 "Try the full domain (e.g. example.com) or paste the policy text.")
        st.stop()

    d = analyze_docs(docs)

    st.subheader("Analysis for " + str(site))
    msg = f"{d['level']} risk  |  Score {d['score']}/100"
    if d["level"] == "High":
        st.error(msg)
    elif d["level"] == "Medium":
        st.warning(msg)
    else:
        st.success(msg)
    st.progress(min(d["score"], 100) / 100)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Risk score", f"{d['score']}/100")
    c2.metric("High-risk clauses", d["high"])
    c3.metric("Medium-risk clauses", d["medium"])
    c4.metric("Clauses analyzed", d["total"])
    st.caption("Source: " + source + " | Documents: " + ", ".join(x[1] for x in docs))

    st.subheader("Key findings")
    if not d["findings"]:
        st.write("No notable findings.")
    for f in d["findings"]:
        if f["type"] == "warn":
            st.error(f["text"])
        elif f["type"] == "info":
            st.warning(f["text"])
        else:
            st.info(f["text"])

    st.subheader("Category breakdown")
    if d["categories"]:
        df = pd.DataFrame(d["categories"]).set_index("name")[["count", "high"]]
        df.columns = ["Clauses", "High risk"]
        st.bar_chart(df)

    st.subheader("Most risky clauses")
    rows = [{"Category": c["label"].replace("_", " "),
             "Risk": "High" if c["risk"] == 2 else "Medium",
             "Clause": c["clause"]} for c in d["clauses"]]
    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    else:
        st.write("No risky clauses found.")

st.divider()
st.caption("LeakGuard FYP prototype - rule-based baseline. Deployed on Streamlit Community Cloud.")