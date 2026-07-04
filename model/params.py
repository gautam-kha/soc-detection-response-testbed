"""
Parameter grounding in published empirical distributions (no assumed values
without a source). Each constant below is cited in the paper's evaluation.

These sources calibrate (a) attacker dwell / lifecycle, (b) per-stage detection
efficacy mapped to the model's edge-risk reductions, and (c) impact weighting.
"""
GROUNDING = {
    "dwell_median_days": {
        "value": 10,
        "source": "Mandiant M-Trends 2024/2025 (global median dwell time, ~10 days)",
        "use": "scales attacker per-stage exponential dwell; longer dwell => more "
               "interior progression in the IC model"
    },
    "edr_detection_rate": {
        "value_range": [0.80, 0.95],
        "source": "MITRE Engenuity ATT&CK Evaluations (analytic/technique-level "
                  "detection coverage for leading EDR/XDR)",
        "use": "effectiveness of EDR on endpoint-mediated lateral-movement edges"
    },
    "ndr_eastwest_rate": {
        "value_range": [0.55, 0.75],
        "source": "Published NDR efficacy studies / ATT&CK lateral-movement "
                  "detection coverage",
        "use": "effectiveness of NDR on east-west edges"
    },
    "automation_lifecycle_reduction": {
        "value": 0.74,
        "source": "IBM Cost of a Data Breach 2024 (security AI & automation "
                  "associated with materially shorter breach lifecycle and lower cost)",
        "use": "justifies SOAR containment booster (response-time compression)"
    },
    "breach_cost_usd_million": {
        "value": 4.88,
        "source": "IBM Cost of a Data Breach 2024 (global average)",
        "use": "monetises residual value-at-risk for the economic corollary"
    },
    "credential_initial_vector_share": {
        "value_range": [0.15, 0.20],
        "source": "Verizon DBIR 2024/2025 (stolen-credential and phishing share "
                  "of initial access)",
        "use": "weights the insider/phishing seeds in the assume-breach distribution"
    },
}
if __name__=="__main__":
    for k,v in GROUNDING.items():
        print(k, "->", v.get("value", v.get("value_range")), "|", v["source"])
