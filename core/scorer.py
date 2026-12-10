from urllib.parse import urlparse


class ApexRiskScorer:
    LURE_KEYWORDS = [
        "share ownership", "employee share", "register your interest",
        "payroll", "bonus", "salary", "hr", "people & culture",
        "peopleandculture", "account suspended", "verify your account",
        "urgent", "action required", "password", "sign in", "login"
    ]

    SIMULATION_KEYWORDS = [
        "phished by your security team", "training", "awareness",
        "simulation", "educational page", "avoid this in the future"
    ]

    def __init__(self, parsed_data):
        self.data = parsed_data or {}

    def evaluate(self):
        score = 0
        reasons = []

        subject = str(self.data.get("subject", "")).lower()
        body = str(self.data.get("body", "")).lower()
        html = str(self.data.get("html", "")).lower()
        combined_text = f"{subject}\n{body}\n{html}"

        sender = str(self.data.get("sender") or self.data.get("from") or "").lower()
        urls = self.data.get("urls", []) or []
        link_anomalies = self.data.get("link_anomalies", []) or []
        auth = self.data.get("authentication", {}) or {}
        header_forensics = self.data.get("header_forensics", {}) or {}
        exchange_meta = self.data.get("exchange_meta", {}) or header_forensics.get("exchange_meta", {}) or {}
        attachments = self.data.get("attachments", []) or []

        # 1. Lure / social engineering phrasing
        matched_lures = [kw for kw in self.LURE_KEYWORDS if kw in combined_text]
        if matched_lures:
            lure_points = min(25, 10 + len(matched_lures) * 5)
            score += lure_points
            reasons.append(f"Social-engineering/lure cues detected ({', '.join(matched_lures[:3])})")

        # 2. External links, login paths, and long encoded tokens
        sender_domain = header_forensics.get("sender_domain") or (sender.split("@")[-1].strip("> ") if "@" in sender else "")
        has_external_url = False
        has_login_or_token = False

        for u in urls:
            orig = str(u.get("original", "") if isinstance(u, dict) else u)
            dom = str(u.get("domain", "") if isinstance(u, dict) else "").lower()
            is_ext = bool(u.get("is_external")) if isinstance(u, dict) else False
            if not dom and orig:
                parsed = urlparse(orig if "://" in orig else f"http://{orig}")
                dom = (parsed.netloc or "").lower()

            if is_ext or (dom and sender_domain and sender_domain not in dom and dom not in sender_domain) or dom:
                has_external_url = True

            if "/login" in orig.lower() or "id=" in orig.lower() or len(orig) > 140:
                has_login_or_token = True

        if has_external_url:
            score += 20
            reasons.append("Contains external link destination")
        if has_login_or_token:
            score += 20
            reasons.append("Link includes login path or long/encoded parameter")

        if link_anomalies:
            score += 10
            reasons.append(f"HTML link/anchor anomaly ({len(link_anomalies)} finding(s))")

        # 3. Header & alignment anomalies (Reply-To / Return-Path)
        hdr_anomalies = header_forensics.get("anomalies", []) or []
        mismatch_anomalies = [a for a in hdr_anomalies if "differs from From domain" in a]
        if mismatch_anomalies:
            score += 15
            reasons.append("Sender/Reply-To/Return-Path domain mismatch")

        alignment = auth.get("alignment", {}) or {}
        if alignment.get("dkim_aligned") is False:
            score += 10
            reasons.append("DKIM signing domain does not align with From domain")

        # 4. Authentication header posture (SPF / DKIM / DMARC)
        absent_count = sum(1 for k in ("spf", "dkim", "dmarc") if auth.get(k) == "HEADER_ABSENT")
        fail_count = sum(1 for k in ("spf", "dkim", "dmarc") if auth.get(k) in ("FAIL", "SOFTFAIL"))

        if fail_count > 0:
            fail_points = min(25, fail_count * 10)
            score += fail_points
            reasons.append("One or more email authentication checks failed")
        elif absent_count == 3:
            score += 10
            reasons.append("SPF/DKIM/DMARC headers absent in sample")

        # 5. Executable attachments
        if any(att.get("is_executable") for att in attachments if isinstance(att, dict)):
            score += 25
            reasons.append("Executable attachment detected")

        # 6. Simulation / awareness context
        scl = str(exchange_meta.get("scl") or "").strip()
        is_sim = (scl == "-1") or any(kw in combined_text for kw in self.SIMULATION_KEYWORDS)
        if is_sim:
            sim_context = "SIMULATION_OR_INTERNAL_TEST_INDICATOR"
            reasons.append("Simulation/internal bypass or awareness indicator present")
        else:
            sim_context = "STANDARD_TRIAGE"

        score = max(0, min(100, score))
        if score >= 75:
            severity = "HIGH"
        elif score >= 40:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return {
            "risk_score": score,
            "severity": severity,
            "simulation_context": sim_context,
            "risk_reasons": reasons
        }
