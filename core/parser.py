import os
import io
import re
import html as html_lib
import hashlib
from email.utils import parseaddr
from urllib.parse import urlparse
import mailparser
import extract_msg
from core.hop_tracer import ApexHopTracer
from core.yara_scanner import ApexYaraScanner


class ApexParser:
    def __init__(self, filepath):
        self.filepath = filepath
        self.ext = os.path.splitext(filepath)[1].lower()
        self.yara_scanner = ApexYaraScanner()

    def parse(self):
        """Unified parser handling .eml and .msg files with deep forensic extraction (zero-disk leakage)."""
        raw_bytes, file_hashes = self._load_into_memory()

        if self.ext == '.msg':
            data = self._parse_msg_stream(raw_bytes)
        else:
            data = self._parse_eml_stream(raw_bytes)

        data['hashes'] = file_hashes
        data['header_forensics'] = self._analyze_headers_and_routing(
            data.get('headers', ''),
            data.get('sender') or data.get('from') or ''
        )
        data['exchange_meta'] = data['header_forensics']['exchange_meta']

        # Routing hop tracing
        tracer = ApexHopTracer(data.get('headers'))
        data['routing_hops'] = tracer.trace_hops()
        data['header_forensics']['hop_count'] = len(data['routing_hops']) if isinstance(data['routing_hops'], list) else 0

        # Combine text + html for complete URL & link-text coverage
        body_text = data.get('body', '') or ''
        html_text = data.get('html', '') or ''
        combined_content = f"{body_text}\n{html_text}"

        sender_domain = self._extract_domain(data.get('sender') or data.get('from') or '')
        data['urls'] = self._extract_and_defang_urls(combined_content, sender_domain)
        data['link_anomalies'] = self._inspect_html_links(html_text, sender_domain)
        data['authentication'] = self._check_email_authentication(
            data.get('headers', ''),
            sender_domain
        )

        return data

    def parse_email(self):
        return self.parse()

    def _load_into_memory(self):
        sha256_hash = hashlib.sha256()
        md5_hash = hashlib.md5()

        try:
            with open(self.filepath, "rb") as f:
                raw_bytes = f.read()

            sha256_hash.update(raw_bytes)
            md5_hash.update(raw_bytes)

            file_hashes = {
                "sha256": sha256_hash.hexdigest(),
                "md5": md5_hash.hexdigest()
            }
            return raw_bytes, file_hashes
        except Exception:
            return b"", {
                "sha256": "ERROR_COMPUTING_HASH",
                "md5": "ERROR_COMPUTING_HASH"
            }

    def _extract_domain(self, value):
        if not value:
            return ""
        _, addr = parseaddr(str(value))
        candidate = addr if "@" in addr else str(value)
        if "@" in candidate:
            return candidate.split("@")[-1].strip("<>\"' ").lower()
        parsed = urlparse(candidate if "://" in candidate else f"http://{candidate}")
        return (parsed.netloc or "").split(":")[0].lower()

    def _normalize_headers(self, headers):
        """Returns a list of (lowercase_key, value_str) tuples from dict, list, or raw string."""
        pairs = []
        if isinstance(headers, dict):
            for k, v in headers.items():
                val = "\n".join(str(x) for x in v) if isinstance(v, (list, tuple)) else str(v)
                pairs.append((str(k).lower().strip(), val.strip()))
        elif isinstance(headers, list):
            for item in headers:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    pairs.append((str(item[0]).lower().strip(), str(item[1]).strip()))
                elif ":" in str(item):
                    k, v = str(item).split(":", 1)
                    pairs.append((k.lower().strip(), v.strip()))
        else:
            current_k = None
            current_v = []
            for line in str(headers or "").splitlines():
                if line.startswith((" ", "\t")) and current_k is not None:
                    current_v.append(line.strip())
                elif ":" in line:
                    if current_k is not None:
                        pairs.append((current_k, " ".join(current_v).strip()))
                    k, v = line.split(":", 1)
                    current_k = k.lower().strip()
                    current_v = [v.strip()]
            if current_k is not None:
                pairs.append((current_k, " ".join(current_v).strip()))
        return pairs

    def _analyze_headers_and_routing(self, headers, sender_str):
        """Extracts routing, reply/return-path alignment, mailer, and Exchange/M365 telemetry."""
        pairs = self._normalize_headers(headers)
        sender_domain = self._extract_domain(sender_str)

        exchange_meta = {
            "scl": None,
            "crosstenant_id": None,
            "message_id": None,
            "forefront_antispam": None,
            "auto_response_suppress": None
        }
        reply_to = ""
        return_path = ""
        mailer = ""
        received_headers = []

        for k, v in pairs:
            if k == "x-ms-exchange-organization-scl" and exchange_meta["scl"] is None:
                exchange_meta["scl"] = v
            elif k == "x-ms-exchange-crosstenant-id" and exchange_meta["crosstenant_id"] is None:
                exchange_meta["crosstenant_id"] = v
            elif k == "message-id" and exchange_meta["message_id"] is None:
                exchange_meta["message_id"] = v
            elif k == "x-forefront-antispam-report" and exchange_meta["forefront_antispam"] is None:
                exchange_meta["forefront_antispam"] = v
            elif k == "x-auto-response-suppress" and exchange_meta["auto_response_suppress"] is None:
                exchange_meta["auto_response_suppress"] = v
            elif k == "reply-to" and not reply_to:
                reply_to = v
            elif k == "return-path" and not return_path:
                return_path = v
            elif k in ("x-mailer", "user-agent") and not mailer:
                mailer = v
            elif k == "received":
                received_headers.append(v)

        reply_domain = self._extract_domain(reply_to)
        return_domain = self._extract_domain(return_path)

        anomalies = []
        if sender_domain and reply_domain and sender_domain != reply_domain:
            anomalies.append(f"Reply-To domain ({reply_domain}) differs from From domain ({sender_domain})")
        if sender_domain and return_domain and sender_domain != return_domain:
            anomalies.append(f"Return-Path domain ({return_domain}) differs from From domain ({sender_domain})")
        if exchange_meta["scl"] == "-1":
            anomalies.append("Exchange SCL -1 detected (intra-org / safe-listed / bypass evaluation)")

        return {
            "sender_domain": sender_domain or "unknown",
            "reply_to": reply_to or "N/A",
            "reply_domain": reply_domain or "N/A",
            "return_path": return_path or "N/A",
            "return_domain": return_domain or "N/A",
            "mailer": mailer or "N/A",
            "received_count": len(received_headers),
            "anomalies": anomalies,
            "exchange_meta": exchange_meta
        }

    def _extract_and_defang_urls(self, content_text, sender_domain=""):
        """Extracts URLs, identifies domains/external status, and defangs them safely for reports."""
        if not content_text:
            return []

        url_pattern = re.compile(r'https?://[^\s<>"]+|www\.[^\s<>"]+')
        found_urls = url_pattern.findall(str(content_text))

        cleaned_urls = []
        seen = set()
        for raw_url in found_urls:
            url = raw_url.rstrip('.,;:\'")>]=')
            if url and url not in seen:
                seen.add(url)
                cleaned_urls.append(url)

        defanged_list = []
        for url in cleaned_urls:
            parse_target = url if url.startswith(('http://', 'https://')) else f"http://{url}"
            parsed = urlparse(parse_target)
            domain = (parsed.netloc or "unknown").lower()
            is_external = bool(sender_domain and domain != "unknown" and sender_domain not in domain and domain not in sender_domain)
            defanged = (
                url.replace('http://', 'hxxp://')
                .replace('https://', 'hxxps://')
                .replace('.', '[.]')
            )
            defanged_list.append({
                "domain": domain,
                "is_external": is_external,
                "original": url,
                "defanged": defanged
            })
        return defanged_list

    def _inspect_html_links(self, html_text, sender_domain=""):
        """Checks HTML <a href> targets against visible anchor text and sender domain."""
        if not html_text:
            return []

        anomalies = []
        anchor_pattern = re.compile(r'<a\b[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
        for href, inner_html in anchor_pattern.findall(html_text):
            visible_text = re.sub(r'<[^>]+>', ' ', inner_html)
            visible_text = html_lib.unescape(re.sub(r'\s+', ' ', visible_text)).strip()
            target_url = html_lib.unescape(href).strip()
            parsed = urlparse(target_url if "://" in target_url else f"http://{target_url}")
            target_domain = (parsed.netloc or "").lower()

            if sender_domain and target_domain and sender_domain not in target_domain and target_domain not in sender_domain:
                anomalies.append(f"Anchor '{visible_text[:40]}' points to external domain '{target_domain}'")

            # Flag if visible text itself looks like a URL or domain different from href target
            visible_urls = re.findall(r'(?:https?://)?[a-z0-9.-]+\.[a-z]{2,}', visible_text.lower())
            for v_item in visible_urls:
                v_dom = v_item.split("/")[0].replace("www.", "")
                t_dom = target_domain.replace("www.", "")
                if v_dom and t_dom and v_dom != t_dom and v_dom not in t_dom:
                    anomalies.append(f"Visible link text '{v_dom}' mismatches href target '{t_dom}'")

        return anomalies

    def _check_email_authentication(self, headers, sender_domain=""):
        """Analyzes transport headers for SPF, DKIM, DMARC, ARC, DKIM-Signature, and domain alignment."""
        pairs = self._normalize_headers(headers)
        auth_headers = []
        arc_headers = []
        dkim_sigs = []

        for k, v in pairs:
            if k in ("authentication-results", "received-spf"):
                auth_headers.append(v)
            elif k.startswith("arc-authentication-results") or k == "arc-seal":
                arc_headers.append(v)
            elif k == "dkim-signature":
                dkim_sigs.append(v)

        combined_auth = "\n".join(auth_headers + arc_headers).lower()

        auth_results = {
            "spf": "HEADER_ABSENT",
            "dkim": "HEADER_ABSENT",
            "dmarc": "HEADER_ABSENT",
            "dkim_domains": [],
            "arc_present": len(arc_headers) > 0,
            "alignment": {
                "dkim_aligned": None,
                "summary": "No authentication headers present in sample"
            }
        }

        # Extract DKIM signing domains (d=)
        dkim_domains = []
        for sig in dkim_sigs:
            m = re.search(r'\bd=([a-z0-9.-]+)', sig.lower())
            if m:
                dkim_domains.append(m.group(1).strip("."))
        for m in re.finditer(r'header\.d=([a-z0-9.-]+)', combined_auth):
            dom = m.group(1).strip(".")
            if dom not in dkim_domains:
                dkim_domains.append(dom)
        auth_results["dkim_domains"] = dkim_domains

        if auth_headers or arc_headers:
            if "spf=pass" in combined_auth or "received-spf: pass" in combined_auth:
                auth_results["spf"] = "PASS"
            elif "spf=fail" in combined_auth or "received-spf: fail" in combined_auth:
                auth_results["spf"] = "FAIL"
            elif "spf=softfail" in combined_auth or "received-spf: softfail" in combined_auth:
                auth_results["spf"] = "SOFTFAIL"
            elif "spf=neutral" in combined_auth:
                auth_results["spf"] = "NEUTRAL"
            elif "spf=none" in combined_auth or "received-spf: none" in combined_auth:
                auth_results["spf"] = "NONE"

            if "dkim=pass" in combined_auth:
                auth_results["dkim"] = "PASS"
            elif "dkim=fail" in combined_auth:
                auth_results["dkim"] = "FAIL"
            elif "dkim=none" in combined_auth:
                auth_results["dkim"] = "NONE"

            if "dmarc=pass" in combined_auth:
                auth_results["dmarc"] = "PASS"
            elif "dmarc=fail" in combined_auth or "dmarc=permerror" in combined_auth:
                auth_results["dmarc"] = "FAIL"
            elif "dmarc=none" in combined_auth:
                auth_results["dmarc"] = "NONE"

        if sender_domain and dkim_domains:
            aligned = any(sender_domain == d or sender_domain.endswith(f".{d}") or d.endswith(f".{sender_domain}") for d in dkim_domains)
            auth_results["alignment"]["dkim_aligned"] = aligned
            auth_results["alignment"]["summary"] = (
                f"DKIM domain(s) {', '.join(dkim_domains)} {'align' if aligned else 'do NOT align'} with From ({sender_domain})"
            )
        elif dkim_domains:
            auth_results["alignment"]["summary"] = f"DKIM signing domain(s): {', '.join(dkim_domains)}"
        elif auth_headers or arc_headers:
            auth_results["alignment"]["summary"] = "Authentication headers parsed without explicit d= domain"

        return auth_results

    def _parse_eml_stream(self, raw_bytes):
        mail = mailparser.parse_from_bytes(raw_bytes)

        sender = ""
        if mail.from_:
            if isinstance(mail.from_, list) and len(mail.from_) > 0:
                if isinstance(mail.from_[0], (list, tuple)) and len(mail.from_[0]) > 1:
                    sender = mail.from_[0][1]
                else:
                    sender = str(mail.from_[0])
            else:
                sender = str(mail.from_)

        if not sender and mail.mail_header:
            for k, v in self._normalize_headers(mail.mail_header):
                if k == 'from':
                    sender = v
                    break

        to_field = mail.to if mail.to else ""
        if isinstance(to_field, list):
            to_field = ", ".join([str(t[1] if isinstance(t, (list, tuple)) and len(t) > 1 else t) for t in to_field])

        if not to_field and mail.mail_header:
            for k, v in self._normalize_headers(mail.mail_header):
                if k == 'to':
                    to_field = v
                    break

        html_body = ""
        if getattr(mail, "text_html", None):
            html_body = "\n".join(mail.text_html) if isinstance(mail.text_html, list) else str(mail.text_html)

        attachments = []
        if mail.attachments:
            for att in mail.attachments:
                fname = att.get('filename', 'unknown')
                payload = att.get('payload', '')
                if isinstance(payload, str):
                    payload_bytes = payload.encode('utf-8', errors='ignore')
                else:
                    payload_bytes = payload

                att_sha256 = hashlib.sha256(payload_bytes).hexdigest()
                ext = os.path.splitext(fname)[1].lower()
                is_exec = ext in ['.exe', '.bat', '.cmd', '.scr', '.pif', '.js', '.vbs']

                attachments.append({
                    "filename": fname,
                    "sha256": att_sha256,
                    "is_executable": is_exec,
                    "size": len(payload_bytes)
                })

        return {
            "subject": mail.subject or "No Subject",
            "from": sender or "Unknown Sender",
            "sender": sender or "Unknown Sender",
            "to": to_field or "Unknown Recipient",
            "recipient": to_field or "Unknown Recipient",
            "date": mail.date,
            "body": mail.body or "",
            "html": html_body,
            "headers": mail.mail_header,
            "attachments": attachments
        }

    def _parse_msg_stream(self, raw_bytes):
        msg = extract_msg.Message(io.BytesIO(raw_bytes))

        sender = ""
        for attr in ['sender', 'author', 'sentRepresentingName', 'origSenderName', 'displayFrom']:
            val = getattr(msg, attr, None)
            if val and str(val).strip():
                sender = str(val).strip()
                break

        header_text = ""
        try:
            if hasattr(msg, 'header') and msg.header:
                header_text = str(msg.header)
        except Exception:
            pass

        if not sender and header_text:
            for line in header_text.splitlines():
                if line.lower().startswith('from:'):
                    sender = line.split(':', 1)[1].strip()
                    break

        if not sender:
            sender = "Unknown Sender"

        to_field = ""
        for attr in ['to', 'displayTo', 'sentRepresentingEmailAddress', 'recipients']:
            val = getattr(msg, attr, None)
            if val and str(val).strip():
                to_field = str(val).strip()
                break

        if not to_field and header_text:
            for line in header_text.splitlines():
                if line.lower().startswith('to:'):
                    to_field = line.split(':', 1)[1].strip()
                    break

        if not to_field:
            to_field = "Unknown Recipient"

        html_body = getattr(msg, "htmlBody", "") or ""
        if isinstance(html_body, bytes):
            html_body = html_body.decode("utf-8", errors="ignore")

        attachments = []
        if msg.attachments:
            for att in msg.attachments:
                fname = getattr(att, 'filename', 'unknown')
                data_bytes = getattr(att, 'data', b'')
                if not isinstance(data_bytes, bytes):
                    data_bytes = str(data_bytes).encode('utf-8', errors='ignore')

                att_sha256 = hashlib.sha256(data_bytes).hexdigest()
                ext = os.path.splitext(fname)[1].lower()
                is_exec = ext in ['.exe', '.bat', '.cmd', '.scr', '.pif', '.js', '.vbs']

                attachments.append({
                    "filename": fname,
                    "sha256": att_sha256,
                    "is_executable": is_exec,
                    "size": len(data_bytes)
                })

        parsed_data = {
            "subject": msg.subject or "No Subject",
            "from": sender,
            "sender": sender,
            "to": to_field,
            "recipient": to_field,
            "date": msg.date,
            "body": msg.body or "",
            "html": html_body,
            "headers": header_text,
            "attachments": attachments
        }
        msg.close()
        return parsed_data
