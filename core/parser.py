import os
import io
import re
import hashlib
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
        data['exchange_meta'] = self._extract_exchange_metadata(data.get('headers', ''))

        # Routing hop tracing
        tracer = ApexHopTracer(data.get('headers'))
        data['routing_hops'] = tracer.trace_hops()

        # Combine text + html for complete URL coverage
        combined_content = f"{data.get('body', '')}\n{data.get('html', '')}"
        data['urls'] = self._extract_and_defang_urls(combined_content)
        data['authentication'] = self._check_email_authentication(data.get('headers', ''))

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

    def _extract_exchange_metadata(self, headers):
        """Extracts key Microsoft 365 / Exchange triage headers when present."""
        meta = {
            "scl": None,
            "crosstenant_id": None,
            "message_id": None
        }
        header_lines = []
        if isinstance(headers, dict):
            for k, v in headers.items():
                val = ", ".join(str(x) for x in v) if isinstance(v, (list, tuple)) else str(v)
                header_lines.append((str(k).lower(), val.strip()))
        elif isinstance(headers, list):
            for item in headers:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    header_lines.append((str(item[0]).lower(), str(item[1]).strip()))
                elif ":" in str(item):
                    k, v = str(item).split(":", 1)
                    header_lines.append((k.strip().lower(), v.strip()))
        else:
            for line in str(headers or "").splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    header_lines.append((k.strip().lower(), v.strip()))

        for k, v in header_lines:
            if k == "x-ms-exchange-organization-scl" and meta["scl"] is None:
                meta["scl"] = v
            elif k == "x-ms-exchange-crosstenant-id" and meta["crosstenant_id"] is None:
                meta["crosstenant_id"] = v
            elif k == "message-id" and meta["message_id"] is None:
                meta["message_id"] = v

        return meta

    def _extract_and_defang_urls(self, content_text):
        """Extracts URLs, identifies domains, and defangs them safely for reports."""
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
            domain = urlparse(parse_target).netloc.lower()
            defanged = (
                url.replace('http://', 'hxxp://')
                .replace('https://', 'hxxps://')
                .replace('.', '[.]')
            )
            defanged_list.append({
                "domain": domain or "unknown",
                "original": url,
                "defanged": defanged
            })
        return defanged_list

    def _check_email_authentication(self, headers):
        """Analyzes transport headers for SPF, DKIM, and DMARC authentication results."""
        auth_results = {
            "spf": "HEADER_ABSENT",
            "dkim": "HEADER_ABSENT",
            "dmarc": "HEADER_ABSENT"
        }

        if isinstance(headers, list):
            header_str = "\n".join([f"{k}: {v}" for k, v in headers])
        else:
            header_str = str(headers or "")

        header_lower = header_str.lower()

        if "spf=pass" in header_lower or "received-spf: pass" in header_lower:
            auth_results["spf"] = "PASS"
        elif "spf=fail" in header_lower or "received-spf: fail" in header_lower:
            auth_results["spf"] = "FAIL"
        elif "spf=softfail" in header_lower:
            auth_results["spf"] = "SOFTFAIL"
        elif "spf=none" in header_lower or "received-spf: none" in header_lower:
            auth_results["spf"] = "NONE"

        if "dkim=pass" in header_lower:
            auth_results["dkim"] = "PASS"
        elif "dkim=fail" in header_lower:
            auth_results["dkim"] = "FAIL"
        elif "dkim=none" in header_lower:
            auth_results["dkim"] = "NONE"

        if "dmarc=pass" in header_lower:
            auth_results["dmarc"] = "PASS"
        elif "dmarc=fail" in header_lower or "dmarc=permerror" in header_lower:
            auth_results["dmarc"] = "FAIL"
        elif "dmarc=none" in header_lower:
            auth_results["dmarc"] = "NONE"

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
            for k, v in mail.mail_header:
                if k.lower() == 'from':
                    sender = v
                    break

        to_field = mail.to if mail.to else ""
        if isinstance(to_field, list):
            to_field = ", ".join([str(t[1] if isinstance(t, (list, tuple)) and len(t) > 1 else t) for t in to_field])

        if not to_field and mail.mail_header:
            for k, v in mail.mail_header:
                if k.lower() == 'to':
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
