"""Conservatively suppress numeric document data and payment-labelled lines."""
import re
import unicodedata

PAYMENT = re.compile(
    r"\b(?:c[\W_]*v[\W_]*[vc]|cid|pan|card(?:[\W_]*(?:holder|number|verification[\W_]*(?:value|code)))?|"
    r"account[\W_]*(?:number|no)|security[\W_]*code|payment|visa|master[\W_]*card|amex|american[\W_]*express|"
    r"(?:credit|debit)[\W_]*card|valid[\W_]*until|"
    r"p[\W_]*i[\W_]*n|pass[\W_]*(?:word|code)|o[\W_]*t[\W_]*p|exp|"
    r"(?:verification|recovery|one[\W_]*time)[\W_]*code|api[\W_]*key|access[\W_]*token|"
    r"expir(?:y|ation|es)|exp[\W_]*date|valid[\W_]*thr(?:u|ough))"
    r"(?![^\W\d_])", re.I
)


def redact_sensitive(text):
    lines = []
    hide_next = False
    for line in text.splitlines():
        normalized = unicodedata.normalize("NFKC", line)
        normalized = "".join(c for c in normalized if c.isprintable() or c == "\t")
        if not normalized.strip():
            continue
        sensitive = PAYMENT.search(normalized.replace("_", " "))
        if hide_next or sensitive:
            lines.append("[REDACTED]")
        else:
            lines.append("".join("*" if c.isnumeric() else c for c in normalized))
        hide_next = bool(sensitive)
    return "\n".join(lines)
