"""Conservatively suppress numeric document data and payment-labelled lines."""
import re
import unicodedata

PAYMENT = re.compile(
    r"\b(?:cvv\d?|cvc\d?|cid|(?:card|account)\s*(?:number|no\b)|security\s*code|"
    r"expir(?:y|ation|es)|exp\s*date|valid\s*thru)\b", re.I
)


def redact_sensitive(text):
    lines = []
    hide_next = False
    for line in text.splitlines():
        normalized = unicodedata.normalize("NFKC", line)
        sensitive = PAYMENT.search(normalized)
        if hide_next or sensitive:
            lines.append("[REDACTED]")
        else:
            lines.append("".join("*" if c.isnumeric() else c for c in normalized
                                 if c.isprintable() or c == "\t"))
        hide_next = bool(sensitive)
    return "\n".join(lines)
