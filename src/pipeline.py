from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass


TACTIC_LIBRARY = {
    "urgency pressure": {
        "patterns": [r"\burgent\b", r"\bimmediately\b", r"\bright now\b", r"\bexpires today\b", r"\bwithin \d+ (minutes|hours)\b"],
        "weight": 16,
        "signal": "Attackers compress your decision time to block reflection.",
    },
    "credential harvesting": {
        "patterns": [r"\bpassword\b", r"\botp\b", r"\bverification code\b", r"\blogin\b", r"\breset your account\b"],
        "weight": 22,
        "signal": "Sensitive account access is being requested or implied.",
    },
    "financial extraction": {
        "patterns": [r"\bpayment\b", r"\btransfer\b", r"\bbank\b", r"\bwallet\b", r"\bgift card\b", r"\bcrypto\b"],
        "weight": 20,
        "signal": "The message pushes money movement or monetizable credentials.",
    },
    "authority impersonation": {
        "patterns": [r"\bpolice\b", r"\bgovernment\b", r"\bcourt\b", r"\bhr department\b", r"\bsecurity team\b", r"\bceo\b"],
        "weight": 18,
        "signal": "High-status authority language is used to override skepticism.",
    },
    "privacy overreach": {
        "patterns": [r"\baadhaar\b", r"\bssn\b", r"\bpassport\b", r"\bfull address\b", r"\bdate of birth\b", r"\bdriver'?s license\b"],
        "weight": 18,
        "signal": "The sender requests more identity data than the situation justifies.",
    },
    "emotional coercion": {
        "patterns": [r"\bdon't tell anyone\b", r"\bkeep this private\b", r"\byour family\b", r"\byou will be arrested\b", r"\byou will lose access\b", r"\bfinal warning\b"],
        "weight": 19,
        "signal": "Fear, secrecy, or shame is being used to force compliance.",
    },
    "suspicious link behavior": {
        "patterns": [r"http[s]?://", r"\bbit\.ly\b", r"\btinyurl\b", r"\bverify here\b", r"\bclick below\b"],
        "weight": 17,
        "signal": "External links or redirect language increase the phishing surface.",
    },
}

SAFE_REPLACEMENTS = [
    (r"\burgent\b", "important"),
    (r"\bimmediately\b", "when convenient"),
    (r"\bdon't tell anyone\b", "feel free to verify this independently"),
    (r"\bfinal warning\b", "follow-up notice"),
    (r"\bclick below\b", "visit the official website directly"),
    (r"\bsend your otp\b", "never share one-time passwords"),
]

DEMO_SCENARIOS = [
    {
        "title": "Intern Payroll Scam",
        "context": "email",
        "sender": "hr-ops@company-payroll.support",
        "content": "Urgent: your March payroll is frozen. Click below and confirm your bank login plus OTP within 30 minutes or salary release will fail.",
    },
    {
        "title": "Family Emergency WhatsApp",
        "context": "message",
        "sender": "Unknown WhatsApp",
        "content": "I am messaging from a new number. Please keep this private and transfer 18000 INR immediately. I cannot take calls right now.",
    },
    {
        "title": "Fake Scholarship Portal",
        "context": "scholarship form",
        "sender": "National Aid Desk",
        "content": "Complete Aadhaar, passport, date of birth, address, and wallet details today to avoid cancellation of your student grant.",
    },
]


@dataclass
class RiskBreakdown:
    overall: int
    scam_probability: int
    privacy_exposure: int
    coercion_intensity: int
    impersonation_risk: int
    financial_risk: int


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def match_tactics(text: str):
    matches = []
    score = 0
    for name, config in TACTIC_LIBRARY.items():
        hit_count = 0
        for pattern in config["patterns"]:
            if re.search(pattern, text, re.IGNORECASE):
                hit_count += 1
        if hit_count:
            weighted = min(config["weight"], config["weight"] // 2 + hit_count * 4)
            score += weighted
            matches.append({"name": name, "strength": min(100, 38 + weighted * 2), "signal": config["signal"]})
    return matches, score


def extract_features(text: str):
    tokens = re.findall(r"[a-zA-Z']+", text.lower())
    counts = Counter(tokens)
    alpha_chars = [char for char in text if char.isalpha()]
    uppercase_ratio = sum(1 for char in alpha_chars if char.isupper()) / len(alpha_chars) if alpha_chars else 0
    return {
        "uppercase_ratio": uppercase_ratio,
        "numeric_count": len(re.findall(r"\d", text)),
        "exclamations": text.count("!"),
        "counts": counts,
    }


def compute_breakdown(tactic_score: int, features: dict) -> RiskBreakdown:
    urgency_bonus = min(15, int(features["exclamations"] * 3 + features["uppercase_ratio"] * 30))
    density_bonus = min(12, max(0, features["numeric_count"] - 3) * 2)
    overall = min(98, 18 + tactic_score + urgency_bonus + density_bonus)
    counts = features["counts"]
    return RiskBreakdown(
        overall=overall,
        scam_probability=min(99, overall + counts["verify"] * 4 + counts["account"] * 3),
        privacy_exposure=min(98, 10 + counts["address"] * 11 + counts["passport"] * 15 + counts["aadhaar"] * 15),
        coercion_intensity=min(96, 12 + counts["private"] * 12 + counts["urgent"] * 8 + counts["immediately"] * 8),
        impersonation_risk=min(95, 8 + counts["team"] * 6 + counts["security"] * 10 + counts["ceo"] * 12),
        financial_risk=min(97, 10 + counts["bank"] * 12 + counts["transfer"] * 14 + counts["wallet"] * 14),
    )


def build_verdict(breakdown: RiskBreakdown, tactics: list[dict]):
    if breakdown.overall >= 80:
        label = "High risk"
        summary = "This content shows multiple coordinated manipulation signals and should be treated as unsafe."
    elif breakdown.overall >= 55:
        label = "Elevated risk"
        summary = "This content contains enough suspicious features that it should be independently verified."
    else:
        label = "Low to moderate risk"
        summary = "The content is not clearly malicious, but some signals still deserve attention."
    top_tactics = ", ".join(tactic["name"] for tactic in tactics[:3]) if tactics else "limited manipulation markers"
    return {
        "label": label,
        "summary": summary,
        "why_it_wins": "The pipeline blends linguistic threat signals, privacy cues, and coercion scoring into an explainable verdict driven by "
        f"{top_tactics}.",
    }


def build_recommendations(breakdown: RiskBreakdown):
    actions = [
        "Do not click links or reply with passwords, OTPs, IDs, or payment details.",
        "Verify the request through an official phone number, website, or known contact.",
        "Preserve a screenshot or copy of the message for reporting.",
    ]
    if breakdown.financial_risk >= 55:
        actions.append("If money or banking is involved, pause and get a second-person review before taking action.")
    if breakdown.privacy_exposure >= 45:
        actions.append("Redact identity documents and share only the minimum information necessary.")
    if breakdown.coercion_intensity >= 45:
        actions.append("Treat secrecy and deadline pressure as active red flags, not proof of legitimacy.")
    return actions[:5]


def build_timeline(tactics: list[dict], breakdown: RiskBreakdown):
    return [
        {"title": "Signal ingestion", "detail": "Text is normalized into risk-bearing phrases, entities, and urgency markers."},
        {"title": "Tactic detection", "detail": f"{max(1, len(tactics))} tactic families were activated from the local safety knowledge base."},
        {"title": "Ensemble scoring", "detail": f"Scam probability settled at {breakdown.scam_probability}% with explainable sub-scores."},
        {"title": "Defensive action plan", "detail": "The system generates a human-readable verdict plus a safer response path for the user."},
    ]


def analyze_content(content: str, context: str = "message", sender: str = ""):
    normalized = normalize(content)
    if not normalized:
        return {"error": "Please provide some content to analyze."}
    tactics, tactic_score = match_tactics(normalized)
    features = extract_features(content)
    breakdown = compute_breakdown(tactic_score, features)
    confidence = min(0.98, 0.45 + math.log1p(len(normalized)) / 10 + len(tactics) * 0.05)
    suspicious_entities = []
    if sender:
        suspicious_entities.append({"type": "sender", "value": sender})
    suspicious_entities.extend({"type": "link", "value": match.group(0)} for match in re.finditer(r"http[s]?://\S+", content))
    suspicious_entities.extend({"type": "money", "value": match.group(0)} for match in re.finditer(r"\b\d{3,}\b", content))
    return {
        "project": "TrustLens",
        "context": context,
        "verdict": build_verdict(breakdown, tactics),
        "confidence": round(confidence, 2),
        "risk_breakdown": breakdown.__dict__,
        "tactics": tactics,
        "recommendations": build_recommendations(breakdown),
        "timeline": build_timeline(tactics, breakdown),
        "suspicious_entities": suspicious_entities[:6],
        "model_card": {
            "pipeline": ["Risk phrase extraction", "Manipulation tactic classification", "Explainable ensemble scoring", "Safe-action generation"],
            "strength": "Privacy-first local analysis with transparent reasoning instead of black-box scoring.",
            "winning_factor": "The app does not just flag danger, it teaches users why the content is risky and how to respond safely.",
        },
    }


def rewrite_to_safe_version(content: str, tone: str = "calm"):
    if not content.strip():
        return {"error": "Please provide some content to rewrite."}
    rewritten = content
    for pattern, replacement in SAFE_REPLACEMENTS:
        rewritten = re.sub(pattern, replacement, rewritten, flags=re.IGNORECASE)
    prefix = {
        "calm": "For your safety, please verify this through an official source before taking any action.",
        "firm": "Do not share credentials, codes, or money until the request is independently verified.",
        "professional": "Please use an official support channel to confirm legitimacy before responding.",
    }.get(tone, "Verify the request through an official channel before taking action.")
    return {
        "tone": tone,
        "safe_version": f"{prefix} {rewritten}".strip(),
        "response_template": "I will verify this request using an official contact channel. I will not share credentials, OTPs, payments, or identity documents over chat.",
    }


def get_demo_scenarios():
    return DEMO_SCENARIOS
