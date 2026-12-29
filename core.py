"""The four agents. Each returns a risk score in [0,1] plus human-readable evidence."""

from __future__ import annotations

from sqlalchemy import select

from sentinelflow.agents.base import AgentOutput, Subject, load_lines, timed
from sentinelflow.analysis import data as data_mod
from sentinelflow.analysis import file as file_mod
from sentinelflow.analysis import url as url_mod
from sentinelflow.analysis.common import Analysis, Signal, combine
from sentinelflow.config import get_settings
from sentinelflow.db import IntelEntry
from sentinelflow.ml.registry import ModelRegistry

SUSPICIOUS_AT = 0.35
MALICIOUS_AT = 0.65


class IntelData:
    """Local reputation lists (plain text files, editable in VS Code)."""

    def __init__(self) -> None:
        d = get_settings().intel_dir
        self.trusted = load_lines(d / "trusted_domains.txt")
        self.blocklist = load_lines(d / "blocklist_domains.txt")
        self.bad_hashes = load_lines(d / "malware_hashes.txt")


def get_analysis(subject: Subject, ctx: dict) -> Analysis:
    if "analysis" not in ctx:
        intel: IntelData = ctx["intel"]
        if subject.kind == "url":
            ctx["analysis"] = url_mod.analyze(subject.text, intel.trusted)
        elif subject.kind == "file":
            ctx["analysis"] = file_mod.analyze(subject.filename, subject.raw)
        else:
            ctx["analysis"] = data_mod.analyze(subject.text, intel.trusted)
    return ctx["analysis"]


class IntelAgent:
    """Reputation: blocklists, known-bad hashes, and previous ADMIN decisions."""

    name = "intel"
    title = "Intel Agent"

    @timed
    def run(self, subject: Subject, ctx: dict) -> AgentOutput:
        intel: IntelData = ctx["intel"]
        out = AgentOutput(agent=self.name)
        override = None
        entry = ctx["db"].scalar(select(IntelEntry).where(IntelEntry.fingerprint == subject.fingerprint))
        if entry:
            override = entry.status
            who = entry.decided_by
            if entry.status == "CLEAN":
                out.signals.append(Signal("admin_cleared", "Closed as false positive by a SOC lead", 0.0, f"Closed as a false positive by {who} after an analyst escalated it."))
            else:
                out.signals.append(Signal("admin_blocked", "Confirmed true positive by a SOC lead", 1.0, f"Confirmed and blocked by {who}."))
        if subject.kind == "url":
            a = get_analysis(subject, ctx)
            reg = a.meta.get("registered_domain", "")
            host = a.meta.get("host", "")
            if any(host == b or host.endswith("." + b) for b in intel.blocklist):
                out.signals.append(Signal("blocklisted", "Domain is on the blocklist", 1.0, f"{host} is listed in the local threat blocklist."))
            out.detail["trusted"] = bool(a.meta.get("trusted"))
            out.detail["registered_domain"] = reg
        if subject.kind == "file" and subject.fingerprint in intel.bad_hashes:
            out.signals.append(Signal("known_hash", "Known malware hash", 1.0, "SHA-256 matches the local malware hash list."))
        out.detail["override"] = override
        out.risk = combine([s.weight for s in out.signals])
        out.flagged = out.risk >= 0.5
        return out


class SignatureAgent:
    """Rule-based static analysis specialised per input type."""

    name = "signature"
    title = "Signature Agent"

    @timed
    def run(self, subject: Subject, ctx: dict) -> AgentOutput:
        a = get_analysis(subject, ctx)
        out = AgentOutput(agent=self.name, signals=list(a.signals))
        out.risk = combine([s.weight for s in a.signals])
        out.flagged = out.risk >= SUSPICIOUS_AT
        out.detail = {"rules_hit": len(a.signals), **{k: v for k, v in a.meta.items() if k in {"kind", "ext", "entropy", "host", "fields"}}}
        return out


class MLAgent:
    """Machine-learning classifier for the input type (trained model from /models)."""

    name = "ml"
    title = "ML Agent"

    @timed
    def run(self, subject: Subject, ctx: dict) -> AgentOutput:
        reg: ModelRegistry = ctx["registry"]
        out = AgentOutput(agent=self.name)
        if not reg.has(subject.kind):
            out.error = "model not loaded"
            return out
        a = get_analysis(subject, ctx)
        if subject.kind == "url":
            x = url_mod.feature_vector(a.features)
        elif subject.kind == "file":
            x = file_mod.feature_vector(a.features)
        else:
            x = a.meta["ml_text"]
        p = reg.predict_proba(subject.kind, x)
        out.risk = round(p, 4)
        out.flagged = p >= 0.5
        out.detail = {"model": reg.name(subject.kind), "probability": round(p, 4)}
        out.signals = [Signal("ml_model", f"{reg.name(subject.kind)} classifier", p, f"Estimated {p:.0%} chance this {subject.kind} is malicious.")]
        return out


class VerdictAgent:
    """Fuses the other agents into one verdict with an explanation."""

    name = "verdict"
    title = "Verdict Agent"

    @timed
    def run(self, subject: Subject, ctx: dict) -> AgentOutput:
        outs: dict[str, AgentOutput] = ctx["outputs"]
        intel, sig, ml = outs.get("intel"), outs.get("signature"), outs.get("ml")
        rules_risk = sig.risk if sig and not sig.error else 0.0
        ml_risk = ml.risk if ml and not ml.error else 0.0
        trusted = bool(intel and intel.detail.get("trusted"))
        override = intel.detail.get("override") if intel else None
        if trusted and rules_risk < 0.4:
            ml_risk *= 0.5  # well-known domain: lexical suspicion alone isn't enough
        blocked = bool(intel and intel.risk >= 0.5)
        # The classifier only adds weight once it is reasonably confident (>40%): weak hunches
        # from a statistical model shouldn't turn an ordinary-looking item into a warning.
        ml_eff = max(0.0, (ml_risk - 0.4) / 0.6)
        risk = 1.0 - (1.0 - rules_risk) * (1.0 - 0.85 * ml_eff)
        if blocked:
            risk = max(risk, 0.98)
        risk = round(min(0.99, risk), 4)

        verdict = "SAFE" if risk < SUSPICIOUS_AT else ("SUSPICIOUS" if risk < MALICIOUS_AT else "MALICIOUS")
        if override == "CLEAN":
            verdict = "SAFE"

        reasons: list[Signal] = []
        for o in (intel, sig):
            if o:
                reasons += [s for s in o.signals if s.weight > 0 or s.code == "admin_cleared"]
        reasons.sort(key=lambda s: -s.weight)
        if ml and not ml.error and ml_risk >= 0.5:
            reasons.append(Signal("ml_model", f"ML model: {ml.detail['probability']:.0%} likelihood of being malicious", ml.risk, ml.detail["model"]))
        top = [s for s in reasons][:8]

        noun = {"file": "file", "url": "link", "data": "data"}[subject.kind]
        if override == "CLEAN":
            summary = f"A SOC lead previously reviewed this exact {noun} and approved it as safe."
        elif verdict == "SAFE":
            summary = f"No significant threat indicators were found in this {noun}."
        elif verdict == "SUSPICIOUS":
            summary = f"This {noun} shows indicators of compromise. Don't use it unless you trust the source. If you believe it's a false positive, escalate it to the SOC lead."
        else:
            summary = f"This {noun} is very likely malicious. Do not open or use it. If you are sure it's a false positive, escalate it to the SOC lead."
        out = AgentOutput(agent=self.name, risk=risk, flagged=verdict != "SAFE", signals=top)
        out.detail = {"verdict": verdict, "summary": summary, "rules_risk": round(rules_risk, 4), "ml_risk": round(ml_risk, 4), "override": override}
        return out
