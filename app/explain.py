"""Asks a local AI model for a short summary in plain language.

The model never sees the domain, or text that the domain's owner can write, such
as DNS records and headers. It only gets sentences written in this app, so a
scanned domain cannot give it instructions (prompt injection). The score and the
fixes come from code and do not depend on the model.
"""

import json
import os
import re

import httpx

from app.models import Report, Status

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3.5:9b")
MAX_LENGTH = 700
PARTS = ["good", "problem", "first_step"]
# These checks are too limited to promise that
OVERCLAIMS = re.compile(r"(well|fully|completely|strongly)[- ](protected|secured?|safe)|(site|domain|website) is (safe|secure|protected)", re.IGNORECASE)

NO_PROBLEMS = "These checks found no problems. They only cover public settings, so keep your software up to date and use strong passwords too."

# The fixes in the report can contain the domain, so the model gets these instead
FIRST_STEPS = {
    "dmarc": "ask your mail provider to help you set up a DMARC rule, and start by only watching",
    "spf": "ask your mail provider for the right SPF record",
    "certificate": "ask your web host to install a valid certificate that renews by itself",
    "redirect": "ask your web host to send all visitors to the HTTPS version of the site",
    "hsts": "ask your web developer to add the missing safety headers",
    "csp": "ask your web developer to add the missing safety headers",
    "framing": "ask your web developer to add the missing safety headers",
    "nosniff": "ask your web developer to add the missing safety headers",
    "referrer": "ask your web developer to add the missing safety headers",
}

INSTRUCTIONS = (
    "You explain the results of a domain check to the owner of a small business who has no technical background. "
    "Write plain English and address the reader as you. Fill in three parts of one short sentence each. "
    "good: what is already set up. problem: the most important problem and why it matters. "
    "first_step: the first thing to do. "
    "Use only the results you are given, keep their meaning exactly, and avoid technical terms and abbreviations. "
    "Do not mention scores, numbers or companies, do not include links, and do not name attacks that are not in the results. "
    "These checks are limited, so never write that the domain or site is safe, secure or well protected."
)


class ExplanationUnavailable(Exception):
    """The model did not answer, or its answer was not usable."""


def build_prompt(report: Report) -> str:
    good = "; ".join(f.title for f in report.findings if f.status is Status.PASS)
    first = report.fixes[0]  # with more than one problem, the model mixes them up
    good = good or "none of the checked settings"
    if any(f.max_points and f.status is Status.UNKNOWN for f in report.findings):
        good += " (some parts could not be checked, so do not say anything about them)"
    return f"Already set up: {good}\nMost important problem: {first.title}: {first.detail}\nFirst thing to do: {FIRST_STEPS[first.key]}"


def clean_answer(content: str) -> str:
    try:
        parts = [re.sub(r"\s+", " ", json.loads(content)[part]).strip() for part in PARTS]
    except (ValueError, KeyError, TypeError):
        raise ExplanationUnavailable("unexpected format") from None
    summary = " ".join(part if part.endswith((".", "!")) else f"{part}." for part in parts)
    if not all(parts) or len(summary) > MAX_LENGTH or re.search(r"://|www\.|\d", summary) or OVERCLAIMS.search(summary):
        raise ExplanationUnavailable("answer broke the rules")
    return summary


def explain(report: Report) -> str:
    """Only call this for a report that has something to fix."""
    body = {
        "model": OLLAMA_MODEL,
        "stream": False,
        "think": False,
        "options": {"temperature": 0, "num_predict": 300},
        "format": {"type": "object", "properties": {part: {"type": "string"} for part in PARTS}, "required": PARTS},
        "messages": [
            {"role": "system", "content": INSTRUCTIONS},
            {"role": "user", "content": build_prompt(report)},
        ],
    }
    try:
        response = httpx.post(f"{OLLAMA_URL}/api/chat", json=body, timeout=120)
        response.raise_for_status()
        content = response.json()["message"]["content"]
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        raise ExplanationUnavailable(str(error)) from error
    return clean_answer(content)
