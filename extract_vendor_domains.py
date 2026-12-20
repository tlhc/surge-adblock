#!/usr/bin/env python3
"""Extract vendor-level tracking domains from out/block.list.

Keeps registrable-domain entries (tracker vendors), drops first-party
tracker subdomains on ordinary sites and local PCDN pins, and retains
AI vendor telemetry hosts including dedicated endpoints.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Set

import merge
import prune

ROOT = Path(__file__).resolve().parent
BLOCK_LIST = ROOT / "out" / "block.list"
OUTPUT = ROOT / "privacy_vendor_domains.txt"

# AI vendor domains whose telemetry entries stay even when they are subdomains.
AI_VENDOR_DOMAINS = frozenset(
    {
        "anthropic.com",
        "claude.ai",
        "claude.com",
        "openai.com",
        "chatgpt.com",
        "oaistatsig.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "codeium.com",
        "windsurf.com",
        "windsurf.ai",
        "windsurfercrs.com",
        "github.com",
        "githubassets.com",
        "githubapp.com",
        "githubusercontent.com",
        "githubcopilot.com",
        "deepseek.com",
        "deepseeksvc.com",
        "character.ai",
        "quora.com",
        "poe.com",
        "suno.com",
        "midjourney.com",
        "cohere.com",
        "cohere.so",
        "cohere.ai",
        "perplexity.ai",
        "cursor.com",
        "cursor.sh",
        "mistral.ai",
        "elevenlabs.io",
        "huggingface.co",
        "groq.com",
        "x.ai",
        "grok.com",
        "openrouter.ai",
        "runway.com",
        "runwayml.com",
        "stability.ai",
        "replicate.com",
        "together.ai",
        "meta.ai",
    }
)

# Dedicated AI vendor telemetry hosts absent from the tracking source.
# EasyPrivacy covers some only with path-scoped rules; statsig.anthropic.com is NXDOMAIN.
AI_TRACKER_HOSTS = frozenset(
    {
        "events.anthropic.com",
        "metrics.anthropic.com",
        "s-cdn.anthropic.com",
        "api.oaistatsig.com",
    }
)


def ExtractVendorDomains(entries: Iterable[str]) -> Set[str]:
    psl = prune.PublicSuffixes()
    excluded = merge.LOCAL_SUFFIX_HOSTS | merge.LOCAL_EXACT_HOSTS
    out: Set[str] = set()
    for line in entries:
        if line in excluded:
            continue
        bare = line.lstrip(".")
        root = psl.registered(bare)
        if root is None:
            continue
        if bare == root or root in AI_VENDOR_DOMAINS:
            out.add(bare)
    out.update(AI_TRACKER_HOSTS)
    return out


def main() -> int:
    entries = [
        line
        for line in BLOCK_LIST.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    domains = ExtractVendorDomains(entries)
    OUTPUT.write_text("\n".join(sorted(domains)) + "\n", encoding="utf-8")
    print(f"input entries: {len(entries)}")
    print(f"vendor domains: {len(domains)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
