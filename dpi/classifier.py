"""Map hostnames to application names using exact domain-suffix matching.

Matching is done on whole DNS labels, so "notyoutube.com" is NOT YouTube
(a plain substring check would wrongly classify it).
"""
from typing import Dict, Optional, Tuple

SIGNATURES: Dict[str, Tuple[str, ...]] = {
    "YouTube": ("youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com"),
    "Google": ("google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "gvt1.com"),
    "Facebook": ("facebook.com", "fbcdn.net", "fb.com", "facebook.net"),
    "Instagram": ("instagram.com", "cdninstagram.com"),
    "WhatsApp": ("whatsapp.com", "whatsapp.net"),
    "Twitter": ("twitter.com", "x.com", "twimg.com"),
    "TikTok": ("tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com"),
    "Netflix": ("netflix.com", "nflxvideo.net", "nflximg.net"),
    "Spotify": ("spotify.com", "scdn.co", "spotifycdn.com"),
    "GitHub": ("github.com", "githubusercontent.com", "githubassets.com", "github.io"),
    "Amazon": ("amazon.com", "amazonaws.com", "cloudfront.net", "media-amazon.com"),
    "Microsoft": ("microsoft.com", "live.com", "office.com", "office365.com", "msftconnecttest.com", "windows.net"),
    "Apple": ("apple.com", "icloud.com", "mzstatic.com"),
    "Cloudflare": ("cloudflare.com", "cloudflare-dns.com"),
    "Zoom": ("zoom.us", "zoom.com"),
    "Discord": ("discord.com", "discordapp.com", "discord.gg"),
    "Telegram": ("telegram.org", "t.me", "telegram.me"),
    "Reddit": ("reddit.com", "redd.it", "redditstatic.com", "redditmedia.com"),
    "LinkedIn": ("linkedin.com", "licdn.com"),
}

# Protocol-level labels the engine can also assign.
PROTOCOL_APPS = ("HTTP", "HTTPS", "DNS", "QUIC")

_LOOKUP: Dict[str, str] = {suffix: app for app, suffixes in SIGNATURES.items() for suffix in suffixes}


def known_apps() -> Tuple[str, ...]:
    return tuple(SIGNATURES) + PROTOCOL_APPS


def classify_domain(domain: str) -> Optional[str]:
    """Return the application for a hostname, or None if unknown."""
    labels = domain.lower().rstrip(".").split(".")
    for i in range(len(labels)):
        app = _LOOKUP.get(".".join(labels[i:]))
        if app:
            return app
    return None


def domain_matches(domain: str, rule: str) -> bool:
    """Does `domain` match a user-supplied block rule?

    - "tiktok.com"  matches tiktok.com and any subdomain (www.tiktok.com)
    - "tiktok"      (no dot) matches any domain containing that exact label
    """
    domain = domain.lower().rstrip(".")
    rule = rule.lower().strip().lstrip("*.").rstrip(".")
    if not rule:
        return False
    if domain == rule or domain.endswith("." + rule):
        return True
    return "." not in rule and rule in domain.split(".")
