"""Curated avatar catalog — constant CDN links (alohe/avatars via jsdelivr).

Grouped for the picker UI (desktop signup + dashboard profile editor).
These URLs never change, so the catalog lives in code rather than a DB
table — see AVATAR_GROUPS. Selection validation (is a submitted avatar_url
actually one of these) lives in account update/signup routes, never trust
a client-supplied arbitrary URL.
"""

_BASE = "https://cdn.jsdelivr.net/gh/alohe/avatars/png"

AVATAR_GROUPS: dict[str, list[str]] = {
    "vibrent": [f"{_BASE}/vibrent_{i}.png" for i in range(1, 28)],
    "3d": [f"{_BASE}/3d_{i}.png" for i in range(1, 6)],
    "bluey": [f"{_BASE}/bluey_{i}.png" for i in range(1, 11)],
    "memo": [f"{_BASE}/memo_{i}.png" for i in range(1, 36)],
    "notion": [f"{_BASE}/notion_{i}.png" for i in range(1, 16)],
    "teams": [f"{_BASE}/teams_{i}.png" for i in range(1, 10)],
    "toon": [f"{_BASE}/toon_{i}.png" for i in range(1, 11)],
    "upstream": [f"{_BASE}/upstream_{i}.png" for i in range(1, 23)],
}

ALL_AVATAR_URLS: set[str] = {url for urls in AVATAR_GROUPS.values() for url in urls}


def is_valid_avatar_url(url: str) -> bool:
    return url in ALL_AVATAR_URLS
