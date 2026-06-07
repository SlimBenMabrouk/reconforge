"""Web crawler — discovers internal links and extracts forms for deeper testing."""

import re
from urllib.parse import urljoin, urlparse
import requests

LINK_RE = re.compile(r'href=["\']([^"\'#>]+)["\']', re.IGNORECASE)
FORM_ACTION_RE = re.compile(r'<form[^>]*action=["\']([^"\']*)["\']', re.IGNORECASE)
INPUT_RE = re.compile(r'<input[^>]*name=["\']([^"\']+)["\']', re.IGNORECASE)


def same_host(base: str, url: str) -> bool:
    return urlparse(url).netloc == urlparse(base).netloc


def crawl(base_url: str, max_pages: int = 20, timeout: float = 6.0,
          session: requests.Session | None = None) -> dict:
    """
    Returns:
        {
          "pages": [url, ...],          # all visited URLs
          "forms": [{"url": ..., "inputs": [...]}, ...]  # discovered forms
        }
    """
    if session is None:
        session = requests.Session()
        session.headers["User-Agent"] = "ReconForge/2.0 (Security Assessment)"

    visited = set()
    queue = [base_url]
    forms = []

    while queue and len(visited) < max_pages:
        url = queue.pop(0)
        if url in visited:
            continue
        try:
            r = session.get(url, timeout=timeout, allow_redirects=True)
            visited.add(url)

            # Discover links
            for href in LINK_RE.findall(r.text):
                absolute = urljoin(url, href)
                if same_host(base_url, absolute) and absolute not in visited:
                    queue.append(absolute)

            # Discover forms
            for action in FORM_ACTION_RE.findall(r.text):
                form_url = urljoin(url, action) if action else url
                inputs = INPUT_RE.findall(r.text)
                forms.append({"url": form_url, "inputs": inputs, "found_on": url})

        except requests.RequestException:
            visited.add(url)  # mark as visited to avoid retrying

    return {"pages": list(visited), "forms": forms}
