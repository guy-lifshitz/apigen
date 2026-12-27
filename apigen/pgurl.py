def address_ok(url):
    from urllib.parse import urlsplit

    if not isinstance(url, str) or not url.startswith(("postgresql://", "postgres://")):
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return False
    if not host or not parts.path[1:]:
        return False
    return port is None or 1 <= port <= 65535
