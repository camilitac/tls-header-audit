import datetime
import socket
import ssl
import sys
import urllib.error
import urllib.request

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
]


def normalize_host(raw_url: str) -> str:
    cleaned = raw_url.strip()
    for prefix in ("https://", "http://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    return cleaned.split("/")[0].split(":")[0]


def fetch_headers(host: str) -> tuple[int | None, dict[str, str], str | None]:
    url = f"https://{host}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; HeaderAudit/0.1)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, None
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, headers, f"HTTP {e.code}"
    except Exception as e:
        return None, {}, str(e)


def inspect_tls(host: str) -> dict:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
                not_after = cert.get("notAfter") if cert else None
                days_left = None
                if not_after:
                    exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days_left = (exp - datetime.datetime.utcnow()).days
                return {
                    "ok": True,
                    "protocol": protocol,
                    "expires": not_after,
                    "days_left": days_left,
                }
    except Exception as e:
        return {"ok": False, "error": str(e)}


def main() -> None:
    if len(sys.argv) < 2:
        print("Uso: python3 audit.py <dominio-o-url>")
        sys.exit(1)

    host = normalize_host(sys.argv[1])
    status, headers, err = fetch_headers(host)
    tls = inspect_tls(host)

    lines = [
        f"# Reporte de auditoría: {host}",
        "",
        "## TLS / Certificado",
    ]
    if tls["ok"]:
        lines.append(f"- Protocolo: `{tls['protocol']}`")
        lines.append(f"- Vence: `{tls['expires']}` ({tls['days_left']} días restantes)")
    else:
        lines.append(f"- Error: `{tls['error']}`")

    lines.extend(["", "## Cabeceras HTTP de seguridad"])
    if err and not headers:
        lines.append(f"- No se pudieron leer cabeceras: `{err}`")
    else:
        lines.append(f"- Código de estado: `{status}`")
        for h in SECURITY_HEADERS:
            val = headers.get(h)
            if val:
                lines.append(f"- `[OK]` **{h}**: `{val}`")
            else:
                lines.append(f"- `[FALTA]` **{h}**")

    report = "\n".join(lines) + "\n"
    out_name = f"report_{host.replace('.', '_')}.md"
    with open(out_name, "w", encoding="utf-8") as f:
        f.write(report)

    print(report)
    print(f"Guardado en {out_name}")


if __name__ == "__main__":
    main()
