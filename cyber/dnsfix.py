# Chargé par dnsfix.pth dans ~/vllm-venv/lib/python3.12/site-packages/ (le sitecustomize.py du système masque le nôtre) depuis le 03/12 : depuis ~15 h 45 (Paris) le DNS local de la WS300
# n'a plus de serveur amont (resolvectl : aucun DNS sur eno3) et la corriger demande sudo. Si la résolution système
# échoue, on demande à 8.8.8.8 avec dig. Le client xet (Rust) passe par le résolveur système : désactivé, les
# fichiers arrivent alors en HTTP simple. À supprimer quand le DNS de la machine remarche.
import os, socket, subprocess

os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
_orig = socket.getaddrinfo


def _getaddrinfo(host, *args, **kwargs):
    try:
        return _orig(host, *args, **kwargs)
    except socket.gaierror:
        if not isinstance(host, str):
            raise
        out = subprocess.run(["dig", "+short", "+time=3", "A", host, "@8.8.8.8"], capture_output=True, text=True).stdout
        ips = [l for l in out.split() if l.count(".") == 3 and l.replace(".", "").isdigit()]
        if not ips:
            raise
        return _orig(ips[0], *args, **kwargs)


socket.getaddrinfo = _getaddrinfo
