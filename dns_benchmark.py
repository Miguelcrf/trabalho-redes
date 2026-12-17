#!/usr/bin/env python3
"""
Comparação de desempenho: DNS tradicional (Do53/UDP), DoT e DoH.

Mede o tempo de resposta (ms) de cada protocolo em dois modos:
  - cold  : conexão nova a cada consulta (inclui handshake TCP/TLS)
  - reuse : uma conexão aberta e reaproveitada (mede só a consulta)
Do53 usa UDP, então só tem o modo "cold" (não há conexão).

Instalação:  pip install dnspython "httpx[http2]"
Uso:         python dns_benchmark.py --repeats 30 --out resultados.csv
"""
import argparse
import csv
import socket
import ssl
import statistics
import time

import dns.message
import dns.query
import httpx

TIMEOUT = 5.0

RESOLVERS = {
    "cloudflare": {"ip": "1.1.1.1", "host": "one.one.one.one",
                   "doh": "https://1.1.1.1/dns-query"},
    "google": {"ip": "8.8.8.8", "host": "dns.google",
               "doh": "https://8.8.8.8/dns-query"},
}

DOMAINS = [
    "google.com", "youtube.com", "wikipedia.org", "gov.br", "anvisa.gov.br",
    "github.com", "ufjf.br", "globo.com", "uol.com.br", "microsoft.com",
]


def make_query(name):
    return dns.message.make_query(name, "A")


# ---------- Do53 (UDP) ----------
def do53(r, name):
    dns.query.udp(make_query(name), r["ip"], timeout=TIMEOUT)


# ---------- DoT ----------
# Contextos TLS criados UMA vez, fora da medição: carregar os certificados do
# sistema é lento (principalmente no Windows) e não faz parte do custo de rede.
DOT_CTX = ssl.create_default_context()
DOH_CTX = ssl.create_default_context()


def dot_cold(r, name):
    dns.query.tls(make_query(name), r["ip"], timeout=TIMEOUT,
                  server_hostname=r["host"], ssl_context=DOT_CTX)


class DotSession:
    def __init__(self, r):
        raw = socket.create_connection((r["ip"], 853), timeout=TIMEOUT)
        self.sock = DOT_CTX.wrap_socket(raw, server_hostname=r["host"])
        self.ip = r["ip"]
        self.query("example.com")  # consulta de aquecimento, fora da medição

    def query(self, name):
        dns.query.tls(make_query(name), self.ip, timeout=TIMEOUT, sock=self.sock)

    def close(self):
        self.sock.close()


# ---------- DoH ----------
# Implementado direto com httpx (RFC 8484: POST com a mensagem DNS binária),
# para não depender da versão do dnspython (a 2.9+ exige o pacote httpx2).
DOH_HEADERS = {"accept": "application/dns-message",
               "content-type": "application/dns-message"}


def doh_post(client, url, name):
    resp = client.post(url, content=make_query(name).to_wire(), headers=DOH_HEADERS)
    resp.raise_for_status()
    dns.message.from_wire(resp.content)  # valida que veio uma resposta DNS


def new_doh_client():
    return httpx.Client(http2=True, timeout=TIMEOUT, verify=DOH_CTX)


def doh_cold(r, name):
    with new_doh_client() as client:
        doh_post(client, r["doh"], name)


class DohSession:
    def __init__(self, r):
        self.url = r["doh"]
        self.client = new_doh_client()
        doh_post(self.client, self.url, "example.com")  # abre a conexão antes de medir

    def query(self, name):
        doh_post(self.client, self.url, name)

    def close(self):
        self.client.close()


def timed(fn, *args):
    t0 = time.perf_counter()
    try:
        fn(*args)
        return (time.perf_counter() - t0) * 1000, ""
    except Exception as e:  # registra falha (tipo + mensagem) em vez de abortar
        return None, f"{type(e).__name__}: {str(e)[:100]}"


def warm_resolver_cache(r):
    """Evita medir recursão: deixa os domínios no cache do resolvedor público."""
    for d in DOMAINS:
        timed(do53, r, d)


def run(repeats, out_path):
    rows = []
    for rname, r in RESOLVERS.items():
        print(f"== {rname} ({r['ip']})")
        warm_resolver_cache(r)

        configs = [
            ("do53", "cold", lambda d, r=r: do53(r, d), None),
            ("dot", "cold", lambda d, r=r: dot_cold(r, d), None),
            ("doh", "cold", lambda d, r=r: doh_cold(r, d), None),
            ("dot", "reuse", None, DotSession),
            ("doh", "reuse", None, DohSession),
        ]
        for proto, mode, fn, session_cls in configs:
            session = None
            if session_cls:
                try:
                    session = session_cls(r)
                except Exception as e:
                    print(f"  {proto}/{mode}: falha ao abrir sessão ({type(e).__name__})")
                    continue
                fn = session.query
            for _ in range(repeats):
                for d in DOMAINS:
                    ms, err = timed(fn, d)
                    rows.append([rname, proto, mode, d, f"{ms:.2f}" if ms else "", err])
            if session:
                session.close()
            print(f"  {proto}/{mode} ok")

    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["resolver", "protocol", "mode", "domain", "rtt_ms", "error"])
        w.writerows(rows)
    summarize(rows)


def summarize(rows):
    groups = {}
    for resolver, proto, mode, _d, ms, err in rows:
        g = groups.setdefault((resolver, proto, mode), {"ok": [], "err": 0})
        if ms:
            g["ok"].append(float(ms))
        else:
            g["err"] += 1
    print(f"\n{'resolvedor':<11}{'proto':<6}{'modo':<7}{'n':>5}{'mediana':>9}"
          f"{'média':>8}{'p95':>8}{'erros':>7}")
    for (resolver, proto, mode), g in sorted(groups.items()):
        v = sorted(g["ok"])
        if not v:
            continue
        p95 = v[int(0.95 * (len(v) - 1))]
        print(f"{resolver:<11}{proto:<6}{mode:<7}{len(v):>5}"
              f"{statistics.median(v):>9.1f}{statistics.mean(v):>8.1f}"
              f"{p95:>8.1f}{g['err']:>7}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=30)
    ap.add_argument("--out", default="resultados.csv")
    args = ap.parse_args()
    run(args.repeats, args.out)
