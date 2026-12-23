"""Mostra quando cada finding novo aparece no Wazuh.

O finding não guarda a hora em que foi criado, então o tempo de detecção é medido
por fora: consulta a cada 5 segundos e anota a hora em que cada um fica visível.

Uso, na lab-wazuh: sudo python3 medir_findings.py   (Ctrl+C encerra)
"""
import base64
import getpass
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

URL = "https://127.0.0.1:9200/wazuh-findings-v5-*/_search"
CERTIFICADO = "/etc/wazuh-indexer/export/ca.pem"
INTERVALO = 5
LIMITE = 1000


def novos(resposta, vistos):
    """Devolve os findings cujo _id ainda não foi visto, sem repetir."""
    por_id = {f["_id"]: f for f in resposta["hits"]["hits"] if f["_id"] not in vistos}
    return list(por_id.values())


def linha(finding, visto_em):
    evento = finding["_source"]["event"]
    regra = finding["_source"]["wazuh"]["rule"]
    segundos = (visto_em - datetime.fromisoformat(evento["start"])).total_seconds()
    hora = visto_em.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    campos = [hora, evento["start"], f"{segundos:.1f}", evento.get("code", ""), regra["id"], regra["title"]]
    return ";".join(campos)


def consultar(senha, contexto, desde):
    corpo = {"size": LIMITE, "query": {"range": {"@timestamp": {"gte": desde}}}, "sort": [{"@timestamp": "desc"}]}
    credencial = base64.b64encode(f"admin:{senha}".encode()).decode()
    pedido = urllib.request.Request(
        URL,
        data=json.dumps(corpo).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {credencial}"},
    )
    with urllib.request.urlopen(pedido, context=contexto, timeout=10) as resposta:
        return json.load(resposta)


def main():
    contexto = ssl.create_default_context(cafile=CERTIFICADO)
    senha = getpass.getpass("Senha do admin do Wazuh: ")
    desde = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat()

    # A primeira consulta só marca o que já existia; se ela falhar, o medidor nem começa.
    try:
        vistos = {f["_id"] for f in novos(consultar(senha, contexto, desde), set())}
    except urllib.error.HTTPError as erro:
        sys.exit("Senha recusada." if erro.code == 401 else f"Erro do indexer: {erro}")
    except OSError as erro:
        sys.exit(f"Não foi possível consultar o indexer: {erro}")

    print(f"Medindo. {len(vistos)} findings anteriores ignorados.", file=sys.stderr)
    print("visto_em;event.start;segundos;event.code;rule.id;rule.title", flush=True)
    while True:
        time.sleep(INTERVALO)
        try:
            resposta = consultar(senha, contexto, desde)
        except (OSError, ValueError) as erro:
            print(f"Consulta falhou, tentando de novo: {erro}", file=sys.stderr)
            continue
        visto_em = datetime.now(timezone.utc)
        if len(resposta["hits"]["hits"]) == LIMITE:
            print(f"Aviso: limite de {LIMITE} findings atingido; reinicie o medidor.", file=sys.stderr)
        for finding in reversed(novos(resposta, vistos)):
            vistos.add(finding["_id"])
            print(linha(finding, visto_em), flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nMedição encerrada.", file=sys.stderr)
