#!/usr/bin/env python3
"""Shows the alerts without a cluster or a bot: `python3 scripts/demo.py`.

It starts the real HTTP server on a free port, posts sample audit events the way
the kube-apiserver does, and prints what would go to Telegram. Nothing leaves the
machine. The README screenshots come from here.
"""
import importlib.util
import json
import sys
import threading
import urllib.request
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "src" / "audit_notifier.py"
spec = importlib.util.spec_from_file_location("audit_notifier", SOURCE)
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
service.GRAFANA_URL = "https://grafana.example.com"
service.ARGOCD_URL = "https://argocd.example.com"


def event(user: str, verb: str, resource: str, name: str, namespace: str = "", subresource: str = "") -> dict:
    return {
        "stage": "RequestReceived" if subresource else "ResponseComplete",
        "verb": verb,
        "user": {"username": user},
        "objectRef": {"resource": resource, "subresource": subresource, "namespace": namespace, "name": name},
        "responseStatus": {"code": 200},
        "sourceIPs": ["10.0.4.18"],
        "requestReceivedTimestamp": "2026-12-24T12:04:31.512Z",
    }


SHELL = event("maria", "create", "pods", "api-7d9f8c6b5-x2k4m", "apps", "exec")
SCENES = {
    "single": [("kubectl exec -n apps api-7d9f8c6b5-x2k4m -- sh", [SHELL])],
    "batch": [
        (
            "one webhook batch with five events",
            [
                event("joao", "get", "secrets", "grafana-admin", "monitoring"),
                event("joao", "get", "secrets", "db-password", "databases"),
                event("joao", "patch", "clusterroles", "edit"),
                event("joao", "delete", "pods", "coredns-6f6b679f8f-7xk2p", "kube-system"),
                event("system:serviceaccount:argocd:controller", "patch", "clusterroles", "edit"),
            ],
        )
    ],
    "dedupe": [("the first shell", [SHELL]), ("the same shell again, within DEDUP_TTL_SECONDS", [SHELL])],
}


def main() -> int:
    wanted = sys.argv[1:] or list(SCENES)
    if unknown := [name for name in wanted if name not in SCENES]:
        print(f"unknown scene: {', '.join(unknown)}. Use: {', '.join(SCENES)}", file=sys.stderr)
        return 2

    messages: list[str] = []

    def deliver(text: str) -> bool:
        messages.append(text)
        return True

    service.send_telegram = deliver
    server = service.make_server("127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/audit"
    try:
        for name in wanted:
            service._dedup.clear()
            for label, items in SCENES[name]:
                messages.clear()
                request = urllib.request.Request(url, json.dumps({"kind": "EventList", "items": items}).encode())
                with urllib.request.urlopen(request, timeout=5) as response:
                    answer = response.read().decode()
                print(f"# {label}\n# POST /audit -> {answer}\n")
                print("\n\n".join(messages) if messages else "(no message)", end="\n\n")
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
