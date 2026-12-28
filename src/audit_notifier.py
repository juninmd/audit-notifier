#!/usr/bin/env python3
import hashlib
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logging.basicConfig(
    level=getattr(logging, os.environ.get("LOG_LEVEL", "INFO"), logging.INFO),
    format="%(asctime)s %(levelname)s %(message)s",
)
LOG = logging.getLogger(__name__)

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT = os.environ.get("TELEGRAM_CHAT_ID", "")
GRAFANA_URL = os.environ.get("GRAFANA_URL", "").strip()
ARGOCD_URL = os.environ.get("ARGOCD_URL", "").strip()
DEDUP_TTL = int(os.environ.get("DEDUP_TTL_SECONDS", "120"))
# The apiserver batches events (400 by default); 10 MiB is far above that and stops memory abuse.
MAX_BODY_BYTES = int(os.environ.get("MAX_BODY_BYTES", str(10 * 1024 * 1024)))
# Socket read timeout: a client that stalls mid-request must not pin a handler thread forever.
REQUEST_TIMEOUT = float(os.environ.get("REQUEST_TIMEOUT_SECONDS", "15"))
# Telegram rejects messages above 4096 characters; leave room for the grouped footer.
TELEGRAM_MAX_CHARS = 4096
GROUP_MAX_NAMES = 8

INTERACTIVE_SUBRESOURCES = {
    "exec": ("HIGH", "Shell direto no container"),
    "attach": ("HIGH", "Terminal interativo"),
    "portforward": ("MEDIUM", "Port-forward ativo"),
    "proxy": ("MEDIUM", "Proxy para servico"),
}

SENSITIVE_WRITE_RESOURCES = {
    "clusterrolebindings": ("HIGH", "ClusterRoleBinding modificado"),
    "rolebindings": ("MEDIUM", "RoleBinding modificado"),
    "clusterroles": ("HIGH", "ClusterRole modificado"),
    "roles": ("MEDIUM", "Role modificado"),
    "serviceaccounts": ("MEDIUM", "ServiceAccount modificado"),
    "networkpolicies": ("MEDIUM", "NetworkPolicy modificada"),
    "nodes": ("HIGH", "Node modificado diretamente"),
    # Approving a CSR mints a client certificate; admission webhooks see and rewrite every request.
    "certificatesigningrequests": ("HIGH", "CSR modificado"),
    "mutatingwebhookconfigurations": ("HIGH", "Webhook de admissao modificado"),
    "validatingwebhookconfigurations": ("HIGH", "Webhook de admissao modificado"),
}

# Looked up before the resource alone: the write is not on the object, it is a way in.
SENSITIVE_WRITE_SUBRESOURCES = {
    "pods/ephemeralcontainers": ("HIGH", "Container de debug injetado no pod"),
    "serviceaccounts/token": ("HIGH", "Token de ServiceAccount emitido"),
}

SENSITIVE_READ_RESOURCES = {"secrets", "configmaps"}
SENSITIVE_NAMESPACES = {
    name.strip()
    for name in (os.environ.get("SENSITIVE_NAMESPACES") or "kube-system,monitoring,argocd,databases").split(",")
    if name.strip()
}
# watch streams every change, values included: as much a read as get/list
READ_VERBS = {"get", "list", "watch"}
WRITE_VERBS = {"create", "update", "patch", "delete", "deletecollection"}
NOISY_RESOURCES = {"events", "pods/status", "endpoints", "endpointslices"}
IGNORED_PREFIXES = ("system:serviceaccount:", "system:node:")
IGNORED_USERNAMES = {
    "system:apiserver",
    "system:kube-scheduler",
    "system:kube-controller-manager",
    "system:anonymous",
}

_dedup: dict[str, float] = {}
# Requests run on their own threads, so the dedup cache is shared state.
_dedup_lock = threading.Lock()


def ignore_user(user: dict) -> bool:
    username = user.get("username", "")
    return username in IGNORED_USERNAMES or any(
        username.startswith(prefix) for prefix in IGNORED_PREFIXES
    )


def _claim_key(key: str) -> float | None:
    """Returns the claim timestamp for a new key, or None when already claimed."""
    now = time.monotonic()
    with _dedup_lock:
        # Insertion order matches timestamp order (monotonic clock, re-insert on write),
        # so expired keys sit at the front: prune them without scanning the whole cache.
        while _dedup:
            oldest = next(iter(_dedup))
            if now - _dedup[oldest] <= DEDUP_TTL * 2:
                break
            del _dedup[oldest]

        if key in _dedup and now - _dedup[key] < DEDUP_TTL:
            return None

        _dedup.pop(key, None)
        _dedup[key] = now
        return now


def is_duplicate(key: str) -> bool:
    return _claim_key(key) is None


def fmt_ts(value: object) -> str:
    # The payload is untrusted: null or a number must not raise after the dedup key is set
    if not isinstance(value, str) or not value:
        return "-"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).strftime("%d/%m %H:%M:%S UTC")


def classify(event: dict) -> tuple[str, str] | None:
    verb = event.get("verb", "")
    obj = event.get("objectRef", {})
    resource = obj.get("resource", "")
    subresource = obj.get("subresource", "")
    namespace = obj.get("namespace", "")
    resource_full = f"{resource}/{subresource}" if subresource else resource

    if subresource in INTERACTIVE_SUBRESOURCES:
        return INTERACTIVE_SUBRESOURCES[subresource]

    if verb in WRITE_VERBS and resource_full in SENSITIVE_WRITE_SUBRESOURCES:
        return SENSITIVE_WRITE_SUBRESOURCES[resource_full]

    if verb in WRITE_VERBS and resource in SENSITIVE_WRITE_RESOURCES:
        return SENSITIVE_WRITE_RESOURCES[resource]

    if verb in READ_VERBS and resource in SENSITIVE_READ_RESOURCES:
        if not namespace:
            # `kubectl get secrets -A`: no namespace in the event, and every sensitive one was read
            return ("HIGH", f"{resource} lido em todos os namespaces")
        if namespace in SENSITIVE_NAMESPACES:
            return ("HIGH", f"{resource} lido em namespace sensivel")

    if verb in WRITE_VERBS and namespace in SENSITIVE_NAMESPACES and resource_full not in NOISY_RESOURCES:
        return ("MEDIUM", f"Escrita em namespace sensivel: {resource_full}")

    return None


def was_rejected(event: dict) -> bool:
    """True when the apiserver answered with an error: the action did not happen."""
    status = event.get("responseStatus")
    code = status.get("code") if isinstance(status, dict) else None
    return isinstance(code, int) and code >= 400


def _event_context(event: dict) -> dict | None:
    obj = event.get("objectRef", {})
    subresource = obj.get("subresource", "")
    stage = event.get("stage", "")

    if subresource in INTERACTIVE_SUBRESOURCES:
        if stage != "RequestReceived":
            return None
    elif stage != "ResponseComplete" or was_rejected(event):
        # ResponseComplete also fires for 403/404/409: "ClusterRole modificado" would be false
        return None

    if ignore_user(event.get("user", {})):
        return None

    classification = classify(event)
    if classification is None:
        return None

    severity, description = classification
    username = event.get("user", {}).get("username", "unknown")
    verb = event.get("verb", "")
    resource = obj.get("resource", "")
    namespace = obj.get("namespace", "")
    name = obj.get("name", "")
    source_ips = event.get("sourceIPs", [])
    resource_full = f"{resource}/{subresource}" if subresource else resource
    key = hashlib.md5(
        f"{username}:{verb}:{resource_full}:{namespace}:{name}".encode()
    ).hexdigest()
    source_ip = source_ips[0] if isinstance(source_ips, list) and source_ips else "desconhecido"
    return {
        "key": key,
        "severity": severity,
        "description": description,
        "username": username,
        "verb": verb,
        "resource_full": resource_full,
        "namespace": namespace,
        "name": name,
        "source_ip": source_ip,
        "timestamp": event.get("requestReceivedTimestamp", ""),
    }


def _claim_event(event: dict) -> dict | None:
    context = _event_context(event)
    if context is None:
        return None
    claimed_at = _claim_key(context["key"])
    if claimed_at is None:
        return None
    context["claimed_at"] = claimed_at
    return context


def _release_claim(key: str, claimed_at: float) -> None:
    # Not delivered: forget our claim unless a newer identical event replaced it.
    with _dedup_lock:
        if _dedup.get(key) == claimed_at:
            del _dedup[key]


def _links() -> str:
    # Each link goes out only when its variable is set, so nobody is sent to someone else's cluster.
    return "".join(f"\n{label}: {url}" for label, url in (("Grafana", GRAFANA_URL), ("ArgoCD", ARGOCD_URL)) if url)


def _render_single(alert: dict) -> str:
    return (
        f"[{alert['severity']}] KUBERNETES AUDIT ALERT\n"
        f"Usuario: {alert['username']}\n"
        f"Operacao: {alert['description']}\n"
        f"Acao: {alert['verb']} -> {alert['resource_full']}\n"
        f"Namespace: {alert['namespace'] or 'cluster-wide'}\n"
        f"Recurso: {alert['name'] or '-'}\n"
        f"IP origem: {alert['source_ip']}\n"
        f"Quando: {fmt_ts(alert['timestamp'])}"
        f"{_links()}"
    )


def _clip(value: object, limit: int = 80) -> str:
    text = value if isinstance(value, str) else str(value)
    return text if len(text) <= limit else f"{text[:limit - 3]}..."


def _render_group(alerts: list[dict]) -> str:
    counts: dict[str, int] = {}
    for alert in alerts:
        counts[alert["severity"]] = counts.get(alert["severity"], 0) + 1
    top = "HIGH" if "HIGH" in counts else alerts[0]["severity"]
    summary = ", ".join(f"{counts[sev]} {sev}" for sev in sorted(counts, key=lambda s: s != "HIGH"))
    header = (
        f"[{top}] KUBERNETES AUDIT ALERT - {len(alerts)} eventos agrupados\n"
        f"Resumo: {summary}\n"
    )
    footer = _links()

    groups: dict[tuple[str, ...], list[str]] = {}
    for alert in alerts:
        group_key = (
            alert["severity"],
            _clip(alert["username"], 80),
            _clip(alert["source_ip"], 45),
            alert["description"],
            _clip(alert["verb"], 40),
            _clip(alert["resource_full"], 80),
            _clip(alert["namespace"], 80),
        )
        groups.setdefault(group_key, []).append(_clip(alert["name"] or "-", 60))

    lines = []
    for group_key, names in sorted(groups.items(), key=lambda item: item[0][0] != "HIGH"):
        severity, username, source_ip, description, verb, resource, namespace = group_key
        unique_names = list(dict.fromkeys(names))
        shown = ", ".join(unique_names[:GROUP_MAX_NAMES])
        hidden = len(unique_names) - GROUP_MAX_NAMES
        if hidden > 0:
            shown += f" (+{hidden})"
        line = (
            f"- [{severity}] {username} ({source_ip}): {description} | "
            f"{verb} {resource} | {namespace or 'cluster-wide'} | {len(names)}x: {shown}"
        )
        lines.append(_clip(line, 400))

    # Keep the header and footer intact; drop whole group lines once the budget is spent.
    budget = TELEGRAM_MAX_CHARS - len(header) - len(footer) - 80
    kept: list[str] = []
    used = 0
    for index, line in enumerate(lines):
        if used + len(line) + 1 > budget:
            kept.append(f"... (+{len(lines) - index} grupos omitidos)")
            break
        kept.append(line)
        used += len(line) + 1
    return f"{header}\n" + "\n".join(kept) + footer


def _deliver(text: str) -> bool:
    try:
        return send_telegram(text)
    except Exception:
        LOG.exception("failed to send audit alert")
        return False


def process_event(event: dict) -> bool:
    alert = _claim_event(event)
    if alert is None:
        return False
    if not _deliver(_render_single(alert)):
        _release_claim(alert["key"], alert["claimed_at"])
        return False
    return True


def process_batch(items: list) -> int:
    alerts = []
    for item in items:
        try:
            alert = _claim_event(item)
        except Exception:
            LOG.exception("failed to process audit event")
            continue
        if alert is not None:
            alerts.append(alert)
    if not alerts:
        return 0

    try:
        text = _render_single(alerts[0]) if len(alerts) == 1 else _render_group(alerts)
    except Exception:
        LOG.exception("failed to render audit alerts")
        for alert in alerts:
            _release_claim(alert["key"], alert["claimed_at"])
        return 0

    if not _deliver(text):
        for alert in alerts:
            _release_claim(alert["key"], alert["claimed_at"])
        return 0
    return len(alerts)


def send_telegram(text: str) -> bool:
    """Returns True only when Telegram accepted the message."""
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT:
        LOG.warning("Telegram env missing; notification skipped")
        return False

    payload = json.dumps(
        {"chat_id": TELEGRAM_CHAT, "text": text, "disable_web_page_preview": True}
    ).encode()
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            LOG.debug("Telegram response: %s", response.status)
            return True
    except urllib.error.HTTPError as exc:
        LOG.error("Telegram HTTP error: %s", exc.code)
    except OSError as exc:
        LOG.error("Telegram error: %s", exc)
    return False


class AuditHandler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        self.timeout = REQUEST_TIMEOUT
        super().setup()

    def log_message(self, fmt: str, *args) -> None:
        LOG.debug(fmt, *args)

    def do_GET(self) -> None:
        if self.path == "/health":
            self.respond(200, {"status": "healthy"})
            return
        self.respond(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/audit":
            self.respond(404, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if length < 0:
            self.respond(400, {"error": "invalid content-length"})
            return
        if length > MAX_BODY_BYTES:
            self.respond(413, {"error": "payload too large"})
            return

        try:
            payload = json.loads(self.rfile.read(length))
        except ValueError:  # JSONDecodeError and UnicodeDecodeError
            self.respond(400, {"error": "invalid json"})
            return

        items = payload.get("items", []) if isinstance(payload, dict) else None
        if not isinstance(items, list):
            self.respond(400, {"error": "expected an EventList object with an items list"})
            return

        notified = process_batch(items)
        self.respond(200, {"status": "ok", "items": len(items), "notified": notified})

    def respond(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def make_server(host: str, port: int) -> ThreadingHTTPServer:
    # A batch waiting on Telegram (10 s per message) must not block /health or the next batch.
    server = ThreadingHTTPServer((host, port), AuditHandler)
    server.daemon_threads = True
    return server


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = make_server("0.0.0.0", port)
    LOG.info("audit-notifier listening on %d", port)
    server.serve_forever()


if __name__ == "__main__":
    main()
