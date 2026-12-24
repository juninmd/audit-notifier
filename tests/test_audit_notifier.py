import importlib.util
import pathlib
import unittest
from unittest.mock import patch

MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "src" / "audit_notifier.py"
SPEC = importlib.util.spec_from_file_location("audit_notifier", MODULE_PATH)
audit_notifier = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(audit_notifier)


class AuditNotifierTests(unittest.TestCase):
    def setUp(self) -> None:
        audit_notifier._dedup.clear()

    def test_ignores_service_account(self) -> None:
        self.assertTrue(
            audit_notifier.ignore_user({"username": "system:serviceaccount:argocd:controller"})
        )

    def test_classifies_exec(self) -> None:
        event = {"verb": "create", "objectRef": {"resource": "pods", "subresource": "exec"}}
        self.assertEqual(audit_notifier.classify(event), ("HIGH", "Shell direto no container"))

    def test_status_subresource_is_noise_in_sensitive_namespace(self) -> None:
        event = {"verb": "update", "objectRef": {"resource": "pods", "subresource": "status", "namespace": "monitoring"}}
        self.assertIsNone(audit_notifier.classify(event))

    def test_pod_write_without_subresource_still_alerts_in_sensitive_namespace(self) -> None:
        event = {"verb": "delete", "objectRef": {"resource": "pods", "namespace": "kube-system"}}
        self.assertEqual(audit_notifier.classify(event), ("MEDIUM", "Escrita em namespace sensivel: pods"))

    def test_watching_secrets_in_sensitive_namespace_alerts_like_a_read(self) -> None:
        event = {"verb": "watch", "objectRef": {"resource": "secrets", "namespace": "argocd"}}
        self.assertEqual(audit_notifier.classify(event), ("HIGH", "secrets lido em namespace sensivel"))

    def test_reading_secrets_of_every_namespace_alerts(self) -> None:
        for verb in ("list", "watch"):
            event = {"verb": verb, "objectRef": {"resource": "secrets", "apiVersion": "v1"}}
            self.assertEqual(
                audit_notifier.classify(event), ("HIGH", "secrets lido em todos os namespaces")
            )

    def test_reading_a_secret_of_an_ordinary_namespace_stays_quiet(self) -> None:
        event = {"verb": "get", "objectRef": {"resource": "secrets", "namespace": "apps", "name": "db"}}
        self.assertIsNone(audit_notifier.classify(event))

    def test_ways_into_the_cluster_alert_in_any_namespace(self) -> None:
        cases = {
            ("patch", "pods", "ephemeralcontainers"): "Container de debug injetado no pod",
            ("create", "serviceaccounts", "token"): "Token de ServiceAccount emitido",
            ("update", "certificatesigningrequests", "approval"): "CSR modificado",
            ("create", "mutatingwebhookconfigurations", ""): "Webhook de admissao modificado",
            ("delete", "validatingwebhookconfigurations", ""): "Webhook de admissao modificado",
        }
        for (verb, resource, subresource), description in cases.items():
            with self.subTest(resource=resource):
                event = {
                    "verb": verb,
                    "objectRef": {"resource": resource, "subresource": subresource, "namespace": "apps"},
                }
                self.assertEqual(audit_notifier.classify(event), ("HIGH", description))

    def test_sensitive_namespaces_come_from_the_environment(self) -> None:
        def load(value: str) -> set[str]:
            with patch.dict("os.environ", {"SENSITIVE_NAMESPACES": value}):
                module = importlib.util.module_from_spec(SPEC)
                SPEC.loader.exec_module(module)
            return module.SENSITIVE_NAMESPACES

        self.assertEqual(load(" payments , vault,"), {"payments", "vault"})
        self.assertEqual(load(""), {"kube-system", "monitoring", "argocd", "databases"})

    def test_process_event_sends_once(self) -> None:
        event = {
            "stage": "RequestReceived",
            "verb": "create",
            "user": {"username": "junin"},
            "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "apps"},
            "sourceIPs": ["127.0.0.1"],
            "requestReceivedTimestamp": "2026-07-03T00:00:00Z",
        }
        with patch.object(audit_notifier, "send_telegram") as send:
            self.assertTrue(audit_notifier.process_event(event))
            self.assertFalse(audit_notifier.process_event(event))
        send.assert_called_once()

    def test_failed_delivery_does_not_suppress_the_next_identical_event(self) -> None:
        event = {
            "stage": "RequestReceived",
            "verb": "create",
            "user": {"username": "junin"},
            "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "apps"},
        }
        with patch.object(audit_notifier, "send_telegram", side_effect=[False, True]) as send:
            self.assertFalse(audit_notifier.process_event(event))  # Telegram down
            self.assertTrue(audit_notifier.process_event(event))  # retried, not deduplicated
        self.assertEqual(send.call_count, 2)

    def test_failed_delivery_does_not_drop_a_newer_claim_for_the_same_key(self) -> None:
        event = {
            "stage": "RequestReceived",
            "verb": "create",
            "user": {"username": "junin"},
            "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "apps"},
        }
        clock = [1000.0]
        calls: list[float] = []

        def send(_text: str) -> bool:
            calls.append(clock[0])
            if len(calls) == 1:
                clock[0] += audit_notifier.DEDUP_TTL * 2 + 5
                self.assertTrue(audit_notifier.process_event(event))
                return False  # first delivery fails after the newer one succeeded
            return True

        with patch.object(audit_notifier.time, "monotonic", side_effect=lambda: clock[0]), patch.object(
            audit_notifier, "send_telegram", side_effect=send
        ):
            self.assertFalse(audit_notifier.process_event(event))
            clock[0] += 1
            self.assertFalse(audit_notifier.process_event(event))  # newer alert still deduped
        self.assertEqual(len(calls), 2)

    def test_dedup_prunes_expired_keys_and_keeps_fresh_ones(self) -> None:
        ttl = audit_notifier.DEDUP_TTL
        with patch.object(audit_notifier.time, "monotonic", side_effect=[0.0, 1.0, ttl * 2 + 0.5, ttl * 2 + 0.6]):
            self.assertFalse(audit_notifier.is_duplicate("old"))
            self.assertFalse(audit_notifier.is_duplicate("fresh"))
            self.assertFalse(audit_notifier.is_duplicate("new"))  # prunes "old" only
            self.assertFalse(audit_notifier.is_duplicate("fresh"))  # past TTL: alerts again
        self.assertEqual(list(audit_notifier._dedup), ["new", "fresh"])

    def test_fmt_ts_converts_offsets_to_utc(self) -> None:
        self.assertEqual(audit_notifier.fmt_ts("2026-07-03T10:00:00+03:00"), "03/07 07:00:00 UTC")
        self.assertEqual(audit_notifier.fmt_ts("2026-07-03T10:00:00Z"), "03/07 10:00:00 UTC")

    def test_fmt_ts_tolerates_missing_or_non_string_values(self) -> None:
        self.assertEqual(audit_notifier.fmt_ts(None), "-")
        self.assertEqual(audit_notifier.fmt_ts(123), "-")

    def test_null_timestamp_still_alerts_and_does_not_poison_dedup(self) -> None:
        event = {
            "stage": "RequestReceived",
            "verb": "create",
            "user": {"username": "junin"},
            "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "apps"},
            "requestReceivedTimestamp": None,
        }
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send:
            self.assertTrue(audit_notifier.process_event(event))
        self.assertIn("Quando: -", send.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
