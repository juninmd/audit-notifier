import importlib.util
import os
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

    def _write_event(self, response_status: object) -> dict:
        return {
            "stage": "ResponseComplete",
            "verb": "delete",
            "user": {"username": "junin"},
            "objectRef": {"resource": "clusterrolebindings", "name": "cluster-admin"},
            "responseStatus": response_status,
        }

    def test_rejected_write_is_not_reported_as_done(self) -> None:
        for code in (403, 404, 409, 500):
            with self.subTest(code=code), patch.object(audit_notifier, "send_telegram", return_value=True) as send:
                self.assertFalse(audit_notifier.process_event(self._write_event({"code": code})))
                send.assert_not_called()

    def test_rejected_write_does_not_silence_the_one_that_succeeds(self) -> None:
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send:
            self.assertFalse(audit_notifier.process_event(self._write_event({"code": 409})))
            self.assertTrue(audit_notifier.process_event(self._write_event({"code": 200})))
        send.assert_called_once()

    def test_write_without_a_usable_status_still_alerts(self) -> None:
        for status in (None, {}, {"code": "403"}, "x"):
            audit_notifier._dedup.clear()
            with self.subTest(status=status), patch.object(audit_notifier, "send_telegram", return_value=True):
                self.assertTrue(audit_notifier.process_event(self._write_event(status)))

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

    def _exec(self, name: str = "api", user: str = "junin", ip: str = "10.0.4.18") -> dict:
        return {
            "stage": "RequestReceived",
            "verb": "create",
            "user": {"username": user},
            "objectRef": {
                "resource": "pods",
                "subresource": "exec",
                "namespace": "apps",
                "name": name,
            },
            "sourceIPs": [ip],
            "requestReceivedTimestamp": "2026-07-03T00:00:00Z",
        }

    def _delete_configmap(self, name: str, namespace: str = "kube-system") -> dict:
        return {
            "stage": "ResponseComplete",
            "verb": "delete",
            "user": {"username": "junin"},
            "objectRef": {"resource": "configmaps", "namespace": namespace, "name": name},
            "sourceIPs": ["10.0.4.18"],
            "requestReceivedTimestamp": "2026-07-03T00:00:01Z",
        }

    def test_batch_groups_multiple_alerts_into_one_message(self) -> None:
        events = [self._exec("api"), self._exec("worker")]
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send:
            self.assertEqual(audit_notifier.process_batch(events), 2)
        send.assert_called_once()
        text = send.call_args.args[0]
        self.assertTrue(text.startswith("[HIGH] KUBERNETES AUDIT ALERT - 2 eventos agrupados"))
        self.assertIn("Resumo: 2 HIGH", text)
        self.assertIn("2x: api, worker", text)

    def test_batch_mixed_severity_uses_highest_severity_header(self) -> None:
        events = [self._delete_configmap("c1"), self._exec("api")]
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send:
            self.assertEqual(audit_notifier.process_batch(events), 2)
        text = send.call_args.args[0]
        self.assertTrue(text.startswith("[HIGH] KUBERNETES AUDIT ALERT - 2 eventos agrupados"))
        self.assertIn("Resumo: 1 HIGH, 1 MEDIUM", text)
        self.assertIn("Escrita em namespace sensivel: configmaps", text)
        self.assertIn("Shell direto no container", text)

    def test_batch_with_one_alert_keeps_single_alert_format(self) -> None:
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send:
            self.assertEqual(audit_notifier.process_batch([self._exec("api")]), 1)
        text = send.call_args.args[0]
        self.assertTrue(text.startswith("[HIGH] KUBERNETES AUDIT ALERT\nUsuario: junin"))
        self.assertNotIn("agrupados", text)

    def test_batch_deduplicates_repeated_events_before_grouping(self) -> None:
        event = self._exec("api")
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send:
            self.assertEqual(audit_notifier.process_batch([event, event]), 1)
        send.assert_called_once()
        self.assertNotIn("agrupados", send.call_args.args[0])

    def test_batch_summary_leaves_out_requests_the_apiserver_refused(self) -> None:
        events = [
            self._write_event({"code": 403}),
            self._exec("api"),
            self._exec("worker"),
        ]
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send:
            self.assertEqual(audit_notifier.process_batch(events), 2)
        text = send.call_args.args[0]
        self.assertIn("2 eventos agrupados", text)
        self.assertNotIn("ClusterRoleBinding", text)

    def test_batch_failed_delivery_releases_all_claims(self) -> None:
        events = [self._exec("api"), self._exec("worker")]
        with patch.object(audit_notifier, "send_telegram", side_effect=[False, True]) as send:
            self.assertEqual(audit_notifier.process_batch(events), 0)
            self.assertEqual(audit_notifier.process_batch(events), 2)
        self.assertEqual(send.call_count, 2)

    def test_batch_message_stays_within_telegram_limit(self) -> None:
        events = [self._exec("api", user=f"user-{i}-" + "y" * 100) for i in range(150)]
        with (
            patch.object(audit_notifier, "ARGOCD_URL", "https://argocd.example.com"),
            patch.object(audit_notifier, "send_telegram", return_value=True) as send,
        ):
            self.assertEqual(audit_notifier.process_batch(events), 150)
        text = send.call_args.args[0]
        self.assertLessEqual(len(text), audit_notifier.TELEGRAM_MAX_CHARS)
        self.assertIn("grupos omitidos", text)
        self.assertTrue(text.endswith("\nArgoCD: https://argocd.example.com"))

    def test_links_appear_only_when_configured(self) -> None:
        cases = [
            ("", "", []),
            ("https://grafana.example.com", "", ["Grafana: https://grafana.example.com"]),
            ("", "https://argocd.example.com", ["ArgoCD: https://argocd.example.com"]),
            (
                "https://grafana.example.com",
                "https://argocd.example.com",
                ["Grafana: https://grafana.example.com", "ArgoCD: https://argocd.example.com"],
            ),
        ]
        for grafana, argocd, expected in cases:
            for events in ([self._exec("api")], [self._exec("api"), self._exec("worker")]):
                with (
                    self.subTest(grafana=grafana, argocd=argocd, events=len(events)),
                    patch.object(audit_notifier, "GRAFANA_URL", grafana),
                    patch.object(audit_notifier, "ARGOCD_URL", argocd),
                    patch.object(audit_notifier, "send_telegram", return_value=True) as send,
                ):
                    audit_notifier._dedup.clear()
                    audit_notifier.process_batch(events)
                    text = send.call_args.args[0]
                    links = [line for line in text.splitlines() if line.startswith(("Grafana:", "ArgoCD:"))]
                    self.assertEqual(links, expected)
                    self.assertEqual(text, text.rstrip())

    def test_link_defaults_are_empty(self) -> None:
        spec = importlib.util.spec_from_file_location("audit_notifier_defaults", audit_notifier.__file__)
        fresh = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ):
            os.environ.pop("GRAFANA_URL", None)
            os.environ.pop("ARGOCD_URL", None)
            spec.loader.exec_module(fresh)
        self.assertEqual((fresh.GRAFANA_URL, fresh.ARGOCD_URL), ("", ""))

    def test_grouped_summary_caps_names_per_group(self) -> None:
        events = [self._exec(f"pod-{i}") for i in range(12)]
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send:
            self.assertEqual(audit_notifier.process_batch(events), 12)
        text = send.call_args.args[0]
        self.assertIn("12x:", text)
        self.assertIn("(+4)", text)

    def test_batch_skips_malformed_event_and_keeps_valid_one(self) -> None:
        with patch.object(audit_notifier, "send_telegram", return_value=True) as send, patch.object(
            audit_notifier.LOG, "exception"
        ) as log_exception:
            self.assertEqual(audit_notifier.process_batch([None, self._exec("api")]), 1)
        send.assert_called_once()
        log_exception.assert_called_once()


if __name__ == "__main__":
    unittest.main()
