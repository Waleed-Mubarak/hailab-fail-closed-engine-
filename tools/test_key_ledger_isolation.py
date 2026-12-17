import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.mcp_fail_closed_gate import (
    EnvKeyProvider,
    ExternalKMSKeyProvider,
    FailClosedMCPGate,
    KeyProviderError,
    StaticKeyProvider,
    _compute_execution_seal,
    verify_execution_seal,
)

DEFAULT_TEST_WITNESS_KEY = bytes.fromhex(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)


class TestKeyLedgerIsolation(unittest.TestCase):
    def _make_gate(
        self,
        tmp_path: Path,
        *,
        ledger_path: Path | None = None,
        execution_ledger_path: Path | None = None,
        passport_out: Path | None = None,
        key_provider=None,
    ) -> FailClosedMCPGate:
        repo_root = tmp_path / "repo"
        repo_root.mkdir(parents=True, exist_ok=True)
        return FailClosedMCPGate(
            repo_root=repo_root,
            ledger_path=ledger_path or (tmp_path / "refusal_ledger.jsonl"),
            passport_out=passport_out or (tmp_path / "passport.json"),
            witness_key=DEFAULT_TEST_WITNESS_KEY,
            execution_ledger_path=execution_ledger_path,
            watermark_path=tmp_path / "watermark.json",
            key_provider=key_provider,
        )

    def test_purpose_key_isolation_in_static_and_env_providers(self) -> None:
        provider = StaticKeyProvider(DEFAULT_TEST_WITNESS_KEY)
        witness_k = provider.get_key("witness")
        seal_k = provider.get_key("seal")
        executor_k = provider.get_key("executor")
        passport_k = provider.get_key("passport")

        self.assertEqual(witness_k, DEFAULT_TEST_WITNESS_KEY)
        self.assertNotEqual(seal_k, witness_k)
        self.assertNotEqual(executor_k, witness_k)
        self.assertNotEqual(passport_k, witness_k)
        self.assertNotEqual(seal_k, executor_k)

        custom_seal_hex = "aa" * 32
        env_provider = EnvKeyProvider(
            DEFAULT_TEST_WITNESS_KEY,
            env={"HAILAB_SEAL_KEY_HEX": custom_seal_hex},
        )
        self.assertEqual(env_provider.get_key("seal"), bytes.fromhex(custom_seal_hex))

        with self.assertRaises(KeyProviderError):
            EnvKeyProvider(
                DEFAULT_TEST_WITNESS_KEY,
                env={"HAILAB_SEAL_KEY_HEX": "not-valid-hex"},
            )

    def test_execution_seal_uses_isolated_seal_key_and_fails_with_wrong_key(self) -> None:
        provider = StaticKeyProvider(DEFAULT_TEST_WITNESS_KEY)
        seal = _compute_execution_seal(
            key_provider=provider,
            commitment_id="c-1",
            commitment_seq=1,
            commitment_hash="h-1",
            caller_context_sha256="ctx-1",
            tool_name="check_service_status",
            arguments={"service": "fail-closed-engine"},
            policy_sha256="pol-1",
            session_calls=1,
            result={"service": "fail-closed-engine", "state": "ACTIVE_GUARDED"},
        )
        self.assertTrue(
            verify_execution_seal(
                key_provider=provider,
                commitment_id="c-1",
                commitment_seq=1,
                commitment_hash="h-1",
                caller_context_sha256="ctx-1",
                tool_name="check_service_status",
                arguments={"service": "fail-closed-engine"},
                policy_sha256="pol-1",
                session_calls=1,
                result={"service": "fail-closed-engine", "state": "ACTIVE_GUARDED"},
                seal=seal,
            )
        )

        # التحقق باستخدام مفتاح خاطئ يجب أن يفشل
        wrong_provider = StaticKeyProvider(b"\x11" * 32)
        self.assertFalse(
            verify_execution_seal(
                key_provider=wrong_provider,
                commitment_id="c-1",
                commitment_seq=1,
                commitment_hash="h-1",
                caller_context_sha256="ctx-1",
                tool_name="check_service_status",
                arguments={"service": "fail-closed-engine"},
                policy_sha256="pol-1",
                session_calls=1,
                result={"service": "fail-closed-engine", "state": "ACTIVE_GUARDED"},
                seal=seal,
            )
        )

    def test_external_kms_key_provider_computes_hmac_via_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            helper_script = Path(tmp) / "kms_hmac_stub.py"
            helper_script.write_text(
                "\n".join(
                    [
                        "import hashlib, hmac, sys",
                        "purpose = sys.argv[sys.argv.index('--purpose') + 1]",
                        "payload = bytes.fromhex(sys.stdin.read().strip())",
                        "key = hashlib.sha256(f'kms-stub:{purpose}'.encode()).digest()",
                        "print(hmac.new(key, payload, hashlib.sha256).hexdigest())",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            kms_provider = ExternalKMSKeyProvider(
                command=[sys.executable, str(helper_script)],
            )
            raw_payload = b"hello-kms-payload"
            digest = kms_provider.compute_hmac_sha256("seal", raw_payload)
            expected_key = hashlib.sha256(b"kms-stub:seal").digest()
            expected_digest = hmac.new(expected_key, raw_payload, hashlib.sha256).hexdigest()
            self.assertEqual(digest, expected_digest)
            self.assertTrue(kms_provider.verify_hmac_sha256("seal", raw_payload, digest))

            with self.assertRaises(KeyProviderError):
                kms_provider.get_key("seal")

    def test_ledger_and_passport_path_collisions_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            shared_path = tmp_path / "shared.jsonl"

            gate_ledger_collision = self._make_gate(
                tmp_path,
                ledger_path=shared_path,
                execution_ledger_path=shared_path,
            )
            resp1 = gate_ledger_collision.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": "fail-closed-engine"},
                    },
                }
            )
            self.assertIn("error", resp1)
            self.assertIn(
                "LEDGER_PATH_COLLISION:REFUSAL_EQUALS_EXECUTION",
                resp1["error"]["data"]["reasons"],
            )

            passport_collision_path = tmp_path / "refusal_and_passport.json"
            gate_passport_collision = self._make_gate(
                tmp_path,
                ledger_path=passport_collision_path,
                passport_out=passport_collision_path,
            )
            resp2 = gate_passport_collision.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": "fail-closed-engine"},
                    },
                }
            )
            self.assertIn("error", resp2)
            self.assertIn(
                "PASSPORT_PATH_COLLISION:REFUSAL_EQUALS_PASSPORT",
                resp2["error"]["data"]["reasons"],
            )


if __name__ == "__main__":
    unittest.main()
