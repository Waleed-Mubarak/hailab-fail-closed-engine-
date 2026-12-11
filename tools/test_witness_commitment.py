    def test_concurrent_consume_allows_single_winner_and_rejects_replay(self) -> None:
        args = {"service": "fail-closed-engine"}
        commitment = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-sync",
            session_calls=1,
        )

        successes = 0
        replay_errors = 0
        other_errors: list[BaseException] = []
        result_lock = threading.Lock()
        barrier = threading.Barrier(2)

        def consume_worker() -> None:
            nonlocal successes, replay_errors
            try:
                barrier.wait(timeout=2.0)
                self.ledger.verify_and_consume(
                    commitment,
                    tool_name="check_service_status",
                    arguments=args,
                    policy_sha256="pol-sync",
                    session_calls=1,
                )
                with result_lock:
                    successes += 1
            except WitnessCommitmentError as exc:
                with result_lock:
                    if exc.code == "FAIL_CLOSED_COMMITMENT_REPLAY":
                        replay_errors += 1
                    else:
                        other_errors.append(exc)
            except BaseException as exc:
                with result_lock:
                    other_errors.append(exc)

        t1 = threading.Thread(target=consume_worker)
        t2 = threading.Thread(target=consume_worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        self.assertEqual(other_errors, [])
        self.assertEqual(successes, 1)
        self.assertEqual(replay_errors, 1)

    def test_tool_policy_and_session_call_drift_fail_closed(self) -> None:
        args = {"service": "fail-closed-engine"}

        c_tool = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-v1",
            session_calls=1,
        )
        with self.assertRaises(WitnessCommitmentError) as tool_ctx:
            self.ledger.verify_and_consume(
                c_tool,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256="pol-v1",
                session_calls=1,
            )
        self.assertEqual(tool_ctx.exception.code, "FAIL_CLOSED_TOOL_DRIFT")

        c_pol = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-v1",
            session_calls=2,
        )
        with self.assertRaises(WitnessCommitmentError) as pol_ctx:
            self.ledger.verify_and_consume(
                c_pol,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256="pol-v2",
                session_calls=2,
            )
        self.assertEqual(pol_ctx.exception.code, "FAIL_CLOSED_POLICY_DRIFT")

        c_call = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-v1",
            session_calls=3,
        )
        with self.assertRaises(WitnessCommitmentError) as call_ctx:
            self.ledger.verify_and_consume(
                c_call,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256="pol-v1",
                session_calls=99,
            )
        self.assertEqual(call_ctx.exception.code, "FAIL_CLOSED_SESSION_CALL_DRIFT")

    def test_broken_prev_commitment_hash_fails_closed(self) -> None:
        args = {"service": "fail-closed-engine"}
        self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=1,
        )
        c2 = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=2,
        )
        broken = dataclasses.replace(c2, prev_commitment_hash="0" * 64)

        with self.assertRaises(WitnessCommitmentError) as ctx:
            self.ledger.verify_and_consume(
                broken,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256=None,
                session_calls=2,
            )
        self.assertIn(
            ctx.exception.code,
            {"FAIL_CLOSED_COMMITMENT_MISMATCH", "FAIL_CLOSED_COMMITMENT_CHAIN_BROKEN"},
        )
