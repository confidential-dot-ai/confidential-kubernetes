import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import in_place_update as update


ROUTER = {
    "path": "router.go",
    "unresolved": "",
    "verdict": "candidate",
    "quote": "timeout = 2",
    "evidence": "Only the in-memory timeout changes.",
}


def model_list():
    reply = io.StringIO(json.dumps({"data": [{"id": "current-model"}]}))
    reply.status = 200
    return reply


def response(answer, status=200, finish="stop"):
    message = {"content": json.dumps(answer)}
    choice = {"finish_reason": finish, "message": message}
    reply = io.StringIO(json.dumps({"choices": [choice]}))
    reply.status = status
    return reply


class UpgradeReview(unittest.TestCase):
    def setUp(self):
        repo = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(contextlib.chdir(repo))
        self.connection = self.enterContext(patch.object(update, "HTTPSConnection"))
        self.api = self.connection.return_value
        subprocess.run(["git", "init", "-q"], check=True)
        self.commit("router.go", "timeout = 1")
        self.commit("router.go", "timeout = 2")

    def commit(self, path, data):
        Path(path).write_text(data)
        subprocess.run(["git", "add", "--", path], check=True)
        subprocess.run([
            "git", "-c", "user.name=test", "-c", "user.email=test@example.org",
            "-c", "commit.gpgsign=false", "commit", "-qm", "fixture",
        ], check=True)

    def review(self, *replies, base="HEAD^"):
        self.api.getresponse.side_effect = [model_list(), *replies]
        return update.review(base, "HEAD", "test")

    def test_context_is_from_both_commits_not_the_working_tree(self):
        Path("router.go").write_text("uncommitted")
        verdict, _ = self.review(response({"read": ["router.go"]}), response({"findings": [ROUTER]}))
        self.assertEqual(verdict, "In-place candidate")
        for conn in self.connection.call_args_list:
            self.assertEqual(conn.args, ("api.confidential.ai",))
        discovery, first, followup = self.api.request.call_args_list
        self.assertEqual(discovery.args, ("GET", "/v1/models"))
        for chat in (first, followup):
            self.assertEqual(chat.args[:2], ("POST", "/v1/chat/completions"))
            self.assertEqual(chat.args[3]["Authorization"], "Bearer test")
            request = json.loads(chat.args[2])
            self.assertEqual(request["model"], "current-model")
            self.assertEqual(set(request), {"model", "max_tokens", "messages"})
            self.assertEqual([m["role"] for m in request["messages"]], ["system", "user"])
        request = json.loads(followup.args[2])
        context = json.loads(request["messages"][1]["content"])
        self.assertEqual(context["sources"]["router.go"], {"base": "timeout = 1", "head": "timeout = 2"})

    def test_failed_discovery_does_not_send_the_key_or_the_diff(self):
        empty = io.StringIO('{"data": []}')
        empty.status = 200
        self.api.getresponse.return_value = empty
        self.assertEqual(update.review("HEAD^", "HEAD", "test")[0], "Review required")
        self.api.request.assert_called_once_with("GET", "/v1/models")

    def test_mixed_changes_require_complete_coverage_and_keep_the_strongest_verdict(self):
        self.commit("enforcer.go", "requireCheck()")
        host = dict(ROUTER, path="enforcer.go", quote="requireCheck()", verdict="full", evidence="Baked check.")
        for findings in ([ROUTER], [host, host], [host, dict(ROUTER, quote=host["quote"])]):
            verdict, _ = self.review(response({"findings": findings}), base="HEAD~2")
            self.assertEqual(verdict, "Review required")
        verdict, details = self.review(response({"findings": [host, ROUTER]}), base="HEAD~2")
        full = "Full worker update (replace boot image or reboot worker VMs)"
        self.assertEqual(verdict, full)
        self.assertIn(ROUTER["evidence"], details)
        both = {"findings": [dict(host, verdict="both")]}
        self.assertEqual(self.review(response(both))[0], full + " + Review required")
        mixed = {"findings": [host, dict(ROUTER, verdict="review")]}
        self.assertEqual(self.review(response(mixed), base="HEAD~2")[0], full + " + Review required")

    def test_unavailable_incomplete_or_unverifiable_answers_need_review(self):
        for reply in (
            TimeoutError(), response({}, status=429), response({"findings": [ROUTER]}, finish="length"),
            response(None), response("```json\n{}\n```"),
            response({"findings": [dict(ROUTER, evidence="\ud800")]}),
            response({"findings": [dict(ROUTER, quote="invented")]}),
            response({"findings": [dict(ROUTER, evidence="")]}),
            response({"findings": [dict(ROUTER, verdict="yes")]}),
        ):
            with self.subTest(reply=reply):
                self.assertEqual(self.review(reply)[0], "Review required")

    def test_unresolved_evidence_requires_review_even_with_a_valid_quote(self):
        for verdict in ("candidate", "full"):
            finding = dict(ROUTER, verdict=verdict, unresolved="Cannot verify old state")
            result, details = self.review(response({"findings": [finding]}))
            self.assertIn("Review required", result)
            self.assertEqual("Full worker update" in result, verdict == "full")
            self.assertIn(finding["unresolved"], details)

    def test_hunk_header_is_not_a_citation(self):
        answer = {"findings": [dict(ROUTER, quote="1 +1 @@")]}
        self.assertEqual(self.review(response(answer))[0], "Review required")

    def test_directory_replacing_a_file_cannot_supply_its_citation(self):
        Path("router.go").unlink()
        Path("router.go").mkdir()
        self.commit("router.go/new", "different")
        self.assertEqual(self.review()[0], "Review required")
        self.api.request.assert_not_called()

    def test_credential_filter_allows_expressions_but_rejects_literals(self):
        for expression in ("token = strings.TrimSpace(raw)", "apiKey = getKeyFromEnv()", "token = excluded.token"):
            update.check_disclosure(expression)
        for literal in (
            'password = "a long passphrase"', 'token := "a long passphrase"', 'token: ' + 'x' * 24, 'ghp_' + 'x' * 24,
            r'\"token\": \"a long passphrase\"', '?token=abc123456789&more=true',
        ):
            with self.assertRaises(update.ManualReview):
                update.check_disclosure(literal)

    def test_bootstrap_token_in_added_and_removed_files_stays_local(self):
        self.commit("bootstrap-token", "a" * 6 + "." + "b" * 16 + "\n")
        self.assertEqual(self.review()[0], "Review required")
        self.commit("bootstrap-token", "redacted")
        self.assertEqual(self.review()[0], "Review required")
        self.api.request.assert_not_called()

    def test_removed_and_requested_credentials_stay_local(self):
        update.review_messages({"changes": {}, "sources": {"router": {
            "base": "automountServiceAccountToken: false\nnodeSelector: {}",
        }}})
        update.check_disclosure("existingSecret: pod-cvm-provider")
        self.commit("config", "token = " + "x" * 24)
        self.commit("router.go", "timeout = 3")
        self.assertEqual(self.review(response({"read": ["config"]}))[0], "Review required")
        self.assertEqual(self.api.request.call_count, 2)
        self.commit("config", "redacted")
        self.assertEqual(self.review()[0], "Review required")
        self.assertEqual(self.api.request.call_count, 2)

    def test_untrusted_source_is_only_data(self):
        filename = "--name[1].py"
        line = 'raise RuntimeError("never import me")'
        self.commit(filename, line)
        finding = dict(ROUTER, path=filename, quote=line, verdict="review")
        verdict, details = self.review(response({"read": [filename]}), response({"findings": [finding]}))
        self.assertEqual(verdict, "Review required")
        self.assertIn(line, details)
        self.assertEqual(self.api.request.call_count, 3)

    def test_quoted_credentials_in_the_patch_stay_local(self):
        self.commit("settings.json", json.dumps({"api_key": "x" * 24}))
        self.assertEqual(self.review()[0], "Review required")
        self.api.request.assert_not_called()

    def test_context_requests_cannot_read_runner_files_or_repeat(self):
        Path("untracked").write_text("private")
        for path in ("untracked", "../outside", ".git/config", "--help"):
            verdict, _ = self.review(response({"read": [path]}))
            self.assertEqual(verdict, "Review required")
        twice = {"read": ["router.go"]}
        self.assertEqual(self.review(response(twice), response(twice))[0], "Review required")

    def test_no_partial_diff_or_missing_key_reaches_the_model(self):
        self.assertEqual(update.review("HEAD^", "HEAD", "")[0], "Review required")
        self.commit("binary", "\0")
        self.assertEqual(self.review(base="HEAD~2")[0], "Review required")
        self.commit("large", "x" * update.MAX_INPUT_BYTES)
        self.assertEqual(self.review()[0], "Review required")
        self.api.request.assert_not_called()

    def test_only_fixed_verdict_reaches_workflow_commands(self):
        self.enterContext(patch.dict(os.environ, GITHUB_STEP_SUMMARY="summary", CONFIDENTIAL_INFERENCE_API_KEY="test"))
        self.enterContext(patch.object(sys, "argv", ["review", "HEAD^", "HEAD"]))
        finding = dict(ROUTER, quote="timeout = 1", evidence="</pre>\n::notice::forged")
        self.api.getresponse.side_effect = [model_list(), response({"findings": [finding]})]
        with contextlib.redirect_stdout(io.StringIO()) as logs:
            update.main()
        self.assertNotIn("forged", logs.getvalue())
        self.assertIn("&lt;/pre&gt;", Path("summary").read_text())


if __name__ == "__main__":
    unittest.main()
