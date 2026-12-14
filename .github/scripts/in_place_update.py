import html
import json
import os
import re
import subprocess
import sys
from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from pathlib import Path

INFERENCE_HOST = "api.confidential.ai"
PROMPT = Path(__file__).with_name("in-place-update.md")
VERDICTS = {
    "candidate": "In-place candidate",
    "review": "Review required",
    "full": "Full worker update (replace boot image or reboot worker VMs)",
}
MAX_INPUT_BYTES = 320_000


class ManualReview(Exception):
    pass


def bounded_git_output(*args: str) -> str:
    with subprocess.Popen(
        ["git", "--literal-pathspecs", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as process:
        data = process.stdout.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            process.kill()
            raise ManualReview("Git input exceeds the review budget.")
        if process.wait():
            raise ManualReview("Could not read the comparison from Git.")
    return data.decode()


def commit(ref: str) -> str:
    return bounded_git_output("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()


def patches(base: str, head: str) -> dict[str, str]:
    diff = ("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--ignore-submodules=none")
    paths = bounded_git_output(*diff, "--name-only", "-z", base, head, "--").split("\0")[:-1]
    if not 1 <= len(paths) <= 40:
        raise ManualReview("The check needs between 1 and 40 changed files.")
    changes = {}
    for path in paths:
        patch = bounded_git_output(*diff, base, head, "--", path)
        if "\ndiff --git " in patch:
            raise ManualReview("A path changed between a file and a directory.")
        if "\nBinary files " in patch or "\0" in patch or "\n@@ " not in patch:
            raise ManualReview("The diff includes a change without a text patch.")
        changes[path] = patch
    return changes


def inventory(ref: str) -> dict[str, str]:
    blobs = {}
    for entry in bounded_git_output("ls-tree", "-rz", ref).split("\0")[:-1]:
        metadata, path = entry.split("\t", 1)
        mode, _, oid = metadata.split()
        if mode in ("100644", "100755"):
            blobs[path] = oid
    return blobs


def requested_sources(paths: list, trees: dict) -> dict:
    if not isinstance(paths, list) or not 1 <= len(paths) <= 6:
        raise ManualReview("Invalid request for more context.")
    sources = {}
    for path in paths:
        versions = {
            side: bounded_git_output("cat-file", "blob", tree[path])
            for side, tree in trees.items() if path in tree
        }
        if not versions or any("\0" in text for text in versions.values()):
            raise ManualReview("Requested source is missing or binary.")
        sources[path] = versions
    return sources


def check_disclosure(content: str) -> None:
    credential = re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:gh[pousr]_|github_pat_|sk-)[\w-]{20,}"
        r"|(?-i:\b[a-z0-9]{6}\.[a-z0-9]{16}\b)"
        r"|\bBearer\s+[\w.-]{16,}|(?:password|api[_-]?key|(?<!existing)secret|token)"
        r"(?:\\?[\"'])?[ \t]*(?::=|[:=])[ \t]*"
        r"(?:\\?[\"'`][^\r\n\"'`]{10,}|(?!excluded\.\w+\b)[^\s,()]{12,}(?=[\s,;]|$))",
        re.IGNORECASE,
    )
    if credential.search(content):
        raise ManualReview("Input may contain credentials; review locally.")


def api_response(api: HTTPSConnection) -> dict:
    response = api.getresponse()
    if response.status != 200:
        raise ManualReview(f"Confidential Inference returned HTTP {response.status}.")
    return json.load(response)


def deployed_model() -> str:
    with closing(HTTPSConnection(INFERENCE_HOST, timeout=60)) as api:
        api.request("GET", "/v1/models")
        models = api_response(api).get("data")
    if not isinstance(models, list) or not models:
        raise ManualReview("Confidential Inference has no available model.")
    model = models[0].get("id")
    if not isinstance(model, str) or not model.strip():
        raise ManualReview("Confidential Inference did not return a model ID.")
    return model


def review_messages(payload: dict) -> list[dict]:
    prompt = PROMPT.read_text()
    content = json.dumps(payload, ensure_ascii=False)
    if len(content.encode()) > MAX_INPUT_BYTES:
        raise ManualReview("The complete comparison exceeds the review budget.")
    check_disclosure(prompt)
    for path, patch in payload["changes"].items():
        check_disclosure(path)
        check_disclosure(patch)
    for path in payload.get("inventory", []):
        check_disclosure(path)
    for versions in payload.get("sources", {}).values():
        for text in versions.values():
            check_disclosure(text)
    return [{"role": "system", "content": prompt}, {"role": "user", "content": content}]


def ask(messages: list[dict], model: str, key: str) -> dict:
    request = {"model": model, "max_tokens": 8192, "messages": messages}
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    with closing(HTTPSConnection(INFERENCE_HOST, timeout=600)) as api:
        api.request("POST", "/v1/chat/completions", json.dumps(request), headers)
        choice = api_response(api)["choices"][0]
    if choice["finish_reason"] != "stop" or choice["message"].get("refusal"):
        raise ManualReview("The model did not complete the review.")
    try:
        return json.loads(choice["message"]["content"])
    except json.JSONDecodeError as error:
        raise ManualReview("The model did not return JSON.") from error


def changed_lines(patch: str) -> set[str]:
    return {
        line[1:].strip()
        for hunk in patch.split("\n@@ ")[1:]
        for line in hunk.split("\n")[1:]
        if line.startswith(("+", "-"))
    }


def verified_report(answer: dict, changes: dict) -> tuple[str, str]:
    if not isinstance(answer, dict) or set(answer) != {"findings"}:
        raise ManualReview("Expected final findings after at most one request for context.")
    findings = answer["findings"]
    paths = [item["path"] for item in findings]
    if len(paths) != len(changes) or set(paths) != set(changes):
        raise ManualReview("Each changed file needs exactly one finding.")
    verdicts = set()
    details = []
    for item in findings:
        path, verdict = item["path"], item["verdict"]
        quote, evidence = item["quote"].strip(), item["evidence"].strip()
        if not evidence or not quote or quote not in changed_lines(changes[path]):
            raise ManualReview("A finding lacks evidence from the changed lines.")
        unresolved = item["unresolved"].strip()
        if unresolved:
            evidence += f"\nMissing evidence: {unresolved}"
            verdict = "both" if verdict in ("both", "full") else "review"
        evidence.encode("utf-8")
        levels = ("full", "review") if verdict == "both" else (verdict,)
        verdicts.update(levels)
        label = " + ".join(VERDICTS[level] for level in levels)
        details.append(f"{path} — {label}\n{quote}\n{evidence}")
    requirements = [VERDICTS[level] for level in ("full", "review") if level in verdicts]
    return " + ".join(requirements) or VERDICTS["candidate"], "\n\n".join(details)


def review(base: str, head: str, key: str) -> tuple[str, str]:
    if not key:
        return VERDICTS["review"], "The review API key is unavailable (including for forks)."
    try:
        base, head = commit(base), commit(head)
        changes = patches(base, head)
        trees = {"base": inventory(base), "head": inventory(head)}
        paths = sorted(trees["base"].keys() | trees["head"].keys())
        messages = review_messages({"changes": changes, "inventory": paths})
        model = deployed_model()
        answer = ask(messages, model, key)
        if isinstance(answer, dict) and set(answer) == {"read"}:
            sources = requested_sources(answer["read"], trees)
            messages = review_messages({"changes": changes, "sources": sources})
            answer = ask(messages, model, key)
        return verified_report(answer, changes)
    except ManualReview as error:
        return VERDICTS["review"], str(error)
    except (OSError, HTTPException, ValueError, TypeError, AttributeError, LookupError, RecursionError):
        return VERDICTS["review"], "The comparison failed or the model returned an invalid response."


def main() -> None:
    if sys.argv[1:] == ["--check-disclosure"]:
        try:
            check_disclosure(sys.stdin.read())
        except ManualReview as error:
            raise SystemExit(str(error)) from error
        return
    base, head = sys.argv[1:]
    verdict, evidence = review(base, head, os.environ.pop("CONFIDENTIAL_INFERENCE_API_KEY", ""))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        print(f"::notice title=In-place update::{verdict}")
        with Path(summary).open("a") as report:
            report.write(f"### {verdict}\n\n<pre>{html.escape(evidence)}</pre>\n")
    else:
        print(verdict)
        for line in evidence.split("\n"):
            print("".join(c if c.isprintable() else ascii(c)[1:-1] for c in line))


if __name__ == "__main__":
    main()
