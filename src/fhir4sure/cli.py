"""`fhir4sure` command-line interface.

Commands:
    fhir4sure gate --dataset datasets/synthetic_cases.json --json
    fhir4sure pseudonymize --text "..." --language fr --json
    fhir4sure serve --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path
from typing import Any

from fhir4sure import __version__


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fhir4sure", description="HL7 FHIR R4B privacy proxy")
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    gate = subparsers.add_parser("gate", help="run the deterministic Policy-as-Code release gate")
    gate.add_argument("--dataset", required=True, help="path to synthetic_cases.json")
    gate.add_argument("--json", action="store_true", help="emit the gate report as JSON")
    gate.add_argument(
        "--ambiguity-mode",
        choices=["BLOCK_CONFLICT", "MASK_AMBIGUOUS"],
        default=None,
        help="override the default ambiguity mode for all cases",
    )
    gate.add_argument(
        "--profile",
        choices=["eu_gdpr_minimization", "strict_safe_harbor"],
        default=None,
        help="override the privacy policy profile",
    )
    gate.add_argument(
        "--purpose",
        choices=["clinical_summarization", "clinical_coding", "research_ruo"],
        default=None,
        help="declared processing purpose (GDPR Art. 5.1.b/c)",
    )

    pseudo = subparsers.add_parser(
        "pseudonymize", help="pseudonymize a FHIR payload or raw clinical text"
    )
    source = pseudo.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", help="JSON FHIR resource/bundle or raw text file")
    source.add_argument("--text", help="raw clinical text")
    pseudo.add_argument("--metadata", help="JSON file with patient/practitioner metadata")
    pseudo.add_argument("--language", choices=["fr", "en", "auto"], default="fr")
    pseudo.add_argument(
        "--ambiguity-mode",
        choices=["BLOCK_CONFLICT", "MASK_AMBIGUOUS"],
        default=None,
    )
    pseudo.add_argument(
        "--profile",
        choices=["eu_gdpr_minimization", "strict_safe_harbor"],
        default=None,
    )
    pseudo.add_argument(
        "--purpose",
        choices=["clinical_summarization", "clinical_coding", "research_ruo"],
        default=None,
    )
    pseudo.add_argument("--json", action="store_true", help="emit a JSON result")
    pseudo.add_argument("--no-seal", action="store_true", help="do not emit a sealed context")
    pseudo.add_argument("--sealed-out", help="write the sealed context to this file (0600)")
    pseudo.add_argument(
        "--include-sealed-context",
        action="store_true",
        help="include the sealed context in JSON output (sensitive)",
    )

    serve = subparsers.add_parser("serve", help="run the FastAPI microservice")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--log-level", default="info")
    return parser


def _read_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _load_input(path: str) -> tuple[dict[str, Any] | None, str | None, dict[str, Any] | None]:
    raw = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None, raw, None
    if isinstance(data, dict) and "resourceType" in data:
        return data, None, None
    if isinstance(data, dict) and "text" in data:
        metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else None
        return None, str(data["text"]), metadata
    return None, raw, None


def _cmd_gate(args: argparse.Namespace) -> int:
    from fhir4sure.eval.gate import run_gate
    from fhir4sure.policy import DEFAULT_POLICY

    policy = DEFAULT_POLICY
    if args.profile is not None:
        policy = policy.with_profile(args.profile)
    if args.purpose is not None:
        policy = policy.with_purpose(args.purpose)
    if args.ambiguity_mode is not None:
        policy = policy.with_ambiguity_mode(args.ambiguity_mode)
    report = run_gate(args.dataset, policy=policy)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(f"FHIR 4sure release gate: {report.status}")
        for name, metric in report.metrics.items():
            print(f"  {name}: {metric.value:.4f} ({metric.detail})")
        if report.failures:
            print(f"  failures: {len(report.failures)}")
        print(f"  cases: {report.case_count}")
    return 0 if report.status == "PASS" else 2


def _cmd_pseudonymize(args: argparse.Namespace) -> int:
    from fhir4sure.crypto import KeyRing
    from fhir4sure.errors import BlockCode, ErrorKind
    from fhir4sure.policy import DEFAULT_POLICY
    from fhir4sure.proxy import pseudonymize

    metadata = _read_json(args.metadata) if args.metadata else None
    if args.input:
        payload, text, embedded_metadata = _load_input(args.input)
        metadata = metadata or embedded_metadata
    else:
        payload, text = None, args.text

    policy = DEFAULT_POLICY
    if args.profile is not None:
        policy = policy.with_profile(args.profile)
    if args.purpose is not None:
        policy = policy.with_purpose(args.purpose)
    if args.ambiguity_mode is not None:
        policy = policy.with_ambiguity_mode(args.ambiguity_mode)

    if args.no_seal:
        keyring = KeyRing.from_env(allow_ephemeral=True)
    else:
        try:
            keyring = KeyRing.from_env()
        except RuntimeError:
            error = {
                "error": {
                    "code": BlockCode.BLOCK_POLICY_VIOLATION.value,
                    "kind": ErrorKind.NOT_READY.value,
                }
            }
            print(json.dumps(error, ensure_ascii=False) if args.json else error, file=sys.stderr)
            return 2

    result = pseudonymize(
        payload=payload,
        text=text,
        metadata=metadata,
        language=args.language,
        policy=policy,
        keyring=keyring,
        seal=not args.no_seal,
    )
    if result.blocked:
        error = {
            "error": {
                "code": result.block_code.value if result.block_code else "BLOCK_CONFLICT",
                "kind": result.block_kind.value if result.block_kind else "blocked",
            }
        }
        print(json.dumps(error, ensure_ascii=False) if args.json else error, file=sys.stderr)
        return 2

    if args.sealed_out and result.sealed_context:
        path = Path(args.sealed_out)
        path.write_text(result.sealed_context, encoding="utf-8")
        with contextlib.suppress(OSError):
            path.chmod(0o600)

    if args.json:
        body: dict[str, Any] = {
            "request_id": result.request_id,
            "outcome": result.outcome,
            "payload": result.payload,
            "text": result.text,
            "manifest": result.manifest,
        }
        if args.include_sealed_context:
            body["sealed_context"] = result.sealed_context
        print(json.dumps(body, ensure_ascii=False, indent=2, sort_keys=True))
    elif result.text is not None:
        print(result.text)
    else:
        print(json.dumps(result.payload, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from fhir4sure.logging_utils import configure_logging

    configure_logging()
    uvicorn.run(
        "fhir4sure.api:app",
        host=args.host,
        port=args.port,
        log_level=args.log_level,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "gate":
        return _cmd_gate(args)
    if args.command == "pseudonymize":
        return _cmd_pseudonymize(args)
    if args.command == "serve":
        return _cmd_serve(args)
    parser.error("unknown command")
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
