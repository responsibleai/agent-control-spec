# Copyright (c) Microsoft. All rights reserved.
"""An explicit, local-draft scan command, separate from prompt generation."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from ..llm import OpenAICompatibleLanguageModel
from ..text import terminal_text
from .azure import AzureCliLanguageModel
from .service import scan


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="acs-policy-gen scan",
        allow_abbrev=False,
        description="Draft entry guards for plain Python/HTTPX without importing source. No remote delivery.",
    )
    parser.add_argument("source", type=Path)
    parser.add_argument(
        "--document", type=Path, action="append", required=True, dest="documents"
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--api-base",
        help="Explicit OpenAI-compatible endpoint; or ACS_GENERATOR_API_BASE",
    )
    parser.add_argument("--model")
    parser.add_argument("--api-version")
    auth = parser.add_mutually_exclusive_group()
    auth.add_argument(
        "--azure-cli-auth",
        action="store_true",
        help="Use the current az login (no API key)",
    )
    auth.add_argument("--api-key-file", type=Path)
    parser.add_argument("--max-attempts", type=int, default=3)
    args = parser.parse_args(argv)
    try:
        endpoint = args.api_base or os.getenv("ACS_GENERATOR_API_BASE")
        if not endpoint:
            raise ValueError(
                "scan requires an explicit --api-base or ACS_GENERATOR_API_BASE endpoint"
            )
        options = {
            "api_base": endpoint,
            "model": args.model,
            "api_version": args.api_version,
        }
        if args.azure_cli_auth:
            model = AzureCliLanguageModel(**options)
        else:
            if args.api_key_file:
                from .source import read_text

                key = read_text(args.api_key_file, 65_536).strip()
                if not key:
                    raise ValueError("API key file must be nonempty")
                options["api_key"] = key
            model = OpenAICompatibleLanguageModel(**options)
        report = scan(
            args.source,
            args.out,
            documents=args.documents,
            model=model,
            max_attempts=args.max_attempts,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        print(terminal_text(f"acs-policy-gen scan failed: {exc}"), file=sys.stderr)
        return 1
    print(
        terminal_text(
            f"Local draft: {report['out']} ({len(report['boundaries'])} boundaries). Review coverage.json and changes.patch before applying."
        )
    )
    return 0
