# Copyright (c) Microsoft. All rights reserved.
"""Passwordless Azure OpenAI transport using the current Azure CLI login."""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import subprocess
from urllib.parse import urlsplit

from ..llm import OpenAICompatibleLanguageModel, ProviderError


class AzureCliLanguageModel(OpenAICompatibleLanguageModel):
    """Acquire each bearer token in memory; never publish credentials."""

    def __init__(self, *, api_base=None, model=None, api_version=None):
        super().__init__(
            api_base=api_base, api_key="", model=model, api_version=api_version
        )
        endpoint = urlsplit(self.api_base)
        if endpoint.scheme != "https" or not (endpoint.hostname or "").lower().endswith(
            (".openai.azure.com", ".services.ai.azure.com")
        ):
            raise ProviderError(
                "--azure-cli-auth requires an HTTPS Azure OpenAI/Foundry endpoint"
            )
        if re.fullmatch(r"/api/projects/[^/]+", endpoint.path):
            self.api_base = f"{endpoint.scheme}://{endpoint.netloc}/openai/v1"

    def request_headers(self):
        executable = shutil.which("az")
        if executable is None:
            raise ProviderError("Azure CLI is required; install az and run az login")
        command = [
            executable,
            "account",
            "get-access-token",
            "--resource",
            "https://cognitiveservices.azure.com/",
            "--output",
            "json",
            "--only-show-errors",
        ]
        options = {"capture_output": True, "text": True, "timeout": 30}
        try:
            try:
                result = subprocess.run(command, check=False, **options)
            except OSError as exc:
                interop = shutil.which("cmd.exe") if os.name != "nt" else None
                if exc.errno not in {errno.ENOENT, errno.ENOEXEC} or not interop:
                    raise
                result = subprocess.run(
                    [interop, "/d", "/c", "az", *command[1:]], check=False, **options
                )
        except (OSError, subprocess.TimeoutExpired):
            raise ProviderError(
                "Azure CLI token acquisition failed or timed out; check az login"
            ) from None
        if result.returncode:
            raise ProviderError(
                "Azure CLI token acquisition failed; run az login (diagnostics omitted)"
            )
        try:
            body = json.loads(result.stdout)
            token = body["accessToken"]
            if (
                body.get("tokenType") != "Bearer"
                or not isinstance(token, str)
                or not token
                or any(ord(char) < 33 or ord(char) > 126 for char in token)
            ):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise ProviderError(
                "Azure CLI returned an invalid bearer token (response omitted)"
            ) from None
        return {"Content-Type": "application/json", "Authorization": "Bearer " + token}
