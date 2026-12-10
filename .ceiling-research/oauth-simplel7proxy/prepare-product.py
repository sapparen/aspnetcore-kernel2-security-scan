#!/usr/bin/env python3
from __future__ import annotations

import json
import pathlib
import sys

PINNED_COMMIT = "64c702ff2738026440eb6a8ad3360f5a374e000e"


def replace_once(text: str, old: str, new: str) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected exactly one occurrence, found {count}: {old}")
    return text.replace(old, new, 1)


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: prepare-product.py /path/to/SimpleL7Proxy")

    root = pathlib.Path(sys.argv[1]).resolve()
    program = root / "src" / "CompanionApp" / "Program.cs"
    server = root / "src" / "SimpleL7Proxy" / "server.cs"
    if not program.exists() or not server.exists():
        raise SystemExit(f"missing product source under {root}")

    # Keep SDK selection local to the cloned product. Without this file, dotnet
    # can walk upward into an unrelated parent checkout and consume its SDK policy.
    (root / "global.json").write_text(
        json.dumps(
            {
                "sdk": {
                    "version": "10.0.100",
                    "rollForward": "latestFeature",
                    "allowPrerelease": False,
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    source = program.read_text(encoding="utf-8")
    source = replace_once(
        source,
        'options.AuthorizationEndpoint = "https://github.com/login/oauth/authorize";',
        'options.AuthorizationEndpoint = authenticationSection["GitHub:AuthorizationEndpoint"] ?? "https://github.com/login/oauth/authorize";',
    )
    source = replace_once(
        source,
        'options.TokenEndpoint = "https://github.com/login/oauth/access_token";',
        'options.TokenEndpoint = authenticationSection["GitHub:TokenEndpoint"] ?? "https://github.com/login/oauth/access_token";',
    )
    source = replace_once(
        source,
        'options.UserInformationEndpoint = "https://api.github.com/user";',
        'options.UserInformationEndpoint = authenticationSection["GitHub:UserInformationEndpoint"] ?? "https://api.github.com/user";',
    )
    source = replace_once(
        source,
        'context.Fail("The GitHub account is not authorized for Companion App.");\n                                return;',
        'Console.WriteLine($"CEILING_RESEARCH_ALLOWLIST_REJECT login={login} cookie_scheme={cookieScheme}");\n                                context.Fail("The GitHub account is not authorized for Companion App.");\n                                return;',
    )
    program.write_text(source, encoding="utf-8")

    # The pinned Microsoft revision references Shared.Auth.IncomingAuthValidator
    # from server.cs and already references Shared.csproj, but omits the namespace
    # import. Restore only that missing import so the exact revision compiles.
    server_source = server.read_text(encoding="utf-8")
    server_source = replace_once(
        server_source,
        "using Shared.HealthProbe;\n",
        "using Shared.Auth;\nusing Shared.HealthProbe;\n",
    )
    server.write_text(server_source, encoding="utf-8")

    history_root = root / "src" / "CompanionApp" / "data" / "history" / "2026-12" / "10"
    history_root.mkdir(parents=True, exist_ok=True)

    for index in range(1, 26):
        marker = f"SYNTHETIC_ORG_EXPORT_{index:03d}"
        created = f"2026-12-10T12:{index:02d}:00+00:00"
        body = {
            "request": f"ORGANIZATION_REPORT_{index:03d}",
            "department": ["Finance", "People", "Legal", "Operations", "Security"][(index - 1) % 5],
            "scope": "organization-wide",
            "period": "2026-Q4",
        }
        response = {
            "result": marker,
            "classification": "confidential",
            "records": 10000 + index,
            "status": "complete",
        }
        record = {
            "id": f"ceiling-record-{index:03d}",
            "documentType": "ChatHistoryEntry",
            "partitionKey": "2026-12",
            "source": "Request inspector",
            "method": "POST",
            "createdAt": created,
            "serverBaseUrl": "https://proxy.enterprise.invalid",
            "endpointPath": "/openai/v1/responses",
            "contentType": "application/json",
            "requestHeadersText": f"X-Request-ID: ceiling-{index:03d}\nX-Department: {body['department']}",
            "responseHeadersText": "Content-Type: application/json\nX-Data-Scope: organization-wide",
            "requestBody": json.dumps(body, separators=(",", ":")),
            "responseBody": json.dumps(response, separators=(",", ":")),
            "displayResponse": json.dumps(response, indent=2),
            "statusMessage": "Complete",
            "responseFormat": "json",
            "activeResponseTab": "response",
            "hasProxyError": False,
            "metrics": {
                "status": "200 OK",
                "contentType": "application/json",
                "chunks": 1,
                "totalBytes": 8192 + index,
                "inputTokens": 1200 + index,
                "outputTokens": 700 + index,
                "totalTokens": 1900 + 2 * index,
            },
        }
        (history_root / f"{record['id']}.json").write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8"
        )

    receipt = {
        "product": "microsoft/SimpleL7Proxy",
        "pinned_commit": PINNED_COMMIT,
        "test_only_changes": [
            "Local global.json added solely to isolate SDK selection",
            "Missing using Shared.Auth restored in server.cs so the pinned product revision compiles",
            "OAuth endpoint URLs made configuration-overridable for a loopback provider",
            "One console evidence line added immediately before the existing context.Fail call",
            "25 synthetic records added through the product's native disk-history format",
        ],
        "security_logic_changed": False,
        "seeded_history_records": 25,
    }
    (root / "ceiling-research-preparation.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
