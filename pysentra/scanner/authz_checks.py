"""Authorization and access control security checks."""

import json
from typing import Any, Dict, List, Optional, Tuple

from pysentra.redact import redact_api_body
from pysentra.report.models import Finding

from .common import ContextProtocol, finding, get

_OWNER_KEYS = ("owner_id", "user_id", "owner", "account_id")


def _record_note(ctx: ContextProtocol, check: str, status: str, reason: str) -> None:
    notes = getattr(ctx, "assessment_notes", None)
    if isinstance(notes, list):
        notes.append({"check": check, "status": status, "reason": reason})


def _parse_json_object(resp: Any) -> Optional[Dict[str, Any]]:
    if getattr(resp, "status_code", 0) != 200:
        return None
    text = getattr(resp, "text", "")
    if not text:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _extract_owner(obj: Dict[str, Any]) -> Optional[Tuple[str, Any]]:
    for key in _OWNER_KEYS:
        if key in obj and obj[key] is not None:
            return key, obj[key]
    return None


def run(ctx: ContextProtocol) -> List[Finding]:
    """Execute authorization and access control checks."""
    out: List[Finding] = []
    tok_a = str(ctx.auth_token).strip() if ctx.auth_token else ""
    tok_b = str(ctx.second_auth_token).strip() if ctx.second_auth_token else ""

    if not tok_a or not tok_b:
        _record_note(
            ctx,
            "idor",
            "skipped",
            "IDOR check requires two distinct controlled identity tokens (--auth-token and --second-auth-token).",
        )
    elif tok_a == tok_b:
        _record_note(
            ctx,
            "idor",
            "inconclusive",
            "Provided auth tokens are identical; distinct identities are required to verify cross-user access.",
        )
    else:
        unauth_target = get(ctx, "/api/order/2", "authz")
        if unauth_target.status_code not in (401, 403):
            _record_note(
                ctx,
                "idor",
                "inconclusive",
                f"Unauthenticated GET /api/order/2 returned HTTP {unauth_target.status_code}; "
                "cannot attribute access to cross-user IDOR.",
            )
        else:
            headers_a = {"Authorization": f"Bearer {tok_a}"}
            headers_b = {"Authorization": f"Bearer {tok_b}"}
            owner_target = get(ctx, "/api/order/2", "authz", headers=headers_b)
            own_a = get(ctx, "/api/order/1", "authz", headers=headers_a)
            cross_read = get(ctx, "/api/order/2", "authz", headers=headers_a)

            obj_b = _parse_json_object(owner_target)
            obj_a_own = _parse_json_object(own_a)
            obj_cross = _parse_json_object(cross_read)
            owner_b = _extract_owner(obj_b) if obj_b else None
            owner_a = _extract_owner(obj_a_own) if obj_a_own else None
            owner_cross = _extract_owner(obj_cross) if obj_cross else None

            if not owner_b or not owner_a:
                _record_note(
                    ctx,
                    "idor",
                    "inconclusive",
                    "Could not verify distinct object ownership across both controlled identities.",
                )
            elif owner_a[1] == owner_b[1]:
                _record_note(
                    ctx,
                    "idor",
                    "inconclusive",
                    "Both tokens resolved to the same owner identity; distinct users are required.",
                )
            elif (
                obj_b
                and obj_cross
                and owner_cross
                and obj_cross.get("id") == obj_b.get("id")
                and owner_cross[1] == owner_b[1]
            ):
                _record_note(
                    ctx,
                    "idor",
                    "vulnerable",
                    f"Verified cross-user read of /api/order/2 ({owner_b[0]}={owner_b[1]}) by "
                    f"identity owning /api/order/1 ({owner_a[0]}={owner_a[1]}).",
                )
                out.append(
                    finding(
                        "Authorization & Access Control",
                        "IDOR: another user's order is readable",
                        f"Identity owning {owner_a[0]}={owner_a[1]} retrieved /api/order/2 "
                        f"owned by {owner_b[0]}={owner_b[1]} while unauthenticated access returned "
                        f"HTTP {unauth_target.status_code}.",
                        "/api/order/2",
                        "High",
                        "GET /api/order/2 HTTP/1.1\nAuthorization: Bearer [REDACTED]",
                        redact_api_body(getattr(cross_read, "text", ""))[:500],
                        "Enforce object ownership server-side for every request.",
                    )
                )
            else:
                _record_note(
                    ctx,
                    "idor",
                    "clean",
                    f"Cross-user GET /api/order/2 did not return owner object (HTTP {cross_read.status_code}).",
                )

    r = get(ctx, "/admin", "authz")
    if r.status_code == 200:
        r_text = getattr(r, "text", "")
        lower = r_text.lower()
        is_login = "<form" in lower and ('type="password"' in lower or "type='password'" in lower)
        is_soft_404 = any(
            marker in lower
            for marker in ("page not found", "404 not found", "access denied", "unauthorized", "forbidden")
        )
        has_admin_marker = any(
            marker in lower
            for marker in ("admin", "administrator", "dashboard", "management", "control panel")
        )
        if r_text.strip() and not is_login and not is_soft_404 and has_admin_marker:
            control = get(ctx, "/pysentra-nonexistent-check", "authz")
            control_text = getattr(control, "text", "")
            is_catchall = control.status_code == 200 and control_text.strip() == r_text.strip()
            if not is_catchall:
                out.append(
                    finding(
                        "Authorization & Access Control",
                        "Unauthenticated admin path accessible",
                        "Forced browsing reached an admin endpoint without credentials.",
                        "/admin",
                        "High",
                        "GET /admin HTTP/1.1",
                        r_text[:500],
                        "Require authentication and role checks for administration endpoints.",
                    )
                )
    return out
