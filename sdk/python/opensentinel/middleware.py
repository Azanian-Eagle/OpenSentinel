import functools
from typing import Optional


class OpenSentinelMiddleware:
    """
    Framework middleware helpers for OpenSentinel token verification across
    Flask, FastAPI/Starlette, and Django with optional action and hostname binding.
    """

    def __init__(
        self,
        client,
        secret: str = "",
        expected_hostname: Optional[str] = None,
    ):
        self.client = client
        self.secret = secret
        self.expected_hostname = expected_hostname

    def _verify_token(
        self,
        token: Optional[str],
        remoteip: Optional[str] = None,
        expected_action: Optional[str] = None,
    ) -> dict:
        if not token:
            return {"success": False, "error-codes": ["missing-input-response"]}
        return self.client.siteverify(
            secret=self.secret or None,
            response_token=token,
            remoteip=remoteip,
            expected_hostname=self.expected_hostname,
            expected_action=expected_action,
        )

    def flask_verify(
        self,
        param_name: str = "opensentinel-response",
        expected_action: Optional[str] = None,
    ):
        """Flask view decorator for verifying OpenSentinel tokens."""
        def decorator(f):
            @functools.wraps(f)
            def wrapper(*args, **kwargs):
                try:
                    from flask import request, jsonify
                except ImportError:
                    raise RuntimeError("Flask package is required for flask_verify decorator")

                token = (
                    request.headers.get("X-OpenSentinel-Token")
                    or request.values.get(param_name)
                    or request.values.get("opensentinel_token")
                    or request.values.get("cf-turnstile-response")
                )
                if not token and request.is_json:
                    body = request.get_json(silent=True) or {}
                    token = body.get(param_name) or body.get("opensentinel_token")

                if not token:
                    return jsonify({"error": "Missing verification token"}), 400

                res = self._verify_token(
                    token=token,
                    remoteip=request.remote_addr,
                    expected_action=expected_action,
                )
                if not res.get("success"):
                    return jsonify({"error": "Verification failed", "codes": res.get("error-codes", [])}), 403

                return f(*args, **kwargs)
            return wrapper
        return decorator

    def fastapi_dependency(
        self,
        param_name: str = "opensentinel-response",
        expected_action: Optional[str] = None,
    ):
        """FastAPI / Starlette dependency for verifying OpenSentinel tokens."""
        async def dependency(request):
            token = (
                request.headers.get("X-OpenSentinel-Token")
                or request.query_params.get(param_name)
                or request.query_params.get("opensentinel_token")
            )
            if not token:
                from fastapi import HTTPException
                raise HTTPException(status_code=400, detail="Missing verification token")

            remoteip = getattr(getattr(request, "client", None), "host", None)
            res = self._verify_token(
                token=token,
                remoteip=remoteip,
                expected_action=expected_action,
            )
            if not res.get("success"):
                from fastapi import HTTPException
                raise HTTPException(status_code=403, detail="Verification failed")

            return res

        return dependency

    def django_verify(
        self,
        param_name: str = "opensentinel-response",
        expected_action: Optional[str] = None,
    ):
        """Django view decorator for verifying OpenSentinel tokens."""
        def decorator(view_func):
            @functools.wraps(view_func)
            def wrapper(request, *args, **kwargs):
                from django.http import JsonResponse

                token = (
                    request.META.get("HTTP_X_OPENSENTINEL_TOKEN")
                    or request.POST.get(param_name)
                    or request.POST.get("opensentinel_token")
                    or request.POST.get("cf-turnstile-response")
                    or request.GET.get(param_name)
                )
                if not token:
                    return JsonResponse({"error": "Missing verification token"}, status=400)

                remoteip = request.META.get("REMOTE_ADDR")
                res = self._verify_token(
                    token=token,
                    remoteip=remoteip,
                    expected_action=expected_action,
                )
                if not res.get("success"):
                    return JsonResponse(
                        {"error": "Verification failed", "codes": res.get("error-codes", [])},
                        status=403,
                    )

                request.opensentinel = res
                return view_func(request, *args, **kwargs)
            return wrapper
        return decorator
