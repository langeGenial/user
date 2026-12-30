"""
HttpOnly cookie transport for the JWT pair.

The tokens are never exposed to JavaScript: they are set by the gateway in
HttpOnly cookies and read back from the request. The `Authorization: Bearer`
header keeps working (service-to-service calls, API clients).
"""
from django.conf import settings
from rest_framework_simplejwt.authentication import JWTAuthentication

ACCESS_COOKIE = getattr(settings, "AUTH_COOKIE_ACCESS", "berp_access")
REFRESH_COOKIE = getattr(settings, "AUTH_COOKIE_REFRESH", "berp_refresh")


def _cookie_options():
    return {
        "httponly": True,
        "secure": settings.AUTH_COOKIE_SECURE,
        "samesite": settings.AUTH_COOKIE_SAMESITE,
        "domain": settings.AUTH_COOKIE_DOMAIN or None,
        "path": "/",
    }


def set_auth_cookies(response, access, refresh=None):
    lifetimes = settings.SIMPLE_JWT
    response.set_cookie(
        ACCESS_COOKIE, str(access),
        max_age=int(lifetimes["ACCESS_TOKEN_LIFETIME"].total_seconds()), **_cookie_options(),
    )
    if refresh is not None:
        response.set_cookie(
            REFRESH_COOKIE, str(refresh),
            max_age=int(lifetimes["REFRESH_TOKEN_LIFETIME"].total_seconds()), **_cookie_options(),
        )
    return response


def clear_auth_cookies(response):
    opts = _cookie_options()
    for name in (ACCESS_COOKIE, REFRESH_COOKIE):
        response.delete_cookie(name, path=opts["path"], domain=opts["domain"], samesite=opts["samesite"])
    return response


def authorization_from_request(request):
    """Authorization header value, or one built from the access cookie."""
    header = request.headers.get("Authorization")
    if header:
        return header
    token = request.COOKIES.get(ACCESS_COOKIE)
    return f"Bearer {token}" if token else None


class CookieJWTAuthentication(JWTAuthentication):
    """JWTAuthentication that falls back to the HttpOnly access cookie."""

    def authenticate(self, request):
        header = self.get_header(request)
        raw_token = self.get_raw_token(header) if header else request.COOKIES.get(ACCESS_COOKIE)
        if raw_token is None:
            return None
        validated = self.get_validated_token(raw_token)
        return self.get_user(validated), validated
