"""Views of the cookie session (refresh / logout). Helpers live in cookie_jwt.py,
which must stay free of rest_framework.views imports (loaded by DRF settings)."""
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import AllowAny
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.serializers import TokenRefreshSerializer

from .cookie_jwt import REFRESH_COOKIE, set_auth_cookies, clear_auth_cookies


class CookieTokenRefreshView(APIView):
    """Rotates the cookies from the refresh cookie."""
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        refresh = request.COOKIES.get(REFRESH_COOKIE) or request.data.get("refresh")
        if not refresh:
            return Response({"success": False, "error": "No refresh token."}, status=status.HTTP_401_UNAUTHORIZED)
        serializer = TokenRefreshSerializer(data={"refresh": refresh})
        try:
            serializer.is_valid(raise_exception=True)
        except TokenError:
            response = Response({"success": False, "error": "Invalid or expired refresh token."}, status=status.HTTP_401_UNAUTHORIZED)
            return clear_auth_cookies(response)
        except Exception:
            response = Response({"success": False, "error": "Invalid or expired refresh token."}, status=status.HTTP_401_UNAUTHORIZED)
            return clear_auth_cookies(response)
        data = serializer.validated_data
        response = Response({"success": True}, status=status.HTTP_200_OK)
        return set_auth_cookies(response, data["access"], data.get("refresh"))


class CookieLogoutView(APIView):
    """Blacklists the refresh token and clears both cookies."""
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        refresh = request.COOKIES.get(REFRESH_COOKIE) or request.data.get("refresh")
        if refresh:
            try:
                RefreshToken(refresh).blacklist()
            except TokenError:
                pass
        response = Response({"success": True}, status=status.HTTP_200_OK)
        return clear_auth_cookies(response)
