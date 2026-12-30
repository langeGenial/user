from django.test import override_settings
from rest_framework.test import APITestCase
from api_users.models import CustomUser


class CookieAuthTests(APITestCase):
    def setUp(self):
        self.user = CustomUser.objects.create_user(username="cookie_user", email="c@example.com", password="Passw0rd!x", is_active=True)

    def login(self):
        return self.client.post("/gateway/login/", {"login": "cookie_user", "password": "Passw0rd!x"}, format="json")

    def test_login_sets_httponly_cookies_and_hides_tokens(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("access", response.data["data"])
        self.assertNotIn("refresh", response.data["data"])
        for name in ("berp_access", "berp_refresh"):
            self.assertTrue(response.cookies[name]["httponly"])
            self.assertTrue(response.cookies[name].value)

    def test_user_info_uses_cookie(self):
        self.login()
        response = self.client.get("/gateway/user_info/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["username"], "cookie_user")

    def test_user_info_without_cookie_is_rejected(self):
        self.assertIn(self.client.get("/gateway/user_info/").status_code, (401, 403))

    def test_refresh_rotates_cookies(self):
        self.login()
        response = self.client.post("/gateway/token/refresh/", {}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.cookies["berp_access"].value)

    def test_logout_clears_cookies(self):
        self.login()
        response = self.client.post("/gateway/logout/", {}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.cookies["berp_access"].value, "")
