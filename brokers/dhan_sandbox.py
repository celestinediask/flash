"""Dhan sandbox (https://sandbox.dhan.co): the same API as Dhan v2 with test credentials and no real orders. A separate
broker entry, so it can be added next to the real Dhan and chosen per webhook. Its own client ID and token."""
import os

from .dhan import DhanBroker


class DhanSandboxBroker(DhanBroker):
    name = "dhan-sandbox"
    display_name = "Dhan Sandbox"
    config_fields = ({"name": "client_id", "label": "Dhan sandbox client ID", "env": "DHAN_SANDBOX_CLIENT_ID"},)
    auth_kinds = ("token",)  # the sandbox gives a pasted access token; there is no API-key login
    token_label = "Dhan sandbox access token"
    supports_super_orders = False
    supports_postback = True  # Dhan asks for a postback URL when it issues a sandbox token, so the app shows one (sandbox orders may never send any)
    token_msg = "Dhan sandbox access token missing/expired - update it in the broker credentials section"

    def __init__(self, config=None, token_provider=None):
        super().__init__(config, token_provider)
        self.base = os.environ.get("DHAN_SANDBOX_BASE_URL", "https://sandbox.dhan.co/v2")

    def env_token(self):
        return os.environ.get("DHAN_SANDBOX_ACCESS_TOKEN", "")
