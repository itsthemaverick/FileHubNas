"""``winrt.windows.networking`` — ConnectionProfile / NetworkItem.

``GetConnectionProfilesAsync`` is what decides whether the tethering backend has anything to
work with: on a laptop that has never joined a network and has no Ethernet, the list is empty and
``NetworkOperatorTetheringManager.CreateFromConnectionProfile`` cannot be called at all.
"""

from __future__ import annotations

from fakes.scenario import SCENARIO, async_op


class NetworkItem:
    def __init__(self, name: str = "") -> None:
        self.current_endpoint_name = name
        self.security_descriptor = "O:F"

    def get_network_adapter(self):
        from .connectivity import NetworkAdapter

        return NetworkAdapter()


class ConnectionProfile:
    def __init__(self, profile) -> None:  # noqa: ANN101 - mirrors the projection's ctor shape
        self._profile = profile

    # instance surface the backend uses
    @property
    def display_name(self) -> str:
        return self._profile.display_name

    @property
    def profile_id(self):
        return str(self._profile.profile_id)

    @property
    def network_item(self) -> NetworkItem:
        return NetworkItem(self._profile.ssid or self._profile.display_name)

    @property
    def network_adapter(self):
        from .connectivity import NetworkAdapter

        return NetworkAdapter(guid=self._profile.adapter_guid)

    def get_network_adapter(self):
        from .connectivity import NetworkAdapter

        return NetworkAdapter(guid=self._profile.adapter_guid)

    # static surface
    @staticmethod
    def get_current(connection_type: str | None = None):
        def value(status) -> str:
            return getattr(status, "value", None) or str(status)

        live = [p for p in SCENARIO.profiles if value(p.status).startswith("connected")]
        return ConnectionProfile(live[0]) if live else None

    @staticmethod
    def get_connection_profiles_async():
        return async_op([ConnectionProfile(p) for p in list(SCENARIO.profiles)])

    @staticmethod
    def from_id(profile_id) -> ConnectionProfile:
        for profile in SCENARIO.profiles:
            if str(profile.profile_id) == str(profile_id):
                return ConnectionProfile(profile)
        raise FileNotFoundError(f"no saved connection profile with id {profile_id}")
