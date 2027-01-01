"""The HTTP surface: auth, CSRF, Host guard, Range, and the upload endpoints.

Flask's test client is enough — waitress adds socket-level behaviour that belongs to the live check, and
testing through it would make every assertion depend on a bound port.

The security tests are written as **attempts to bypass**, not as checks that the happy path works,
because that is the direction the risk runs.
"""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from filehubnas import db
from filehubnas.hotspot.contracts import BackendId, Lease
from filehubnas.security import csrf
from filehubnas.security.pin import CI, hash_pin
from filehubnas.server import security
from filehubnas.server.app import ServerState, create_app
from filehubnas.server.fs import Jail, ReadOnly

PIN_RW = "123456789012"
PIN_RO = "222233334444"


@pytest.fixture
def hashes():
    return {
        "pin_readwrite_hash": hash_pin(PIN_RW, profile=CI),
        "pin_readonly_hash": hash_pin(PIN_RO, profile=CI),
    }


@pytest.fixture
def lease():
    return Lease(
        backend=BackendId.TETHERING,
        ssid="FileHubNAS 4F2K",
        passphrase="ABCDEFGHJKMNPQRS2345",
        ipv4="192.168.137.1",
        prefix_len=24,
        adapter_name="Wi-Fi",
        started_at=time.time(),
    )


@pytest.fixture
def app(share, hashes, lease):
    db.connect()  # opens the per-test database and runs migrations
    state = ServerState(jail=Jail(share, read_only=True), hashes=hashes, port=8765, lease=lease)
    application = create_app(state)
    application.state = state
    # PROPAGATE_EXCEPTIONS must stay off after TESTING, which turns it on: with it on, Flask skips
    # the error handlers and every test sees a 500 instead of the policy the handlers implement.
    application.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False)
    return application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def anon_client(app):
    """A client with its own empty cookie jar.

    ``Flask.test_client`` persists cookies, so "unauthenticated" cannot be expressed by deleting
    headers on a client that already signed in — it needs a separate jar.
    """
    return app.test_client()


def sign_in(client, pin=PIN_RW, host="192.168.137.1:8765", device="pixel"):
    response = client.post(
        "/api/login",
        json={"pin": pin, "device": device},
        headers={"Host": host, "Origin": f"http://{host}"},
    )
    assert response.status_code == 200, response.get_json()
    return response.get_json()["csrf"]


class TestStaticSurface:
    def test_healthz_needs_no_session_but_leaks_nothing(self, client):
        response = client.get("/healthz", headers={"Host": "192.168.137.1:8765"})
        assert response.status_code == 200
        body = response.get_json()
        assert body["ok"] is True
        text = response.get_data(as_text=True)
        assert "share" not in text and "123456789012" not in text

    def test_security_headers_are_on_every_response_including_errors(self, client):
        response = client.get("/nope", headers={"Host": "192.168.137.1:8765"})
        assert response.headers["Content-Security-Policy"].startswith("default-src 'self'")
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]

    def test_no_response_allows_framing_or_external_scripts(self, client):
        csrf_token = sign_in(client)
        response = client.get("/api/fs?path=/", headers=self._auth(csrf_token))
        csp = response.headers["Content-Security-Policy"]
        assert "script-src 'self'" in csp
        assert "unsafe-inline" not in csp and "*" not in csp

    @staticmethod
    def _auth(token):
        return {"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: token}


def _auth(token):
    return {"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: token}


class TestAuthentication:
    def test_readwrite_pin_grants_write(self, client):
        sign_in(client)
        assert client.get("/api/me", headers={"Host": "192.168.137.1:8765"}).get_json()["can_write"]

    def test_the_read_path_cannot_write_even_directly(self, app):
        """The second layer: even ignoring roles, the jail the read routes hold refuses to write."""
        from filehubnas.server.fs import VirtualPath

        with pytest.raises(ReadOnly):
            app.state.jail.mkdir(VirtualPath("/nope"))

    def test_readonly_pin_cannot_mutate(self, client):
        token = sign_in(client, PIN_RO)
        auth = {"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: token}
        assert client.get("/api/fs?path=/", headers=auth).status_code == 200
        blocked = client.post("/api/mkdir", json={"path": "/nope"}, headers=auth)
        assert blocked.status_code == 403

    def test_a_bad_pin_is_401_and_says_nothing_about_which_role(self, client):
        response = client.post(
            "/api/login", json={"pin": "000000000000"},
            headers={"Host": "192.168.137.1:8765", "Origin": "http://192.168.137.1:8765"},
        )
        assert response.status_code == 401
        assert "read" not in response.get_json()["message"].lower()
        assert "hash" not in str(response.get_json()).lower()

    def test_throttling_bites_even_the_right_pin(self, client):
        from filehubnas.security import ratelimit

        delays = []
        for _ in range(3):
            response = client.post(
                "/api/login", json={"pin": "999999999999"},
                headers={"Host": "192.168.137.1:8765"},
            )
            assert response.status_code == 401
            delays.append(response.get_json().get("retry_after", 0))
        blocked = client.post("/api/login", json={"pin": PIN_RW}, headers={"Host": "192.168.137.1:8765"})
        assert blocked.status_code == 401, "the right PIN must not bypass the backoff"
        assert blocked.get_json()["retry_after"] > 0
        assert ratelimit.status("", "")["attempts"] >= 1

    def test_the_counter_is_in_the_database_not_in_memory(self, client):
        """A restart must not reset a brute-forcer's counter, so it has to be the DB that holds it."""
        client.post("/api/login", json={"pin": "111111111111"}, headers={"Host": "192.168.137.1:8765"})
        client.post("/api/login", json={"pin": "111111111112"}, headers={"Host": "192.168.137.1:8765"})
        rows = db.query("SELECT attempts, locked_until FROM login_attempts")
        assert rows and rows[0]["attempts"] >= 1
        # what the restart actually sees: still throttled, with the same tally
        from filehubnas.security import ratelimit

        assert ratelimit.status("", "")["attempts"] == rows[0]["attempts"]

    def test_logout_revokes_the_session_server_side(self, client):
        token = sign_in(client)
        auth = _auth(token)
        client.post("/api/logout", headers=auth)
        assert client.get("/api/fs?path=/", headers=auth).status_code in (401, 302)

    def test_the_session_cookie_is_httponly_and_strict(self, client):
        response = client.post(
            "/api/login", json={"pin": PIN_RW, "device": "pixel"},
            headers={"Host": "192.168.137.1:8765", "Origin": "http://192.168.137.1:8765"},
        )
        cookie = response.headers["Set-Cookie"]
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
        assert "PIN_RW" not in cookie and PIN_RW not in cookie

    def test_a_long_device_name_is_truncated_not_an_error(self, client):
        response = client.post(
            "/api/login", json={"pin": PIN_RW, "device": "x" * 500},
            headers={"Host": "192.168.137.1:8765"},
        )
        assert response.status_code == 200


class TestCrossSiteDefence:
    """CSRF is table stakes; the Host check is the DNS-rebinding defence and the one most likely to be
    forgotten because it looks like a routing detail."""

    def test_a_mutation_without_the_token_is_refused(self, client):
        sign_in(client)
        response = client.post(
            "/api/mkdir", json={"path": "/injected"},
            headers={"Host": "192.168.137.1:8765"},
        )
        assert response.status_code == 403

    def test_a_forged_token_is_refused(self, client):
        sign_in(client)
        response = client.post(
            "/api/mkdir", json={"path": "/injected"},
            headers={"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: "deadbeef" * 8},
        )
        assert response.status_code == 403

    def test_a_request_from_another_pages_origin_is_refused(self, client, share):
        token = sign_in(client)
        response = client.post(
            "/api/delete", json={"path": "/docs/a.txt"},
            headers={"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: token,
                     "Origin": "http://evil.example"},
        )
        assert response.status_code == 403
        # the assertion that matters: the file is still on disk
        assert (share / "docs" / "a.txt").exists()

    def test_a_mutation_without_a_session_is_401_not_403(self, client, share):
        # 401 says "sign in"; 403 would say the session is fine and the request is not.
        client.delete_cookie(csrf.SESSION_COOKIE)
        response = client.post("/api/delete", json={"path": "/docs/a.txt"},
                               headers={"Host": "192.168.137.1:8765"})
        assert response.status_code == 401
        assert (share / "docs" / "a.txt").exists()

    def test_a_rebinding_host_is_refused_even_with_a_valid_token(self, client):
        token = sign_in(client)
        for host in ("attacker.example", "127.0.0.2:8765", "evil"):
            response = client.get("/api/fs?path=/", headers={"Host": host, csrf.TOKEN_HEADER: token})
            assert response.status_code == 421, host

    def test_the_file_listing_is_not_public(self, anon_client, share):
        # The worst bug this server can have is publishing the share to everyone on the AP.
        for path in ("/", "/api/fs?path=/", "/api/stat?path=/", "/api/search?q=a", "/api/trash",
                     "/blob/docs/a.txt", "/api/clients"):
            response = anon_client.get(path, headers={"Host": "192.168.137.1:8765"})
            assert response.status_code in (401, 302), path
            assert "alpha" not in response.get_data(as_text=True)

    def test_a_host_without_a_port_is_accepted(self, client):
        token = sign_in(client)
        assert client.get(
            "/api/fs?path=/", headers={"Host": "192.168.137.1", csrf.TOKEN_HEADER: token}
        ).status_code == 200

    # -- the sign-in form itself -------------------------------------------------
    #
    # /api/login has no session, so there is no token to check. Before this, it checked nothing at all:
    # a page on the hotspot could POST guesses from the victim's own browser, and because the throttle
    # buckets by client IP, eight guesses put the *legitimate user* into a 15-minute cool-down on their
    # own share. The bypass is spending someone else's allowance, not reading their files.

    def test_a_sign_in_from_another_pages_origin_is_refused(self, anon_client):
        response = anon_client.post(
            "/api/login", json={"pin": PIN_RW, "device": "x"},
            headers={"Host": "192.168.137.1:8765", "Origin": "http://evil.example"},
        )
        assert response.status_code == 403
        assert all(csrf.SESSION_COOKIE not in header for header in response.headers.getlist("Set-Cookie"))
        body = response.get_json()
        assert body["ok"] is False
        assert "another page" in body["message"].lower()
        assert "Welcome" not in response.get_data(as_text=True)

    def test_a_refused_guess_does_not_cost_the_real_user_any_attempts(self, anon_client):
        """The point of gating before login(): a page that cannot get through must not spend the budget."""
        from filehubnas.security import ratelimit

        for _ in range(10):
            anon_client.post(
                "/api/login", json={"pin": "000000", "device": "x"},
                headers={"Host": "192.168.137.1:8765", "Origin": "http://evil.example"},
            )
        allowed, state = ratelimit.check(client_ip="127.0.0.1", identifier="pin:readwrite")
        assert allowed is True, state
        assert state["attempts"] == 0, f"refused guesses still spent the user's budget: {state}"
        # …and the real user can still sign in on the very same IP.
        token = sign_in(anon_client)
        assert token

    def test_sec_fetch_site_cross_site_is_refused_even_without_an_origin(self, anon_client):
        # Firefox may omit Origin on a form POST; Sec-Fetch-Site is the header that survives it.
        response = anon_client.post(
            "/api/login", json={"pin": PIN_RW, "device": "x"},
            headers={"Host": "192.168.137.1:8765", "Sec-Fetch-Site": "cross-site"},
        )
        assert response.status_code == 403

    def test_a_referer_from_another_site_is_refused(self, anon_client):
        # Origin is absent on some same-page navigations but a Referer from elsewhere still tells on it.
        response = anon_client.post(
            "/api/login", json={"pin": PIN_RW, "device": "x"},
            headers={"Host": "192.168.137.1:8765", "Referer": "http://evil.example/login"},
        )
        assert response.status_code == 403

    def test_a_non_browser_client_still_signs_in(self, anon_client):
        """curl, the smoke script and the desktop app send neither header; refusing them would break the gate."""
        response = anon_client.post(
            "/api/login", json={"pin": PIN_RO, "device": "script"},
            headers={"Host": "192.168.137.1:8765"},
        )
        assert response.status_code == 200, response.get_json()
        assert response.get_json()["role"] == "readonly"

    def test_same_origin_and_same_site_are_allowed(self, anon_client):
        host = "192.168.137.1:8765"
        assert anon_client.post(
            "/api/login", json={"pin": PIN_RO}, headers={"Host": host, "Origin": f"http://{host}"}
        ).status_code == 200
        anon_client.delete_cookie(csrf.SESSION_COOKIE)
        assert anon_client.post(
            "/api/login", json={"pin": PIN_RO},
            headers={"Host": host, "Sec-Fetch-Site": "same-origin"},
        ).status_code == 200

    def test_a_sign_in_with_a_wrong_origin_does_not_leak_whether_the_pin_was_right(self, anon_client):
        """403 must be the same answer for a good PIN and a bad one, or the gate becomes an oracle."""
        good = anon_client.post(
            "/api/login", json={"pin": PIN_RW},
            headers={"Host": "192.168.137.1:8765", "Origin": "http://evil.example"},
        )
        anon_client.delete_cookie(csrf.SESSION_COOKIE)
        bad = anon_client.post(
            "/api/login", json={"pin": "000000"},
            headers={"Host": "192.168.137.1:8765", "Origin": "http://evil.example"},
        )
        assert good.status_code == bad.status_code == 403
        assert good.get_json()["message"] == bad.get_json()["message"]

    def test_a_json_body_that_is_not_an_object_is_a_400_not_a_crash(self, anon_client):
        # get_json(silent=True) happily returns a list or a string; payload.get(...) on one is a 500.
        for payload in ([1, 2], "a string", 42, {"pin": ["1", "2"]}, {"pin": 123456}, {"device": 7}):
            response = anon_client.post(
                "/api/login", json=payload, headers={"Host": "192.168.137.1:8765"}
            )
            assert response.status_code == 400, (payload, response.status_code, response.get_data(as_text=True))

    def test_a_null_body_means_no_pin_rather_than_a_bad_request(self, anon_client):
        # `null` is indistinguishable from an absent body once get_json(silent=True) has run, and both
        # legitimately mean "nothing was typed" → 401 with the same message an empty field gets.
        response = anon_client.post("/api/login", json=None, headers={"Host": "192.168.137.1:8765"})
        assert response.status_code == 401
        assert response.get_json()["message"] == "Enter your PIN."



class TestPathJailOverHttp:
    @pytest.fixture(autouse=True)
    def _signed_in(self, client):
        self.token = sign_in(client)
        self.auth = {"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: self.token}

    def test_traversal_in_the_query_is_a_400_not_a_directory_listing(self, client):
        for probe in ("/../etc", "/../../Windows", "//etc/passwd"):
            response = client.get(f"/api/fs?path={probe}", headers=self.auth)
            assert response.status_code in (400, 403, 404), probe
            assert "passwd" not in response.get_data(as_text=True)

    def test_traversal_in_the_url_path_is_refused(self, client):
        response = client.get("/blob/../secret.txt", headers=self.auth, follow_redirects=False)
        assert response.status_code in (400, 403, 404, 308)

    def test_a_reserved_name_cannot_be_made_or_deleted(self, client):
        for name in ("/.filehub-upload", "/.filehub-trash"):
            assert client.post("/api/mkdir", json={"path": name}, headers=self.auth).status_code in (400, 403)

    def test_an_absolute_path_does_not_reach_the_filesystem(self, client, share):
        response = client.get("/blob/etc/passwd", headers=self.auth)
        assert response.status_code in (400, 401, 404)
        assert "root:" not in response.get_data(as_text=True)


class TestBlobStreaming:
    @pytest.fixture(autouse=True)
    def _signed_in(self, client):
        self.token = sign_in(client)
        self.auth = {"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: self.token}

    def test_a_full_download_matches_the_file(self, client, share):
        response = client.get("/blob/docs/a.txt", headers=self.auth)
        assert response.status_code == 200
        assert response.get_data() == b"alpha contents\n"
        assert response.headers["Accept-Ranges"] == "bytes"

    def test_a_range_returns_206_with_the_window(self, client):
        response = client.get("/blob/docs/a.txt", headers={**self.auth, "Range": "bytes=6-13"})
        assert response.status_code == 206
        assert response.get_data() == b"contents"
        assert response.headers["Content-Range"] == "bytes 6-13/15"
        assert response.headers["Content-Length"] == "8"

    def test_an_open_ended_range_streams_to_the_end(self, client):
        response = client.get("/blob/docs/a.txt", headers={**self.auth, "Range": "bytes=6-"})
        assert response.status_code == 206 and response.get_data() == b"contents\n"

    def test_a_suffix_range_counts_from_the_back(self, client, share):
        response = client.get("/blob/docs/a.txt", headers={**self.auth, "Range": "bytes=-7"})
        assert response.status_code == 206
        assert response.get_data() == (share / "docs" / "a.txt").read_bytes()[-7:]

    def test_an_unsatisfiable_range_is_416_not_a_whole_file(self, client):
        response = client.get("/blob/docs/a.txt", headers={**self.auth, "Range": "bytes=9999-"})
        assert response.status_code == 416
        assert b"alpha" not in response.get_data()
        assert response.headers["Content-Range"] == "bytes */15"

    def test_a_probe_range_never_becomes_an_error(self, client):
        # Safari sends bytes=0-1 to learn Accept-Ranges; answering 416 breaks playback.
        response = client.get("/blob/docs/a.txt", headers={**self.auth, "Range": "bytes=0-1"})
        assert response.status_code == 206

    def test_an_unknown_unit_serves_the_whole_file(self, client):
        response = client.get("/blob/docs/a.txt", headers={**self.auth, "Range": "items=0-3"})
        assert response.status_code == 200

    def test_if_none_match_returns_304(self, client):
        first = client.get("/blob/docs/a.txt", headers=self.auth)
        again = client.get(
            "/blob/docs/a.txt", headers={**self.auth, "If-None-Match": first.headers["ETag"]}
        )
        assert again.status_code == 304 and again.get_data() == b""

    def test_a_future_if_modified_since_returns_304(self, client):
        response = client.get(
            "/blob/docs/a.txt",
            headers={**self.auth, "If-Modified-Since": "Sat, 01 Jan 2044 00:00:00 GMT"},
        )
        assert response.status_code == 304

    def test_a_missing_file_is_404_with_no_path_in_the_body(self, client):
        response = client.get("/blob/docs/nope.txt", headers=self.auth)
        assert response.status_code == 404
        assert str(client.application) not in response.get_data(as_text=True)

    def test_download_requires_a_session(self, anon_client):
        response = anon_client.get("/blob/docs/a.txt", headers={"Host": "192.168.137.1:8765"})
        assert response.status_code == 401

    def test_video_mime_type_is_guessed_from_the_name(self, client, share):
        (share / "docs" / "clip.mp4").write_bytes(b"\x00" * 64)
        response = client.get("/blob/docs/clip.mp4", headers=self.auth)
        assert response.headers["Content-Type"].startswith("video/mp4")

    def test_a_name_that_is_illegal_on_windows_is_not_served(self, client, share):
        # A file created on Linux can carry a name Windows refuses; serving it would put the raw name
        # into a header, so the jail rejects the segment first.
        (share / 'docs"quote.txt').write_text("x", encoding="utf-8")
        assert client.get("/blob/docs%22quote.txt", headers=self.auth).status_code == 400

    def test_disposition_quotes_and_extends_the_name(self):
        from filehubnas.server.app import _disposition

        header = _disposition("one more.png")
        assert header.startswith("inline;") and 'filename="one more.png"' in header
        assert "filename*=UTF-8''" in header  # RFC 6266 for non-ASCII names
        assert "\n" not in header and "\r" not in header


class TestUploadEndpoints:
    @pytest.fixture(autouse=True)
    def _signed_in(self, client):
        self.token = sign_in(client)
        self.auth = {"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: self.token}

    def begin(self, client, size, name="big.bin", **extra):
        response = client.post(
            "/api/upload/begin",
            json={"filename": name, "size": size, **extra},
            headers=self.auth,
        )
        assert response.status_code == 200, response.get_json()
        return response.get_json()

    def test_the_round_trip_places_the_file(self, client, share):
        payload = b"chunk-a" * 1000
        digest = hashlib.sha256(payload).hexdigest()
        state = self.begin(client, len(payload), name="trip.bin", sha256=digest)
        chunk = state["chunk_size"]
        for index in range(0, len(payload), chunk):
            part = payload[index : index + chunk]
            response = client.put(
                f"/upload/{state['upload_id']}/part/{index // chunk}",
                data=io.BytesIO(part),
                headers={**self.auth, "Content-Type": "application/octet-stream"},
            )
            assert response.status_code in (200, 201), response.get_json()
        result = client.post(f"/upload/{state['upload_id']}/assemble", headers=self.auth)
        assert result.status_code == 200 and result.get_json()["verified"] is True
        assert (share / "trip.bin").read_bytes() == payload

    def test_resending_a_part_is_idempotent(self, client):
        state = self.begin(client, 10)
        body = b"0123456789"
        first = client.put(
            f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(body),
            headers={**self.auth, "Content-Type": "application/octet-stream"},
        )
        again = client.put(
            f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(body),
            headers={**self.auth, "Content-Type": "application/octet-stream"},
        )
        assert first.status_code == 201 and again.status_code == 200
        assert again.get_json()["status"] == "already"

    def test_a_begin_without_a_session_cannot_create_work(self, anon_client, share):
        response = anon_client.post("/api/upload/begin", json={"filename": "x", "size": 10},
                                    headers={"Host": "192.168.137.1:8765"})
        assert response.status_code == 401
        staging = share / ".filehub-upload"
        assert not staging.exists() or list(staging.iterdir()) == []

    def test_an_oversized_declared_upload_is_refused(self, client):
        response = client.post("/api/upload/begin", json={"filename": "x", "size": 10**18},
                               headers=self.auth)
        assert response.status_code == 413  # too many parts for the negotiated chunk size

    def test_a_partial_upload_is_visible_as_such(self, client):
        state = self.begin(client, 5 * 1024 * 1024 * 3)
        client.put(
            f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(b"z" * state["chunk_size"]),
            headers={**self.auth, "Content-Type": "application/octet-stream"},
        )
        status = client.get(f"/api/upload/{state['upload_id']}", headers=self.auth).get_json()
        assert status["missing"] and status["received"] > 0

    def test_aborting_removes_everything_it_wrote(self, client, share):
        state = self.begin(client, 5 * 1024 * 1024, name="gone.bin")
        client.put(
            f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(b"z" * state["chunk_size"]),
            headers={**self.auth, "Content-Type": "application/octet-stream"},
        )
        client.delete(f"/upload/{state['upload_id']}", headers=self.auth)
        staging = share / ".filehub-upload"
        assert not staging.exists() or not list(staging.iterdir())

    def test_assembling_an_incomplete_upload_does_not_place_a_file(self, client, share):
        state = self.begin(client, 5 * 1024 * 1024 * 3, name="half.bin")
        client.put(
            f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(b"z" * state["chunk_size"]),
            headers={**self.auth, "Content-Type": "application/octet-stream"},
        )
        response = client.post(f"/upload/{state['upload_id']}/assemble", headers=self.auth)
        assert response.status_code >= 400
        assert not (share / "half.bin").exists()

    def test_a_wrong_length_chunk_is_a_client_error(self, client):
        state = self.begin(client, 5 * 1024 * 1024 * 3)
        response = client.put(
            f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(b"too-short"),
            headers={**self.auth, "Content-Type": "application/octet-stream"},
        )
        assert response.status_code == 422  # the body does not match the negotiated geometry

    def test_a_conflicting_hash_for_a_sent_part_is_refused(self, client):
        state = self.begin(client, 5 * 1024 * 1024)
        body = b"z" * state["chunk_size"]
        client.put(f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(body),
                   headers={**self.auth, "Content-Type": "application/octet-stream"})
        response = client.put(
            f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(b"x" * len(body)),
            headers={**self.auth, "Content-Type": "application/octet-stream",
                     "X-Content-Sha256": hashlib.sha256(b"x" * len(body)).hexdigest()},
        )
        assert response.status_code == 409

    def test_the_upload_stays_invisible_until_assembled(self, client, share):
        state = self.begin(client, 5 * 1024 * 1024, name="invisible.bin")
        client.put(f"/upload/{state['upload_id']}/part/0", data=io.BytesIO(b"z" * state["chunk_size"]),
                   headers={**self.auth, "Content-Type": "application/octet-stream"})
        listing = client.get("/api/fs?path=/", headers=self.auth).get_json()
        names = {entry["name"] for entry in listing["entries"]}
        assert "invisible.bin" not in names and ".filehub-upload" not in names


class TestErrorHygiene:
    @pytest.fixture(autouse=True)
    def _signed_in(self, client):
        self.token = sign_in(client)
        self.auth = {"Host": "192.168.137.1:8765", csrf.TOKEN_HEADER: self.token}

    def test_an_internal_error_does_not_leak_a_path(self, client, monkeypatch):
        monkeypatch.setattr(
            "filehubnas.server.fs.Jail.listdir",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("cannot read C:\\Users\\maverick\\share")),
        )
        response = client.get("/api/fs?path=/", headers=self.auth)
        assert response.status_code == 500
        assert "maverick" not in response.get_data(as_text=True)

    def test_malformed_json_is_a_400_not_an_action_on_the_root(self, client, share):
        # The dangerous reading of "no path in the body" is "the caller meant /", which would make a
        # truncated request delete or overwrite the top of the share.
        for route, payload in (
            ("/api/mkdir", "{not json"),          # unparseable
            ("/api/mkdir", "[]"),                 # valid JSON, wrong shape
            ("/api/mkdir", '"docs"'),             # valid JSON, wrong shape
            ("/api/delete", "{}"),                # no path at all
            ("/api/rename", '{"path": "docs/a.txt", "name": "x"}'),   # relative path
            ("/api/delete", '{"path": "docs/a.txt"}'),
        ):
            response = client.post(
                route, data=payload,
                headers={**self.auth, "Content-Type": "application/json"},
            )
            assert response.status_code == 400, (route, response.status_code)
            assert "Traceback" not in response.get_data(as_text=True)
        assert (share / "docs" / "a.txt").exists()
        assert (share / "docs").exists()


class TestStaticAssets:
    """The templates are the last place an external URL can sneak in.

    The app is meant to work with the hotspot's internet connection switched off — that is the entire
    premise of "use your phone without Wi-Fi" — so a single CDN reference would make the file manager
    render as a broken shell on exactly the machine it is supposed to rescue. Asserted structurally,
    because a review comment does not survive the next dependency added by copy-paste.
    """

    @pytest.fixture
    def sources(self):
        """(filename, text) for every template and static asset.

        A list, deliberately: a generator *fixture* is pytest's setup/teardown protocol, so a bare
        ``yield`` here would hand the test only the first tuple and silently skip every file after it.
        """
        from filehubnas.server import app as app_module

        base = Path(app_module.__file__).parent
        found = []
        for folder in ("templates", "static"):
            for path in (base / folder).rglob("*"):
                if path.is_file():
                    found.append((path.name, path.read_text(encoding="utf-8")))
        assert len(found) >= 4, found
        return found

    def test_no_absolute_http_urls_anywhere_in_templates_or_static(self, sources):
        offenders = [
            name
            for name, text in sources
            if re.search(r"(?:src|href)\s*=\s*[\"'](?:https?:)?//", text, re.I)
            or re.search(r"url\(\s*[\"']?(?:https?:)?//", text, re.I)
            or "@import" in text.lower()
        ]
        assert not offenders, f"external asset reference in {offenders}"

    def test_no_framework_or_font_cdn_is_referenced(self, sources):
        markers = ("cdn.", "unpkg.com", "jsdelivr", "googleapis", "bootstrapcdn", "fontawesome")
        hits = [(name, marker) for name, text in sources for marker in markers if marker in text.lower()]
        assert not hits, hits

    def test_templates_inherit_from_one_base(self):
        from filehubnas.server import app as app_module

        templates = (Path(app_module.__file__).parent / "templates").glob("*.html")
        names = {path.name for path in templates}
        assert "base.html" in names
        assert names == {"base.html", "login.html", "index.html"}, names

    def test_the_browser_client_uploads_into_the_folder_being_viewed(self, sources):
        """app.js is shipped, untested by anything else, and it used to omit the destination.

        Every upload therefore landed at the share root: stand in ``photos/2026``, tap Upload, pick
        twelve files, and they appear one level up — the listing the user is looking at stays empty,
        which reads as "the upload failed" and invites a retry that duplicates everything. Asserted on
        the source because there is no browser in CI; the live gate covers the server half.
        """
        js = dict(sources)["app.js"]
        begin = re.search(r"/api/upload/begin.*?\n(?:.*\n)*?.*?\}\)", js)
        assert begin, "the begin call vanished from app.js"
        assert re.search(r"dest:\s*joinPath\(cwd,", begin.group(0)), (
            "app.js must send dest for the folder being viewed, not rely on the server default"
        )

    def test_a_renamed_upload_is_announced_to_the_user(self, sources):
        # The server never replaces a same-named file; silence about the rename would look like a
        # successful overwrite to whoever is watching the queue card.
        js = dict(sources)["app.js"]
        assert "saved as" in js, "app.js must surface the destination the server actually used"

    def test_app_js_at_least_parses(self, sources):
        """A syntax error in app.js makes the whole UI dead and no Python test can see it.

        Skips when node is absent rather than pretending the check ran. It is not a substitute for
        driving the client — nothing here does that yet — it is the cheap floor under "the file we ship
        is valid JavaScript".
        """
        from filehubnas.server import app as app_module

        node = shutil.which("node")
        if not node:
            pytest.skip("no node on this box; app.js was not parsed")
        path = Path(app_module.__file__).parent / "static" / "app.js"
        result = subprocess.run([node, "--check", str(path)], capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stderr[:800]

    def test_the_header_cannot_lose_a_button_to_a_narrow_viewport(self, sources):
        """Upload / Sign out must stay tappable on a 320-400px phone, at any browser zoom.

        They used to sit on one unwrapped flex line with the app title and the role badge, and at
        390 CSS px Sign out overflowed past the right edge — i.e. on the only class of device this
        app exists for, the way to end a session (and with it the read-write grant) was off-screen.
        Found by rendering the header at its real width; asserted on the rule, because the bug is a
        missing declaration and nothing else.
        """
        css = dict(sources)["app.css"]
        bar = re.search(r"\.bar\s*\{([^}]*)\}", css)
        assert bar and "flex-wrap: wrap" in bar.group(1), "the header must be allowed to wrap"
        buttons = re.search(r"\.bar button\s*\{([^}]*)\}", css)
        assert buttons and "min-width: 0" in buttons.group(1), "flex items cannot shrink below content"
        # The role badge is what gives way; the buttons are the part that has to remain reachable.
        hidden = re.search(r"@media \(max-width: [\d.]+rem\)\s*\{[^}]*\.role\s*\{\s*display: none", css)
        assert hidden, "the badge, not the buttons, should yield the space"

    def test_csp_has_no_unsafe_inline_and_needs_none(self):
        # Asserted against the header itself: a template can be clean while the policy still permits
        # an inline script, which is what a reflected-name bug would need to become execution.
        csp = security.CSP
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
        assert "frame-ancestors 'none'" in csp
        assert "script-src 'self'" in csp
        assert not re.search(r"src[^;]*\*", csp), "a wildcard source makes the origin checks moot"
