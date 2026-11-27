"""Tests for certbot_dns_nameocean.dns_nameocean."""

import os
import unittest
from unittest import mock

import pytest
import requests_mock
from certbot import errors
from certbot.plugins import dns_test_common
from certbot.plugins.dns_test_common import DOMAIN
from certbot.tests import util as test_util

from certbot_dns_nameocean.dns_nameocean import API_URL, Authenticator, _NameOceanClient

KEY = "no_live_test"


class AuthenticatorTest(test_util.TempDirTestCase, dns_test_common.BaseAuthenticatorTest):
    def setUp(self):
        super().setUp()
        path = os.path.join(self.tempdir, "file.ini")
        dns_test_common.write({"nameocean_api_key": KEY}, path)
        self.config = mock.MagicMock(nameocean_credentials=path, nameocean_propagation_seconds=0)
        self.auth = Authenticator(self.config, "nameocean")
        self.mock_client = mock.MagicMock()
        setattr(self.auth, "_get_client", mock.MagicMock(return_value=self.mock_client))

    @test_util.patch_display_util()
    def test_perform(self, unused_mock_get_utility):
        self.auth.perform([self.achall])
        assert self.mock_client.mock_calls == [
            mock.call.add_txt(DOMAIN, "_acme-challenge." + DOMAIN, mock.ANY)
        ]

    def test_cleanup(self):
        self.auth._attempt_cleanup = True
        self.auth.cleanup([self.achall])
        assert self.mock_client.mock_calls == [
            mock.call.del_txt(DOMAIN, "_acme-challenge." + DOMAIN, mock.ANY)
        ]


class CredentialsTest(test_util.TempDirTestCase):
    def test_key_from_file(self):
        path = os.path.join(self.tempdir, "file.ini")
        dns_test_common.write({"nameocean_api_key": KEY}, path)
        auth = Authenticator(mock.MagicMock(nameocean_credentials=path), "nameocean")
        auth._setup_credentials()
        assert auth._get_client().session.headers["Authorization"] == "Bearer " + KEY

    def test_key_from_env(self):
        auth = Authenticator(mock.MagicMock(nameocean_credentials=None), "nameocean")
        with mock.patch.dict(os.environ, {"NAMEOCEAN_API_KEY": "from-env"}):
            auth._setup_credentials()
            assert auth._get_client().session.headers["Authorization"] == "Bearer from-env"


ZONES = {"zones": [{"name": "example.com", "serial": 1}, {"name": "sub.example.com", "serial": 1}]}


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.client = _NameOceanClient(KEY)

    def test_add_and_delete_own_record(self):
        with requests_mock.Mocker() as m:
            m.get(API_URL + "/dns", json=ZONES)
            post = m.post(API_URL + "/dns/example.com/records", json={"id": 42}, status_code=201)
            delete = m.delete(API_URL + "/dns/example.com/records/TXT/42", status_code=204)
            self.client.add_txt("www.example.com", "_acme-challenge.www.example.com", "value1")
            assert post.last_request.json() == {
                "type": "TXT",
                "hostname": "_acme-challenge.www",
                "text": "value1",
                "ttl": "5m",
            }
            assert post.last_request.headers["Authorization"] == "Bearer " + KEY
            self.client.del_txt("www.example.com", "_acme-challenge.www.example.com", "value1")
            assert delete.called_once

    def test_longest_zone_wins(self):
        with requests_mock.Mocker() as m:
            m.get(API_URL + "/dns", json=ZONES)
            post = m.post(API_URL + "/dns/sub.example.com/records", json={"id": 7}, status_code=201)
            self.client.add_txt("sub.example.com", "_acme-challenge.sub.example.com", "v")
            assert post.last_request.json()["hostname"] == "_acme-challenge"

    def test_delete_finds_record_by_value(self):
        # another certbot run added it: look it up, delete only the matching value
        with requests_mock.Mocker() as m:
            m.get(API_URL + "/dns", json=ZONES)
            m.get(
                API_URL + "/dns/example.com/records",
                json={
                    "records": [
                        {"id": 1, "type": "TXT", "hostname": "_acme-challenge", "text": "keep"},
                        {"id": 2, "type": "TXT", "hostname": "_acme-challenge", "text": "mine"},
                        {"id": 3, "type": "A", "hostname": "_acme-challenge", "ip": "192.0.2.1"},
                    ]
                },
            )
            d2 = m.delete(API_URL + "/dns/example.com/records/TXT/2", status_code=204)
            self.client.del_txt("example.com", "_acme-challenge.example.com", "mine")
            assert d2.called_once
            assert [r.method for r in m.request_history].count("DELETE") == 1

    def test_no_zone(self):
        with requests_mock.Mocker() as m:
            m.get(API_URL + "/dns", json=ZONES)
            with pytest.raises(errors.PluginError, match="No NameOcean DNS zone for other.org"):
                self.client.add_txt("other.org", "_acme-challenge.other.org", "v")

    def test_api_error_message(self):
        with requests_mock.Mocker() as m:
            m.get(API_URL + "/dns", status_code=401, json={"error": "Invalid API key.", "code": "unauthorized"})
            with pytest.raises(errors.PluginError, match="HTTP 401: Invalid API key."):
                self.client.add_txt("example.com", "_acme-challenge.example.com", "v")

    def test_cleanup_never_raises(self):
        with requests_mock.Mocker() as m:
            m.get(API_URL + "/dns", json=ZONES)
            m.post(API_URL + "/dns/example.com/records", json={"id": 9}, status_code=201)
            m.delete(API_URL + "/dns/example.com/records/TXT/9", status_code=500, text="boom")
            self.client.add_txt("example.com", "_acme-challenge.example.com", "v")
            self.client.del_txt("example.com", "_acme-challenge.example.com", "v")  # logs, no raise

    def test_already_deleted(self):
        with requests_mock.Mocker() as m:
            m.get(API_URL + "/dns", json=ZONES)
            m.post(API_URL + "/dns/example.com/records", json={"id": 9}, status_code=201)
            m.delete(API_URL + "/dns/example.com/records/TXT/9", status_code=404, json={"error": "No TXT record"})
            self.client.add_txt("example.com", "_acme-challenge.example.com", "v")
            self.client.del_txt("example.com", "_acme-challenge.example.com", "v")
