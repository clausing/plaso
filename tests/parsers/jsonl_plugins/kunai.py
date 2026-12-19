#!/usr/bin/env python3
"""Tests for the JSON-L parser plugin for Kunai log files."""

import unittest

from plaso.parsers.jsonl_plugins import kunai

from tests.parsers.jsonl_plugins import test_lib


class KunaiJSONLPluginTest(test_lib.JSONLPluginTestCase):
    """Tests for the JSON-L parser plugin for Kunai log files."""

    # pylint: disable=protected-access

    def testCheckRequiredFormat(self):
        """Tests the CheckRequiredFormat function."""
        plugin = kunai.KunaiJSONLPlugin()

        json_dict = {
            "data": {},
            "info": {
                "event": {"source": "kunai", "name": "execve"},
                "utc_time": "2026-09-29T19:05:01.654481038Z",
            },
        }
        self.assertTrue(plugin.CheckRequiredFormat(json_dict))

        json_dict["info"]["event"]["source"] = "other"
        self.assertFalse(plugin.CheckRequiredFormat(json_dict))

        json_dict["info"]["event"]["source"] = "kunai"
        json_dict["data"] = None
        self.assertFalse(plugin.CheckRequiredFormat(json_dict))

        json_dict["data"] = {}
        del json_dict["info"]["utc_time"]
        self.assertFalse(plugin.CheckRequiredFormat(json_dict))

        self.assertFalse(plugin.CheckRequiredFormat({"log": "text"}))

    def testProcess(self):
        """Tests the Process function."""
        plugin = kunai.KunaiJSONLPlugin()
        storage_writer = self._ParseJSONLFileWithPlugin(
            ["jsonl", "kunai.jsonl"], plugin
        )

        number_of_event_data = storage_writer.GetNumberOfAttributeContainers(
            "event_data"
        )
        self.assertEqual(number_of_event_data, 7)

        number_of_warnings = storage_writer.GetNumberOfAttributeContainers(
            "extraction_warning"
        )
        self.assertEqual(number_of_warnings, 0)

        number_of_warnings = storage_writer.GetNumberOfAttributeContainers(
            "recovery_warning"
        )
        self.assertEqual(number_of_warnings, 0)

        # DNS query with a response.
        expected_event_values = {
            "ancestors": "/usr/lib/systemd/systemd",
            "batch_identifier": 320615234,
            "command_line": "/usr/lib/systemd/systemd-resolved",
            "community_id": "1:WgFpBUFbWjknUZv0bRzJom0xjFo=",
            "container_name": "host0",
            "container_type": None,
            "data_type": "kunai:dns_query",
            "dns_server_ip_address": "192.0.2.8",
            "dns_server_is_public": False,
            "dns_server_port": 53,
            "event_identifier": 61,
            "event_name": "dns_query",
            "event_uuid": "f2f7a39e-34b0-e005-91e5-d51dd142a79b",
            "executable": "/usr/lib/systemd/systemd-resolved",
            "filter_rules": ["log.interesting_events"],
            "filter_tags": ["os:linux"],
            "group_identifier": 103,
            "group_name": "systemd-resolve",
            "host_identifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "hostname": "host0",
            "mount_namespace": 4026532836,
            "parent_group_identifier": 0,
            "parent_group_name": "root",
            "parent_process_guuid": "53932204-0000-0000-ad5d-e82001000000",
            "parent_process_identifier": 1,
            "parent_process_name": "systemd",
            "parent_thread_group_identifier": 1,
            "parent_user_identifier": 0,
            "parent_username": "root",
            "process_guuid": "937ba5a3-8dfa-0200-ad5d-e820015b0000",
            "process_identifier": 23297,
            "process_name": "systemd-resolve",
            "protocol": "UDP",
            "query": "resolver.example.com",
            "recorded_time": "2026-09-29T19:02:00.549983191+00:00",
            "response": "192.0.2.1",
            "socket_domain": "AF_INET",
            "socket_type": "SOCK_DGRAM",
            "source_ip_address": "192.0.2.103",
            "source_port": 51667,
            "thread_group_identifier": 23297,
            "user_identifier": 101,
            "username": "systemd-resolve",
        }
        event_data = storage_writer.GetAttributeContainerByIndex("event_data", 0)
        self.CheckEventData(event_data, expected_event_values)

        # Network connection.
        expected_event_values = {
            "command_line": "/usr/lib/systemd/systemd-resolved",
            "community_id": "1:j5ghRwHpaftvS6WiJ+Xj99DQQ4M=",
            "connected": True,
            "data_type": "kunai:connect",
            "destination_hostname": "dns.example.com",
            "destination_ip_address": "192.0.2.8",
            "destination_is_public": False,
            "destination_port": 53,
            "event_identifier": 60,
            "event_name": "connect",
            "event_uuid": "caae9822-404f-f276-6800-a92d1e81c0a3",
            "protocol": "UDP",
            "recorded_time": "2026-09-29T19:02:00.553625634+00:00",
            "socket_domain": "AF_INET",
            "socket_type": "SOCK_DGRAM",
            "source_ip_address": "192.0.2.103",
            "source_port": 41263,
            "user_identifier": 101,
            "username": "?",
        }
        event_data = storage_writer.GetAttributeContainerByIndex("event_data", 1)
        self.CheckEventData(event_data, expected_event_values)

        # Program execution, in an event without container information.
        expected_event_values = {
            "ancestors": "/usr/lib/systemd/systemd|/usr/sbin/cron|/usr/sbin/cron",
            "command_line": (
                '/bin/sh -c "command -v debian-sa1 > /dev/null && debian-sa1 1 1"'
            ),
            "container_name": None,
            "container_type": None,
            "data_type": "kunai:execve",
            "event_identifier": 1,
            "event_name": "execve",
            "executable": "/usr/bin/dash",
            "executable_hash_error": None,
            "executable_md5_hash": "06c607d76755c1bc7e994981951ee015",
            "executable_sha1_hash": "9697fc549039a25a859a827d00e5c97e9729e983",
            "executable_sha256_hash": (
                "86d31f6fb799e91fa21bad341484564510ca287703a16e9e46c53338776f4f42"
            ),
            "executable_sha512_hash": (
                "86929ecebde3105f9b8669ac2574c3dd869f286b17da0a08005d09e0987108f6e9bb1"
                "def39ec3175825bd211d38ff826dec88c5e6ab2244575e7048e44446960"
            ),
            "executable_size": 129784,
            "filter_rules": ["log.exec"],
            "parent_command_line": "/usr/sbin/cron -f -P",
            "parent_executable": "/usr/sbin/cron",
            "parent_process_identifier": 998506,
            "process_identifier": 998507,
            "process_name": "sh",
            "recorded_time": "2026-09-29T19:05:01.654481038+00:00",
            "username": "root",
        }
        event_data = storage_writer.GetAttributeContainerByIndex("event_data", 2)
        self.CheckEventData(event_data, expected_event_values)

        # Script execution.
        expected_event_values = {
            "command_line": "/bin/sh /usr/lib/sysstat/debian-sa1 1 1",
            "data_type": "kunai:execve_script",
            "event_identifier": 2,
            "event_name": "execve_script",
            "executable": "/usr/lib/sysstat/debian-sa1",
            "executable_sha256_hash": (
                "dbcc108e4c4b56ce676a2e512ffd0dc06fd211dfb606d9fd25764f71ea62f9b0"
            ),
            "executable_size": 446,
            "interpreter_hash_error": None,
            "interpreter_md5_hash": "06c607d76755c1bc7e994981951ee015",
            "interpreter_path": "/usr/bin/dash",
            "interpreter_sha256_hash": (
                "86d31f6fb799e91fa21bad341484564510ca287703a16e9e46c53338776f4f42"
            ),
            "interpreter_size": 129784,
            "parent_command_line": (
                '/bin/sh -c "command -v debian-sa1 > /dev/null && debian-sa1 1 1"'
            ),
            "parent_executable": "/usr/bin/dash",
            "process_name": "debian-sa1",
            "recorded_time": "2026-09-29T19:05:01.654625294+00:00",
        }
        event_data = storage_writer.GetAttributeContainerByIndex("event_data", 3)
        self.CheckEventData(event_data, expected_event_values)

        # Program execution where hashing the executable failed: the empty hashes
        # are not set, the size of 0 is kept.
        expected_event_values = {
            "data_type": "kunai:execve",
            "executable": "/usr/bin/python3.12",
            "executable_hash_error": "unknown namespace kind=mnt inum=4026532602",
            "executable_md5_hash": None,
            "executable_sha1_hash": None,
            "executable_sha256_hash": None,
            "executable_sha512_hash": None,
            "executable_size": 0,
            "recorded_time": "2026-09-30T09:48:02.592067321+00:00",
        }
        event_data = storage_writer.GetAttributeContainerByIndex("event_data", 4)
        self.CheckEventData(event_data, expected_event_values)

        # DNS query with an empty response.
        expected_event_values = {
            "data_type": "kunai:dns_query",
            "query": "resolver.example.com",
            "recorded_time": "2026-09-29T19:02:00.553576798+00:00",
            "response": None,
        }
        event_data = storage_writer.GetAttributeContainerByIndex("event_data", 5)
        self.CheckEventData(event_data, expected_event_values)

        # Event without a dedicated event data class.
        expected_event_values = {
            "command_line": "/usr/lib/systemd/systemd-resolved",
            "data": (
                '{"command_line":"/usr/lib/systemd/systemd-resolved",'
                '"path":"/tmp/example"}'
            ),
            "data_type": "kunai:event",
            "event_identifier": 999,
            "event_name": "file_create",
            "process_name": "systemd-resolve",
            "recorded_time": "2026-09-29T19:02:00.553625634+00:00",
        }
        event_data = storage_writer.GetAttributeContainerByIndex("event_data", 6)
        self.CheckEventData(event_data, expected_event_values)


if __name__ == "__main__":
    unittest.main()
