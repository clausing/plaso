"""JSON-L parser plugin for Kunai log files."""

import json

from dfdatetime import time_elements as dfdatetime_time_elements

from plaso.containers import events
from plaso.parsers import jsonl_parser
from plaso.parsers.jsonl_plugins import interface


class KunaiEventData(events.EventData):
    """Kunai event data.

    This is the generic event data, used for Kunai events that have no dedicated
    event data class, and the base of the event specific event data classes.

    Attributes:
      ancestors (str): '|' separated paths of the ancestors of the process.
      batch_identifier (int): identifier of the batch the event was part of.
      command_line (str): command line of the process.
      container_name (str): name of the container the event happened in.
      container_type (str): type of the container the event happened in.
      data (str): JSON serialized event specific data, only set for events without
          a dedicated event data class.
      event_identifier (int): Kunai identifier of the type of event.
      event_name (str): Kunai name of the type of event.
      event_uuid (str): unique identifier of the event.
      executable (str): path of the executable of the process.
      filter_rules (list[str]): names of the Kunai rules that matched the event.
      filter_tags (list[str]): tags of the Kunai rules that matched the event.
      group_identifier (int): identifier (GID) of the group of the process.
      group_name (str): name of the group of the process.
      host_identifier (str): unique identifier of the host.
      hostname (str): name of the host.
      mount_namespace (int): identifier of the mount namespace of the process.
      parent_group_identifier (int): identifier (GID) of the group of the parent
          process.
      parent_group_name (str): name of the group of the parent process.
      parent_process_guuid (str): global unique identifier of the parent process.
      parent_process_identifier (int): identifier (PID) of the parent process.
      parent_process_name (str): name of the parent process.
      parent_thread_group_identifier (int): identifier (TGID) of the parent process.
      parent_user_identifier (int): identifier (UID) of the user of the parent
          process.
      parent_username (str): name of the user of the parent process.
      process_guuid (str): global unique identifier of the process.
      process_identifier (int): identifier (PID) of the process.
      process_name (str): name of the process.
      recorded_time (dfdatetime.DateTimeValues): date and time the event was
          recorded.
      thread_group_identifier (int): identifier (TGID) of the process.
      user_identifier (int): identifier (UID) of the user of the process.
      username (str): name of the user of the process.
    """

    DATA_TYPE = "kunai:event"

    def __init__(self):
        """Initializes event data."""
        super().__init__(data_type=self.DATA_TYPE)
        self.ancestors = None
        self.batch_identifier = None
        self.command_line = None
        self.container_name = None
        self.container_type = None
        self.data = None
        self.event_identifier = None
        self.event_name = None
        self.event_uuid = None
        self.executable = None
        self.filter_rules = None
        self.filter_tags = None
        self.group_identifier = None
        self.group_name = None
        self.host_identifier = None
        self.hostname = None
        self.mount_namespace = None
        self.parent_group_identifier = None
        self.parent_group_name = None
        self.parent_process_guuid = None
        self.parent_process_identifier = None
        self.parent_process_name = None
        self.parent_thread_group_identifier = None
        self.parent_user_identifier = None
        self.parent_username = None
        self.process_guuid = None
        self.process_identifier = None
        self.process_name = None
        self.recorded_time = None
        self.thread_group_identifier = None
        self.user_identifier = None
        self.username = None


class KunaiExecveEventData(KunaiEventData):
    """Kunai execve (program execution) event data.

    Attributes:
      executable_hash_error (str): error that prevented hashing the executable.
      executable_md5_hash (str): MD5 hash of the executable.
      executable_sha1_hash (str): SHA-1 hash of the executable.
      executable_sha256_hash (str): SHA-256 hash of the executable.
      executable_sha512_hash (str): SHA-512 hash of the executable.
      executable_size (int): size of the executable, in bytes.
      parent_command_line (str): command line of the parent process.
      parent_executable (str): path of the executable of the parent process.
    """

    DATA_TYPE = "kunai:execve"

    def __init__(self):
        """Initializes event data."""
        super().__init__()
        self.executable_hash_error = None
        self.executable_md5_hash = None
        self.executable_sha1_hash = None
        self.executable_sha256_hash = None
        self.executable_sha512_hash = None
        self.executable_size = None
        self.parent_command_line = None
        self.parent_executable = None


class KunaiExecveScriptEventData(KunaiExecveEventData):
    """Kunai execve_script (script execution) event data.

    Here the executable is the script and the interpreter is the program that
    runs it.

    Attributes:
      interpreter_hash_error (str): error that prevented hashing the interpreter.
      interpreter_md5_hash (str): MD5 hash of the interpreter.
      interpreter_path (str): path of the interpreter.
      interpreter_sha1_hash (str): SHA-1 hash of the interpreter.
      interpreter_sha256_hash (str): SHA-256 hash of the interpreter.
      interpreter_sha512_hash (str): SHA-512 hash of the interpreter.
      interpreter_size (int): size of the interpreter, in bytes.
    """

    DATA_TYPE = "kunai:execve_script"

    def __init__(self):
        """Initializes event data."""
        super().__init__()
        self.interpreter_hash_error = None
        self.interpreter_md5_hash = None
        self.interpreter_path = None
        self.interpreter_sha1_hash = None
        self.interpreter_sha256_hash = None
        self.interpreter_sha512_hash = None
        self.interpreter_size = None


class KunaiConnectEventData(KunaiEventData):
    """Kunai connect (network connection) event data.

    Attributes:
      community_id (str): Community ID flow hash of the connection.
      connected (bool): True if the connection was established.
      destination_hostname (str): hostname of the destination.
      destination_ip_address (str): IP address of the destination.
      destination_is_public (bool): True if the destination IP address is public.
      destination_port (int): port of the destination.
      protocol (str): transport protocol of the socket.
      socket_domain (str): domain (address family) of the socket.
      socket_type (str): type of the socket.
      source_ip_address (str): IP address of the source.
      source_port (int): port of the source.
    """

    DATA_TYPE = "kunai:connect"

    def __init__(self):
        """Initializes event data."""
        super().__init__()
        self.community_id = None
        self.connected = None
        self.destination_hostname = None
        self.destination_ip_address = None
        self.destination_is_public = None
        self.destination_port = None
        self.protocol = None
        self.socket_domain = None
        self.socket_type = None
        self.source_ip_address = None
        self.source_port = None


class KunaiDNSQueryEventData(KunaiEventData):
    """Kunai dns_query event data.

    Attributes:
      community_id (str): Community ID flow hash of the query.
      dns_server_ip_address (str): IP address of the DNS server.
      dns_server_is_public (bool): True if the DNS server IP address is public.
      dns_server_port (int): port of the DNS server.
      protocol (str): transport protocol of the socket.
      query (str): name that was queried.
      response (str): response to the query.
      socket_domain (str): domain (address family) of the socket.
      socket_type (str): type of the socket.
      source_ip_address (str): IP address of the source.
      source_port (int): port of the source.
    """

    DATA_TYPE = "kunai:dns_query"

    def __init__(self):
        """Initializes event data."""
        super().__init__()
        self.community_id = None
        self.dns_server_ip_address = None
        self.dns_server_is_public = None
        self.dns_server_port = None
        self.protocol = None
        self.query = None
        self.response = None
        self.socket_domain = None
        self.socket_type = None
        self.source_ip_address = None
        self.source_port = None


class KunaiJSONLPlugin(interface.JSONLPlugin):
    """JSON-L parser plugin for Kunai log files.

    Kunai (https://github.com/kunai-project/kunai) is a Linux eBPF based
    security monitoring tool that writes one JSON event per line.
    """

    NAME = "kunai"
    DATA_FORMAT = "Kunai log file"

    # Maps the name of an attribute of the event data to the path of the value
    # in the JSON dictionary of the log record.
    _COMMON_ATTRIBUTES = {
        "ancestors": ("data", "ancestors"),
        "batch_identifier": ("info", "event", "batch"),
        "command_line": ("data", "command_line"),
        "container_name": ("info", "host", "container", "name"),
        "container_type": ("info", "host", "container", "type"),
        "event_identifier": ("info", "event", "id"),
        "event_name": ("info", "event", "name"),
        "event_uuid": ("info", "event", "uuid"),
        "executable": ("data", "exe", "path"),
        "filter_rules": ("filter", "rules"),
        "filter_tags": ("filter", "tags"),
        "group_identifier": ("info", "task", "gid"),
        "group_name": ("info", "task", "group"),
        "host_identifier": ("info", "host", "uuid"),
        "hostname": ("info", "host", "name"),
        "mount_namespace": ("info", "task", "namespaces", "mnt"),
        "parent_group_identifier": ("info", "parent_task", "gid"),
        "parent_group_name": ("info", "parent_task", "group"),
        "parent_process_guuid": ("info", "parent_task", "guuid"),
        "parent_process_identifier": ("info", "parent_task", "pid"),
        "parent_process_name": ("info", "parent_task", "name"),
        "parent_thread_group_identifier": ("info", "parent_task", "tgid"),
        "parent_user_identifier": ("info", "parent_task", "uid"),
        "parent_username": ("info", "parent_task", "user"),
        "process_guuid": ("info", "task", "guuid"),
        "process_identifier": ("info", "task", "pid"),
        "process_name": ("info", "task", "name"),
        "thread_group_identifier": ("info", "task", "tgid"),
        "user_identifier": ("info", "task", "uid"),
        "username": ("info", "task", "user"),
    }

    _EXECVE_ATTRIBUTES = {
        "executable_size": ("data", "exe", "size"),
        "executable_hash_error": ("data", "exe", "error"),
        "executable_md5_hash": ("data", "exe", "md5"),
        "parent_command_line": ("data", "parent_command_line"),
        "parent_executable": ("data", "parent_exe"),
        "executable_sha1_hash": ("data", "exe", "sha1"),
        "executable_sha256_hash": ("data", "exe", "sha256"),
        "executable_sha512_hash": ("data", "exe", "sha512"),
    }

    _EXECVE_SCRIPT_ATTRIBUTES = {
        **_EXECVE_ATTRIBUTES,
        "interpreter_size": ("data", "interpreter", "size"),
        "interpreter_hash_error": ("data", "interpreter", "error"),
        "interpreter_md5_hash": ("data", "interpreter", "md5"),
        "interpreter_path": ("data", "interpreter", "path"),
        "interpreter_sha1_hash": ("data", "interpreter", "sha1"),
        "interpreter_sha256_hash": ("data", "interpreter", "sha256"),
        "interpreter_sha512_hash": ("data", "interpreter", "sha512"),
    }

    _CONNECT_ATTRIBUTES = {
        "community_id": ("data", "community_id"),
        "connected": ("data", "connected"),
        "destination_hostname": ("data", "dst", "hostname"),
        "destination_ip_address": ("data", "dst", "ip"),
        "destination_is_public": ("data", "dst", "public"),
        "destination_port": ("data", "dst", "port"),
        "protocol": ("data", "socket", "proto"),
        "socket_domain": ("data", "socket", "domain"),
        "socket_type": ("data", "socket", "type"),
        "source_ip_address": ("data", "src", "ip"),
        "source_port": ("data", "src", "port"),
    }

    _DNS_QUERY_ATTRIBUTES = {
        "community_id": ("data", "community_id"),
        "dns_server_ip_address": ("data", "dns_server", "ip"),
        "dns_server_is_public": ("data", "dns_server", "public"),
        "dns_server_port": ("data", "dns_server", "port"),
        "protocol": ("data", "socket", "proto"),
        "query": ("data", "query"),
        "response": ("data", "response"),
        "socket_domain": ("data", "socket", "domain"),
        "socket_type": ("data", "socket", "type"),
        "source_ip_address": ("data", "src", "ip"),
        "source_port": ("data", "src", "port"),
    }

    # Maps the name of a Kunai event to the event data class and the attributes
    # that are specific to that event.
    _EVENT_DEFINITIONS = {
        "connect": (KunaiConnectEventData, _CONNECT_ATTRIBUTES),
        "dns_query": (KunaiDNSQueryEventData, _DNS_QUERY_ATTRIBUTES),
        "execve": (KunaiExecveEventData, _EXECVE_ATTRIBUTES),
        "execve_script": (KunaiExecveScriptEventData, _EXECVE_SCRIPT_ATTRIBUTES),
    }

    def _GetValueByPath(self, json_dict, path):
        """Retrieves a value from nested JSON dictionaries.

        Args:
          json_dict (dict): JSON dictionary.
          path (tuple[str]): names of the nested values to retrieve.

        Returns:
          object: value or None if not set or empty.
        """
        value = json_dict
        for name in path:
            if not isinstance(value, dict):
                return None
            value = value.get(name)

        if value == "":
            return None
        return value

    def _ParseRecord(self, parser_mediator, json_dict):
        """Parses a Kunai log record.

        Args:
          parser_mediator (ParserMediator): mediates interactions between parsers and
              other components, such as storage and dfVFS.
          json_dict (dict): JSON dictionary of the log record.
        """
        event_name = self._GetValueByPath(json_dict, ("info", "event", "name"))

        event_data_class, attributes = self._EVENT_DEFINITIONS.get(
            event_name, (KunaiEventData, {})
        )

        event_data = event_data_class()

        # Events without a dedicated event data class keep their specific data, so
        # that they are not silently dropped.
        if event_data_class is KunaiEventData:
            event_data.data = json.dumps(
                json_dict.get("data"), sort_keys=True, separators=(",", ":")
            )

        for attribute_name, path in {**self._COMMON_ATTRIBUTES, **attributes}.items():
            setattr(event_data, attribute_name, self._GetValueByPath(json_dict, path))

        corrupted = False

        time_string = self._GetValueByPath(json_dict, ("info", "utc_time"))
        if time_string:
            try:
                date_time = dfdatetime_time_elements.TimeElementsInNanoseconds()
                date_time.CopyFromStringISO8601(time_string)
                event_data.recorded_time = date_time
            except ValueError as exception:
                parser_mediator.ProduceWarning(
                    f"Unable to parse ISO8601 string: {time_string:s} with error: "
                    f"{exception!s}"
                )
                corrupted = True

        parser_mediator.ProduceEventData(event_data, corrupted=corrupted)

    def CheckRequiredFormat(self, json_dict):
        """Check if the log record has the minimal structure required by the plugin.

        Args:
          json_dict (dict): JSON dictionary of the log record.

        Returns:
          bool: True if this is the correct parser, False otherwise.
        """
        if self._GetValueByPath(json_dict, ("info", "event", "source")) != "kunai":
            return False

        if not isinstance(json_dict.get("data"), dict):
            return False

        return bool(self._GetValueByPath(json_dict, ("info", "utc_time")))


jsonl_parser.JSONLParser.RegisterPlugin(KunaiJSONLPlugin)
