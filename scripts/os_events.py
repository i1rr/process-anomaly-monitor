"""Optional local process events. The caller commits a cursor with its findings."""

from collections import Counter
from contextlib import closing
import ctypes as ct
import os
import re
import stat
import struct
import sys


MAX_RECORDS = 4096
MAX_EVENTS = 512
MAX_BYTES = 1024 * 1024
MAX_LINE = 64 * 1024
MAX_PATH = 4096


def _uint(value, bits=64):
    return type(value) is int and 0 <= value < 1 << bits


def _gap_events(counts):
    return [{"event": "event_source_gap", "severity": "high", "reason": reason, "count": count}
            for reason, count in counts.items()]


def _event(start, pid, ppid, image, timestamp, record, *, uid=None, account=None, parent=None):
    if (not _uint(pid, 32) or not pid or (ppid is not None and not _uint(ppid, 32))
            or (uid is not None and not _uint(uid, 32))
            or not _uint(timestamp) or not _uint(record)
            or not isinstance(image, str) or not 0 < len(image) <= MAX_PATH or "\0" in image
            or (parent is not None and (not isinstance(parent, str) or len(parent) > MAX_PATH
                                        or "\0" in parent))):
        raise ValueError("invalid process event")
    event = {"event": "process_start" if start else "process_exit", "pid": pid, "ppid": ppid,
             "image": image, "euid": uid, "account": account, "event_ms": timestamp,
             "record_id": record}
    if parent:
        event["parent"] = parent
    return event


# Raw Linux Audit, not text produced by ausearch -i. execve, execveat, exit_group.
_SYSCALLS = {b"c000003e": (59, 322, 231),    # x86-64
             b"40000003": (11, 358, 252),    # i386
             b"c00000b7": (221, 281, 94),    # AArch64
             b"c00000f3": (221, 281, 94)}    # riscv64
_HEADER = re.compile(rb"(?:node=[^ \r\n]{1,255} )?type=([A-Z0-9_]+) msg=audit\("
                     rb"([0-9]{1,12})\.([0-9]{3}):([0-9]{1,19})\):")
_FIELD = re.compile(rb' +([a-zA-Z0-9_]+)=("[^"\r\n]*"|[^ "\r\n]+)(?= |$)')
_KEEP = {b"arch", b"syscall", b"success", b"ppid", b"pid", b"euid", b"exe"}


def _decimal(value):
    if len(value) > 10 or not value.isdigit():
        raise ValueError("invalid audit number")
    return int(value)


def _audit_record(line, gaps):
    """Only a SYSCALL record can yield a process event. Never decode argv records."""
    header = _HEADER.match(line)
    if not header:
        gaps["audit_bad_header"] += 1
        return None
    kind, sec, ms, serial = header.groups()
    if kind in (b"DAEMON_LOST", b"DAEMON_ABORT", b"DAEMON_END", b"DAEMON_ERR"):
        gaps["audit_daemon_interruption"] += 1
    if kind != b"SYSCALL":
        return None

    # Scan complete tokens so text inside quoted fields cannot introduce keys.
    fields = {}
    pos = header.end()
    line = line.split(b"\x1d", 1)[0].rstrip(b" \r\n")
    while pos < len(line):
        match = _FIELD.match(line, pos)
        if not match:
            raise ValueError("invalid audit field")
        key = match[1]
        if key in _KEEP:
            if key in fields:
                raise ValueError("duplicate audit field")
            fields[key] = match[2]
        pos = match.end()
    numbers = _SYSCALLS.get(fields[b"arch"].lower())
    call = _decimal(fields[b"syscall"])
    if not numbers or call >= 1 << 30:
        gaps["audit_unsupported_abi"] += 1
        return None
    if call not in numbers or fields[b"success"] == b"no":
        return None
    if fields[b"success"] != b"yes":
        raise ValueError("invalid audit result")
    path = fields[b"exe"]
    if path.startswith(b'"'):
        path = path[1:-1]
    elif len(path) <= 2 * MAX_PATH and re.fullmatch(rb"[a-fA-F0-9]+", path):
        path = bytes.fromhex(path.decode("ascii"))
    if not path.startswith(b"/"):
        raise ValueError("missing audit executable")
    return _event(call != numbers[2], _decimal(fields[b"pid"]), _decimal(fields[b"ppid"]),
                  path.decode("utf-8"), int(sec) * 1000 + int(ms), int(serial),
                  uid=_decimal(fields[b"euid"]))


def _open_audit(path):
    """Walk from the root without following symlinks, including intermediate ones."""
    parts = path.split("/")[1:]
    dir_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open("/", dir_flags)
    try:
        for part in parts[:-1]:
            child = os.open(part, dir_flags, dir_fd=directory)
            os.close(directory)
            directory = child
        name = parts[-1]
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("regular audit file required")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY,
                     dir_fd=directory)
    finally:
        os.close(directory)
    try:
        after = os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode) or not os.path.samestat(info, after)
                or after.st_uid not in (0, os.geteuid()) or after.st_nlink != 1
                or after.st_mode & 0o022):
            raise ValueError("untrusted audit file")
        return os.fdopen(fd, "rb"), after
    except BaseException:
        os.close(fd)
        raise


def _audit_batch(stream, info, cursor):
    gaps = Counter()
    records = []
    # A timestamp and serial from the first header help detect copy-and-truncate
    # rotation if the new file has already grown beyond the previous offset.
    stream.seek(0)
    prefix = stream.read(384)
    header = _HEADER.match(prefix)
    if cursor is None and not header and (info.st_size > 384 or b"\n" in prefix):
        raise ValueError("unrecognized audit log")
    anchor = int(header[2] + header[3]) if header else None
    serial = int(header[4]) if header else None
    state = {"source": "audit", "dev": info.st_dev, "ino": info.st_ino, "offset": 0,
             "anchor": anchor, "serial": serial, "skip": False}
    if cursor is None:
        state["offset"] = info.st_size
        if info.st_size:
            stream.seek(info.st_size - 1)
            state["skip"] = stream.read(1) != b"\n"
        return [], state
    if (not isinstance(cursor, dict) or cursor.keys() != state.keys()
            or cursor["source"] != "audit" or type(cursor["skip"]) is not bool
            or not all(_uint(cursor[k]) for k in ("dev", "ino", "offset"))
            or not all(cursor[k] is None or _uint(cursor[k]) for k in ("anchor", "serial"))):
        raise ValueError("invalid audit cursor")
    if (cursor["dev"], cursor["ino"]) != (info.st_dev, info.st_ino):
        gaps["audit_rotation"] += 1
    elif (info.st_size < cursor["offset"] or
          (cursor["anchor"] is not None and (cursor["anchor"], cursor["serial"]) != (anchor, serial))):
        gaps["audit_truncation"] += 1
    else:
        state["offset"], state["skip"] = cursor["offset"], cursor["skip"]
    stream.seek(state["offset"])
    end = min(state["offset"] + MAX_BYTES, info.st_size)
    for _ in range(MAX_RECORDS):
        remaining = end - stream.tell()
        if remaining <= 0 or len(records) >= MAX_EVENTS:
            break
        line = stream.readline(min(MAX_LINE + 1, remaining))
        if not line:
            gaps["audit_short_read"] += 1
            break
        complete = line.endswith(b"\n")
        if state["skip"] or len(line) > MAX_LINE:
            if not state["skip"]:
                gaps["audit_oversize"] += 1
            state["skip"] = not complete
        elif not complete:
            # Re-read the whole fragment after the writer appends the newline.
            break
        else:
            try:
                event = _audit_record(line, gaps)
                if event:
                    records.append(event)
            except (ValueError, KeyError):
                gaps["audit_invalid_record"] += 1
        state["offset"] = stream.tell()
    if stream.tell() < info.st_size:
        gaps["audit_backlog"] += 1
    return _gap_events(gaps) + records, state


# Native projection via EvtRenderContextValues. Never request event XML or all
# the user properties. In particular 4688 may have an entire command line.
_SYSTEM = ("Event/System/EventRecordID", "Event/System/TimeCreated/@SystemTime",
           "Event/System/EventID", "Event/System/Provider/@Name")
_DATA = ("NewProcessId", "NewProcessName", "ProcessId", "ProcessName",
         "TargetUserSid", "SubjectUserSid", "ParentProcessName")
_PROCESS = tuple(f"Event/EventData/Data[@Name='{key}']" for key in _DATA)
_PROVIDER = "Microsoft-Windows-Security-Auditing"
_EPOCH = 116444736000000000


def _variant(buf, used, index):
    # EVT_VARIANT is a union of up to 8 bytes, followed by Count and Type.
    # Treat pointer values as offsets in this output only. Never dereference
    # an unchecked pointer or rely on a NUL beyond the native buffer.
    raw, _, kind = struct.unpack_from("<QII", buf, 16 * index)
    if kind == 0:
        return None
    if kind in (6, 8, 10, 17, 20, 21):  # UInt16, UInt32/64, FILETIME, HexInt32/64
        return raw & {6: 0xffff, 8: 0xffffffff, 20: 0xffffffff}.get(kind, 0xffffffffffffffff)
    offset = (raw & (2 ** (ct.sizeof(ct.c_void_p) * 8) - 1)) - ct.addressof(buf)
    if 0 <= offset < used <= len(buf):
        if kind == 1 and offset % 2 == 0:  # Unicode string
            data = buf[offset:min(used, offset + 2 * (MAX_PATH + 1))]
            stop = data.find(b"\0\0")
            while stop >= 0 and stop % 2:
                stop = data.find(b"\0\0", stop + 1)
            if stop >= 0:
                return data[:stop].decode("utf-16-le")
        if kind == 19 and used - offset >= 8:  # SID
            sid = buf[offset:min(used, offset + 68)]
            if sid[0] == 1 and sid[1] <= 15 and len(sid) >= 8 + 4 * sid[1]:
                authority = int.from_bytes(sid[2:8], "big")
                parts = struct.unpack_from(f"<{sid[1]}I", sid, 8)
                return f"S-1-{authority}" + "".join(f"-{part}" for part in parts)
    raise ValueError("invalid event property")


def _win_pid(value):
    if isinstance(value, str) and re.fullmatch(r"(?:0[xX][a-fA-F0-9]{1,16}|[0-9]{1,10})", value):
        return int(value, 16 if value.lower().startswith("0x") else 10)
    return value


def _windows_record(header, fields):
    record, ticks, event_id, _ = header
    new_id, new_path, pid, image, target, subject, parent = fields
    start = event_id == 4688
    account = target if start and target not in (None, "S-1-0-0") else subject
    if account == "S-1-0-0":
        account = None
    if account is not None and (not isinstance(account, str) or
                                not re.fullmatch(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", account)):
        raise ValueError("invalid event account")
    return _event(start, _win_pid(new_id if start else pid), _win_pid(pid) if start else None,
                  new_path if start else image, (ticks - _EPOCH) // 10000, record,
                  account=account, parent=parent if start and parent != "-" else None)


class _StaleBookmark(Exception):
    pass


class _Windows:
    """Local winevt.h bindings. Event and query handles stay on the polling thread."""

    def __init__(self):
        api = ct.WinDLL("wevtapi.dll", use_last_error=True, winmode=0x800)  # SYSTEM32
        handle, text, dword = ct.c_void_p, ct.c_wchar_p, ct.c_uint32
        size_ptr = ct.POINTER(dword)

        def bind(name, result, *args):
            fn = getattr(api, name)
            fn.argtypes, fn.restype = args, result
            return fn

        self._close = bind("EvtClose", ct.c_int, handle)
        self._query = bind("EvtQuery", handle, handle, text, text, dword)
        self._next = bind("EvtNext", ct.c_int, handle, dword, ct.POINTER(handle),
                          dword, dword, size_ptr)
        self._bookmark = bind("EvtCreateBookmark", handle, text)
        self._seek = bind("EvtSeek", ct.c_int, handle, ct.c_int64, handle, dword, dword)
        self._render = bind("EvtRender", ct.c_int, handle, handle, dword, dword, handle,
                            size_ptr, size_ptr)
        create = bind("EvtCreateRenderContext", handle, dword, ct.POINTER(text), dword)
        self._buf = ct.create_string_buffer(MAX_LINE)
        self._contexts = []
        for paths in (_SYSTEM, _PROCESS):
            context = create(len(paths), (text * len(paths))(*paths), 0)
            if not context:
                code = ct.get_last_error()
                self.close()
                raise OSError(code, "cannot project event fields")
            self._contexts.append(context)

    def close(self):
        while self._contexts:
            self._close(self._contexts.pop())

    def _values(self, event, *, process=False):
        used, count = ct.c_uint32(), ct.c_uint32()
        if not self._render(self._contexts[int(process)], event, 0, len(self._buf), self._buf,
                            ct.byref(used), ct.byref(count)):
            code = ct.get_last_error()
            if code == 122:  # ERROR_INSUFFICIENT_BUFFER
                raise ValueError("oversize process event")
            raise OSError(code, "cannot read event fields")
        size = len(_PROCESS if process else _SYSTEM)
        if count.value != size or not size * 16 <= used.value <= len(self._buf):
            raise ValueError("invalid event projection")
        return tuple(_variant(self._buf, used.value, i) for i in range(size))

    def _resume(self, query, record):
        # The only variable in this fixed-channel bookmark is a validated integer.
        marker = self._bookmark("<BookmarkList><Bookmark Channel='Security' "
                                f"RecordId='{record}' IsCurrent='true'/></BookmarkList>")
        if not marker:
            raise OSError(ct.get_last_error(), "cannot create bookmark")
        try:
            if not self._seek(query, 0, marker, 0, 0x10004):  # strict, relative to bookmark
                code = ct.get_last_error()
                if code in (259, 1168, 15011, 15012):
                    raise _StaleBookmark
                raise OSError(code, "cannot resume Security events")
        finally:
            self._close(marker)

    def events(self, tail, record):
        query = self._query(None, "Security", "*", 0x201 if tail else 0x101)
        if not query:
            raise OSError(ct.get_last_error(), "cannot read Security events")
        try:
            if record:
                self._resume(query, record)
            batch = (ct.c_void_p * (1 if tail else 32))()
            count = ct.c_uint32()
            while True:
                if not self._next(query, len(batch), batch, 500, 0, ct.byref(count)):
                    code = ct.get_last_error()
                    if code == 259:  # ERROR_NO_MORE_ITEMS
                        return
                    if code in (15011, 15012):
                        raise _StaleBookmark
                    raise OSError(code, "Security log unavailable")
                if not 0 < count.value <= len(batch):
                    raise OSError("invalid Windows event batch")
                try:
                    for i in range(count.value):
                        yield self._values(batch[i]), batch[i]
                finally:
                    for i in range(count.value):
                        self._close(batch[i])
        finally:
            self._close(query)

    def poll(self, cursor):
        if cursor is not None and (not isinstance(cursor, dict)
                or cursor.keys() != {"source", "record", "ticks"} or cursor["source"] != "windows"
                or not _uint(cursor["record"]) or not _uint(cursor["ticks"])):
            raise ValueError("invalid Windows cursor")
        try:
            return self._batch(cursor)
        except _StaleBookmark:
            # The marker has been overwritten or the log was cleared. Try the
            # earliest available record. A second race is a hard read failure.
            try:
                events, state = self._batch({"source": "windows", "record": 0, "ticks": 0})
            except _StaleBookmark:
                raise OSError("Security log changed during replay") from None
            return _gap_events({"windows_stale_bookmark": 1}) + events, state

    def _batch(self, cursor):
        state = dict(cursor) if cursor else {"source": "windows", "record": 0, "ticks": 0}
        resume = bool(state["record"])
        gaps = Counter()
        records = []
        with closing(self.events(cursor is None, state["record"])) as stream:
            for index, (header, event) in enumerate(stream):
                record, ticks, kind, provider = header
                if not _uint(record) or not record or not _uint(ticks) or not _uint(kind):
                    raise ValueError("invalid Security log header")
                if resume:
                    if record != state["record"] or ticks != state["ticks"]:
                        raise _StaleBookmark
                    resume = False
                    continue
                if index >= MAX_RECORDS or len(records) >= MAX_EVENTS:
                    gaps["windows_backlog"] += 1
                    break
                if state["record"] and record != state["record"] + 1:
                    gaps["windows_sequence_gap"] += 1
                state.update(record=record, ticks=ticks)
                if cursor is None:
                    break
                if kind in (1100, 1101, 1102, 1104, 4612):
                    gaps["windows_audit_interruption"] += 1
                elif kind in (4688, 4689) and provider == _PROVIDER:
                    try:
                        records.append(_windows_record(header, self._values(event, process=True)))
                    except ValueError:
                        gaps["windows_invalid_record"] += 1
        if resume:
            raise _StaleBookmark
        return _gap_events(gaps) + records, state


class EventSource:
    """Use one instance per local source. Persist the returned cursor on success."""

    def __init__(self, spec):
        self._windows = None
        self._path = None
        if spec == "windows" and os.name == "nt":
            return
        if isinstance(spec, str) and spec.startswith("audit:/") and sys.platform == "linux":
            path = spec[6:]
            if (len(path) <= MAX_PATH and "\0" not in path
                    and all(p not in ("", ".", "..") for p in path.split("/")[1:])):
                self._path = path
                return
        raise ValueError("unsupported local event source")

    def poll(self, cursor):
        if self._path is None:
            if self._windows is None:
                self._windows = _Windows()
            return self._windows.poll(cursor)
        try:
            stream, info = _open_audit(self._path)
            with stream:
                return _audit_batch(stream, info, cursor)
        except OSError as error:
            raise OSError(error.errno, "audit source unavailable") from None

    def close(self):
        if self._windows is not None:
            self._windows.close()
            self._windows = None
