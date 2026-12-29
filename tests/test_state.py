"""Unit tests for ptftplib.state (path jail, netascii, windowing, wrap)."""

import io
import tempfile
import time

import pytest

from ptftplib import proto, state
from ptftplib.proto import TFTPHelper


def make_sender(data, blksize=8, windowsize=1, mode="octet"):
    st = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "src", mode)
    st.file = io.BytesIO(data)
    st.owns_file = False
    st.opts[proto.TFTP_OPTION_BLKSIZE] = blksize
    st.opts[proto.TFTP_OPTION_WINDOWSIZE] = windowsize
    st.packetnum = 0
    st.last_acked = 0
    st.begin_sending()
    return st


def make_receiver(blksize=8, windowsize=1, mode="octet"):
    st = state.TFTPState(("127.0.0.1", 2), proto.OP_WRQ, "", "dst", mode)
    st.file = io.BytesIO()
    st.owns_file = False
    st.opts[proto.TFTP_OPTION_BLKSIZE] = blksize
    st.opts[proto.TFTP_OPTION_WINDOWSIZE] = windowsize
    st.packetnum = 1
    st.last_acked = 0
    st.begin_receiving()
    return st


def simulate_transfer(data, blksize=8, windowsize=1, mode="octet"):
    sender = make_sender(data, blksize, windowsize, mode)
    receiver = make_receiver(blksize, windowsize, mode)
    packets = sender.start_sending()
    seen_blocks = []
    guard = 0
    while not sender.done:
        guard += 1
        assert guard < 200000
        responses = []
        for packet in packets:
            op = TFTPHelper.get_opcode(packet)
            assert op == proto.OP_DATA
            num, chunk = TFTPHelper.parseDATA(packet[2:])
            seen_blocks.append(num)
            assert len(packet) <= blksize + 4
            responses.extend(receiver.handle_data(num, chunk))
            assert receiver.state != state.STATE_ERROR
        packets = []
        for ack in responses:
            assert TFTPHelper.get_opcode(ack) == proto.OP_ACK
            num = TFTPHelper.parseACK(ack[2:])
            packets.extend(sender.ack_received(num))
            assert sender.state != state.STATE_ERROR
            if sender.done:
                break
        if receiver.done and not responses:
            break
    return receiver.file.getvalue(), seen_blocks, sender, receiver


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"1",
        b"12345678",
        b"123456789",
        b"A" * 1024,
        bytes(range(256)) * 3,
    ],
)
@pytest.mark.parametrize("mode", ["octet", "netascii"])
def test_state_transfer_sizes_and_modes(data, mode):
    received, blocks, sender, receiver = simulate_transfer(
        data, blksize=8, windowsize=3, mode=mode
    )
    expected = proto.octet_to_netascii(data) if mode == "netascii" else data
    # Receiver decodes back, so content matches the original.
    assert received == data
    assert receiver.done
    assert sender.total_packets >= 1
    assert blocks[0] == 1
    # Files whose size is an exact block multiple end in an empty block.
    if len(expected) % 8 == 0:
        assert blocks[-1] == len(blocks) % 65536


def test_exact_multiple_ends_with_empty_block():
    data = b"B" * 16
    received, blocks, sender, _receiver = simulate_transfer(
        data, blksize=8, windowsize=1
    )
    assert received == data
    assert blocks == [1, 2, 3]
    assert sender.total_packets == 3


def test_block_number_wraparound_crosses_16_bit_boundary():
    # 65536 full 8-byte blocks + 5 trailing bytes => 65537 DATA packets,
    # crossing block 65535 -> 0 -> 1.
    data = (bytes(range(256)) * ((524293 // 256) + 1))[:524293]
    received, blocks, sender, receiver = simulate_transfer(
        data, blksize=8, windowsize=256
    )
    assert received == data
    assert len(blocks) == 65537
    assert blocks[0] == 1
    assert blocks[65534] == 65535
    assert blocks[65535] == 0
    assert blocks[65536] == 1
    assert sender.total_packets == 65537
    assert receiver.total_packets == 65537


def test_duplicate_ack_retransmits_without_advancing():
    sender = make_sender(b"A" * 40, blksize=8, windowsize=4)
    first = sender.start_sending()
    assert [TFTPHelper.parseDATA(p[2:])[0] for p in first] == [1, 2, 3, 4]

    # Duplicate ACK 0 before any progress must resend the same window.
    dup = sender.ack_received(0)
    assert [TFTPHelper.parseDATA(p[2:])[0] for p in dup] == [1, 2, 3, 4]

    # Cumulative ACK 2 advances only past 1 and 2, and fills the window.
    out = sender.ack_received(2)
    assert [TFTPHelper.parseDATA(p[2:])[0] for p in out] == [5, 6]
    assert sender.last_acked == 2

    # Issue #30: a duplicate ACK (here of the last acked block) must
    # retransmit the unacknowledged window, not send new packets.
    retrans = sender.ack_received(2)
    assert [TFTPHelper.parseDATA(p[2:])[0] for p in retrans] == [3, 4, 5, 6]
    # A second immediate duplicate is ignored to avoid ACK storms.
    assert sender.ack_received(2) == []

    # An impossibly future ACK is an error, not silent advancement.
    err = sender.ack_received(100)
    assert sender.state == state.STATE_ERROR
    assert TFTPHelper.get_opcode(err[0]) == proto.OP_ERROR


def test_duplicate_data_is_not_written_twice():
    receiver = make_receiver(blksize=4, windowsize=1)
    ack = receiver.handle_data(1, b"abcd")
    assert TFTPHelper.parseACK(ack[0][2:]) == 1
    assert receiver.file.getvalue() == b"abcd"

    # Duplicate of the acknowledged block: re-ACK the same block.
    dup = receiver.handle_data(1, b"abcd")
    assert TFTPHelper.parseACK(dup[0][2:]) == 1
    assert receiver.file.getvalue() == b"abcd"

    # Future/out-of-order block is ignored.
    assert receiver.handle_data(3, b"ghij") == []
    assert receiver.file.getvalue() == b"abcd"

    ack = receiver.handle_data(2, b"ef")
    assert TFTPHelper.parseACK(ack[0][2:]) == 2
    assert receiver.done
    assert receiver.file.getvalue() == b"abcdef"


def test_windowed_receiver_duplicate_ignored_during_partial_window():
    receiver = make_receiver(blksize=4, windowsize=4)
    assert receiver.handle_data(1, b"aaaa") == []
    assert receiver.handle_data(2, b"bbbb") == []
    # Duplicate of block 1 while the window is incomplete is ignored, not
    # ACKed with a partial/wrong number.
    assert receiver.handle_data(1, b"aaaa") == []
    assert receiver.file.getvalue() == b"aaaabbbb"
    assert receiver.handle_data(3, b"cccc") == []
    ack = receiver.handle_data(4, b"dddd")
    assert TFTPHelper.parseACK(ack[0][2:]) == 4
    assert receiver.file.getvalue() == b"aaaabbbbccccdddd"


def test_netascii_crlf_split_across_packets_and_cr_nul():
    raw = b"ab\r\ncd\r\x00ef\n"
    receiver = make_receiver(blksize=2, windowsize=1, mode="netascii")
    # Feed the wire bytes as 2-byte packets; CRLF and CR NUL are split
    # across several packet boundaries.
    chunks = [raw[i : i + 2] for i in range(0, len(raw), 2)]
    for index, chunk in enumerate(chunks, start=1):
        receiver.handle_data(index, chunk)
    assert receiver.done
    assert receiver.file.getvalue() == b"ab\ncd\ref\n"


@pytest.mark.parametrize(
    "wire",
    [
        b"",
        b"\r",
        b"\r\r",
        b"\r\x00\n",
        b"\r\r\n",
        b"\r\r\x00",
        b"\r\r\x00\n",
        b"\r\r\n\x00",
        b"\r\x00\r\n\r",
        b"x\ry\r\n\r\x00\r\r\n\r\x00\nz\r",
    ],
)
def test_netascii_streaming_decode_matches_all_split_boundaries(wire):
    expected = proto.netascii_to_octet(wire)

    # 1-byte chunks with trailing empty final chunk.
    st = make_receiver(blksize=8, windowsize=1, mode="netascii")
    out = bytearray()
    for i in range(len(wire)):
        out.extend(st._decode_netascii_piece(wire[i : i + 1], final=False))
    out.extend(st._decode_netascii_piece(b"", final=True))
    assert bytes(out) == expected
    assert st._decode_pending == b""

    # Every possible 2-way split boundary (including empty prefix/suffix).
    for split in range(len(wire) + 1):
        st = make_receiver(blksize=8, windowsize=1, mode="netascii")
        first = st._decode_netascii_piece(wire[:split], final=False)
        second = st._decode_netascii_piece(wire[split:], final=True)
        assert first + second == expected
        assert st._decode_pending == b""

    # Every possible 3-way split boundary.
    for s1 in range(len(wire) + 1):
        for s2 in range(s1, len(wire) + 1):
            st = make_receiver(blksize=8, windowsize=1, mode="netascii")
            p1 = st._decode_netascii_piece(wire[:s1], final=False)
            p2 = st._decode_netascii_piece(wire[s1:s2], final=False)
            p3 = st._decode_netascii_piece(wire[s2:], final=True)
            assert p1 + p2 + p3 == expected
            assert st._decode_pending == b""


def test_netascii_sender_encodes_across_block_boundaries():
    original = b"line1\nline2\r\nend\r"
    sender = make_sender(original, blksize=3, mode="netascii")
    encoded = bytearray()
    packets = sender.start_sending()
    while True:
        for packet in packets:
            _num, chunk = TFTPHelper.parseDATA(packet[2:])
            assert len(chunk) <= 3
            encoded.extend(chunk)
        if sender._final_block is not None:
            break
        # ACK each packet so the next one is emitted.
        num = TFTPHelper.parseDATA(packets[-1][2:])[0]
        packets = sender.ack_received(num)
    assert bytes(encoded) == proto.octet_to_netascii(original)


def test_set_opts_tsize_zero_replaced_and_defaults():
    st = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "f", "octet")
    st.filesize = 1234
    st.set_opts({proto.TFTP_OPTION_TSIZE: 0, proto.TFTP_OPTION_BLKSIZE: 64})
    assert st.opts[proto.TFTP_OPTION_TSIZE] == 1234
    assert st.opts[proto.TFTP_OPTION_BLKSIZE] == 64
    assert st.opts[proto.TFTP_OPTION_WINDOWSIZE] == 1


def test_set_opts_clamps_oversized_windowsize():
    st = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "f", "octet")
    st.set_opts({proto.TFTP_OPTION_WINDOWSIZE: 65535})
    assert st.opts[proto.TFTP_OPTION_WINDOWSIZE] == proto.TFTP_WINDOWSIZE_CAP


def test_fill_window_is_bounded_by_windowsize_cap():
    # Even if opts is poked directly, the sender must not buffer more than
    # TFTP_WINDOWSIZE_CAP packets in one window.
    data = b"A" * (proto.TFTP_WINDOWSIZE_CAP * 8 + 8)
    sender = make_sender(data, blksize=8, windowsize=65535)
    packets = sender.start_sending()
    assert len(packets) == proto.TFTP_WINDOWSIZE_CAP
    assert sender.state != state.STATE_ERROR


def test_duplicate_ack_does_not_refresh_timers_or_retries():
    sender = make_sender(b"A" * 40, blksize=8, windowsize=4)
    sender.start_sending()
    sender.ping()
    stale = time.monotonic() - 10.0
    sender.last_activity = stale
    sender.retransmit_count = 4
    progress = sender.progress_seq

    dup = sender.ack_received(0)
    assert [TFTPHelper.parseDATA(p[2:])[0] for p in dup] == [1, 2, 3, 4]
    assert sender.last_activity == stale
    assert sender.retransmit_count == 4
    assert sender.progress_seq == progress

    # In-window progress refreshes activity and resets the retry counter.
    out = sender.ack_received(2)
    assert [TFTPHelper.parseDATA(p[2:])[0] for p in out] == [5, 6]
    assert sender.last_activity > stale
    assert sender.retransmit_count == 0
    assert sender.progress_seq == progress + 1


def test_duplicate_and_future_data_do_not_refresh_timers():
    receiver = make_receiver(blksize=4, windowsize=1)
    ack = receiver.handle_data(1, b"abcd")
    assert TFTPHelper.parseACK(ack[0][2:]) == 1
    stale = time.monotonic() - 10.0
    receiver.last_activity = stale
    receiver.retransmit_count = 3
    progress = receiver.progress_seq

    # Duplicate already-acknowledged block re-ACKs but must not refresh.
    dup = receiver.handle_data(1, b"abcd")
    assert TFTPHelper.parseACK(dup[0][2:]) == 1
    assert receiver.last_activity == stale
    assert receiver.retransmit_count == 3
    assert receiver.progress_seq == progress

    # Future/out-of-order block is ignored and must not refresh.
    assert receiver.handle_data(3, b"ghij") == []
    assert receiver.last_activity == stale
    assert receiver.retransmit_count == 3
    assert receiver.progress_seq == progress

    # In-window progress updates activity and resets the retry counter.
    ack = receiver.handle_data(2, b"ef")
    assert TFTPHelper.parseACK(ack[0][2:]) == 2
    assert receiver.last_activity > stale
    assert receiver.retransmit_count == 0
    assert receiver.progress_seq == progress + 1


def test_resolve_path_jail(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "sub").mkdir()
    (root / "sub" / "file.txt").write_bytes(b"ok")
    outside = tmp_path / "secret.txt"
    outside.write_bytes(b"secret")

    assert state.resolve_path(str(root), "sub/file.txt") == str(
        root.resolve() / "sub" / "file.txt"
    )
    # Windows-style separators and leading slash are accepted in-jail.
    assert state.resolve_path(str(root), "sub\\file.txt") == str(
        root.resolve() / "sub" / "file.txt"
    )
    assert state.resolve_path(str(root), "/sub/file.txt") == str(
        root.resolve() / "sub" / "file.txt"
    )
    assert state.resolve_path(str(root), "\\sub\\file.txt") == str(
        root.resolve() / "sub" / "file.txt"
    )
    # Leading-slash absolute-looking paths are treated as root-relative.
    assert state.resolve_path(str(root), "/etc/passwd") == str(
        root.resolve() / "etc" / "passwd"
    )

    for bad in [
        "../secret.txt",
        "..\\secret.txt",
        "sub/../../secret.txt",
        "C:\\windows\\system32\\drivers\\etc\\hosts",
        "C:relative",
        "/C:/windows/win.ini",
        "\\C:\\windows\\win.ini",
        ".",
        "./",
        "a/..",
        "..",
        "a/../..",
        "nul\x00byte",
    ]:
        with pytest.raises(ValueError):
            state.resolve_path(str(root), bad)

    # Symlink escape must be rejected.
    link = root / "escape"
    link.symlink_to(outside)
    with pytest.raises(ValueError):
        state.resolve_path(str(root), "escape")

    # Sibling-prefix path must be rejected (startswith jail escape).
    evil_root = tmp_path / "root-evil"
    evil_root.mkdir()
    (evil_root / "file.txt").write_bytes(b"evil")
    with pytest.raises(ValueError):
        state.resolve_path(str(root), "../root-evil/file.txt")


def test_state_path_valid_flag(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    st = state.TFTPState(
        ("127.0.0.1", 1), proto.OP_RRQ, str(root), "../outside", "octet"
    )
    assert not st.path_valid
    ok = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, str(root), "file", "octet")
    assert ok.path_valid


def test_windows_unsafe_names_rejected_only_on_windows(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    (root / "normal.txt").write_bytes(b"ok")

    for bad in [
        "CON",
        "con.txt",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "com9.log",
        "LPT1",
        "lpt9.tar.gz",
        "file:stream",
        "trailing.",
        "trailing ",
        "sub/CON/file.txt",
    ]:
        with pytest.raises(ValueError):
            state._validate_windows_path(bad)

    for good in [
        "normal.txt",
        "./normal.txt",
        "sub/./normal.txt",
        "console",
        "COM10",
        "LPT0",
        "name.with.dots",
    ]:
        state._validate_windows_path(good)

    # On POSIX these names are ordinary filenames and must keep working.
    monkeypatch.setattr(state, "_IS_WINDOWS", False)
    for name in ["file:stream", "trailing.", "CON"]:
        resolved = state.resolve_path(str(root), name)
        assert resolved == str(root.resolve() / name)

    monkeypatch.setattr(state, "_IS_WINDOWS", True)
    assert state.resolve_path(str(root), "./normal.txt") == str(
        root.resolve() / "normal.txt"
    )
    for name in ["file:stream", "trailing.", "CON"]:
        with pytest.raises(ValueError):
            state.resolve_path(str(root), name)


def test_resolve_path_symlink_edges(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    inside = root / "inside.txt"
    inside.write_bytes(b"inside")
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside")

    # A symlink resolving inside the jail is canonicalized to its target.
    in_link = root / "in-link"
    in_link.symlink_to(inside)
    assert state.resolve_path(str(root), "in-link") == str(inside.resolve())

    # A symlink escaping the jail is rejected.
    out_link = root / "out-link"
    out_link.symlink_to(outside)
    with pytest.raises(ValueError):
        state.resolve_path(str(root), "out-link")

    # A dangling symlink pointing outside the jail is rejected too.
    dangling = root / "dangling"
    dangling.symlink_to(tmp_path / "missing.txt")
    with pytest.raises(ValueError):
        state.resolve_path(str(root), "dangling")

    # Null bytes and empty components remain rejected.
    for bad in ["", "\x00", "a\x00b"]:
        with pytest.raises(ValueError):
            state.resolve_path(str(root), bad)


def test_send_readinto_partial_and_fallback():
    source = b"0123456789abcdefgh"  # 18 bytes -> blocks of 8, 8, 2

    class PartialReadInto:
        def __init__(self, data, step=3):
            self._data = data
            self._pos = 0
            self._step = step

        def readinto(self, buf):
            avail = len(self._data) - self._pos
            if avail <= 0:
                return 0
            n = min(len(buf), self._step, avail)
            buf[:n] = self._data[self._pos : self._pos + n]
            self._pos += n
            return n

    class NoReadInto:
        def __init__(self, data):
            self._buf = io.BytesIO(data)

        def read(self, n=-1):
            return self._buf.read(n)

    class NoneReadInto:
        def __init__(self, data):
            self._buf = io.BytesIO(data)

        def readinto(self, _buf):
            return None

        def read(self, n=-1):
            return self._buf.read(n)

    class TypeErrorReadInto:
        def __init__(self, data):
            self._buf = io.BytesIO(data)

        def readinto(self, _buf):
            raise TypeError("unsupported buffer")

        def read(self, n=-1):
            return self._buf.read(n)

    for factory in (PartialReadInto, NoReadInto, NoneReadInto, TypeErrorReadInto):
        st = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "src", "octet")
        st.file = factory(source)
        st.owns_file = False
        st.opts[proto.TFTP_OPTION_BLKSIZE] = 8
        st.opts[proto.TFTP_OPTION_WINDOWSIZE] = 4
        st.packetnum = 0
        st.last_acked = 0
        st.begin_sending()

        packets = st.start_sending()
        chunks = [TFTPHelper.parseDATA(bytes(p[2:])) for p in packets]
        assert chunks == [(1, b"01234567"), (2, b"89abcdef"), (3, b"gh")]
        assert st._final_block == 3


def test_handle_data_memoryview_reused_buffer_is_safe():
    reused = bytearray(64)
    chunks = [b"AAAAAAAA", b"BBBBBBBB", b"CCCC"]

    # Standard BytesIO (zero-copy direct write).
    receiver = make_receiver(blksize=8, windowsize=1, mode="octet")
    with memoryview(reused) as full_mv:
        for idx, chunk in enumerate(chunks, start=1):
            reused[: len(chunk)] = chunk
            sub = full_mv[: len(chunk)]
            try:
                receiver.handle_data(idx, sub)
            finally:
                sub.release()
            # Overwrite immediately after handle_data returns.
            reused[:] = b"\x00" * len(reused)
            assert not hasattr(receiver, "data")
    assert receiver.done
    assert receiver.file.getvalue() == b"".join(chunks)

    # Custom file-like object that stashes the argument to write() without copying.
    class StashingWriter:
        def __init__(self):
            self.parts = []

        def write(self, chunk):
            self.parts.append(chunk)
            return len(chunk)

    writer = StashingWriter()
    receiver2 = make_receiver(blksize=8, windowsize=1, mode="octet")
    receiver2.file = writer
    with memoryview(reused) as full_mv:
        for idx, chunk in enumerate(chunks, start=1):
            reused[: len(chunk)] = chunk
            sub = full_mv[: len(chunk)]
            try:
                receiver2.handle_data(idx, sub)
            finally:
                sub.release()
            reused[:] = b"\xff" * len(reused)
            assert not hasattr(receiver2, "data")
    assert receiver2.done
    assert b"".join(writer.parts) == b"".join(chunks)

    # Custom wrapper holding a real BytesIO on .file must NOT be trusted for
    # raw memoryview writes: it must receive independent bytes copies.
    class CustomWrapperWithDotFile:
        def __init__(self):
            self.file = io.BytesIO()
            self.parts = []

        def write(self, chunk):
            assert isinstance(chunk, bytes)
            self.parts.append(chunk)
            return self.file.write(chunk)

    wrapped = CustomWrapperWithDotFile()
    assert state._can_write_memoryview(wrapped) is False
    with tempfile.NamedTemporaryFile(mode="w+b") as real_tmp:
        assert state._can_write_memoryview(real_tmp) is True

    receiver3 = make_receiver(blksize=8, windowsize=1, mode="octet")
    receiver3.file = wrapped
    with memoryview(reused) as full_mv:
        for idx, chunk in enumerate(chunks, start=1):
            reused[: len(chunk)] = chunk
            sub = full_mv[: len(chunk)]
            try:
                receiver3.handle_data(idx, sub)
            finally:
                sub.release()
            reused[:] = b"\xaa" * len(reused)
            assert not hasattr(receiver3, "data")
    assert receiver3.done
    assert b"".join(wrapped.parts) == b"".join(chunks)
    assert wrapped.file.getvalue() == b"".join(chunks)


def test_send_readinto_exact_multiple_emits_empty_final_block():
    source = b"01234567abcdefgh"  # exact 2 * blksize(8)

    class ExactPartialReadInto:
        def __init__(self, data, step=5):
            self._data = data
            self._pos = 0
            self._step = step

        def readinto(self, buf):
            avail = len(self._data) - self._pos
            if avail <= 0:
                return 0
            n = min(len(buf), self._step, avail)
            buf[:n] = self._data[self._pos : self._pos + n]
            self._pos += n
            return n

    for fileobj in (io.BytesIO(source), ExactPartialReadInto(source)):
        st = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "src", "octet")
        st.file = fileobj
        st.owns_file = False
        st.opts[proto.TFTP_OPTION_BLKSIZE] = 8
        st.opts[proto.TFTP_OPTION_WINDOWSIZE] = 4
        st.packetnum = 0
        st.last_acked = 0
        st.begin_sending()

        packets = st.start_sending()
        assert len(packets) == 3
        assert len(packets[2]) == 4
        chunks = [TFTPHelper.parseDATA(bytes(p[2:])) for p in packets]
        assert chunks == [(1, b"01234567"), (2, b"abcdefgh"), (3, b"")]
        assert st._final_block == 3


def test_partial_window_receiver_timeout_acks_last_received():
    # Window 1: _last_ack_sent is None, blocks 1..4 arrive, block 5 is lost.
    receiver = make_receiver(blksize=4, windowsize=8)
    for num in range(1, 5):
        assert receiver.handle_data(num, b"abcd") == []
    assert receiver._last_ack_sent is None
    assert receiver._last_received == 4
    assert receiver._ack_count == 4

    retrans = receiver.retransmit_packets()
    assert len(retrans) == 1
    assert TFTPHelper.parseACK(retrans[0][2:]) == 4
    assert receiver._ack_count == 0
    assert receiver._last_ack_sent == 4
    # A second timeout before block 5 arrives re-sends ACK(4).
    retrans2 = receiver.retransmit_packets()
    assert [TFTPHelper.parseACK(p[2:]) for p in retrans2] == [4]

    # Complete blocks 5..16 (full windows at 12 and 16: windowsize=8 -> 5..12 ACKs 12,
    # or test directly with windowsize=16 for _last_ack_sent == 16, _last_received == 20).
    receiver2 = make_receiver(blksize=4, windowsize=16)
    for num in range(1, 16):
        assert receiver2.handle_data(num, b"xxxx") == []
    ack16 = receiver2.handle_data(16, b"xxxx")
    assert [TFTPHelper.parseACK(p[2:]) for p in ack16] == [16]
    assert receiver2._last_ack_sent == 16
    assert receiver2._ack_count == 0

    for num in range(17, 21):
        assert receiver2.handle_data(num, b"yyyy") == []
    assert receiver2._last_ack_sent == 16
    assert receiver2._last_received == 20
    assert receiver2._ack_count == 4

    retrans = receiver2.retransmit_packets()
    assert [TFTPHelper.parseACK(p[2:]) for p in retrans] == [20]
    assert receiver2._ack_count == 0
    assert receiver2._last_ack_sent == 20

    # Receiving final block 21 completes normally.
    final_ack = receiver2.handle_data(21, b"zz")
    assert [TFTPHelper.parseACK(p[2:]) for p in final_ack] == [21]
    assert receiver2.done
    assert receiver2._ack_count == 0


def test_short_read_and_short_write_streams():
    class ShortReadStream:
        """Simulates an unbuffered stream returning fewer bytes than requested."""

        def __init__(self, data, max_step=3):
            self._data = data
            self._pos = 0
            self._step = max_step

        def read(self, n=-1):
            if self._pos >= len(self._data):
                return b""
            take = (
                self._step if n < 0 else min(n, self._step, len(self._data) - self._pos)
            )
            chunk = self._data[self._pos : self._pos + take]
            self._pos += take
            return chunk

    class ShortWriteStream:
        """Simulates an unbuffered stream accepting at most max_step bytes per write."""

        def __init__(self, max_step=3):
            self.buf = bytearray()
            self._step = max_step
            self.calls = 0

        def write(self, data):
            self.calls += 1
            take = min(len(data), self._step)
            self.buf.extend(data[:take])
            return take

    source = b"0123456789abcdefgh"  # 18 bytes -> 8, 8, 2
    sender = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "src", "octet")
    sender.file = ShortReadStream(source, max_step=3)
    sender.owns_file = False
    sender.opts[proto.TFTP_OPTION_BLKSIZE] = 8
    sender.opts[proto.TFTP_OPTION_WINDOWSIZE] = 4
    sender.packetnum = 0
    sender.last_acked = 0
    sender.begin_sending()

    packets = sender.start_sending()
    chunks = [TFTPHelper.parseDATA(bytes(p[2:])) for p in packets]
    assert chunks == [(1, b"01234567"), (2, b"89abcdef"), (3, b"gh")]
    assert sender._final_block == 3

    writer = ShortWriteStream(max_step=3)
    receiver = make_receiver(blksize=8, windowsize=1, mode="octet")
    receiver.file = writer
    for num, chunk in chunks:
        receiver.handle_data(num, chunk)
    assert receiver.done
    assert bytes(writer.buf) == source
    assert writer.calls >= 6

    # Zero-progress write must raise an error instead of looping forever.
    class ZeroWriter:
        def write(self, _data):
            return 0

    bad_receiver = make_receiver(blksize=8, windowsize=1, mode="octet")
    bad_receiver.file = ZeroWriter()
    err = bad_receiver.handle_data(1, b"abcd")
    assert bad_receiver.state == state.STATE_ERROR
    assert TFTPHelper.get_opcode(err[0]) == proto.OP_ERROR


def test_acked_bytes_tracks_confirmed_payload_only():
    sender = make_sender(b"0123456789abcdefXY", blksize=8, windowsize=2)
    sender.start_sending()
    assert sender.acked_bytes == 0
    sender.ack_received(1)
    assert sender.acked_bytes == 8
    sender.ack_received(2)
    assert sender.acked_bytes == 16
    sender.ack_received(3)
    assert sender.acked_bytes == 18
    assert sender.done


def test_tftp_state_legacy_constants_and_readonly_properties():
    assert state.STATE_SEND is state.TransferState.SENDING
    assert state.STATE_SEND == 1
    assert state.STATE_SEND_OACK is state.TransferState.SEND_OACK
    assert state.STATE_SEND_OACK == 2
    assert state.STATE_SEND_LAST is state.TransferState.SENDING_LAST
    assert state.STATE_SEND_LAST == 4
    assert state.STATE_RECV is state.TransferState.RECEIVING
    assert state.STATE_RECV == 8
    assert state.STATE_ERROR is state.TransferState.FAILED
    assert state.STATE_ERROR == 32

    st = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "f", "octet")
    assert st.state is state.TransferState.INIT
    assert st.done is False
    with pytest.raises(AttributeError):
        st.state = state.STATE_SEND
    with pytest.raises(AttributeError):
        st.done = True


def test_tftp_state_fsm_valid_lifecycle_paths():
    # 1) Server RRQ with OACK and single-block (0-byte) file:
    #    INIT -> SEND_OACK -> SENDING -> SENDING_LAST -> COMPLETED.
    st = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "empty", "octet")
    st.file = io.BytesIO(b"")
    st.owns_file = False
    st.oack_opts = {proto.TFTP_OPTION_BLKSIZE: 8}
    assert st.begin_send_oack() is state.TransferState.SEND_OACK
    assert not st.done
    pkts = st.ack_received(0)
    assert len(pkts) == 1
    assert st.state is state.TransferState.SENDING_LAST
    assert not st.done
    assert st.ack_received(1) == []
    assert st.state is state.TransferState.COMPLETED
    assert st.done

    # 2) Client RRQ via WAIT_OACK -> RECEIVING -> COMPLETED -> DALLY.
    rx = state.TFTPState(("127.0.0.1", 2), proto.OP_RRQ, "", "f", "octet")
    rx.file = io.BytesIO()
    rx.owns_file = False
    assert rx.begin_wait_oack() is state.TransferState.WAIT_OACK
    assert rx.begin_receiving() is state.TransferState.RECEIVING
    acks = rx.handle_data(1, b"hi")
    assert len(acks) == 1
    assert rx.state is state.TransferState.COMPLETED
    assert rx.done
    until = time.monotonic() + 5.0
    assert rx.enter_dally(until) is state.TransferState.DALLY
    assert rx.dally_until == until
    assert rx.done
    # Retransmitted final DATA block is re-ACKed during DALLY; other blocks ignored.
    re_ack = rx.handle_data(1, b"hi")
    assert len(re_ack) == 1
    assert TFTPHelper.parseACK(re_ack[0][2:]) == 1
    assert rx.handle_data(2, b"nope") == []

    # 3) Client WRQ via WAIT_OACK -> SENDING -> SENDING_LAST -> COMPLETED.
    tx = state.TFTPState(("127.0.0.1", 3), proto.OP_WRQ, "", "u", "octet")
    tx.file = io.BytesIO(b"hello")
    tx.owns_file = False
    assert tx.begin_wait_oack() is state.TransferState.WAIT_OACK
    assert tx.begin_sending() is state.TransferState.SENDING
    pkts = tx.start_sending()
    assert len(pkts) == 1
    assert tx.state is state.TransferState.SENDING_LAST
    assert tx.ack_received(1) == []
    assert tx.state is state.TransferState.COMPLETED
    assert tx.done


def test_tftp_state_fsm_illegal_transitions_raise():
    # Cannot transition out of FAILED; fail() is idempotent on FAILED.
    failed = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "f", "octet")
    assert failed.fail(proto.ERROR_FILE_NOT_FOUND) is state.TransferState.FAILED
    assert failed.error == proto.ERROR_FILE_NOT_FOUND
    assert failed.fail(proto.ERROR_UNDEF) is state.TransferState.FAILED
    assert failed.error == proto.ERROR_UNDEF
    for method in (
        failed.begin_send_oack,
        failed.begin_wait_oack,
        failed.begin_sending,
        failed.begin_receiving,
        failed.mark_final_block_sent,
        failed.complete,
        lambda: failed.enter_dally(1.0),
    ):
        with pytest.raises(state.InvalidTransitionError):
            method()
    # Direct FSM trigger on terminal FAILED raises even for FAIL.
    with pytest.raises(state.InvalidTransitionError):
        failed._fsm.trigger(state.TransferEvent.FAIL)

    # Cannot jump directly INIT -> SENDING_LAST / COMPLETED / DALLY.
    fresh = state.TFTPState(("127.0.0.1", 1), proto.OP_RRQ, "", "f", "octet")
    for method in (
        fresh.mark_final_block_sent,
        fresh.complete,
        lambda: fresh.enter_dally(1.0),
    ):
        with pytest.raises(state.InvalidTransitionError):
            method()

    # Cannot switch from SENDING to RECEIVING / SEND_OACK / WAIT_OACK / COMPLETED.
    sending = make_sender(b"0123456789", blksize=8, windowsize=1)
    for method in (
        sending.begin_send_oack,
        sending.begin_wait_oack,
        sending.begin_sending,
        sending.begin_receiving,
        sending.complete,
        lambda: sending.enter_dally(1.0),
    ):
        with pytest.raises(state.InvalidTransitionError):
            method()

    # Receiving DATA while SENDING rejects with ERROR_ILLEGAL_OP and transitions to FAILED.
    err_pkts = sending.handle_data(1, b"abc")
    assert sending.state is state.TransferState.FAILED
    assert TFTPHelper.get_opcode(err_pkts[0]) == proto.OP_ERROR
    assert TFTPHelper.parseERROR(err_pkts[0][2:])[0] == proto.ERROR_ILLEGAL_OP

    # Cannot re-enter WAIT_OACK or SENDING from RECEIVING.
    recv = make_receiver(blksize=8)
    for method in (
        recv.begin_send_oack,
        recv.begin_wait_oack,
        recv.begin_sending,
        recv.begin_receiving,
        recv.mark_final_block_sent,
        lambda: recv.enter_dally(1.0),
    ):
        with pytest.raises(state.InvalidTransitionError):
            method()

    # COMPLETED allows only ENTER_DALLY; cannot go to SENDING, FAILED, etc.
    recv.handle_data(1, b"done")
    assert recv.state is state.TransferState.COMPLETED
    for method in (
        recv.begin_send_oack,
        recv.begin_wait_oack,
        recv.begin_sending,
        recv.begin_receiving,
        recv.mark_final_block_sent,
        recv.complete,
        lambda: recv.fail(proto.ERROR_UNDEF),
    ):
        with pytest.raises(state.InvalidTransitionError):
            method()
    assert recv.error is None

    # DALLY is terminal: rejects every transition including ENTER_DALLY and FAIL.
    recv.enter_dally(time.monotonic() + 1.0)
    assert recv.state is state.TransferState.DALLY
    for method in (
        recv.begin_send_oack,
        recv.begin_wait_oack,
        recv.begin_sending,
        recv.begin_receiving,
        recv.mark_final_block_sent,
        recv.complete,
        lambda: recv.enter_dally(time.monotonic() + 2.0),
        lambda: recv.fail(proto.ERROR_UNDEF),
    ):
        with pytest.raises(state.InvalidTransitionError):
            method()


def test_completed_and_dally_protocol_handlers_return_error_without_raising():
    # ack_received() on a COMPLETED receiver returns ERROR_ILLEGAL_OP without
    # raising InvalidTransitionError or corrupting state.
    recv = make_receiver(blksize=8)
    recv.handle_data(1, b"done")
    assert recv.state is state.TransferState.COMPLETED
    err = recv.ack_received(1)
    assert TFTPHelper.get_opcode(err[0]) == proto.OP_ERROR
    assert TFTPHelper.parseERROR(err[0][2:])[0] == proto.ERROR_ILLEGAL_OP
    assert recv.state is state.TransferState.COMPLETED
    assert recv.done
    assert recv.error is None

    # ack_received() on a DALLY receiver returns ERROR_ILLEGAL_OP without raising.
    recv.enter_dally(time.monotonic() + 5.0)
    assert recv.state is state.TransferState.DALLY
    err_dally = recv.ack_received(1)
    assert TFTPHelper.get_opcode(err_dally[0]) == proto.OP_ERROR
    assert TFTPHelper.parseERROR(err_dally[0][2:])[0] == proto.ERROR_ILLEGAL_OP
    assert recv.state is state.TransferState.DALLY
    assert recv.done
    assert recv.error is None

    # ack_received() and handle_data() on a COMPLETED sender both return
    # ERROR_ILLEGAL_OP without raising InvalidTransitionError or mutating state.
    sender = make_sender(b"ok", blksize=8)
    sender.start_sending()
    assert sender.ack_received(1) == []
    assert sender.state is state.TransferState.COMPLETED
    err_ack = sender.ack_received(1)
    assert TFTPHelper.get_opcode(err_ack[0]) == proto.OP_ERROR
    assert TFTPHelper.parseERROR(err_ack[0][2:])[0] == proto.ERROR_ILLEGAL_OP
    assert sender.state is state.TransferState.COMPLETED
    assert sender.done
    assert sender.error is None

    err_data = sender.handle_data(1, b"bad")
    assert TFTPHelper.get_opcode(err_data[0]) == proto.OP_ERROR
    assert TFTPHelper.parseERROR(err_data[0][2:])[0] == proto.ERROR_ILLEGAL_OP
    assert sender.state is state.TransferState.COMPLETED
    assert sender.done
    assert sender.error is None
