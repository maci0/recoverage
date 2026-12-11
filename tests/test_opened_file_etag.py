"""An opened source file's ETag is hashed once, until its bytes change."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from conftest import decode_body, wsgi_get

from recoverage import server, ui


def _etag(headers: dict[str, str]) -> str:
    return next(value for key, value in headers.items() if key.lower() == "etag")


def _source(marker: bytes) -> bytes:
    """A compressible source file. *marker* is one byte, so two calls match in length."""
    return (b"int opened(void) { return " + marker + b"; }\n") * 40


def test_an_opened_file_builds_its_etag_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two requests for one unchanged file hash its body once.

    The validator is the hash of the whole file. A second request, the same
    file and the same selection, used to hash that body again. A rewrite of
    the same length at the same timestamp still has to build a new validator:
    the stat did not move, and the bytes did.
    """
    root = tmp_path
    source = root / "src"
    source.mkdir()
    path = source / "opened.c"
    original = _source(b"1")
    path.write_bytes(original)
    assert len(original) >= 1024

    monkeypatch.setattr(ui, "_project_dir", lambda: root)
    # Under the cache's own lock, the one every request thread takes in
    # _opened_file_etag: an unlocked clear() racing a locked _touch
    # (pop + reinsert) silently loses the entries between the two.
    with server._OPENED_FILE_ETAG_LOCK:
        server._OPENED_FILE_ETAGS.clear()
    builds = 0
    real = server._build_opened_file_etag

    def counting(file_path: str, encoding_key: str, raw: bytes) -> str:
        nonlocal builds
        builds += 1
        return real(file_path, encoding_key, raw)

    monkeypatch.setattr(server, "_build_opened_file_etag", counting)
    headers = {"Accept-Encoding": "gzip"}
    try:
        status, first_headers, first_body = wsgi_get("/src/opened.c", headers)
        assert status.startswith("200"), status
        assert builds == 1, f"the first request built the etag {builds} times"
        assert decode_body(first_body, first_headers) == original

        status, second_headers, second_body = wsgi_get("/src/opened.c", headers)
        assert status.startswith("200"), status
        assert second_body == first_body
        assert _etag(second_headers) == _etag(first_headers)
        assert builds == 1, f"two requests for one unchanged file built the etag {builds} times"

        # A second encoding key is a different validator, so it builds once
        # more -- and no further on a repeat.  A memo keyed without the
        # encoding would answer the gzip tag for the brotli body.  (No
        # Accept-Encoding takes the uncompressed arm, which never calls
        # _opened_file_etag at all.)
        status, plain_headers, plain_body = wsgi_get("/src/opened.c", {"Accept-Encoding": "br"})
        assert status.startswith("200"), status
        assert decode_body(plain_body, plain_headers) == original
        assert _etag(plain_headers) != _etag(first_headers)
        assert builds == 2, f"a new encoding key built the etag {builds} times"
        wsgi_get("/src/opened.c", {"Accept-Encoding": "br"})
        assert builds == 2, f"a repeat request rebuilt the etag {builds} times"

        rewritten = _source(b"2")
        assert len(rewritten) == len(original)
        stamp = path.stat()
        path.write_bytes(rewritten)
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        assert path.stat().st_mtime_ns == stamp.st_mtime_ns
        assert path.stat().st_size == stamp.st_size

        status, third_headers, third_body = wsgi_get("/src/opened.c", headers)
        assert status.startswith("200"), status
        assert builds == 3, f"a byte change built the etag {builds} times"
        assert decode_body(third_body, third_headers) == rewritten
        assert _etag(third_headers) != _etag(first_headers)
        assert third_body != first_body

        # Eviction re-earns, never loses: the memo holds
        # ``_OPENED_FILE_ETAG_MAX`` validators, and a file evicted by
        # ``_evict_oldest`` then re-requested must build once more and
        # answer the same tag -- never a stale one, never a second build
        # for the re-earned entry. The verdict before this arm (builds
        # 1, 1, 2, 2, 3) decides nothing about eviction: with the eviction
        # call deleted, these counts read identically, since the memo
        # would simply never drop the entry. This arm fills the memo past
        # its cap with sibling files, proves the opened file was the one
        # dropped (the re-request builds), then proves the re-earned
        # entry serves the memo on the next request (no second build).
        assert server._OPENED_FILE_ETAG_MAX >= 2, (
            "the eviction arm below assumes the memo holds at least two "
            "entries; a cap of 1 changes the fill arithmetic"
        )
        evict_builds = 0

        def counting_evict(file_path: str, encoding_key: str, raw: bytes) -> str:
            nonlocal evict_builds, builds
            evict_builds += 1
            builds += 1
            return real(file_path, encoding_key, raw)

        monkeypatch.setattr(server, "_build_opened_file_etag", counting_evict)
        filler = server._OPENED_FILE_ETAG_MAX
        for index in range(filler):
            sibling = source / f"sibling{index}.c"
            sibling.write_bytes(_source(b"s"))
            status, sibling_headers, sibling_body = wsgi_get(f"/src/sibling{index}.c", headers)
            assert status.startswith("200"), status
            assert decode_body(sibling_body, sibling_headers) == _source(b"s")
        assert evict_builds == filler, (
            f"filling the memo past its cap built {evict_builds} validators, "
            f"not one per filler file ({filler}); the eviction arm decides "
            "nothing until the memo actually overflowed"
        )
        with server._OPENED_FILE_ETAG_LOCK:
            assert len(server._OPENED_FILE_ETAGS) == server._OPENED_FILE_ETAG_MAX, (
                "the memo grew past its cap, so the opened file may not "
                "have been evicted and the re-earn below decides nothing"
            )
        status, reearned_headers, reearned_body = wsgi_get("/src/opened.c", headers)
        assert status.startswith("200"), status
        assert evict_builds == filler + 1, (
            f"re-requesting the evicted file built the etag {evict_builds} "
            "times, not once more; the file was not evicted, so this arm "
            "decides nothing about a re-earned entry"
        )
        assert _etag(reearned_headers) == _etag(third_headers), (
            "a re-earned validator differs from the one built for the "
            "same bytes; eviction changed the answer, not just the cost"
        )
        assert decode_body(reearned_body, reearned_headers) == rewritten
        wsgi_get("/src/opened.c", headers)
        assert evict_builds == filler + 1, (
            f"the re-earned entry rebuilt on its next request ({evict_builds} "
            "builds); eviction left the memo unable to serve the file again"
        )
    finally:
        with server._OPENED_FILE_ETAG_LOCK:
            server._OPENED_FILE_ETAGS.clear()
