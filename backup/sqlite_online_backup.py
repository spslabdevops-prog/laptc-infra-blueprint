#!/usr/bin/env python3
"""
Atomic, crash-consistent online SQLite backup helper with PRAGMA quick_check.
Safely handles live WAL-mode databases without breaking non-root file ownership
(e.g. contentbot:contentbot on cv_app / invest_app / wtrading_app).

Usage:
    sqlite_online_backup.py <src_db_path> <dst_db_path>
"""

import os
import sys
import stat
import sqlite3


def restore_sidecar_ownership(src_db: str, uid: int, gid: int, mode: int) -> None:
    """Ensure opening a WAL database as root never leaves root-owned -wal/-shm files."""
    base_perm = stat.S_IMODE(mode)
    for suffix in ("", "-wal", "-shm"):
        path = f"{src_db}{suffix}"
        if not os.path.exists(path):
            continue
        try:
            st = os.stat(path)
            if st.st_uid != uid or st.st_gid != gid:
                os.chown(path, uid, gid)
                os.chmod(path, base_perm)
        except OSError as exc:
            print(f"[WARN] Could not restore ownership on {path}: {exc}", file=sys.stderr)


def backup_sqlite(src_db: str, dst_db: str) -> None:
    if not os.path.isfile(src_db):
        raise FileNotFoundError(f"Source SQLite database not found: {src_db}")

    src_stat = os.stat(src_db)
    orig_uid, orig_gid, orig_mode = src_stat.st_uid, src_stat.st_gid, src_stat.st_mode

    dst_dir = os.path.dirname(os.path.abspath(dst_db))
    os.makedirs(dst_dir, exist_ok=True)
    tmp_dst = f"{dst_db}.tmp"

    if os.path.exists(tmp_dst):
        os.remove(tmp_dst)

    src_conn = None
    dst_conn = None
    try:
        try:
            src_conn = sqlite3.connect(f"file:{src_db}?mode=ro", uri=True, timeout=30.0)
        except sqlite3.OperationalError:
            src_conn = sqlite3.connect(src_db, timeout=30.0)

        dst_conn = sqlite3.connect(tmp_dst, timeout=30.0)
        # Copy in 100-page chunks with short pauses to avoid stalling live writers
        src_conn.backup(dst_conn, pages=100, sleep=0.05)
        dst_conn.execute("PRAGMA journal_mode=DELETE;")
        dst_conn.commit()
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()
        restore_sidecar_ownership(src_db, orig_uid, orig_gid, orig_mode)

    # Clean up any temporary WAL/SHM sidecars left beside tmp_dst
    for suffix in ("-wal", "-shm"):
        sidecar = f"{tmp_dst}{suffix}"
        if os.path.exists(sidecar):
            os.remove(sidecar)

    # Verify backup integrity with PRAGMA quick_check
    verify_conn = sqlite3.connect(f"file:{tmp_dst}?mode=ro", uri=True, timeout=15.0)
    try:
        rows = verify_conn.execute("PRAGMA quick_check;").fetchall()
    finally:
        verify_conn.close()

    if rows != [("ok",)]:
        os.remove(tmp_dst)
        raise RuntimeError(f"SQLite quick_check failed for {src_db}: {rows}")

    os.chmod(tmp_dst, 0o600)
    os.replace(tmp_dst, dst_db)
    size_kb = os.path.getsize(dst_db) / 1024.0
    print(f"[OK] Online SQLite backup verified (quick_check=ok): {src_db} -> {dst_db} ({size_kb:.1f} KB)")


def main() -> int:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <src_db> <dst_db>", file=sys.stderr)
        return 2

    src_db, dst_db = sys.argv[1], sys.argv[2]
    try:
        backup_sqlite(src_db, dst_db)
    except Exception as exc:
        print(f"[ERROR] SQLite backup failed for {src_db}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
