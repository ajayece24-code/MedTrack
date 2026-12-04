"""Database backup, SHA-256 verification, retention rotation, and restore utility for MedTrack."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
from urllib.parse import urlparse


def compute_sha256(file_path):
    """Return hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_checksum_manifest(backup_path):
    """Write a companion `<file>.sha256` file alongside a backup artifact."""
    backup_file = Path(backup_path)
    hex_digest = compute_sha256(backup_file)
    manifest = backup_file.with_suffix(backup_file.suffix + ".sha256")
    manifest.write_text(f"{hex_digest}  {backup_file.name}\n", encoding="utf-8")
    return manifest, hex_digest


def verify_backup_checksum(backup_path):
    """Verify a backup artifact against its companion `.sha256` manifest."""
    backup_file = Path(backup_path)
    manifest = backup_file.with_suffix(backup_file.suffix + ".sha256")
    if not backup_file.is_file():
        raise FileNotFoundError(f"Backup file not found: {backup_file}")
    if not manifest.is_file():
        raise FileNotFoundError(f"Checksum manifest missing: {manifest}")

    expected = manifest.read_text(encoding="utf-8").strip().split()[0].lower()
    actual = compute_sha256(backup_file).lower()
    if actual != expected:
        raise ValueError(f"Checksum mismatch for '{backup_file.name}': expected {expected}, got {actual}.")
    return True


def prune_expired_backups(backup_dir, retain_days=14, now=None):
    """Remove `.dump`, `.db`, `.sqlite`, and `.sha256` backup files older than retain_days."""
    if retain_days is None or retain_days <= 0:
        return []
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=retain_days)
    removed = []
    for candidate in Path(backup_dir).glob("medtrack_backup_*"):
        if not candidate.is_file():
            continue
        mtime = datetime.fromtimestamp(candidate.stat().st_mtime, tz=timezone.utc)
        if mtime < cutoff:
            candidate.unlink(missing_ok=True)
            removed.append(candidate)
    return removed


def _resolve_pg_tool(tool_name):
    pg_bin = (os.environ.get("PG_BIN_DIR") or "").strip()
    if pg_bin:
        candidate = Path(pg_bin) / tool_name
        if candidate.is_file():
            return str(candidate)
        exe_candidate = Path(pg_bin) / f"{tool_name}.exe"
        if exe_candidate.is_file():
            return str(exe_candidate)

    found = shutil.which(tool_name)
    if found:
        return found

    for default_dir in [
        r"C:\Program Files\PostgreSQL\17\bin",
        r"C:\Program Files\PostgreSQL\16\bin",
    ]:
        exe_path = Path(default_dir) / f"{tool_name}.exe"
        if exe_path.is_file():
            return str(exe_path)

    raise FileNotFoundError(
        f"PostgreSQL client utility '{tool_name}' was not found in PATH or PG_BIN_DIR."
    )


def _pg_env_and_conn_args(database_url):
    parsed = urlparse(database_url)
    if not parsed.scheme.startswith("postgresql"):
        raise ValueError("PostgreSQL backup/restore requires a postgresql:// DATABASE_URL.")

    db_name = parsed.path.lstrip("/")
    if not db_name:
        raise ValueError("DATABASE_URL is missing the database name.")

    env = os.environ.copy()
    if parsed.password:
        env["PGPASSWORD"] = parsed.password

    args = [
        "--host",
        parsed.hostname or "localhost",
        "--port",
        str(parsed.port or 5432),
        "--dbname",
        db_name,
    ]
    if parsed.username:
        args.extend(["--username", parsed.username])
    return env, args


def backup_postgres(database_url, output_dir, retain_days=14):
    """Create a compressed custom-format PostgreSQL backup and `.sha256` manifest."""
    pg_dump = _resolve_pg_tool("pg_dump")
    env, conn_args = _pg_env_and_conn_args(database_url)

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dump_path = out_dir / f"medtrack_backup_{stamp}.dump"

    cmd = [
        pg_dump,
        *conn_args,
        "--format=custom",
        "--no-owner",
        "--no-acl",
        "--file",
        str(dump_path),
    ]
    subprocess.run(cmd, env=env, check=True, capture_output=True, text=True)
    manifest, digest = write_checksum_manifest(dump_path)
    pruned = prune_expired_backups(out_dir, retain_days=retain_days)
    return {"backup_path": dump_path, "manifest_path": manifest, "sha256": digest, "pruned": pruned}


def restore_postgres(database_url, dump_path, clean=True):
    """Verify checksum and restore a custom-format PostgreSQL dump."""
    verify_backup_checksum(dump_path)
    pg_restore = _resolve_pg_tool("pg_restore")
    env, conn_args = _pg_env_and_conn_args(database_url)

    cmd = [pg_restore, *conn_args, "--no-owner", "--no-acl"]
    if clean:
        cmd.extend(["--clean", "--if-exists"])
    cmd.append(str(dump_path))
    subprocess.run(cmd, env=env, check=True, capture_output=True, text=True)
    return True


def create_verified_sqlite_backup(source_db_path, output_dir, retain_days=14):
    """Create an online SQLite consistent backup with SHA-256 manifest (for CI/testing)."""
    src_path = Path(source_db_path)
    if not src_path.is_file():
        raise FileNotFoundError(f"Source database does not exist: {src_path}")

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    dest_path = out_dir / f"medtrack_backup_{stamp}.sqlite3"

    src_conn = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
    dest_conn = sqlite3.connect(dest_path)
    try:
        src_conn.backup(dest_conn)
    finally:
        dest_conn.close()
        src_conn.close()

    manifest, digest = write_checksum_manifest(dest_path)
    pruned = prune_expired_backups(out_dir, retain_days=retain_days)
    return {"backup_path": dest_path, "manifest_path": manifest, "sha256": digest, "pruned": pruned}


def restore_verified_sqlite_backup(backup_path, target_db_path):
    """Verify SHA-256 checksum and atomically restore a SQLite backup."""
    verify_backup_checksum(backup_path)
    backup_file = Path(backup_path)
    target = Path(target_db_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    src_conn = sqlite3.connect(f"file:{backup_file}?mode=ro", uri=True)
    dest_conn = sqlite3.connect(target)
    try:
        src_conn.backup(dest_conn)
    finally:
        dest_conn.close()
        src_conn.close()
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description="MedTrack PostgreSQL backup & restore utility")
    sub = parser.add_subparsers(dest="command", required=True)

    p_bak = sub.add_parser("backup", help="Create a verified PostgreSQL backup")
    p_bak.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""))
    p_bak.add_argument("--output-dir", default="backups")
    p_bak.add_argument("--retain-days", type=int, default=14)

    p_res = sub.add_parser("restore", help="Verify checksum and restore a PostgreSQL dump")
    p_res.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""))
    p_res.add_argument("--input-file", required=True)
    p_res.add_argument("--no-clean", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify backup SHA-256 manifest")
    p_ver.add_argument("--input-file", required=True)

    args = parser.parse_args(argv)
    if args.command == "backup":
        res = backup_postgres(args.database_url, args.output_dir, retain_days=args.retain_days)
        print(f"Backup written: {res['backup_path']} (SHA-256: {res['sha256']})")
        return 0
    if args.command == "restore":
        restore_postgres(args.database_url, args.input_file, clean=not args.no_clean)
        print(f"Database restored cleanly from {args.input_file}.")
        return 0
    if args.command == "verify":
        verify_backup_checksum(args.input_file)
        print(f"Checksum verified OK for {args.input_file}.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
