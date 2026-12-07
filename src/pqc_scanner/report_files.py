from __future__ import annotations

from pathlib import Path
from tempfile import NamedTemporaryFile


def report_path(output: str | Path) -> Path:
    """Resolve a CLI output within the working directory's reports tree."""
    root = Path.cwd() / "reports"
    requested = Path(output)
    if not requested.is_absolute() and requested.parent == Path("."):
        requested = root / requested
    elif not requested.is_absolute():
        requested = Path.cwd() / requested
    try:
        relative = requested.relative_to(root)
        if (
            root.is_symlink()
            or not relative.parts
            or ".." in relative.parts
            or requested.resolve() != requested
            or (requested.exists() and not requested.is_file())
            or any(
                parent.exists() and not parent.is_dir()
                for parent in requested.parents
                if parent.is_relative_to(root)
            )
        ):
            raise ValueError
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(f"report output must be a file inside reports/: {output}") from exc
    return requested


def report_paths(output: str | Path, primary: str, *, overwrite: bool = True) -> dict[str, Path]:
    destination = report_path(output)
    if not destination.suffix:
        destination = destination.with_suffix(f".{primary}")
    formats = dict.fromkeys((primary, "json", "html"))
    for index in range(100):
        offset = f"-{index:02d}" if index else ""
        renamed = destination.with_name(f"{destination.stem}{offset}{destination.suffix}")
        paths = {
            kind: report_path(renamed if kind == primary else renamed.with_suffix(f".{kind}"))
            for kind in formats
        }
        if len(set(paths.values())) != len(paths):
            raise ValueError(f"output filename conflicts with its companion reports: {output}")
        if overwrite or all(not path.exists() for path in paths.values()):
            return paths
    raise ValueError(f"cannot allocate a non-destructive report name for {destination}")


def write_cli_report(path: Path, content: str, *, overwrite: bool = True) -> None:
    destination = report_path(path)
    temporary: Path | None = None
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(
            dir=destination.parent, mode="w", encoding="utf-8", delete=False
        ) as file:
            temporary = Path(file.name)
            file.write(content)
        destination = report_path(destination)
        if overwrite:
            temporary.replace(destination)
        else:
            # Publish the completed file without replacing a concurrently created report.
            destination.hardlink_to(temporary)
    except OSError as exc:
        raise ValueError(f"cannot write report {destination}: {exc}") from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
