from itertools import islice
from pathlib import Path

from .ocr import EXTENSIONS, extract_from_image, failure


def extract_from_directory(dir_path):
    try:
        folder = Path(dir_path)
        entries = list(islice(folder.iterdir(), 33))
        if len(entries) > 32:
            return failure("Choose a directory containing at most 32 entries.")
        images = [path for path in entries if path.suffix.lower() in EXTENSIONS
                  and not path.is_symlink() and path.is_file()]
        return {"results": [extract_from_image(path) for path in sorted(images)], "error": None}
    except (OSError, ValueError):
        return failure("Cannot read directory.")


def run_screen_action(action, **kwargs):
    if action == "image" and set(kwargs) == {"path"}:
        return extract_from_image(kwargs["path"])
    if action == "directory" and set(kwargs) == {"dir_path"}:
        return extract_from_directory(kwargs["dir_path"])
    return failure("Unsupported screen action.")
