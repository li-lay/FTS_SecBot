import json
from pathlib import Path

STORAGE_FILE = Path("data/chat_settings.json")


def _load() -> dict:
    if not STORAGE_FILE.exists():
        return {}
    with open(STORAGE_FILE) as f:
        return json.load(f)


def _save(data: dict) -> None:
    STORAGE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(STORAGE_FILE, "w") as f:
        json.dump(data, f, indent=2)


def get_chat_settings(chat_id: int) -> dict:
    data = _load()
    return data.get(str(chat_id), {"blocked": [], "unblocked": []})


def add_blocked(chat_id: int, ext: str) -> None:
    data = _load()
    chat = data.setdefault(str(chat_id), {"blocked": [], "unblocked": []})
    if ext not in chat["blocked"]:
        chat["blocked"].append(ext)
    if ext in chat["unblocked"]:
        chat["unblocked"].remove(ext)
    _save(data)


def add_unblocked(chat_id: int, ext: str) -> None:
    data = _load()
    chat = data.setdefault(str(chat_id), {"blocked": [], "unblocked": []})
    if ext not in chat["unblocked"]:
        chat["unblocked"].append(ext)
    if ext in chat["blocked"]:
        chat["blocked"].remove(ext)
    _save(data)


def get_allowed_groups() -> set[int]:
    data = _load()
    return set(data.get("_allowed_groups", []))


def add_allowed_group(chat_id: int) -> None:
    data = _load()
    groups = data.setdefault("_allowed_groups", [])
    if chat_id not in groups:
        groups.append(chat_id)
    _save(data)


def remove_allowed_group(chat_id: int) -> None:
    data = _load()
    groups = data.setdefault("_allowed_groups", [])
    if chat_id in groups:
        groups.remove(chat_id)
    _save(data)
