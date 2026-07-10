DEFAULT_BLOCKED_EXTENSIONS: set[str] = {
    ".exe", ".bat", ".cmd", ".com", ".scr", ".pif",
    ".msi", ".msp", ".msu", ".mst",
    ".vbs", ".vbe", ".ps1", ".psm1", ".psd1", ".psc1",
    ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".apk", ".ipa",
    ".jar", ".jad",
    ".sh", ".bash", ".run", ".deb", ".rpm", ".appimage",
    ".dmg", ".pkg",
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm",
    ".zip", ".rar", ".7z", ".tar.gz", ".tar.bz2", ".tar.xz",
    ".gz", ".bz2", ".xz", ".iso", ".img", ".cab", ".arj", ".lzh", ".z",
    ".reg",
    ".cpl", ".ocx", ".dll", ".sys", ".drv",
}

COMPOUND_EXTENSIONS = (
    ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz",
)
