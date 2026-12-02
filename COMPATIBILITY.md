# Compatibility Matrix

| Platform | Architecture | Core CLI & Web Studio 2.0 | Live AI Proxy & SQLite FTS5 | Clipboard Guard | Physical PDF Redaction (`[pdf]`) | Status |
| --- | --- | --- | --- | --- | --- | --- |
| **macOS 12+** | Apple Silicon (`arm64`) / Intel | ✅ Native | ✅ Native | ✅ `pbcopy`/`pbpaste` | ✅ PyMuPDF / pypdf | **Verified** |
| **Windows 10/11** | `x86_64` | ✅ Native `.exe` / `.zip` | ✅ Native | ✅ PowerShell / `clip` | ✅ PyMuPDF / pypdf | **Verified** |
| **Linux (Ubuntu/Debian/Fedora/Arch)** | `x86_64` / `arm64` | ✅ Native `.tar.gz` | ✅ Native | ✅ `wl-copy`/`xclip`/`xsel` | ✅ PyMuPDF / pypdf | **Verified** |
| **Python Runtime** | `3.10`, `3.11`, `3.12`, `3.13` | ✅ Zero Core Deps | ✅ Stdlib `sqlite3` | ✅ Stdlib `subprocess` | ✅ Optional Extra | **CI Tested** |
