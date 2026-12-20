"""Package the Vite demo as one local, offline HTML file including font assets."""

import base64
import html
import re
from pathlib import Path

root = Path("web/dist-demo")
page = (root / "index.html").read_text(encoding="utf8")
styles = next((root / "assets").glob("*.css")).read_text(encoding="utf8")
script = next((root / "assets").glob("*.js")).read_text(encoding="utf8")


def embed(match):
    path = root / "assets" / match.group(1)
    return (
        "url(data:font/woff2;base64,"
        + base64.b64encode(path.read_bytes()).decode()
        + ")"
    )


styles = re.sub(r"url\(\./([^()]+\.woff2)\)", embed, styles)
assert ".woff2)" not in styles
page = re.sub(
    r'<link rel="stylesheet"[^>]+>', lambda m: "<style>" + styles + "</style>", page
)
page = re.sub(
    r'<script type="module"[^>]+></script>',
    lambda m: (
        '<script type="module">'
        + script.replace("</script", r"<\/script")
        + "</script>"
    ),
    page,
)
notices = []
for package in (
    "react",
    "react-dom",
    "scheduler",
    "lucide-react",
    "@fontsource-variable/inter",
    "@fontsource-variable/jetbrains-mono",
):
    notices.append(
        package
        + "\n"
        + (Path("web/node_modules") / package / "LICENSE").read_text(encoding="utf8")
    )
page = page.replace(
    "</body>", "<pre hidden>" + html.escape("\n".join(notices)) + "</pre></body>"
)
(root / "Botnet-X-Demo.html").write_text(page, encoding="utf8")
