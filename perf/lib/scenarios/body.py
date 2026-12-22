from hashlib import sha256

from .shared import BACKEND, CERT, STATIC, TEXT, proxied

ORDER = 140

FILTERED = TEXT.replace("<li>", '<li class="item">')
WORDS = "The quick brown fox jumps over the lazy dog, and then it rests a while in the shade of an old tree."


def page(links):
    each = (64 << 10) // links
    text = ""
    for i in range(links):
        block = f'<p><a href="http://backend.internal/articles/{i}">Article {i}</a> '
        while len(block) < each - 5:
            block += WORDS[:each - 5 - len(block)] + " "
        text += block[:each - 5] + "</p>\n"
    return text


PLAIN = page(20).replace("http://backend.internal/", "https://www.elsewhere.com/")[:65000]
FIRST, LAST = '<a href="http://backend.internal/">x</a>' + PLAIN, PLAIN + '<a href="http://backend.internal/">x</a>'
PAGE, PAGE200 = page(20), page(200)
LINK, SITE = "http://backend.internal/", "https://www.example.com/"
LI = "sub_filter '<li>' '<li class=\"item\">'; "
LINKS = f"sub_filter '{LINK}' '{SITE}'; "
OFF = "sub_filter_once off; "
HTML = "default_type text/html; "


def one(name, text, result, server, location=STATIC, path="/static/64k.html", **more):
    length = {"content-length": None} if "sub_filter" in server else {}
    return {"feature": "sub_filter", "name": name, "path": path, "rounds": 3, "server": server + location,
            "files": {"html/static/64k.html": text},
            "expect": {**proxied(len(result)), **length, "sha256": sha256(result.encode()).hexdigest()}, **more}


def upstream(file):
    return f"sub_filter_types *; location = /{file} {{ proxy_pass http://127.0.0.1:{BACKEND}; }}"


SCENARIOS = [
    one("sub link first", FIRST, FIRST.replace(LINK, SITE), HTML + LINKS + OFF),
    one("sub link last", LAST, LAST.replace(LINK, SITE), HTML + LINKS + OFF),
    one("sub dense", TEXT, FILTERED, HTML + LI + OFF, both=True),
    one("sub dense once", TEXT, TEXT.replace("<li>", '<li class="item">', 1), HTML + LI),
    one("sub never", TEXT, TEXT, HTML + "sub_filter '</head>' 'x'; " + OFF),
    one("sub none", TEXT, TEXT, HTML),
    one("sub page 20 links", PAGE, PAGE.replace(LINK, SITE), HTML + LINKS + OFF, both=True),
    one("sub page 200 links", PAGE200, PAGE200.replace(LINK, SITE), HTML + LINKS + OFF),
    one("sub dense one buffer", TEXT, FILTERED, HTML + LI + OFF + "output_buffers 1 128k; "),
    one("sub dense tls", TEXT, FILTERED, HTML + CERT + LI + OFF, listen="ssl"),
    one("sub dense proxied", TEXT, FILTERED, LI + OFF, upstream("dense.bin"), "/dense.bin"),
    one("sub page proxied", PAGE, PAGE.replace(LINK, SITE), LINKS + OFF, upstream("page.bin"), "/page.bin"),
]
