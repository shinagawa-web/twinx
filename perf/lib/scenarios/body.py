from .shared import STATIC, TEXT, proxied

ORDER = 140

FILTERED = TEXT.replace("<li>", '<li class="item">')

SCENARIOS = [
    {"feature": "sub_filter", "name": "sub_filter, 64k of text", "path": "/static/64k.html",
     "server": "default_type text/html; sub_filter '<li>' '<li class=\"item\">'; sub_filter_once off; " + STATIC,
     "files": {"html/static/64k.html": TEXT},
     "expect": {**proxied(len(FILTERED)), "content-length": None, "last-modified": None}},
]
