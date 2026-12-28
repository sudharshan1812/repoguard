"""Find which other packages use a vulnerable one, from the requirements that packages publish on PyPI."""
import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor

MAX_PACKAGES = 80
NAME = re.compile(r"[A-Za-z0-9][\w.-]*")
EXTRA = re.compile(r"extra\s*==\s*['\"]([^'\"]+)")
NOT_USED_AT_RUN_TIME = re.compile(r"dev|test|doc|lint|typing|bench", re.I)

# Import names that differ from the package name.
PACKAGES = {
    "bs4": "beautifulsoup4", "cv2": "opencv-python", "dateutil": "python-dateutil", "dotenv": "python-dotenv",
    "jose": "python-jose", "jwt": "pyjwt", "PIL": "pillow", "serial": "pyserial", "sklearn": "scikit-learn", "yaml": "pyyaml",
}


def clean(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def names_in(lines):
    return {clean(m[0]) for line in lines if (m := NAME.match(line))}


def requires(name, version=None):
    """Return [(package, extra or None)]. Raises OSError when PyPI has no answer."""
    url = f"https://pypi.org/pypi/{name}/{version + '/' if version else ''}json"
    with urllib.request.urlopen(url, timeout=15) as response:
        listed = json.load(response)["info"]["requires_dist"] or []
    found = []
    for line in listed:
        extra = EXTRA.search(line)
        found.append((clean(NAME.match(line)[0]), extra[1] if extra else None))
    return found


def users_of(package, pins, unpinned=(), requires=requires):
    """Return installed packages that use `package`, or None when there are too many to check."""
    seen = {**dict.fromkeys(unpinned), **pins}
    seen.pop(package, None)
    todo, users = list(seen.items()), set()
    with ThreadPoolExecutor(8) as pool:
        while todo:
            if len(seen) > MAX_PACKAGES:
                return None
            found = {}
            for (name, _), needs in zip(todo, pool.map(lambda p: requires(*p), todo)):
                for need, extra in needs:
                    if extra and NOT_USED_AT_RUN_TIME.search(extra):
                        continue
                    if need == package:
                        users.add(name)  # An optional use counts, because the package is installed.
                    elif not extra and need not in seen:
                        found[need] = None
            seen.update(found)
            todo = list(found.items())
    return sorted(users)
