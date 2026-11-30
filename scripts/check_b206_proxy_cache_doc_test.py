import re
import unittest
from pathlib import Path

USAGE = Path(__file__).resolve().parent.parent / "docs" / "usage.md"


def proxy_cache_lede():
    text = USAGE.read_text()
    section = text.split("\n## Proxy/Cache\n", 1)[1]
    return section.strip().split("\n\n", 1)[0]


def anchor(heading):
    slug = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return "#" + slug.replace(" ", "-")


class ProxyCacheLede(unittest.TestCase):
    def test_pypi_named_as_never_fetching_an_uncataloged_distribution(self):
        lede = proxy_cache_lede()
        self.assertIn("proxy an uncataloged name", lede)
        self.assertRegex(lede, r"uncataloged pypi distribution is never fetched from upstream, whatever `proxy_cache_enabled` says")

    def test_reason_and_link_to_discover(self):
        lede = proxy_cache_lede()
        self.assertIn("never gets a wheel URL", lede)
        self.assertIn("simple-index fetch per request", lede)
        headings = re.findall(r"^#+ (.*)$", USAGE.read_text(), re.M)
        target = anchor("`bodega discover ...`")
        self.assertIn(target, [anchor(h) for h in headings])
        self.assertIn(f"]({target})", lede)
        self.assertIn("generate-manifests", lede)


if __name__ == "__main__":
    unittest.main()
