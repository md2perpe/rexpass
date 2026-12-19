"""The repository doubles as a Rex plugin (init.lua in the root, for plugin managers such as rexpkg)."""
import unittest
from pathlib import Path

from rexpass import cli as rexpass

ROOT = Path(__file__).resolve().parent.parent


class PluginLayoutTests(unittest.TestCase):
    def test_root_init_lua_is_the_packaged_lua_file(self):
        """Two copies of one file: the root one is what a plugin manager clones, the other ships in the wheel."""
        root = ROOT / "init.lua"
        if not root.exists():  # tests run from an installed package, not from a checkout
            self.skipTest("not a source checkout")
        self.assertEqual(root.read_text(), rexpass.lua_file().read_text(),
                         "init.lua and src/rexpass/data/rexpass.lua differ: edit one, then copy it over the other")


if __name__ == "__main__":
    unittest.main()
